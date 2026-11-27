//! The `Vault` gRPC service.
//!
//! Every `Sign` goes through the same steps, and any failure stops it:
//!
//! 1. verify the session token (the vault never trusts the edge for the user);
//! 2. load the certificate and build the Cedar request (context from the
//!    session, the vault's own clock and the source address);
//! 3. evaluate the policies, deny by default; a denial is committed to the
//!    ledger as `PolicyDenied` and answered with `PERMISSION_DENIED`;
//! 4. open the envelope, sign the digest, drop the key;
//! 5. commit `CertificateUsed` to the ledger and only then return the
//!    signature. If the commit fails, the signature is discarded (fail
//!    closed).

use std::net::IpAddr;
use std::sync::Arc;

use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::crypto::{self, KekProvider};
use sinete_core::id::ActorId;
use sinete_core::policy::{
    Action, AuthContext, Decision, DeviceContext, LocalTime, PolicyEngine, ProcessContext,
    UseContext, UseRequest,
};
use sinete_core::signing::{SignatureAlgorithm, SigningKey};
use sinete_proto::v1::vault_server::{Vault, VaultServer};
use sinete_proto::v1::{
    ApplySignedChangeRequest, ApplySignedChangeResponse, CertificateSummary,
    ListAllowedCertificatesRequest, ListAllowedCertificatesResponse, RequestContext, SignPurpose,
    SignRequest, SignResponse,
};
use time::{OffsetDateTime, UtcOffset};
use tonic::{Request, Response, Status};

use crate::audit::AuditSink;
use crate::session::{Session, SessionVerifier};
use crate::store::{CertificateStore, StoredCertificate};

/// The vault's notion of "now".
pub trait Clock: Send + Sync + 'static {
    /// The current instant.
    fn now(&self) -> OffsetDateTime;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Maps a source address to a country.
pub trait GeoIp: Send + Sync + 'static {
    /// ISO 3166-1 alpha-2 code, or `None` when unknown.
    fn country(&self, ip: IpAddr) -> Option<String>;
}

/// A resolver that knows nothing: every address is from an unknown country,
/// which policies such as `forbid-outside-br` deny.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnknownGeoIp;

impl GeoIp for UnknownGeoIp {
    fn country(&self, _ip: IpAddr) -> Option<String> {
        None
    }
}

/// Everything the service needs.
pub struct Parts<S, A, V> {
    /// Certificate catalog.
    pub store: S,
    /// Audit ledger.
    pub audit: A,
    /// Session verification.
    pub sessions: V,
    /// Validated policies.
    pub policy: Arc<PolicyEngine>,
    /// KEKs that unwrap the certificates' DEKs.
    pub kek: Arc<dyn KekProvider>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Source address to country.
    pub geoip: Arc<dyn GeoIp>,
    /// The organization's UTC offset, for `context.local_time`.
    pub utc_offset: UtcOffset,
}

/// The `Vault` gRPC service.
pub struct VaultService<S, A, V> {
    parts: Parts<S, A, V>,
}

impl<S, A, V> VaultService<S, A, V>
where
    S: CertificateStore,
    A: AuditSink,
    V: SessionVerifier,
{
    /// Builds the service.
    #[must_use]
    pub fn new(parts: Parts<S, A, V>) -> Self {
        Self { parts }
    }

    /// Wraps the service in the generated tonic server.
    #[must_use]
    pub fn into_server(self) -> VaultServer<Self> {
        VaultServer::new(self)
    }

    async fn session(&self, ctx: &RequestContext) -> Result<Session, Status> {
        let token = SecretString::from(ctx.session_token.as_str());
        self.parts
            .sessions
            .verify(&token)
            .await
            .map_err(|_| Status::unauthenticated("invalid session"))
    }

    fn use_context(
        &self,
        ctx: &RequestContext,
        session: &Session,
        process: Option<&str>,
    ) -> UseContext {
        let now = self.parts.clock.now();
        let local = now.to_offset(self.parts.utc_offset);
        let age = (now - session.authenticated_at).whole_minutes().max(0);
        let source_country = ctx
            .source_ip
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| self.parts.geoip.country(ip))
            .unwrap_or_default();
        UseContext {
            app: ctx.app_id.clone(),
            local_time: LocalTime {
                weekday: local.weekday().number_from_monday(),
                hour: local.hour(),
            },
            auth: AuthContext {
                method: session.auth_method.clone(),
                mfa: session.mfa,
                age_minutes: u32::try_from(age).unwrap_or(u32::MAX),
            },
            device: DeviceContext {
                id: ctx.device_id.clone(),
                attested: ctx.device_attested,
            },
            source_country,
            process: process.filter(|p| !p.is_empty()).map(|p| ProcessContext {
                publisher: p.to_owned(),
            }),
        }
    }

    fn use_request(
        session: &Session,
        cert: &StoredCertificate,
        action: Action,
        context: UseContext,
    ) -> UseRequest {
        UseRequest {
            user: session.user.clone(),
            user_groups: session.groups.clone(),
            certificate: cert.id.clone(),
            certificate_groups: cert.groups.clone(),
            action,
            context,
        }
    }

    async fn record_denial(
        &self,
        actor: &ActorId,
        ctx: &RequestContext,
        certificate_id: &str,
        action: Action,
        reason: &str,
        policies: &[String],
    ) -> Status {
        let event = AuditEvent::new(EventKind::PolicyDenied, actor.clone())
            .with("certificate", certificate_id)
            .with("action", action.name())
            .with("app", ctx.app_id.as_str())
            .with("host", ctx.host.as_str())
            .with("device", ctx.device_id.as_str())
            .with("source_ip", ctx.source_ip.as_str())
            .with("trace_id", ctx.trace_id.as_str())
            .with("reason", reason)
            .with("policies", policies.join(","));
        if self.parts.audit.commit(event).await.is_ok() {
            Status::permission_denied("denied by policy")
        } else {
            tracing::error!("audit commit failed for a policy denial");
            Status::unavailable("audit ledger unavailable")
        }
    }
}

fn action_for(purpose: i32) -> Result<Action, Status> {
    match SignPurpose::try_from(purpose) {
        Ok(SignPurpose::TlsClientAuth) => Ok(Action::TlsClientAuth),
        Ok(SignPurpose::Token) => Ok(Action::TokenSign),
        Ok(SignPurpose::Document) => Ok(Action::DocumentSign),
        Ok(SignPurpose::Unspecified) | Err(_) => {
            Err(Status::invalid_argument("purpose is required"))
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

#[tonic::async_trait]
impl<S, A, V> Vault for VaultService<S, A, V>
where
    S: CertificateStore,
    A: AuditSink,
    V: SessionVerifier,
{
    async fn list_allowed_certificates(
        &self,
        request: Request<ListAllowedCertificatesRequest>,
    ) -> Result<Response<ListAllowedCertificatesResponse>, Status> {
        let ctx = request
            .into_inner()
            .context
            .ok_or_else(|| Status::invalid_argument("context is required"))?;
        let session = self.session(&ctx).await?;
        let context = self.use_context(&ctx, &session, None);
        let certs = self
            .parts
            .store
            .list()
            .await
            .map_err(|_| Status::unavailable("certificate store unavailable"))?;
        let certificates = certs
            .into_iter()
            .filter(|cert| {
                Action::ALL.iter().any(|&action| {
                    self.parts
                        .policy
                        .decide(&Self::use_request(&session, cert, action, context.clone()))
                        .is_allowed()
                })
            })
            .map(|cert| CertificateSummary {
                id: cert.id,
                holder_name: cert.holder_name,
                holder_document: cert.holder_document,
                serial: cert.serial,
                not_after_unix: cert.not_after_unix,
            })
            .collect();
        Ok(Response::new(ListAllowedCertificatesResponse {
            certificates,
        }))
    }

    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        let req = request.into_inner();
        let ctx = req
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context is required"))?;
        let session = self.session(ctx).await?;
        let actor = ActorId::new(format!("user:{}", session.user));
        let action = action_for(req.purpose)?;
        let algorithm: SignatureAlgorithm = req
            .algorithm
            .parse()
            .map_err(|_| Status::invalid_argument("unsupported algorithm"))?;
        if req.digest.len() != algorithm.digest_len() {
            return Err(Status::invalid_argument(
                "digest length does not match the algorithm",
            ));
        }

        let Some(cert) = self
            .parts
            .store
            .get(&req.certificate_id)
            .await
            .map_err(|_| Status::unavailable("certificate store unavailable"))?
        else {
            // Same answer as a policy denial: do not reveal which ids exist.
            return Err(self
                .record_denial(
                    &actor,
                    ctx,
                    &req.certificate_id,
                    action,
                    "unknown_certificate",
                    &[],
                )
                .await);
        };

        let publisher = req.process.as_ref().map(|p| p.publisher.as_str());
        let context = self.use_context(ctx, &session, publisher);
        let decision = self
            .parts
            .policy
            .decide(&Self::use_request(&session, &cert, action, context));
        let policies = match decision {
            Decision::Allow { policies } => policies,
            Decision::Deny { policies, errors } => {
                let reason = if errors { "evaluation_error" } else { "policy" };
                return Err(self
                    .record_denial(&actor, ctx, &cert.id, action, reason, &policies)
                    .await);
            }
        };

        if algorithm.key_algorithm() != cert.key_algorithm {
            return Err(Status::invalid_argument(
                "algorithm does not match the certificate key",
            ));
        }

        let signature = {
            let pkcs8 = crypto::open(self.parts.kek.as_ref(), &cert.id, &cert.sealed_key).map_err(
                |_| {
                    tracing::error!("cannot open a certificate envelope");
                    Status::internal("key unavailable")
                },
            )?;
            let key = SigningKey::from_pkcs8(cert.key_algorithm, &pkcs8)
                .map_err(|_| Status::internal("key unavailable"))?;
            key.sign_digest(algorithm, &req.digest)
                .map_err(|_| Status::internal("signing failed"))?
            // `key` and `pkcs8` are dropped (and cleansed) here.
        };

        let mut event = AuditEvent::new(EventKind::CertificateUsed, actor)
            .with("certificate", cert.id.as_str())
            .with("action", action.name())
            .with("algorithm", algorithm.name())
            .with("digest", hex(&req.digest))
            .with("app", ctx.app_id.as_str())
            .with("host", ctx.host.as_str())
            .with("device", ctx.device_id.as_str())
            .with("source_ip", ctx.source_ip.as_str())
            .with("trace_id", ctx.trace_id.as_str())
            .with("policies", policies.join(","));
        if let Some(p) = &req.process {
            event = event
                .with("process.path", p.path.as_str())
                .with("process.sha256", hex(&p.sha256))
                .with("process.publisher", p.publisher.as_str());
        }
        let ledger_seq = self.parts.audit.commit(event).await.map_err(|_| {
            tracing::error!("audit commit failed; signature discarded");
            Status::unavailable("audit ledger unavailable")
        })?;

        Ok(Response::new(SignResponse {
            signature,
            ledger_seq,
        }))
    }

    async fn apply_signed_change(
        &self,
        _request: Request<ApplySignedChangeRequest>,
    ) -> Result<Response<ApplySignedChangeResponse>, Status> {
        Err(Status::unimplemented(
            "ApplySignedChange is not implemented yet: WebAuthn quorum verification arrives in a later phase",
        ))
    }
}
