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
//!
//! While the KEK is sealed ([`sinete_keys::kek::KekSlot`]) `Sign` answers
//! `UNAVAILABLE` before doing anything else.
//!
//! `ApplySignedChange` accepts a change only with the configured number of
//! distinct administrator approvals:
//!
//! 1. the bytes must be a canonical change ([`sinete_core::change`], the
//!    console's format) of a kind the vault applies (`rule.set`,
//!    `certificate.import`) with exactly its fields;
//! 2. every approval is a `WebAuthn` assertion over `SHA-256(change)` by a
//!    passkey of an enabled, local admin of this organization other than
//!    the proposer, verified in full
//!    ([`sinete_core::webauthn::verify_quorum`]); one bad approval rejects
//!    the request;
//! 3. a rule must validate against the Cedar schema and be named after its
//!    id ([`sinete_core::policy::validate_rule`]);
//! 4. the [`ChangeStore`] applies it and records it in the ledger in one
//!    transaction; a refused attempt is recorded as `PolicyDenied`.

use std::net::IpAddr;
use std::sync::Arc;

use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::change::{ApprovedChange, ChangeError, ChangeKind, challenge_of};
use sinete_core::id::ActorId;
use sinete_core::pki::Identity;
use sinete_core::policy::{
    Action, AuthContext, Decision, DeviceContext, LocalTime, ProcessContext, UseContext, UseRequest,
};
use sinete_core::signing::SignatureAlgorithm;
use sinete_core::webauthn::{self, Assertion};
use sinete_keys::sign::SignSealedError;
use sinete_proto::sinete::vault_server::{Vault, VaultServer};
use sinete_proto::sinete::{
    ApplySignedChangeRequest, ApplySignedChangeResponse, CertificateSummary,
    ListAllowedCertificatesRequest, ListAllowedCertificatesResponse, RequestContext, SignPurpose,
    SignRequest, SignResponse,
};
use time::{OffsetDateTime, UtcOffset};
use tonic::metadata::MetadataValue;
use tonic::{Request, Response, Status};

use crate::audit::AuditSink;
use crate::changes::{ApprovalSettings, ChangeStore, ChangeStoreError};
use crate::custody::agent::{CustodySigner, TOKEN_PREFIX};
use crate::policy::PolicyHandle;
use crate::session::{Session, SessionError, SessionVerifier};
use crate::store::{CertificateStore, StoredCertificate};
use sinete_keys::kek::KekSlot;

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
pub struct Parts<S, A, V, C> {
    /// Certificate catalog.
    pub store: S,
    /// Audit ledger.
    pub audit: A,
    /// Session verification.
    pub sessions: V,
    /// Admin passkeys and change application.
    pub changes: C,
    /// How change approvals are checked.
    pub approvals: ApprovalSettings,
    /// Validated policies, replaceable at runtime.
    pub policy: Arc<PolicyHandle>,
    /// KEKs that unwrap the certificates' DEKs; sealed until unsealed.
    pub kek: Arc<KekSlot>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Source address to country.
    pub geoip: Arc<dyn GeoIp>,
    /// The organization's UTC offset, for `context.local_time`.
    pub utc_offset: UtcOffset,
}

/// The `Vault` gRPC service.
pub struct VaultService<S, A, V, C> {
    parts: Parts<S, A, V, C>,
    custody: Option<CustodySigner>,
    custody_only: bool,
}

impl<S, A, V, C> VaultService<S, A, V, C>
where
    S: CertificateStore,
    A: AuditSink,
    V: SessionVerifier,
    C: ChangeStore,
{
    /// Builds the service.
    #[must_use]
    pub fn new(parts: Parts<S, A, V, C>) -> Self {
        Self {
            parts,
            custody: None,
            custody_only: false,
        }
    }

    pub(crate) fn with_custody(mut self, custody: Option<CustodySigner>, only: bool) -> Self {
        self.custody_only = only;
        self.custody = custody;
        self
    }

    #[allow(clippy::result_large_err, reason = "tonic defines the RPC error type")]
    fn custody_request<T>(&self, request: &Request<T>) -> Result<&CustodySigner, Status> {
        if request.extensions().get::<Identity>() != Some(&Identity::Edge) {
            return Err(Status::permission_denied("edge identity required"));
        }
        self.custody
            .as_ref()
            .ok_or_else(|| Status::unauthenticated("invalid session"))
    }

    async fn sign_workspace(&self, req: SignRequest) -> Result<Response<SignResponse>, Status> {
        if self.custody_only {
            return Err(Status::unauthenticated("paired session required"));
        }
        if self.parts.kek.is_sealed() {
            return Err(Status::unavailable("vault is sealed"));
        }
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
        let decision = self.decide(&Self::use_request(&session, &cert, action, context));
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

        let signature = sinete_keys::sign::sign_sealed(
            self.parts.kek.as_ref(),
            &cert.id,
            &cert.sealed_key,
            cert.key_algorithm,
            algorithm,
            &req.digest,
        )
        .map_err(|e| match e {
            SignSealedError::Open(_) => {
                tracing::error!("cannot open a certificate envelope");
                Status::internal("key unavailable")
            }
            SignSealedError::Load(_) => Status::internal("key unavailable"),
            SignSealedError::Sign(_) => Status::internal("signing failed"),
        })?;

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

    /// Evaluates with the current policies; no policies means deny.
    fn decide(&self, req: &UseRequest) -> Decision {
        match self.parts.policy.engine() {
            Some(engine) => engine.decide(req),
            None => Decision::Deny {
                policies: Vec::new(),
                errors: true,
            },
        }
    }

    fn change_preflight(&self, change: &ApprovedChange) -> Option<&'static str> {
        preflight(&change.kind, self.custody_only)
    }

    /// Records a refused change attempt. Returns the status to answer.
    async fn record_refused_change(
        &self,
        change: Option<&ApprovedChange>,
        hash: &[u8],
        reason: &str,
    ) -> Status {
        let actor =
            ActorId::new(change.map_or_else(|| "unknown".to_owned(), |c| c.proposed_by.clone()));
        let event = AuditEvent::new(EventKind::PolicyDenied, actor)
            .with("action", "apply_signed_change")
            .with("change", change.map_or("unknown", |c| c.kind.name()))
            .with(
                "proposal",
                change.map_or("unknown", |c| c.proposal_id.as_str()),
            )
            .with("change_sha256", hex(hash))
            .with("reason", reason);
        if self.parts.audit.commit(event).await.is_ok() {
            Status::permission_denied("change refused")
        } else {
            tracing::error!("audit commit failed for a refused change");
            Status::unavailable("audit ledger unavailable")
        }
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
            .map_err(|e| match e {
                SessionError::Invalid => Status::unauthenticated("invalid session"),
                SessionError::Unavailable => Status::unavailable("session backend unavailable"),
            })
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
        let event_id = event.id();
        if self.parts.audit.commit(event).await.is_ok() {
            denial_status(reason, policies, &event_id.as_uuid().to_string())
        } else {
            tracing::error!("audit commit failed for a policy denial");
            Status::unavailable("audit ledger unavailable")
        }
    }
}

/// `PERMISSION_DENIED` with the block-page metadata (UTF-8, binary keys):
/// a plain-Portuguese title and detail, the deciding policy ids and the
/// ledger event id. The texts never say whether a certificate id exists.
fn denial_status(reason: &str, policies: &[String], event_id: &str) -> Status {
    let (title, detail) = match reason {
        "evaluation_error" => (
            "Regra não pôde ser avaliada",
            "Uma regra falhou ao ser avaliada e, por segurança, o uso do certificado foi bloqueado.",
        ),
        "policy" if !policies.is_empty() => (
            "Uso bloqueado por uma regra",
            "Uma regra da sua organização proíbe usar este certificado neste aplicativo, dispositivo ou horário.",
        ),
        _ => (
            "Nenhuma regra permite este uso",
            "Nenhuma regra da sua organização libera este certificado para você neste aplicativo, dispositivo e horário.",
        ),
    };
    let mut status = Status::permission_denied("denied by policy");
    let meta = status.metadata_mut();
    for (key, value) in [
        ("sinete-denial-title-bin", title.as_bytes()),
        ("sinete-denial-detail-bin", detail.as_bytes()),
        ("sinete-denial-event-bin", event_id.as_bytes()),
    ] {
        meta.insert_bin(key, MetadataValue::from_bytes(value));
    }
    meta.insert_bin(
        "sinete-denial-rule-bin",
        MetadataValue::from_bytes(policies.join(",").as_bytes()),
    );
    status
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
impl<S, A, V, C> Vault for VaultService<S, A, V, C>
where
    S: CertificateStore,
    A: AuditSink,
    V: SessionVerifier,
    C: ChangeStore,
{
    async fn list_allowed_certificates(
        &self,
        request: Request<ListAllowedCertificatesRequest>,
    ) -> Result<Response<ListAllowedCertificatesResponse>, Status> {
        if let Some(ctx) = request
            .get_ref()
            .context
            .as_ref()
            .filter(|ctx| ctx.session_token.starts_with(TOKEN_PREFIX))
        {
            return self
                .custody_request(&request)?
                .list(ctx)
                .await
                .map(Response::new);
        }
        if self.custody_only {
            return Err(Status::unauthenticated("paired session required"));
        }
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
                    self.decide(&Self::use_request(&session, cert, action, context.clone()))
                        .is_allowed()
                })
            })
            .map(|cert| CertificateSummary {
                id: cert.id,
                holder_name: cert.holder_name,
                holder_document: cert.holder_document,
                serial: cert.serial,
                not_after_unix: cert.not_after_unix,
                chain: cert.chain,
            })
            .collect();
        Ok(Response::new(ListAllowedCertificatesResponse {
            certificates,
        }))
    }

    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        if let Some(ctx) = request
            .get_ref()
            .context
            .as_ref()
            .filter(|ctx| ctx.session_token.starts_with(TOKEN_PREFIX))
        {
            return self
                .custody_request(&request)?
                .sign(request.get_ref(), ctx)
                .await
                .map(Response::new);
        }
        self.sign_workspace(request.into_inner()).await
    }

    async fn apply_signed_change(
        &self,
        request: Request<ApplySignedChangeRequest>,
    ) -> Result<Response<ApplySignedChangeResponse>, Status> {
        let req = request.into_inner();
        let hash = challenge_of(&req.change);
        let settings = &self.parts.approvals;
        let change = match ApprovedChange::parse(&req.change) {
            Ok(change) => change,
            Err(e) => {
                let reason = match e {
                    ChangeError::UnknownKind => "unknown_kind",
                    ChangeError::Field(_) => "invalid_field",
                    _ => "malformed",
                };
                return Err(self.record_refused_change(None, &hash, reason).await);
            }
        };
        // Dropped now: a certificate.import carries the .pfx and password.
        drop(req.change);
        if let Some(reason) = self.change_preflight(&change) {
            return Err(self
                .record_refused_change(Some(&change), &hash, reason)
                .await);
        }

        // The proposer's own passkeys never count: a change needs
        // `required` other administrators.
        let credentials: Vec<_> = self
            .parts
            .changes
            .credentials(&settings.org)
            .await
            .map_err(|_| Status::unavailable("change store unavailable"))?
            .into_iter()
            .filter(|c| c.admin_id != change.proposed_by)
            .collect();
        // credential_id is the unpadded base64url of the raw id, as in
        // WebAuthn's JSON.
        let assertions: Option<Vec<Assertion>> = req
            .approvals
            .into_iter()
            .map(|a| {
                Some(Assertion {
                    credential_id: webauthn::base64url_decode(&a.credential_id)?,
                    authenticator_data: a.authenticator_data,
                    client_data_json: a.client_data_json,
                    signature: a.signature,
                })
            })
            .collect();
        let Some(assertions) = assertions else {
            return Err(self
                .record_refused_change(Some(&change), &hash, "malformed_credential_id")
                .await);
        };
        let approvals = match webauthn::verify_quorum(
            &settings.rp,
            &credentials,
            &assertions,
            &hash,
            settings.required,
        ) {
            Ok(approvals) => approvals,
            Err(e) => {
                tracing::warn!(error = %e, "change approvals rejected");
                return Err(self
                    .record_refused_change(Some(&change), &hash, "approvals")
                    .await);
            }
        };
        if let ChangeKind::CustodyA1Usage(grant) = &change.kind
            && grant.active
            && !self
                .custody
                .as_ref()
                .is_some_and(|custody| custody.exposes_application(&grant.application_id))
        {
            return Err(self
                .record_refused_change(Some(&change), &hash, "custody_application_disabled")
                .await);
        }

        let applied = match self
            .parts
            .changes
            .apply(
                self.parts.kek.clone(),
                change,
                hash,
                approvals,
                settings.required,
            )
            .await
        {
            Ok(applied) => applied,
            Err(ChangeStoreError::AlreadyApplied) => {
                return Err(Status::already_exists("change already applied"));
            }
            Err(ChangeStoreError::Rejected(reason)) => {
                return Err(Status::failed_precondition(reason));
            }
            Err(ChangeStoreError::Sealed) => return Err(Status::unavailable("vault is sealed")),
            Err(_) => return Err(Status::unavailable("change store unavailable")),
        };
        // A new policy set is loaded by the NOTIFY listener
        // (crate::policy), which receives it on commit.
        Ok(Response::new(ApplySignedChangeResponse {
            policy_version: applied.policy_version.unwrap_or(0),
            ledger_seq: applied.ledger_seq,
        }))
    }
}

/// Why a change of this kind is refused before its approvals are looked at,
/// if it is. The quorum's own passkey decisions and the custody grants are
/// accepted in `custody_only` mode, which has no other way to enrol a second
/// passkey.
fn preflight(kind: &ChangeKind, custody_only: bool) -> Option<&'static str> {
    match kind {
        ChangeKind::CustodyA1Usage(_)
        | ChangeKind::PasskeyEnrol(_)
        | ChangeKind::PasskeyRemove(_) => None,
        _ if custody_only => Some("custody_only"),
        ChangeKind::ContentAccess { .. } => Some("applied_by_console"),
        ChangeKind::RuleSet { rule_id, cedar, .. }
            if sinete_core::policy::validate_rule(rule_id, cedar).is_err() =>
        {
            Some("invalid_rule")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use sinete_core::change::{Change, PasskeyChange, RULE_SET};
    use uuid::Uuid;

    use super::*;

    fn parsed(change: &Change) -> ApprovedChange {
        ApprovedChange::parse(&change.canonical_bytes()).unwrap()
    }

    #[test]
    fn passkey_changes_pass_the_preflight_in_both_modes() {
        let passkey = PasskeyChange {
            organization_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            credential_id: vec![1; 16],
            public_key_sha256: [2; 32],
        };
        for change in [
            passkey.enrol("p1", "user:ana"),
            passkey.remove("p2", "user:ana"),
        ] {
            let change = parsed(&change);
            assert_eq!(preflight(&change.kind, false), None);
            assert_eq!(preflight(&change.kind, true), None);
        }
        // Other kinds stay refused in `custody_only` mode.
        let rule = parsed(
            &Change::new(RULE_SET, "p3", "user:ana")
                .with("rule_id", b"fiscal")
                .with(
                    "cedar",
                    br#"@id("fiscal") permit(principal, action, resource);"#,
                )
                .with("base_version", b"0"),
        );
        assert_eq!(preflight(&rule.kind, true), Some("custody_only"));
        assert_eq!(preflight(&rule.kind, false), None);
    }
}
