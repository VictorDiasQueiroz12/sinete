//! The production [`RemoteSigner`] and [`SessionVerifier`]: the vault's
//! `Vault` gRPC service (`proto/sinete/vault.proto`).
//!
//! The caller builds the transport (a `tonic::transport::Channel` with the
//! edge's mTLS identity, or anything else implementing
//! [`GrpcService`]) and hands it to [`GrpcRemoteSigner::new`]; no TLS or
//! endpoint configuration lives in this crate.
//!
//! # Calls
//!
//! - `ListAllowedCertificates` resolves which certificates the user may use
//!   for the application. It is idempotent, so it is retried a bounded
//!   number of times ([`VaultClientOptions::attempts`]) on `UNAVAILABLE`,
//!   `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED` and local timeouts, with
//!   exponential backoff. It also verifies the session token
//!   ([`SessionVerifier`]): the vault answers `UNAUTHENTICATED` for a bad
//!   one.
//! - `Sign` signs the handshake digest. It is **never retried**: each
//!   attempt is a policy decision and a ledger event in the vault.
//!
//! Every call carries the full [`RequestContext`] (session token, device id,
//! attestation, application, verified host, source IP, trace id) and a
//! deadline, both as a `grpc-timeout` header and as a local timeout.
//!
//! # Errors
//!
//! - `PERMISSION_DENIED` becomes [`SignError::Denied`]. The reason shown on
//!   the block page is read from binary metadata the vault may attach:
//!   [`DENIAL_TITLE_KEY`], [`DENIAL_DETAIL_KEY`], [`DENIAL_RULE_KEY`] and
//!   [`DENIAL_EVENT_KEY`] (UTF-8, at most [`MAX_DENIAL_FIELD`] bytes each).
//!   Without them the page uses its generic text.
//! - `UNAUTHENTICATED` becomes [`SignError::SessionRejected`].
//! - `NOT_FOUND` becomes [`SignError::UnknownCertificate`].
//! - Everything else, including `UNAVAILABLE` and timeouts, fails closed:
//!   nothing is signed and nothing is forwarded.
//!
//! # Certificate chains
//!
//! The vault returns each certificate's public chain with
//! `ListAllowedCertificates`, and the edge prefers it. A
//! [`CertificateChains`] source is the fallback: [`PemDirectoryChains`] in
//! production, [`StaticChains`] in tests. Chains are public data.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use rustls::{SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use secrecy::{ExposeSecret, SecretString};
use sinete_core::signing::KeyAlgorithm;
use sinete_proto::sinete::vault_client::VaultClient;
use sinete_proto::sinete::{
    ListAllowedCertificatesRequest, RequestContext, SignPurpose, SignRequest as ProtoSignRequest,
};
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};
use tonic::{Code, Status};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::der::oid::ObjectIdentifier;

use crate::config::VaultConfig;
use crate::identity::{SessionError, SessionQuery, SessionVerifier, VerifiedSession};
use crate::recorder::{self, SessionId};
use crate::signer::{
    AllowedCertificate, BoxFuture, Denial, RemoteCertificate, RemoteSigner, SignError, SignRequest,
    SigningContext,
};
use sinete_packs::apps::CertificateId;

/// Binary metadata key: block page headline of a denial.
pub const DENIAL_TITLE_KEY: &str = "sinete-denial-title-bin";
/// Binary metadata key: block page explanation of a denial.
pub const DENIAL_DETAIL_KEY: &str = "sinete-denial-detail-bin";
/// Binary metadata key: id of the rule that denied.
pub const DENIAL_RULE_KEY: &str = "sinete-denial-rule-bin";
/// Binary metadata key: reference of the `PolicyDenied` ledger event.
pub const DENIAL_EVENT_KEY: &str = "sinete-denial-event-bin";
/// Longest denial field shown, in bytes.
pub const MAX_DENIAL_FIELD: usize = 512;

pub(crate) const AUTH_RESULT: &str = "x-sinete-auth-result";
pub(crate) const ASSURANCE_REQUIRED: &str = "assurance-required";
/// [`AUTH_RESULT`] of a `CONNECT` refused because the device session is no
/// longer accepted. It never says why.
pub(crate) const SESSION_INVALID: &str = "session-invalid";
/// [`AUTH_RESULT`] of a `CONNECT` refused because the session is valid but an
/// administrator has not released the device yet. The vault sets it on the
/// `PERMISSION_DENIED` it answers in that case, and the edge carries it to the
/// agent's `CONNECT` answer.
pub(crate) const DEVICE_NOT_RELEASED: &str = "device-not-released";

const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// Timeouts and retries of the vault client.
#[derive(Clone, Copy, Debug)]
pub struct VaultClientOptions {
    /// Time for one `ListAllowedCertificates` attempt.
    pub call_timeout: Duration,
    /// Time for the one `Sign` attempt.
    pub sign_timeout: Duration,
    /// Attempts of idempotent calls, at least 1.
    pub attempts: u32,
    /// Wait before the first retry; doubles on each further retry.
    pub backoff: Duration,
}

impl Default for VaultClientOptions {
    fn default() -> Self {
        Self::from(&VaultConfig::default())
    }
}

impl From<&VaultConfig> for VaultClientOptions {
    fn from(c: &VaultConfig) -> Self {
        Self {
            call_timeout: Duration::from_millis(c.call_timeout_ms),
            sign_timeout: Duration::from_millis(c.sign_timeout_ms),
            attempts: c.attempts.max(1),
            backoff: Duration::from_millis(100),
        }
    }
}

/// Where the edge finds the public chain of a vault certificate.
pub trait CertificateChains: Send + Sync + 'static {
    /// The chain of `id`, leaf first.
    fn chain<'a>(
        &'a self,
        id: &'a CertificateId,
    ) -> BoxFuture<'a, Result<Vec<CertificateDer<'static>>, SignError>>;
}

/// Chains as `<dir>/<certificate id>.pem`. Ids outside
/// `[A-Za-z0-9._-]` (or starting with `.`) are refused, so an id can never
/// name a file outside the directory.
#[derive(Clone, Debug)]
pub struct PemDirectoryChains {
    dir: PathBuf,
}

impl PemDirectoryChains {
    /// Chains in `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

impl CertificateChains for PemDirectoryChains {
    fn chain<'a>(
        &'a self,
        id: &'a CertificateId,
    ) -> BoxFuture<'a, Result<Vec<CertificateDer<'static>>, SignError>> {
        Box::pin(async move {
            if !crate::identity::valid_device_id(id.as_str()) {
                return Err(SignError::UnknownCertificate);
            }
            let path = self.dir.join(format!("{}.pem", id.as_str()));
            let chain = tokio::task::spawn_blocking(move || {
                CertificateDer::pem_file_iter(&path)
                    .map_err(|_| SignError::UnknownCertificate)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| SignError::UnknownCertificate)
            })
            .await
            .map_err(|_| SignError::Unavailable("chain reader failed".into()))??;
            if chain.is_empty() {
                return Err(SignError::UnknownCertificate);
            }
            Ok(chain)
        })
    }
}

/// Chains held in memory.
#[derive(Clone, Debug, Default)]
pub struct StaticChains(HashMap<CertificateId, Vec<CertificateDer<'static>>>);

impl StaticChains {
    /// No chains.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the chain of `id`.
    #[must_use]
    pub fn with(mut self, id: CertificateId, chain: Vec<CertificateDer<'static>>) -> Self {
        self.0.insert(id, chain);
        self
    }
}

impl CertificateChains for StaticChains {
    fn chain<'a>(
        &'a self,
        id: &'a CertificateId,
    ) -> BoxFuture<'a, Result<Vec<CertificateDer<'static>>, SignError>> {
        let chain = self.0.get(id).cloned().ok_or(SignError::UnknownCertificate);
        Box::pin(async move { chain })
    }
}

/// The key type of a certificate, from its `SubjectPublicKeyInfo`. Only the
/// types the vault signs with are recognized.
#[must_use]
pub fn key_algorithm_of(leaf: &CertificateDer<'_>) -> Option<KeyAlgorithm> {
    let cert = Certificate::from_der(leaf.as_ref()).ok()?;
    let spki = &cert.tbs_certificate().subject_public_key_info();
    if spki.algorithm.oid == OID_RSA {
        return Some(KeyAlgorithm::Rsa);
    }
    if spki.algorithm.oid == OID_EC {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()?
            .decode_as::<ObjectIdentifier>()
            .ok()?;
        return (curve == OID_P256).then_some(KeyAlgorithm::EcdsaP256);
    }
    None
}

/// The TLS schemes a key type can be signed with by the vault, in the
/// edge's preference order.
#[must_use]
pub fn schemes_for(algorithm: KeyAlgorithm) -> Vec<SignatureScheme> {
    match algorithm {
        KeyAlgorithm::EcdsaP256 => vec![SignatureScheme::ECDSA_NISTP256_SHA256],
        _ => vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ],
    }
}

/// The vault's algorithm name and the hash for a TLS scheme.
fn vault_algorithm(scheme: SignatureScheme) -> Option<(&'static str, &'static digest::Algorithm)> {
    Some(match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => ("ecdsa-p256-sha256", &digest::SHA256),
        SignatureScheme::RSA_PSS_SHA256 => ("rsa-pss-sha256", &digest::SHA256),
        SignatureScheme::RSA_PSS_SHA384 => ("rsa-pss-sha384", &digest::SHA384),
        SignatureScheme::RSA_PSS_SHA512 => ("rsa-pss-sha512", &digest::SHA512),
        SignatureScheme::RSA_PKCS1_SHA256 => ("rsa-pkcs1-sha256", &digest::SHA256),
        SignatureScheme::RSA_PKCS1_SHA384 => ("rsa-pkcs1-sha384", &digest::SHA384),
        SignatureScheme::RSA_PKCS1_SHA512 => ("rsa-pkcs1-sha512", &digest::SHA512),
        _ => return None,
    })
}

/// The wire context of a call.
fn request_context(ctx: &SigningContext) -> RequestContext {
    RequestContext {
        session_token: ctx.token.expose_secret().to_owned(),
        device_id: ctx.device.id.clone(),
        device_attested: ctx.device.attested,
        app_id: ctx.app.as_str().to_owned(),
        host: ctx.host.clone(),
        source_ip: ctx.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        trace_id: ctx.trace_id.clone(),
    }
}

fn denial_field(status: &Status, key: &str) -> Option<String> {
    let bytes = status.metadata().get_bin(key)?.to_bytes().ok()?;
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut end = text.len().min(MAX_DENIAL_FIELD);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_owned())
}

/// Whether the status carries exactly one [`AUTH_RESULT`] value and it is
/// `value`.
fn marked(status: &Status, value: &str) -> bool {
    let result = status.metadata().get_all(AUTH_RESULT);
    let mut values = result.iter();
    values
        .next()
        .is_some_and(|found| found.as_encoded_bytes() == value.as_bytes())
        && values.next().is_none()
}

/// Maps a vault status to a [`SignError`] (see the [module docs](self)).
#[must_use]
pub fn sign_error(status: &Status) -> SignError {
    match status.code() {
        Code::PermissionDenied if marked(status, DEVICE_NOT_RELEASED) => {
            SignError::DeviceNotReleased
        }
        Code::PermissionDenied => SignError::Denied(Denial {
            title: denial_field(status, DENIAL_TITLE_KEY),
            detail: denial_field(status, DENIAL_DETAIL_KEY),
            rule: denial_field(status, DENIAL_RULE_KEY),
            event: denial_field(status, DENIAL_EVENT_KEY),
        }),
        Code::Unauthenticated => SignError::SessionRejected,
        Code::NotFound => SignError::UnknownCertificate,
        Code::DeadlineExceeded => SignError::Timeout,
        code => SignError::Unavailable(format!("vault answered {code:?}")),
    }
}

fn list_error(status: &Status) -> SignError {
    let result = status.metadata().get_all(AUTH_RESULT);
    let mut values = result.iter();
    if status.code() == Code::PermissionDenied
        && values
            .next()
            .is_some_and(|value| value.as_encoded_bytes() == ASSURANCE_REQUIRED.as_bytes())
        && values.next().is_none()
    {
        return SignError::AssuranceRequired;
    }
    sign_error(status)
}

fn retryable(error: &SignError) -> bool {
    matches!(error, SignError::Timeout | SignError::Unavailable(_))
}

/// The `Vault` gRPC service as a [`RemoteSigner`] and [`SessionVerifier`].
pub struct GrpcRemoteSigner<T> {
    client: VaultClient<T>,
    chains: Arc<dyn CertificateChains>,
    options: VaultClientOptions,
    /// Chains the vault returned with `ListAllowedCertificates`, preferred
    /// over [`CertificateChains`].
    vault_chains:
        std::sync::Mutex<std::collections::HashMap<CertificateId, Vec<CertificateDer<'static>>>>,
}

impl<T> fmt::Debug for GrpcRemoteSigner<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcRemoteSigner")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl<T> GrpcRemoteSigner<T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// A signer over `transport` (for example an mTLS `Channel` to the
    /// vault).
    #[must_use]
    pub fn new(
        transport: T,
        chains: Arc<dyn CertificateChains>,
        options: VaultClientOptions,
    ) -> Self {
        Self {
            client: VaultClient::new(transport),
            chains,
            options,
            vault_chains: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    async fn list_once(
        &self,
        context: &RequestContext,
    ) -> Result<Vec<AllowedCertificate>, SignError> {
        let mut client = self.client.clone();
        let mut request = tonic::Request::new(ListAllowedCertificatesRequest {
            context: Some(context.clone()),
        });
        request.set_timeout(self.options.call_timeout);
        let response = tokio::time::timeout(
            self.options.call_timeout,
            client.list_allowed_certificates(request),
        )
        .await
        .map_err(|_| SignError::Timeout)?
        .map_err(|s| list_error(&s))?;
        Ok(response
            .into_inner()
            .certificates
            .into_iter()
            .filter(|c| !c.id.is_empty())
            .inspect(|c| self.remember_chain(&c.id, &c.chain))
            .map(|c| AllowedCertificate {
                id: CertificateId::new(c.id),
                holder_name: c.holder_name,
                holder_document: c.holder_document,
                serial: c.serial,
                not_after_unix: c.not_after_unix,
            })
            .collect())
    }

    fn remember_chain(&self, id: &str, chain: &[Vec<u8>]) {
        if chain.is_empty() {
            return;
        }
        let chain = chain
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        if let Ok(mut map) = self.vault_chains.lock() {
            map.insert(CertificateId::new(id), chain);
        }
    }

    fn vault_chain(&self, id: &CertificateId) -> Option<Vec<CertificateDer<'static>>> {
        self.vault_chains.lock().ok()?.get(id).cloned()
    }

    async fn list(&self, ctx: &SigningContext) -> Result<Vec<AllowedCertificate>, SignError> {
        let context = request_context(ctx);
        let mut backoff = self.options.backoff;
        let mut attempt = 1;
        loop {
            match self.list_once(&context).await {
                Err(e) if retryable(&e) && attempt < self.options.attempts => {
                    tracing::debug!(error = %e, attempt, "ListAllowedCertificates failed; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2);
                    attempt += 1;
                }
                other => return other,
            }
        }
    }
}

impl<T> RemoteSigner for GrpcRemoteSigner<T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    fn allowed_certificates<'a>(
        &'a self,
        context: &'a SigningContext,
    ) -> BoxFuture<'a, Result<Vec<AllowedCertificate>, SignError>> {
        Box::pin(self.list(context))
    }

    fn certificate<'a>(
        &'a self,
        certificate: &'a CertificateId,
        context: &'a SigningContext,
    ) -> BoxFuture<'a, Result<RemoteCertificate, SignError>> {
        Box::pin(async move {
            let custody = certificate.as_str().starts_with("ca1.");
            let chain = match self.vault_chain(certificate) {
                Some(chain) => chain,
                None if custody => {
                    self.list(context).await?;
                    self.vault_chain(certificate)
                        .ok_or(SignError::UnknownCertificate)?
                }
                None => self.chains.chain(certificate).await?,
            };
            let leaf = chain.first().ok_or(SignError::UnknownCertificate)?;
            let key = key_algorithm_of(leaf).ok_or(SignError::UnsupportedScheme)?;
            let algorithm = match key {
                KeyAlgorithm::EcdsaP256 => SignatureAlgorithm::ECDSA,
                _ => SignatureAlgorithm::RSA,
            };
            let schemes = if custody {
                if key != KeyAlgorithm::Rsa {
                    return Err(SignError::UnsupportedScheme);
                }
                vec![
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA256,
                ]
            } else {
                schemes_for(key)
            };
            Ok(RemoteCertificate {
                chain,
                algorithm,
                schemes,
            })
        })
    }

    fn sign<'a>(&'a self, request: SignRequest<'a>) -> BoxFuture<'a, Result<Vec<u8>, SignError>> {
        Box::pin(async move {
            let (name, hash) =
                vault_algorithm(request.scheme).ok_or(SignError::UnsupportedScheme)?;
            let digest = digest::digest(hash, request.message);
            let mut proto = tonic::Request::new(ProtoSignRequest {
                context: Some(request_context(request.context)),
                certificate_id: request.certificate.as_str().to_owned(),
                purpose: SignPurpose::TlsClientAuth.into(),
                algorithm: name.to_owned(),
                digest: digest.as_ref().to_vec(),
                process: None,
            });
            proto.set_timeout(self.options.sign_timeout);
            let mut client = self.client.clone();
            // Never retried: every attempt is a decision and a ledger event.
            let response = tokio::time::timeout(self.options.sign_timeout, client.sign(proto))
                .await
                .map_err(|_| SignError::Timeout)?
                .map_err(|s| sign_error(&s))?
                .into_inner();
            if response.signature.is_empty() {
                return Err(SignError::Unavailable("empty signature".into()));
            }
            Ok(response.signature)
        })
    }
}

impl<T> SessionVerifier for GrpcRemoteSigner<T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Verifies the token by asking the vault for the user's certificates:
    /// the vault answers `UNAUTHENTICATED` for a bad token. The vault does
    /// not return the user id, so the actor is `session:` plus the first 16
    /// hex digits of the token's SHA-256.
    fn verify<'a>(
        &'a self,
        token: &'a SecretString,
        query: SessionQuery<'a>,
    ) -> BoxFuture<'a, Result<VerifiedSession, SessionError>> {
        Box::pin(async move {
            let ctx = SigningContext {
                app: query.app.clone(),
                host: query.host.to_owned(),
                session: SessionId::new(),
                token: token.clone(),
                device: query.device.clone(),
                source_ip: query.source_ip,
                trace_id: query.trace_id.to_owned(),
            };
            match self.list(&ctx).await {
                Ok(allowed) => Ok(VerifiedSession {
                    actor: session_actor(token),
                    allowed: Some(allowed),
                }),
                Err(SignError::AssuranceRequired) => Err(SessionError::AssuranceRequired),
                Err(SignError::DeviceNotReleased) => Err(SessionError::DeviceNotReleased),
                Err(SignError::SessionRejected) => Err(SessionError::Invalid),
                // A policy refusal is not an ended session.
                Err(SignError::Denied(_)) => Err(SessionError::Refused),
                Err(e) => Err(SessionError::Unavailable(e.to_string())),
            }
        })
    }
}

/// `session:` plus the first 16 hex digits of the token's SHA-256: lets the
/// history group a session's events without storing the token.
#[must_use]
pub fn session_actor(token: &SecretString) -> String {
    let hash = recorder::sha256_hex(token.expose_secret().as_bytes());
    format!("session:{}", &hash[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::metadata::MetadataValue;

    #[test]
    fn only_one_exact_marker_on_a_denial_means_the_device_is_not_released() {
        let mut status = Status::permission_denied("fixture");
        assert!(matches!(sign_error(&status), SignError::Denied(_)));
        status
            .metadata_mut()
            .insert(AUTH_RESULT, MetadataValue::from_static(DEVICE_NOT_RELEASED));
        assert!(matches!(sign_error(&status), SignError::DeviceNotReleased));
        assert!(matches!(list_error(&status), SignError::DeviceNotReleased));
        status
            .metadata_mut()
            .append(AUTH_RESULT, MetadataValue::from_static(DEVICE_NOT_RELEASED));
        assert!(matches!(sign_error(&status), SignError::Denied(_)));
        let mut status = Status::unauthenticated("fixture");
        status
            .metadata_mut()
            .insert(AUTH_RESULT, MetadataValue::from_static(DEVICE_NOT_RELEASED));
        assert!(matches!(sign_error(&status), SignError::SessionRejected));
    }

    #[test]
    fn only_one_exact_marker_on_a_list_denial_requires_confirmation() {
        let mut status = Status::permission_denied("fixture");
        assert!(matches!(list_error(&status), SignError::Denied(_)));
        status
            .metadata_mut()
            .insert(AUTH_RESULT, MetadataValue::from_static(ASSURANCE_REQUIRED));
        assert!(matches!(list_error(&status), SignError::AssuranceRequired));
        assert!(matches!(sign_error(&status), SignError::Denied(_)));
        status
            .metadata_mut()
            .append(AUTH_RESULT, MetadataValue::from_static(ASSURANCE_REQUIRED));
        assert!(matches!(list_error(&status), SignError::Denied(_)));

        let mut status = Status::unauthenticated("fixture");
        status
            .metadata_mut()
            .insert(AUTH_RESULT, MetadataValue::from_static(ASSURANCE_REQUIRED));
        assert!(matches!(list_error(&status), SignError::SessionRejected));
    }

    #[test]
    fn maps_statuses_fail_closed() {
        let mut denied = Status::permission_denied("denied by policy");
        denied.metadata_mut().insert_bin(
            DENIAL_TITLE_KEY,
            MetadataValue::from_bytes("Fora do horário".as_bytes()),
        );
        denied
            .metadata_mut()
            .insert_bin(DENIAL_RULE_KEY, MetadataValue::from_bytes(b"r-1"));
        match sign_error(&denied) {
            SignError::Denied(d) => {
                assert_eq!(d.title.as_deref(), Some("Fora do horário"));
                assert_eq!(d.rule.as_deref(), Some("r-1"));
                assert!(d.detail.is_none());
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            sign_error(&Status::unauthenticated("x")),
            SignError::SessionRejected
        ));
        for status in [
            Status::unavailable("x"),
            Status::internal("x"),
            Status::invalid_argument("x"),
            Status::unknown("x"),
        ] {
            assert!(matches!(sign_error(&status), SignError::Unavailable(_)));
        }
        assert!(matches!(
            sign_error(&Status::deadline_exceeded("x")),
            SignError::Timeout
        ));
    }

    #[test]
    fn long_denial_fields_are_cut_on_a_char_boundary() {
        let mut denied = Status::permission_denied("x");
        let long = "é".repeat(MAX_DENIAL_FIELD);
        denied.metadata_mut().insert_bin(
            DENIAL_DETAIL_KEY,
            MetadataValue::from_bytes(long.as_bytes()),
        );
        match sign_error(&denied) {
            SignError::Denied(d) => assert!(d.detail.unwrap().len() <= MAX_DENIAL_FIELD),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn detects_key_algorithms() {
        let ec = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&ec)
            .unwrap();
        assert_eq!(key_algorithm_of(cert.der()), Some(KeyAlgorithm::EcdsaP256));
        let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&p384)
            .unwrap();
        assert_eq!(key_algorithm_of(cert.der()), None);
        assert_eq!(key_algorithm_of(&CertificateDer::from(vec![1, 2, 3])), None);
        assert!(vault_algorithm(SignatureScheme::ED25519).is_none());
        assert_eq!(schemes_for(KeyAlgorithm::Rsa).len(), 6);
    }

    #[test]
    fn session_actor_does_not_contain_the_token() {
        let token = SecretString::from("very-secret-token");
        let actor = session_actor(&token);
        assert!(actor.starts_with("session:"));
        assert_eq!(actor.len(), "session:".len() + 16);
        assert!(!actor.contains("very-secret"));
    }

    #[tokio::test]
    async fn chain_directory_refuses_path_tricks() {
        let chains = PemDirectoryChains::new("/nonexistent");
        for id in ["../etc/passwd", ".hidden", "a/b", ""] {
            assert!(matches!(
                chains.chain(&CertificateId::new(id)).await,
                Err(SignError::UnknownCertificate)
            ));
        }
    }
}
