//! Remote signing of TLS client handshakes.
//!
//! The edge never holds certificate keys. When a portal asks for a client
//! certificate, rustls calls [`rustls::sign::Signer::sign`] with the
//! handshake message; [`RemoteSigningKey`] forwards it, with the certificate
//! id, the scheme and the [`SigningContext`] (who, from which device, for
//! which application and host), to a [`RemoteSigner`], which is the vault.
//! The vault decides by policy, records the use in the ledger and returns
//! the signature, or refuses.
//!
//! rustls signs synchronously inside the handshake. The bridge therefore
//! uses [`tokio::task::block_in_place`], which needs the multi-thread tokio
//! runtime; on any other runtime signing fails (and the handshake with it)
//! instead of panicking or deadlocking. rustls only sees a generic error, so
//! the bridge keeps the vault's own answer (for example a policy denial and
//! its reason) for the proxy: [`RemoteClientCert::take_failure`].
//!
//! [`InMemorySigner`] holds keys in memory and exists for tests only; the
//! production signer is [`crate::grpc::GrpcRemoteSigner`].

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::ResolvesClientCert;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::SecretString;
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::apps::AppId;
use crate::identity::DeviceIdentity;
use crate::recorder::SessionId;

/// A boxed, sendable future, so the traits here stay object safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default time the vault has to answer one signing request.
pub const DEFAULT_SIGN_TIMEOUT: Duration = Duration::from_secs(10);

/// Signature schemes in the order the edge prefers them.
pub const SCHEME_PREFERENCE: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

/// Id of a certificate held by the vault.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CertificateId(String);

impl CertificateId {
    /// Wraps a certificate id.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the signature is for, and who asks. The vault evaluates policy on
/// this. `Debug` never shows the session token.
#[derive(Clone, Debug)]
pub struct SigningContext {
    /// Application the handshake is for.
    pub app: AppId,
    /// Portal host, verified by the edge's own upstream TLS.
    pub host: String,
    /// Proxied session (one browser tunnel).
    pub session: SessionId,
    /// The Sinete session token from `Proxy-Authorization`; the vault
    /// verifies it itself.
    pub token: SecretString,
    /// The device, from its mTLS certificate.
    pub device: DeviceIdentity,
    /// Source address of the PC, as seen by the edge.
    pub source_ip: Option<IpAddr>,
    /// Trace id shared by the edge's and the vault's records of the tunnel.
    pub trace_id: String,
}

/// A certificate the vault allows for a context, as listed to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedCertificate {
    /// Certificate id.
    pub id: CertificateId,
    /// Holder name.
    pub holder_name: String,
    /// Holder document (CPF/CNPJ), may be empty.
    pub holder_document: String,
    /// Serial number.
    pub serial: String,
    /// `notAfter`, seconds since the Unix epoch.
    pub not_after_unix: i64,
}

/// Public part of a vault certificate: what the edge needs to present it.
#[derive(Clone, Debug)]
pub struct RemoteCertificate {
    /// End-entity certificate first, then intermediates.
    pub chain: Vec<CertificateDer<'static>>,
    /// Key algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Schemes the vault can sign with for this key, in preference order.
    pub schemes: Vec<SignatureScheme>,
}

/// One signing request.
#[derive(Clone, Copy, Debug)]
pub struct SignRequest<'a> {
    /// Certificate whose key signs.
    pub certificate: &'a CertificateId,
    /// Signature scheme negotiated with the portal.
    pub scheme: SignatureScheme,
    /// The TLS handshake message to sign (the signer hashes it per scheme).
    pub message: &'a [u8],
    /// What the signature is for.
    pub context: &'a SigningContext,
}

/// What the vault says about a policy denial, for the block page the
/// browser shows. Every field is optional and shown HTML-escaped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Denial {
    /// Short headline in plain Portuguese ("Fora do horário liberado").
    pub title: Option<String>,
    /// One or two sentences explaining the rule to the user.
    pub detail: Option<String>,
    /// Id of the rule that denied.
    pub rule: Option<String>,
    /// Reference of the `PolicyDenied` ledger event.
    pub event: Option<String>,
}

/// Why the vault did not sign.
#[derive(Clone, Debug, thiserror::Error)]
pub enum SignError {
    /// The certificate does not exist (or is not visible to the edge).
    #[error("unknown certificate")]
    UnknownCertificate,
    /// A policy denied the use.
    #[error("denied by policy")]
    Denied(Denial),
    /// The vault did not accept the session token.
    #[error("session rejected by the vault")]
    SessionRejected,
    /// The vault found an applicable certificate that needs fresh confirmation.
    #[error("recent identity confirmation required")]
    AssuranceRequired,
    /// The scheme is not supported for this key.
    #[error("unsupported signature scheme")]
    UnsupportedScheme,
    /// The vault could not be reached or failed.
    #[error("vault unavailable: {0}")]
    Unavailable(String),
    /// The vault did not answer in time.
    #[error("signing timed out")]
    Timeout,
    /// Remote signing needs the multi-thread tokio runtime.
    #[error("remote signing needs the multi-thread tokio runtime")]
    Runtime,
}

/// The vault, as seen by the edge: it lists the certificates a user may
/// use, describes them and signs handshake messages. It never hands out
/// keys.
pub trait RemoteSigner: Send + Sync + 'static {
    /// Certificates the vault allows for `context` right now.
    fn allowed_certificates<'a>(
        &'a self,
        context: &'a SigningContext,
    ) -> BoxFuture<'a, Result<Vec<AllowedCertificate>, SignError>>;

    /// The public chain and capabilities of `certificate`, for `context`.
    fn certificate<'a>(
        &'a self,
        certificate: &'a CertificateId,
        context: &'a SigningContext,
    ) -> BoxFuture<'a, Result<RemoteCertificate, SignError>>;

    /// Signs `request.message` with the certificate's key.
    fn sign<'a>(&'a self, request: SignRequest<'a>) -> BoxFuture<'a, Result<Vec<u8>, SignError>>;
}

/// The last signing failure of one upstream handshake.
type FailureSlot = Arc<Mutex<Option<SignError>>>;

/// A rustls [`SigningKey`] whose private half lives in the vault.
pub struct RemoteSigningKey {
    signer: Arc<dyn RemoteSigner>,
    certificate: CertificateId,
    context: SigningContext,
    algorithm: SignatureAlgorithm,
    schemes: Vec<SignatureScheme>,
    timeout: Duration,
    handle: Handle,
    failure: FailureSlot,
}

impl fmt::Debug for RemoteSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteSigningKey")
            .field("certificate", &self.certificate)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl SigningKey for RemoteSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self.schemes.iter().find(|s| offered.contains(s))?;
        Some(Box::new(RemoteSchemeSigner {
            signer: Arc::clone(&self.signer),
            certificate: self.certificate.clone(),
            context: self.context.clone(),
            scheme,
            timeout: self.timeout,
            handle: self.handle.clone(),
            failure: Arc::clone(&self.failure),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

struct RemoteSchemeSigner {
    signer: Arc<dyn RemoteSigner>,
    certificate: CertificateId,
    context: SigningContext,
    scheme: SignatureScheme,
    timeout: Duration,
    handle: Handle,
    failure: FailureSlot,
}

impl fmt::Debug for RemoteSchemeSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteSchemeSigner")
            .field("certificate", &self.certificate)
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl RemoteSchemeSigner {
    fn sign_blocking(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let request = SignRequest {
            certificate: &self.certificate,
            scheme: self.scheme,
            message,
            context: &self.context,
        };
        let fut = tokio::time::timeout(self.timeout, self.signer.sign(request));
        let result = match Handle::try_current() {
            // On a runtime thread: must be a multi-thread runtime worker.
            Ok(current) => {
                if current.runtime_flavor() != RuntimeFlavor::MultiThread {
                    return Err(SignError::Runtime);
                }
                tokio::task::block_in_place(|| current.block_on(fut))
            }
            // Outside any runtime (a plain thread): drive it on ours.
            Err(_) => self.handle.block_on(fut),
        };
        result.map_err(|_| SignError::Timeout)?
    }
}

impl Signer for RemoteSchemeSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.sign_blocking(message).map_err(|e| {
            tracing::warn!(error = %e, app = %self.context.app, "remote signing failed");
            let text = format!("remote signing failed: {e}");
            if let Ok(mut slot) = self.failure.lock() {
                *slot = Some(e);
            }
            rustls::Error::General(text)
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// Presents one vault certificate to the portal and signs through the
/// vault.
#[derive(Debug)]
pub struct RemoteClientCert {
    key: Arc<CertifiedKey>,
    schemes: Vec<SignatureScheme>,
    failure: FailureSlot,
}

impl RemoteClientCert {
    /// Fetches `certificate` from the signer and builds a resolver for it.
    ///
    /// Must be called on the tokio runtime that will drive the handshake.
    ///
    /// # Errors
    ///
    /// Fails if the signer refuses or cannot describe the certificate, or it
    /// has an empty chain.
    pub async fn fetch(
        signer: Arc<dyn RemoteSigner>,
        certificate: CertificateId,
        context: SigningContext,
        timeout: Duration,
    ) -> Result<Self, SignError> {
        let remote = tokio::time::timeout(timeout, signer.certificate(&certificate, &context))
            .await
            .map_err(|_| SignError::Timeout)??;
        if remote.chain.is_empty() {
            return Err(SignError::UnknownCertificate);
        }
        let schemes = remote.schemes.clone();
        let failure = FailureSlot::default();
        let key = RemoteSigningKey {
            signer,
            certificate,
            context,
            algorithm: remote.algorithm,
            schemes: remote.schemes,
            timeout,
            handle: Handle::current(),
            failure: Arc::clone(&failure),
        };
        Ok(Self {
            key: Arc::new(CertifiedKey::new(remote.chain, Arc::new(key))),
            schemes,
            failure,
        })
    }

    /// The vault's answer if a signature made through this resolver failed
    /// (rustls itself only reports a generic handshake error).
    #[must_use]
    pub fn take_failure(&self) -> Option<SignError> {
        self.failure.lock().ok().and_then(|mut slot| slot.take())
    }
}

impl ResolvesClientCert for RemoteClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.schemes
            .iter()
            .any(|s| sigschemes.contains(s))
            .then(|| Arc::clone(&self.key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Never presents a client certificate: for tunnels the vault is not asked
/// to sign for (unlisted hosts in observation mode, or no certificate
/// allowed).
#[derive(Debug, Default)]
pub struct NoClientCert;

impl ResolvesClientCert for NoClientCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// One signature made by [`InMemorySigner`], for test assertions.
#[derive(Clone, Debug)]
pub struct SignatureLog {
    /// Certificate that signed.
    pub certificate: CertificateId,
    /// Scheme used.
    pub scheme: SignatureScheme,
    /// Context the edge sent.
    pub app: AppId,
    /// Host the edge sent.
    pub host: String,
    /// Device the edge sent.
    pub device: String,
}

struct HeldKey {
    chain: Vec<CertificateDer<'static>>,
    key: Arc<dyn SigningKey>,
}

/// A [`RemoteSigner`] that holds keys in memory. **Tests only**: the edge
/// must never hold certificate keys in production.
#[derive(Default)]
pub struct InMemorySigner {
    keys: HashMap<CertificateId, HeldKey>,
    order: Vec<CertificateId>,
    denials: HashMap<CertificateId, Denial>,
    log: Mutex<Vec<SignatureLog>>,
}

impl fmt::Debug for InMemorySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySigner")
            .field("certificates", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl InMemorySigner {
    /// An empty signer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a certificate and its key.
    ///
    /// # Errors
    ///
    /// Fails if rustls cannot use the key.
    pub fn insert(
        &mut self,
        id: CertificateId,
        chain: Vec<CertificateDer<'static>>,
        key: &PrivateKeyDer<'_>,
    ) -> Result<(), rustls::Error> {
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(key)?;
        if !self.order.contains(&id) {
            self.order.push(id.clone());
        }
        self.keys.insert(id, HeldKey { chain, key });
        Ok(())
    }

    /// Makes every signature with `id` fail with [`SignError::Denied`].
    pub fn deny(&mut self, id: CertificateId, denial: Denial) {
        self.denials.insert(id, denial);
    }

    /// Signatures made so far.
    #[must_use]
    pub fn signatures(&self) -> Vec<SignatureLog> {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }
}

impl RemoteSigner for InMemorySigner {
    fn allowed_certificates<'a>(
        &'a self,
        _context: &'a SigningContext,
    ) -> BoxFuture<'a, Result<Vec<AllowedCertificate>, SignError>> {
        let list = self
            .order
            .iter()
            .map(|id| AllowedCertificate {
                id: id.clone(),
                holder_name: id.as_str().to_owned(),
                holder_document: String::new(),
                serial: String::new(),
                not_after_unix: 0,
            })
            .collect();
        Box::pin(async move { Ok(list) })
    }

    fn certificate<'a>(
        &'a self,
        certificate: &'a CertificateId,
        _context: &'a SigningContext,
    ) -> BoxFuture<'a, Result<RemoteCertificate, SignError>> {
        Box::pin(async move {
            let held = self
                .keys
                .get(certificate)
                .ok_or(SignError::UnknownCertificate)?;
            let schemes = SCHEME_PREFERENCE
                .iter()
                .copied()
                .filter(|s| held.key.choose_scheme(&[*s]).is_some())
                .collect();
            Ok(RemoteCertificate {
                chain: held.chain.clone(),
                algorithm: held.key.algorithm(),
                schemes,
            })
        })
    }

    fn sign<'a>(&'a self, request: SignRequest<'a>) -> BoxFuture<'a, Result<Vec<u8>, SignError>> {
        Box::pin(async move {
            if let Some(denial) = self.denials.get(request.certificate) {
                return Err(SignError::Denied(denial.clone()));
            }
            let held = self
                .keys
                .get(request.certificate)
                .ok_or(SignError::UnknownCertificate)?;
            let signer = held
                .key
                .choose_scheme(&[request.scheme])
                .ok_or(SignError::UnsupportedScheme)?;
            let signature = signer
                .sign(request.message)
                .map_err(|e| SignError::Unavailable(e.to_string()))?;
            if let Ok(mut log) = self.log.lock() {
                log.push(SignatureLog {
                    certificate: request.certificate.clone(),
                    scheme: request.scheme,
                    app: request.context.app.clone(),
                    host: request.context.host.clone(),
                    device: request.context.device.id.clone(),
                });
            }
            Ok(signature)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use secrecy::ExposeSecret;

    fn signer_with_key() -> (InMemorySigner, CertificateId) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let id = CertificateId::new("cert-1");
        let mut signer = InMemorySigner::new();
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        signer
            .insert(id.clone(), vec![cert.der().clone()], &der)
            .unwrap();
        (signer, id)
    }

    pub(crate) fn context() -> SigningContext {
        SigningContext {
            app: AppId::new("br/test"),
            host: "portal.example".into(),
            session: SessionId::new(),
            token: SecretString::from("token-secret"),
            device: DeviceIdentity {
                id: "pc-1".into(),
                attested: false,
            },
            source_ip: None,
            trace_id: "trace".into(),
        }
    }

    #[test]
    fn context_debug_hides_the_token() {
        let ctx = context();
        assert_eq!(ctx.token.expose_secret(), "token-secret");
        assert!(!format!("{ctx:?}").contains("token-secret"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signs_through_the_remote_signer() {
        let (signer, id) = signer_with_key();
        let signer = Arc::new(signer);
        let resolver =
            RemoteClientCert::fetch(signer.clone(), id.clone(), context(), DEFAULT_SIGN_TIMEOUT)
                .await
                .unwrap();
        assert!(
            resolver
                .resolve(&[], &[SignatureScheme::RSA_PSS_SHA256])
                .is_none(),
            "ECDSA key must not be offered for RSA-only portals"
        );
        let key = resolver
            .resolve(&[], &[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let s = key
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let sig = s.sign(b"handshake").unwrap();
        assert!(!sig.is_empty());
        let log = signer.signatures();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].certificate, id);
        assert_eq!(log[0].host, "portal.example");
        assert_eq!(log[0].device, "pc-1");
        assert!(resolver.take_failure().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn keeps_the_vault_answer_of_a_failed_signature() {
        let (mut signer, id) = signer_with_key();
        signer.deny(
            id.clone(),
            Denial {
                title: Some("Fora do horário".into()),
                ..Denial::default()
            },
        );
        let resolver =
            RemoteClientCert::fetch(Arc::new(signer), id, context(), DEFAULT_SIGN_TIMEOUT)
                .await
                .unwrap();
        let key = resolver
            .resolve(&[], &[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let s = key
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        assert!(s.sign(b"handshake").is_err());
        match resolver.take_failure() {
            Some(SignError::Denied(d)) => assert_eq!(d.title.as_deref(), Some("Fora do horário")),
            other => panic!("unexpected {other:?}"),
        }
        assert!(resolver.take_failure().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unknown_certificate_is_refused() {
        let (signer, _) = signer_with_key();
        let err = RemoteClientCert::fetch(
            Arc::new(signer),
            CertificateId::new("nope"),
            context(),
            DEFAULT_SIGN_TIMEOUT,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SignError::UnknownCertificate));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn current_thread_runtime_fails_instead_of_panicking() {
        let (signer, id) = signer_with_key();
        let resolver =
            RemoteClientCert::fetch(Arc::new(signer), id, context(), DEFAULT_SIGN_TIMEOUT)
                .await
                .unwrap();
        let key = resolver
            .resolve(&[], &[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let s = key
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        assert!(s.sign(b"handshake").is_err());
        assert!(matches!(resolver.take_failure(), Some(SignError::Runtime)));
    }
}
