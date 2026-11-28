//! The internal PKI for mTLS between the Sinete processes.
//!
//! - [`InternalCa`] is an ECDSA P-256 CA created once by `sinete init`. It
//!   may only issue end-entity certificates (path length 0).
//! - [`LeafCertificate`] is a short-lived (24 h by default) certificate for
//!   one process [`Identity`]. Its subject alternative names are a SPIFFE-
//!   style URI (`spiffe://sinete/vault`), which is what peers check, and a
//!   DNS name (`vault.sinete.internal`), which is only what TLS clients put
//!   in the SNI.
//! - [`server_config`] and [`client_config`] build rustls configurations
//!   that use TLS 1.3 only, require a peer certificate issued by the
//!   internal CA, and accept only the expected peer identities. Any
//!   certificate without exactly one Sinete identity URI is rejected.
//! - [`RotatingCert`] holds the process' own leaf behind a lock so a fresh
//!   leaf can replace it without restarting listeners or clients
//!   ([`LeafCertificate::needs_rotation`] says when).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use der::Decode;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName as TlsDistinguishedName, RootCertStore,
    ServerConfig, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use zeroize::Zeroizing;

/// Default lifetime of a leaf certificate.
pub const LEAF_LIFETIME: Duration = Duration::from_hours(24);

/// Default lifetime of the internal CA.
pub const CA_LIFETIME: Duration = Duration::from_hours(24 * 365 * 5);

/// Certificates are backdated by this much to tolerate clock skew.
const BACKDATE: Duration = Duration::from_mins(5);

const URI_PREFIX: &str = "spiffe://sinete/";
const DNS_SUFFIX: &str = ".sinete.internal";

/// ALPN protocol for gRPC.
pub const ALPN_H2: &[u8] = b"h2";

/// Errors from the internal PKI. No variant carries key material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PkiError {
    /// Key or certificate generation failed.
    #[error("certificate generation failed: {0}")]
    Generation(#[from] rcgen::Error),
    /// The certificate or key could not be parsed.
    #[error("invalid PKI material: {0}")]
    InvalidMaterial(&'static str),
    /// rustls rejected the configuration or the key.
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    /// The certificate holder lock was poisoned.
    #[error("certificate holder unavailable")]
    Unavailable,
}

/// The identity of a Sinete process (or of an operator running the CLI).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Identity {
    /// `sinete vault`.
    Vault,
    /// `sinete edge`.
    Edge,
    /// `sinete console`.
    Console,
    /// An operator using the `sinete` CLI (unseal, import, revoke, KEK
    /// rotation).
    Operator,
}

impl Identity {
    /// Every identity.
    pub const ALL: [Self; 4] = [Self::Vault, Self::Edge, Self::Console, Self::Operator];

    /// Short name, such as `vault`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Edge => "edge",
            Self::Console => "console",
            Self::Operator => "operator",
        }
    }

    /// The SAN URI peers check, such as `spiffe://sinete/vault`.
    #[must_use]
    pub fn uri(self) -> String {
        format!("{URI_PREFIX}{}", self.name())
    }

    /// The SAN DNS name clients send as SNI, such as `vault.sinete.internal`.
    #[must_use]
    pub fn dns_name(self) -> String {
        format!("{}{DNS_SUFFIX}", self.name())
    }

    /// Parses a SAN URI.
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        let name = uri.strip_prefix(URI_PREFIX)?;
        Self::ALL.into_iter().find(|i| i.name() == name)
    }

    /// Parses a short name such as `edge`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.name() == name)
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The internal CA. `Debug` never shows the key.
pub struct InternalCa {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
    cert_pem: String,
    not_after: OffsetDateTime,
}

impl std::fmt::Debug for InternalCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalCa").finish_non_exhaustive()
    }
}

impl InternalCa {
    /// Creates a CA valid from `now` (minus a small backdate) for `lifetime`.
    ///
    /// # Errors
    ///
    /// Key or certificate generation failure.
    pub fn generate(now: OffsetDateTime, lifetime: Duration) -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Sinete internal CA");
        dn.push(DnType::OrganizationName, "Sinete");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now - BACKDATE;
        params.not_after = now + lifetime;
        params.serial_number = Some(random_serial()?);
        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        let cert = cert.der().clone();
        let not_after = params.not_after;
        Ok(Self {
            issuer: Issuer::new(params, key),
            cert,
            cert_pem,
            not_after,
        })
    }

    /// Loads the CA from its certificate and PKCS#8 key, both PEM.
    ///
    /// # Errors
    ///
    /// Either does not parse, or the key is not the certificate's.
    pub fn from_pem(cert_pem: &str, key_pem: &SecretString) -> Result<Self, PkiError> {
        let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|_| PkiError::InvalidMaterial("CA certificate"))?;
        let key = KeyPair::from_pem(key_pem.expose_secret())
            .map_err(|_| PkiError::InvalidMaterial("CA private key"))?;
        let spki = spki_of(&cert)?;
        if key.der_bytes() != spki.as_slice() {
            return Err(PkiError::InvalidMaterial(
                "CA key does not match certificate",
            ));
        }
        let (_, not_after) = validity_of(&cert)?;
        let issuer = Issuer::from_ca_cert_der(&cert, key)?;
        Ok(Self {
            issuer,
            cert,
            cert_pem: cert_pem.to_owned(),
            not_after,
        })
    }

    /// The CA certificate, DER: what every process trusts.
    #[must_use]
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    /// End of the CA's validity. Leaves never outlive it.
    #[must_use]
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// The CA certificate, PEM.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The CA private key, PKCS#8 PEM. Secret: store it offline or in the
    /// vault's protected storage, never next to the leaves.
    #[must_use]
    pub fn key_pem(&self) -> SecretString {
        SecretString::from(self.issuer.key().serialize_pem())
    }

    /// Issues a leaf for `identity`, valid from `now` (minus a small
    /// backdate) for `lifetime`, usable for both TLS server and client
    /// authentication. The leaf never outlives the CA: TLS stacks do not
    /// check a trust anchor's own validity, so the leaf carries it.
    ///
    /// # Errors
    ///
    /// Key or certificate generation failure.
    pub fn issue_leaf(
        &self,
        identity: Identity,
        now: OffsetDateTime,
        lifetime: Duration,
    ) -> Result<LeafCertificate, PkiError> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, identity.dns_name());
        dn.push(DnType::OrganizationName, "Sinete");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::URI(identity.uri().try_into()?),
            SanType::DnsName(identity.dns_name().try_into()?),
        ];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        let not_after = (now + lifetime).min(self.not_after);
        params.not_before = now - BACKDATE;
        params.not_after = not_after;
        params.serial_number = Some(random_serial()?);
        let cert = params.signed_by(&key, &self.issuer)?;
        let chain_pem = format!("{}{}", cert.pem(), self.cert_pem);
        Ok(LeafCertificate {
            identity,
            chain: vec![cert.der().clone(), self.cert.clone()],
            chain_pem,
            key: Zeroizing::new(key.serialize_der()),
            not_before: now - BACKDATE,
            not_after,
        })
    }
}

/// A leaf certificate and its key. `Debug` shows only public fields; the
/// key is zeroized on drop.
pub struct LeafCertificate {
    identity: Identity,
    chain: Vec<CertificateDer<'static>>,
    chain_pem: String,
    key: Zeroizing<Vec<u8>>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

impl std::fmt::Debug for LeafCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafCertificate")
            .field("identity", &self.identity)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl LeafCertificate {
    /// Loads a leaf from PEM: the chain (leaf first) and its PKCS#8 key.
    ///
    /// # Errors
    ///
    /// Anything does not parse, the leaf has no single Sinete identity, or
    /// the key is not the leaf's.
    pub fn from_pem(chain_pem: &str, key_pem: &SecretString) -> Result<Self, PkiError> {
        let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PkiError::InvalidMaterial("certificate chain"))?;
        let leaf = chain
            .first()
            .ok_or(PkiError::InvalidMaterial("empty certificate chain"))?;
        let identity =
            identity_of(leaf).ok_or(PkiError::InvalidMaterial("no Sinete identity in leaf"))?;
        let (not_before, not_after) = validity_of(leaf)?;
        let key = match PrivateKeyDer::from_pem_slice(key_pem.expose_secret().as_bytes()) {
            Ok(PrivateKeyDer::Pkcs8(k)) => Zeroizing::new(k.secret_pkcs8_der().to_vec()),
            _ => return Err(PkiError::InvalidMaterial("leaf private key (PKCS#8)")),
        };
        let pair = KeyPair::try_from(key.as_slice())
            .map_err(|_| PkiError::InvalidMaterial("leaf private key"))?;
        if pair.der_bytes() != spki_of(leaf)?.as_slice() {
            return Err(PkiError::InvalidMaterial(
                "leaf key does not match certificate",
            ));
        }
        Ok(Self {
            identity,
            chain,
            chain_pem: chain_pem.to_owned(),
            key,
            not_before,
            not_after,
        })
    }

    /// Whose certificate this is.
    #[must_use]
    pub fn identity(&self) -> Identity {
        self.identity
    }

    /// End of validity.
    #[must_use]
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// The chain (leaf, then CA), DER.
    #[must_use]
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// The chain, PEM (leaf first).
    #[must_use]
    pub fn chain_pem(&self) -> &str {
        &self.chain_pem
    }

    /// The private key, PKCS#8 PEM. Secret.
    ///
    /// # Errors
    ///
    /// The stored key cannot be re-encoded (does not happen for keys this
    /// module generated or parsed).
    pub fn key_pem(&self) -> Result<SecretString, PkiError> {
        let pair = KeyPair::try_from(self.key.as_slice())
            .map_err(|_| PkiError::InvalidMaterial("leaf private key"))?;
        Ok(SecretString::from(pair.serialize_pem()))
    }

    /// Whether the leaf should be replaced: less than a third of its
    /// lifetime is left (8 h of a 24 h leaf), or it is already expired.
    #[must_use]
    pub fn needs_rotation(&self, now: OffsetDateTime) -> bool {
        let lifetime = self.not_after - self.not_before;
        self.not_after - now < lifetime / 3
    }

    /// The rustls signing key and chain.
    ///
    /// # Errors
    ///
    /// rustls does not accept the key.
    pub fn certified_key(&self) -> Result<Arc<CertifiedKey>, PkiError> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.to_vec()));
        let provider = provider();
        let signing = provider.key_provider.load_private_key(key)?;
        Ok(Arc::new(CertifiedKey::new(self.chain.clone(), signing)))
    }
}

/// The process' own certificate, replaceable while connections are served.
#[derive(Debug)]
pub struct RotatingCert {
    current: RwLock<Arc<CertifiedKey>>,
}

impl RotatingCert {
    /// Starts with `leaf`.
    ///
    /// # Errors
    ///
    /// rustls does not accept the key.
    pub fn new(leaf: &LeafCertificate) -> Result<Arc<Self>, PkiError> {
        Ok(Arc::new(Self {
            current: RwLock::new(leaf.certified_key()?),
        }))
    }

    /// Replaces the certificate for new handshakes.
    ///
    /// # Errors
    ///
    /// rustls does not accept the key, or the lock was poisoned.
    pub fn replace(&self, leaf: &LeafCertificate) -> Result<(), PkiError> {
        let key = leaf.certified_key()?;
        *self.current.write().map_err(|_| PkiError::Unavailable)? = key;
        Ok(())
    }

    fn get(&self) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|k| Arc::clone(&k))
    }
}

impl rustls::server::ResolvesServerCert for RotatingCert {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.get()
    }
}

impl rustls::client::ResolvesClientCert for RotatingCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.get()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The Sinete identity in a certificate's SAN URIs, if it has exactly one.
#[must_use]
pub fn identity_of(cert: &CertificateDer<'_>) -> Option<Identity> {
    let parsed = Certificate::from_der(cert.as_ref()).ok()?;
    let (_, san) = parsed
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .ok()??;
    let mut found = None;
    for name in &san.0 {
        if let GeneralName::UniformResourceIdentifier(uri) = name {
            let uri = uri.as_str();
            if uri.starts_with(URI_PREFIX) {
                let id = Identity::from_uri(uri)?;
                if found.replace(id).is_some() {
                    return None;
                }
            }
        }
    }
    found
}

/// The peer identity of an established connection, from the certificates
/// rustls verified (`peer_certificates()`).
#[must_use]
pub fn peer_identity(certs: Option<&[CertificateDer<'_>]>) -> Option<Identity> {
    certs.and_then(|c| c.first()).and_then(identity_of)
}

fn validity_of(cert: &CertificateDer<'_>) -> Result<(OffsetDateTime, OffsetDateTime), PkiError> {
    let parsed = Certificate::from_der(cert.as_ref())
        .map_err(|_| PkiError::InvalidMaterial("certificate"))?;
    let validity = parsed.tbs_certificate().validity();
    let to_time = |t: x509_cert::time::Time| {
        i64::try_from(t.to_unix_duration().as_secs())
            .ok()
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
            .ok_or(PkiError::InvalidMaterial("certificate validity"))
    };
    Ok((to_time(validity.not_before)?, to_time(validity.not_after)?))
}

/// The certificate's `subjectPublicKey` bits (for EC, the encoded point).
fn spki_of(cert: &CertificateDer<'_>) -> Result<Vec<u8>, PkiError> {
    let parsed = Certificate::from_der(cert.as_ref())
        .map_err(|_| PkiError::InvalidMaterial("certificate"))?;
    parsed
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or(PkiError::InvalidMaterial("certificate public key"))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn roots(ca: &CertificateDer<'static>) -> Result<Arc<RootCertStore>, PkiError> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.clone())?;
    Ok(Arc::new(roots))
}

/// Verifies client certificates against the internal CA and accepts only
/// the listed identities.
#[derive(Debug)]
pub struct PeerVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    allowed: Vec<Identity>,
}

impl PeerVerifier {
    /// A verifier for `ca` that accepts `allowed` identities.
    ///
    /// # Errors
    ///
    /// The CA certificate is not usable as a trust anchor.
    pub fn new(ca: &CertificateDer<'static>, allowed: &[Identity]) -> Result<Self, PkiError> {
        let inner = WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider())
            .build()
            .map_err(|_| PkiError::InvalidMaterial("CA certificate"))?;
        Ok(Self {
            inner,
            allowed: allowed.to_vec(),
        })
    }
}

fn identity_error() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
}

impl ClientCertVerifier for PeerVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[TlsDistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        match identity_of(end_entity) {
            Some(id) if self.allowed.contains(&id) => Ok(verified),
            _ => Err(identity_error()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Verifies the server certificate against the internal CA and requires
/// the expected identity URI (in addition to the DNS name in the SNI).
#[derive(Debug)]
pub struct ServerIdentityVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected: Identity,
}

impl ServerIdentityVerifier {
    /// A verifier for `ca` that accepts only `expected`.
    ///
    /// # Errors
    ///
    /// The CA certificate is not usable as a trust anchor.
    pub fn new(ca: &CertificateDer<'static>, expected: Identity) -> Result<Self, PkiError> {
        let inner = WebPkiServerVerifier::builder_with_provider(roots(ca)?, provider())
            .build()
            .map_err(|_| PkiError::InvalidMaterial("CA certificate"))?;
        Ok(Self { inner, expected })
    }
}

impl ServerCertVerifier for ServerIdentityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if identity_of(end_entity) == Some(self.expected) {
            Ok(verified)
        } else {
            Err(identity_error())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A TLS 1.3 server configuration that presents `cert`, requires a client
/// certificate from `ca` and accepts only the `allowed` identities. ALPN is
/// `h2` (gRPC).
///
/// # Errors
///
/// The CA certificate is unusable or rustls rejects the configuration.
pub fn server_config(
    ca: &CertificateDer<'static>,
    cert: Arc<RotatingCert>,
    allowed: &[Identity],
) -> Result<ServerConfig, PkiError> {
    let verifier = Arc::new(PeerVerifier::new(ca, allowed)?);
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(cert);
    config.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok(config)
}

/// A TLS 1.3 client configuration that presents `cert` and accepts only a
/// server certificate from `ca` for `server`. Connect with
/// [`server_name`]`(server)` as the SNI. ALPN is `h2`.
///
/// # Errors
///
/// The CA certificate is unusable or rustls rejects the configuration.
pub fn client_config(
    ca: &CertificateDer<'static>,
    cert: Arc<RotatingCert>,
    server: Identity,
) -> Result<ClientConfig, PkiError> {
    let verifier = Arc::new(ServerIdentityVerifier::new(ca, server)?);
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(cert);
    config.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok(config)
}

/// The SNI a client uses to reach `server`.
///
/// # Errors
///
/// Never for the built-in identities.
pub fn server_name(server: Identity) -> Result<ServerName<'static>, PkiError> {
    ServerName::try_from(server.dns_name()).map_err(|_| PkiError::InvalidMaterial("server name"))
}

/// A random, positive 128-bit serial number.
fn random_serial() -> Result<SerialNumber, PkiError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| PkiError::InvalidMaterial("random"))?;
    bytes[0] &= 0x7f;
    Ok(SerialNumber::from_slice(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn unix(t: OffsetDateTime) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(
            u64::try_from(t.unix_timestamp()).unwrap(),
        ))
    }

    fn verify_as_server(
        ca: &InternalCa,
        leaf: &LeafCertificate,
        allowed: &[Identity],
        at: OffsetDateTime,
    ) -> Result<(), rustls::Error> {
        let v = PeerVerifier::new(ca.certificate(), allowed).unwrap();
        v.verify_client_cert(&leaf.chain()[0], &leaf.chain()[1..], unix(at))
            .map(|_| ())
    }

    fn verify_as_client(
        ca: &InternalCa,
        leaf: &LeafCertificate,
        expected: Identity,
        sni: Identity,
        at: OffsetDateTime,
    ) -> Result<(), rustls::Error> {
        let v = ServerIdentityVerifier::new(ca.certificate(), expected).unwrap();
        v.verify_server_cert(
            &leaf.chain()[0],
            &leaf.chain()[1..],
            &server_name(sni).unwrap(),
            &[],
            unix(at),
        )
        .map(|_| ())
    }

    #[test]
    fn leaf_carries_identity_and_verifies() {
        let ca = InternalCa::generate(now(), CA_LIFETIME).unwrap();
        let leaf = ca.issue_leaf(Identity::Edge, now(), LEAF_LIFETIME).unwrap();
        assert_eq!(identity_of(&leaf.chain()[0]), Some(Identity::Edge));
        assert!(verify_as_server(&ca, &leaf, &[Identity::Edge, Identity::Console], now()).is_ok());
        let vault = ca
            .issue_leaf(Identity::Vault, now(), LEAF_LIFETIME)
            .unwrap();
        assert!(verify_as_client(&ca, &vault, Identity::Vault, Identity::Vault, now()).is_ok());
    }

    #[test]
    fn wrong_ca_is_rejected() {
        let ca = InternalCa::generate(now(), CA_LIFETIME).unwrap();
        let rogue = InternalCa::generate(now(), CA_LIFETIME).unwrap();
        let leaf = rogue
            .issue_leaf(Identity::Edge, now(), LEAF_LIFETIME)
            .unwrap();
        assert!(verify_as_server(&ca, &leaf, &[Identity::Edge], now()).is_err());
        let vault = rogue
            .issue_leaf(Identity::Vault, now(), LEAF_LIFETIME)
            .unwrap();
        assert!(verify_as_client(&ca, &vault, Identity::Vault, Identity::Vault, now()).is_err());
    }

    #[test]
    fn wrong_identity_is_rejected() {
        let ca = InternalCa::generate(now(), CA_LIFETIME).unwrap();
        let edge = ca.issue_leaf(Identity::Edge, now(), LEAF_LIFETIME).unwrap();
        // The vault accepts only the console here.
        assert!(verify_as_server(&ca, &edge, &[Identity::Console], now()).is_err());
        // An edge certificate presented where the vault is expected, even
        // with a matching SNI for the edge.
        assert!(verify_as_client(&ca, &edge, Identity::Vault, Identity::Edge, now()).is_err());
        // SNI for the vault but certificate of the edge: name check fails.
        assert!(verify_as_client(&ca, &edge, Identity::Vault, Identity::Vault, now()).is_err());
    }

    #[test]
    fn expired_and_not_yet_valid_are_rejected() {
        let ca = InternalCa::generate(now() - time::Duration::days(10), CA_LIFETIME).unwrap();
        let old = ca
            .issue_leaf(
                Identity::Edge,
                now() - time::Duration::days(2),
                LEAF_LIFETIME,
            )
            .unwrap();
        assert!(old.needs_rotation(now()));
        assert!(verify_as_server(&ca, &old, &[Identity::Edge], now()).is_err());
        let fresh = ca.issue_leaf(Identity::Edge, now(), LEAF_LIFETIME).unwrap();
        assert!(!fresh.needs_rotation(now()));
        assert!(fresh.needs_rotation(now() + time::Duration::hours(17)));
        assert!(
            verify_as_server(
                &ca,
                &fresh,
                &[Identity::Edge],
                now() + time::Duration::hours(25)
            )
            .is_err()
        );
        assert!(
            verify_as_server(
                &ca,
                &fresh,
                &[Identity::Edge],
                now() - time::Duration::hours(1)
            )
            .is_err()
        );
        // Leaves never outlive the CA.
        let short = InternalCa::generate(now(), Duration::from_hours(1)).unwrap();
        let leaf = short
            .issue_leaf(Identity::Edge, now(), LEAF_LIFETIME)
            .unwrap();
        assert!(
            verify_as_server(
                &short,
                &leaf,
                &[Identity::Edge],
                now() + time::Duration::hours(2)
            )
            .is_err()
        );
    }

    #[test]
    fn pem_roundtrip() {
        let ca = InternalCa::generate(now(), CA_LIFETIME).unwrap();
        let again = InternalCa::from_pem(ca.cert_pem(), &ca.key_pem()).unwrap();
        let leaf = again
            .issue_leaf(Identity::Console, now(), LEAF_LIFETIME)
            .unwrap();
        assert!(verify_as_server(&ca, &leaf, &[Identity::Console], now()).is_ok());
        let loaded = LeafCertificate::from_pem(leaf.chain_pem(), &leaf.key_pem().unwrap()).unwrap();
        assert_eq!(loaded.identity(), Identity::Console);
        assert_eq!(
            loaded.not_after().unix_timestamp(),
            leaf.not_after().unix_timestamp()
        );
        assert!(loaded.certified_key().is_ok());
        // A key that is not the certificate's is refused.
        let other = ca
            .issue_leaf(Identity::Console, now(), LEAF_LIFETIME)
            .unwrap();
        assert!(LeafCertificate::from_pem(leaf.chain_pem(), &other.key_pem().unwrap()).is_err());
        let rogue = InternalCa::generate(now(), CA_LIFETIME).unwrap();
        assert!(InternalCa::from_pem(ca.cert_pem(), &rogue.key_pem()).is_err());
    }

    #[test]
    fn identities_parse_strictly() {
        assert_eq!(
            Identity::from_uri("spiffe://sinete/vault"),
            Some(Identity::Vault)
        );
        assert_eq!(Identity::from_uri("spiffe://sinete/vault/x"), None);
        assert_eq!(Identity::from_uri("spiffe://other/vault"), None);
        let debug = format!("{:?}", InternalCa::generate(now(), CA_LIFETIME).unwrap());
        assert!(!debug.contains("PRIVATE"));
    }
}
