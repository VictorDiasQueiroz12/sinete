//! The company CA: mints the short-lived leaf certificates the browser sees
//! when the edge terminates its TLS for a portal host.
//!
//! [`LeafIssuer`] is the seam. [`DevCa`] keeps the CA key in memory and is
//! meant for development and tests; in production the CA key belongs in the
//! vault or an HSM and a different [`LeafIssuer`] asks it to sign. Leaf keys
//! are generated here and never leave memory: they only protect the hop
//! between the browser and the edge.
//!
//! [`LeafCache`] keeps one leaf per host and mints a new one before the old
//! one gets close to expiry.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Leaf certificates are backdated by this much to tolerate clock skew on
/// the PCs.
const BACKDATE: Duration = Duration::from_mins(5);

/// Errors from the CA.
#[derive(Debug, thiserror::Error)]
pub enum CaError {
    /// Reading a CA file failed.
    #[error("cannot read CA file: {0}")]
    Io(#[from] std::io::Error),
    /// The CA certificate or key could not be parsed.
    #[error("invalid CA material: {0}")]
    InvalidMaterial(String),
    /// Certificate generation failed.
    #[error("certificate generation failed: {0}")]
    Generation(#[from] rcgen::Error),
    /// The leaf key is not usable by rustls.
    #[error("leaf key rejected by TLS stack: {0}")]
    Tls(#[from] rustls::Error),
    /// The host is not a valid name for a certificate.
    #[error("invalid host for a leaf certificate")]
    InvalidHost,
    /// The cache lock was poisoned by a panic in another thread.
    #[error("leaf cache unavailable")]
    CacheUnavailable,
}

/// A freshly minted leaf certificate and its key.
pub struct IssuedLeaf {
    /// Leaf first, then the CA certificate.
    pub chain: Vec<CertificateDer<'static>>,
    /// The leaf's private key (PKCS#8). Zeroized on drop.
    pub key: PrivateKeyDer<'static>,
    /// End of validity.
    pub not_after: OffsetDateTime,
}

/// Something that can mint a TLS server leaf for a host.
pub trait LeafIssuer: Send + Sync {
    /// Issues a leaf for `host` valid from a few minutes ago for `validity`.
    ///
    /// # Errors
    ///
    /// Fails if the certificate cannot be generated or signed.
    fn issue(&self, host: &str, validity: Duration) -> Result<IssuedLeaf, CaError>;

    /// The CA certificate (what PCs trust).
    fn ca_certificate(&self) -> &CertificateDer<'static>;
}

/// A CA whose key is held in this process' memory. Development and tests
/// only; see the module docs.
pub struct DevCa {
    issuer: Issuer<'static, KeyPair>,
    certificate: CertificateDer<'static>,
}

impl fmt::Debug for DevCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevCa").finish_non_exhaustive()
    }
}

impl DevCa {
    /// Generates a fresh self-signed CA (ECDSA P-256) named `common_name`.
    ///
    /// The CA may only issue end-entity certificates (path length 0).
    ///
    /// # Errors
    ///
    /// Fails if key or certificate generation fails.
    pub fn generate(common_name: &str) -> Result<Self, CaError> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        dn.push(DnType::OrganizationName, "Sinete");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - BACKDATE;
        params.not_after = now + time::Duration::days(365);
        params.serial_number = Some(random_serial()?);
        let certificate = params.self_signed(&key)?.der().clone();
        let issuer = Issuer::new(params, key);
        Ok(Self {
            issuer,
            certificate,
        })
    }

    /// Loads a CA from PEM text: the certificate and its PKCS#8 private key.
    ///
    /// # Errors
    ///
    /// Fails if either cannot be parsed.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, CaError> {
        let certificate = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| CaError::InvalidMaterial(format!("certificate: {e}")))?;
        let key = KeyPair::from_pem(key_pem)
            .map_err(|_| CaError::InvalidMaterial("private key".into()))?;
        let issuer = Issuer::from_ca_cert_der(&certificate, key)?;
        Ok(Self {
            issuer,
            certificate,
        })
    }

    /// Loads a CA from two PEM files.
    ///
    /// # Errors
    ///
    /// Fails if a file cannot be read or parsed.
    pub fn from_files(cert: &Path, key: &Path) -> Result<Self, CaError> {
        let cert_pem = std::fs::read_to_string(cert)?;
        let key_pem = Zeroizing::new(std::fs::read_to_string(key)?);
        Self::from_pem(&cert_pem, &key_pem)
    }
}

impl LeafIssuer for DevCa {
    fn issue(&self, host: &str, validity: Duration) -> Result<IssuedLeaf, CaError> {
        rustls_pki_types::DnsName::try_from(host).map_err(|_| CaError::InvalidHost)?;
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        let not_after = now + validity;
        params.not_before = now - BACKDATE;
        params.not_after = not_after;
        params.serial_number = Some(random_serial()?);
        let cert = params.signed_by(&key, &self.issuer)?;
        let key_der = Zeroizing::new(key.serialize_der());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
        Ok(IssuedLeaf {
            chain: vec![cert.der().clone(), self.certificate.clone()],
            key,
            not_after,
        })
    }

    fn ca_certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }
}

/// A random, positive 128-bit serial number.
fn random_serial() -> Result<SerialNumber, CaError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| CaError::InvalidMaterial("random generator failed".into()))?;
    bytes[0] &= 0x7f;
    Ok(SerialNumber::from_slice(&bytes))
}

struct CachedLeaf {
    key: Arc<CertifiedKey>,
    refresh_at: OffsetDateTime,
}

/// Per-host cache of leaf certificates, ready for rustls.
pub struct LeafCache {
    issuer: Arc<dyn LeafIssuer>,
    validity: Duration,
    entries: Mutex<HashMap<String, CachedLeaf>>,
}

impl fmt::Debug for LeafCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeafCache")
            .field("validity", &self.validity)
            .finish_non_exhaustive()
    }
}

impl LeafCache {
    /// Creates a cache that mints leaves valid for `validity`.
    #[must_use]
    pub fn new(issuer: Arc<dyn LeafIssuer>, validity: Duration) -> Self {
        Self {
            issuer,
            validity,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// The CA certificate behind this cache.
    #[must_use]
    pub fn ca_certificate(&self) -> &CertificateDer<'static> {
        self.issuer.ca_certificate()
    }

    /// Returns the cached leaf for `host`, minting a new one if there is none
    /// or the cached one has used up three quarters of its lifetime.
    ///
    /// # Errors
    ///
    /// Fails if a new leaf cannot be minted.
    pub fn get(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let now = OffsetDateTime::now_utc();
        {
            let entries = self.entries.lock().map_err(|_| CaError::CacheUnavailable)?;
            if let Some(entry) = entries.get(host)
                && entry.refresh_at > now
            {
                return Ok(Arc::clone(&entry.key));
            }
        }
        let leaf = self.issuer.issue(host, self.validity)?;
        let signing_key = any_supported_type(&leaf.key)?;
        let key = Arc::new(CertifiedKey::new(leaf.chain, signing_key));
        let refresh_at = leaf.not_after - self.validity / 4;
        let mut entries = self.entries.lock().map_err(|_| CaError::CacheUnavailable)?;
        entries.insert(
            host.to_owned(),
            CachedLeaf {
                key: Arc::clone(&key),
                refresh_at,
            },
        );
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    #[test]
    fn issues_leaf_chained_to_ca() {
        let ca = DevCa::generate("Test CA").unwrap();
        let leaf = ca.issue("portal.example", Duration::from_secs(60)).unwrap();
        assert_eq!(leaf.chain.len(), 2);
        assert_eq!(&leaf.chain[1], ca.ca_certificate());

        // Verify the chain the way a browser would.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.ca_certificate().clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let name = rustls_pki_types::ServerName::try_from("portal.example").unwrap();
        let now = rustls_pki_types::UnixTime::now();
        verifier
            .verify_server_cert(&leaf.chain[0], &leaf.chain[1..], &name, &[], now)
            .unwrap();
        let other = rustls_pki_types::ServerName::try_from("other.example").unwrap();
        assert!(
            verifier
                .verify_server_cert(&leaf.chain[0], &leaf.chain[1..], &other, &[], now)
                .is_err()
        );
    }

    #[test]
    fn refuses_invalid_hosts() {
        let ca = DevCa::generate("Test CA").unwrap();
        assert!(matches!(
            ca.issue("not a host", Duration::from_secs(60)),
            Err(CaError::InvalidHost)
        ));
    }

    #[test]
    fn round_trips_through_pem() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.distinguished_name.push(DnType::CommonName, "PEM CA");
        let cert = params.self_signed(&key).unwrap();
        let ca = DevCa::from_pem(&cert.pem(), &key.serialize_pem()).unwrap();
        assert_eq!(ca.ca_certificate(), cert.der());
        ca.issue("a.example", Duration::from_secs(60)).unwrap();
        assert!(DevCa::from_pem("garbage", &key.serialize_pem()).is_err());
    }

    #[test]
    fn caches_until_refresh() {
        let ca = Arc::new(DevCa::generate("Test CA").unwrap());
        let cache = LeafCache::new(ca.clone(), Duration::from_secs(3600));
        let a = cache.get("a.example").unwrap();
        let b = cache.get("a.example").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let c = cache.get("c.example").unwrap();
        assert!(!Arc::ptr_eq(&a, &c));

        // A validity so short that the leaf is due for refresh at once.
        let short = LeafCache::new(ca, Duration::ZERO);
        let a = short.get("a.example").unwrap();
        let b = short.get("a.example").unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
    }
}
