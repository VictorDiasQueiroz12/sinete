//! Who is on the other side of the proxy listener.
//!
//! Two independent proofs are required before a tunnel opens:
//!
//! 1. **The device.** The PC agent connects to the proxy listener with TLS
//!    and a client certificate issued by the organization's device CA. The
//!    chain is verified by rustls ([`ClientAuth::mtls`]); the device id is
//!    the single `urn:sinete:device:<id>` URI in the certificate's
//!    `SubjectAltName` ([`device_from_certificate`]). A certificate carrying
//!    the configured "attested" certificate policy OID marks a device whose
//!    key is TPM-attested.
//! 2. **The user.** The `CONNECT` request carries the Sinete session token
//!    as `Proxy-Authorization: Bearer <token>`, checked by a
//!    [`SessionVerifier`]. The vault verifies the token again on every
//!    `Sign`: the edge's check only keeps unauthenticated traffic out of the
//!    tunnels.
//!
//! [`ClientAuth::InsecureDev`] replaces the first proof with a fixed device
//! id, for development and tests on loopback only.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretString};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{CertificatePolicies, SubjectAltName};

use crate::signer::{AllowedCertificate, BoxFuture};
use sinete_packs::apps::AppId;

/// URI prefix of the device id in a device certificate's `SubjectAltName`.
pub const DEVICE_URI_PREFIX: &str = "urn:sinete:device:";

/// Longest accepted device id.
pub const MAX_DEVICE_ID_LEN: usize = 128;

/// The device a connection comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceIdentity {
    /// Device id (from the certificate SAN, or the dev-mode setting).
    pub id: String,
    /// The device key is hardware-backed and attested.
    pub attested: bool,
}

/// Why a device certificate does not identify a device.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DeviceError {
    /// The certificate could not be parsed.
    #[error("malformed device certificate")]
    Malformed,
    /// No `urn:sinete:device:` URI in the `SubjectAltName`.
    #[error("device certificate has no device id")]
    NoDeviceId,
    /// More than one device id URI.
    #[error("device certificate has several device ids")]
    SeveralDeviceIds,
    /// The id is empty, too long, or has characters outside
    /// `[A-Za-z0-9._-]`.
    #[error("invalid device id")]
    InvalidDeviceId,
}

/// True for `[A-Za-z0-9._-]{1,128}`, not starting with `.`.
#[must_use]
pub fn valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_DEVICE_ID_LEN
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Extracts the device identity from a (chain-verified) device certificate.
///
/// # Errors
///
/// See [`DeviceError`].
pub fn device_from_certificate(
    der: &[u8],
    attested_policy: Option<&ObjectIdentifier>,
) -> Result<DeviceIdentity, DeviceError> {
    let cert = Certificate::from_der(der).map_err(|_| DeviceError::Malformed)?;
    let tbs = cert.tbs_certificate();
    let san = tbs
        .get_extension::<SubjectAltName>()
        .map_err(|_| DeviceError::Malformed)?
        .ok_or(DeviceError::NoDeviceId)?
        .1;
    let mut ids = san.0.iter().filter_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => uri.as_str().strip_prefix(DEVICE_URI_PREFIX),
        _ => None,
    });
    let id = ids.next().ok_or(DeviceError::NoDeviceId)?;
    if ids.next().is_some() {
        return Err(DeviceError::SeveralDeviceIds);
    }
    if !valid_device_id(id) {
        return Err(DeviceError::InvalidDeviceId);
    }
    let attested = match attested_policy {
        None => false,
        Some(oid) => tbs
            .get_extension::<CertificatePolicies>()
            .map_err(|_| DeviceError::Malformed)?
            .is_some_and(|(_, policies)| policies.0.iter().any(|p| &p.policy_identifier == oid)),
    };
    Ok(DeviceIdentity {
        id: id.to_owned(),
        attested,
    })
}

/// Errors building the client authentication of the listener.
#[derive(Debug, thiserror::Error)]
pub enum ClientAuthError {
    /// A PEM file could not be read or parsed.
    #[error("{what}: {reason}")]
    Pem {
        /// Which file.
        what: &'static str,
        /// What failed.
        reason: String,
    },
    /// The attested policy OID is not a dotted OID.
    #[error("invalid attested_policy_oid")]
    InvalidOid,
    /// rustls rejected the configuration.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
    /// The client verifier could not be built.
    #[error("device verifier: {0}")]
    Verifier(String),
    /// The development mode is refused for this listener.
    #[error("client_auth = insecure_dev requires a loopback listener")]
    InsecureDevNotLoopback,
    /// The dev device id is invalid.
    #[error("invalid device id for insecure_dev")]
    InvalidDeviceId,
}

/// How the proxy listener authenticates the PC agent.
#[derive(Clone)]
pub enum ClientAuth {
    /// TLS with a device certificate required by the handshake (a
    /// connection without one is accepted only so that its `CONNECT` can be
    /// answered with the block page; it can never open a tunnel).
    Mtls {
        /// Listener TLS configuration with the device verifier.
        config: Arc<ServerConfig>,
        /// Certificate policy OID marking attested devices.
        attested_policy: Option<ObjectIdentifier>,
    },
    /// **Development and tests only.** Plain TCP; every connection is this
    /// device.
    InsecureDev {
        /// The device every connection is attributed to.
        device: DeviceIdentity,
    },
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mtls { .. } => f.write_str("ClientAuth::Mtls"),
            Self::InsecureDev { device } => {
                write!(f, "ClientAuth::InsecureDev({})", device.id)
            }
        }
    }
}

impl ClientAuth {
    /// Device mTLS from already loaded material.
    ///
    /// # Errors
    ///
    /// Fails if rustls rejects the roots, CRLs or server key.
    pub fn mtls(
        provider: Arc<CryptoProvider>,
        device_roots: Vec<CertificateDer<'static>>,
        crls: Vec<CertificateRevocationListDer<'static>>,
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        attested_policy: Option<ObjectIdentifier>,
    ) -> Result<Self, ClientAuthError> {
        let mut roots = rustls::RootCertStore::empty();
        for root in device_roots {
            roots.add(root)?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .with_crls(crls)
                .allow_unauthenticated()
                .build()
                .map_err(|e| ClientAuthError::Verifier(e.to_string()))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_key)?;
        config.alpn_protocols = vec![b"sinete-edge".to_vec(), b"http/1.1".to_vec()];
        Ok(Self::Mtls {
            config: Arc::new(config),
            attested_policy,
        })
    }

    /// Device mTLS from PEM files (see [`crate::config::ClientAuthConfig`]).
    ///
    /// # Errors
    ///
    /// Fails if a file cannot be read or parsed, or as [`ClientAuth::mtls`].
    pub fn mtls_from_files(
        provider: Arc<CryptoProvider>,
        device_ca: &Path,
        device_crls: &[impl AsRef<Path>],
        server_cert: &Path,
        server_key: &Path,
        attested_policy_oid: Option<&str>,
    ) -> Result<Self, ClientAuthError> {
        let pem = |what: &'static str| {
            move |e: rustls_pki_types::pem::Error| ClientAuthError::Pem {
                what,
                reason: e.to_string(),
            }
        };
        let roots = CertificateDer::pem_file_iter(device_ca)
            .map_err(pem("device_ca"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(pem("device_ca"))?;
        if roots.is_empty() {
            return Err(ClientAuthError::Pem {
                what: "device_ca",
                reason: "no certificate".into(),
            });
        }
        let mut crls = Vec::new();
        for path in device_crls {
            crls.extend(
                CertificateRevocationListDer::pem_file_iter(path.as_ref())
                    .map_err(pem("device_crls"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(pem("device_crls"))?,
            );
        }
        let chain = CertificateDer::pem_file_iter(server_cert)
            .map_err(pem("server_cert"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(pem("server_cert"))?;
        let key = PrivateKeyDer::from_pem_file(server_key).map_err(pem("server_key"))?;
        let attested = attested_policy_oid
            .map(|oid| ObjectIdentifier::new(oid).map_err(|_| ClientAuthError::InvalidOid))
            .transpose()?;
        Self::mtls(provider, roots, crls, chain, key, attested)
    }

    /// The development mode, checked: only on a loopback listener.
    ///
    /// # Errors
    ///
    /// Fails if `listener_is_loopback` is false or the id is invalid.
    pub fn insecure_dev(
        device_id: &str,
        listener_is_loopback: bool,
    ) -> Result<Self, ClientAuthError> {
        if !listener_is_loopback {
            return Err(ClientAuthError::InsecureDevNotLoopback);
        }
        if !valid_device_id(device_id) {
            return Err(ClientAuthError::InvalidDeviceId);
        }
        Ok(Self::InsecureDev {
            device: DeviceIdentity {
                id: device_id.to_owned(),
                attested: false,
            },
        })
    }
}

/// What a session token is checked against.
#[derive(Clone, Copy, Debug)]
pub struct SessionQuery<'a> {
    /// The device the token was presented from.
    pub device: &'a DeviceIdentity,
    /// The application the tunnel is for.
    pub app: &'a AppId,
    /// The portal host, as resolved by the edge.
    pub host: &'a str,
    /// Source address of the PC.
    pub source_ip: Option<std::net::IpAddr>,
    /// Trace id of the tunnel.
    pub trace_id: &'a str,
}

/// A token the verifier accepted.
#[derive(Clone, Debug)]
pub struct VerifiedSession {
    /// Ledger actor for the session, such as `user:maria`, or
    /// `session:<hash prefix>` when the verifier does not learn the user.
    pub actor: String,
    /// The certificates the vault allowed while verifying, if the verifier
    /// asked it (saves a second call when the tunnel opens).
    pub allowed: Option<Vec<AllowedCertificate>>,
}

/// Why a session token was not accepted.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Unknown, expired or revoked token. The `CONNECT` refusal tells the
    /// agent so, without the reason, so that it can ask the user to pair
    /// the device again.
    #[error("invalid session")]
    Invalid,
    /// The verifier refused the tunnel for this session and portal for a
    /// reason other than the session itself (a policy refusal). The agent
    /// must not read it as an ended session.
    #[error("session refused for this portal")]
    Refused,
    /// A valid session needs fresh confirmation before it can use a certificate here.
    #[error("recent identity confirmation required")]
    AssuranceRequired,
    /// The session is valid, but an administrator has not released its device.
    #[error("device not released")]
    DeviceNotReleased,
    /// The verifier could not decide (fail closed).
    #[error("session verifier unavailable: {0}")]
    Unavailable(String),
}

/// Checks Sinete session tokens presented on `CONNECT`.
pub trait SessionVerifier: Send + Sync + 'static {
    /// Verifies `token` for `query`. Must not log the token.
    fn verify<'a>(
        &'a self,
        token: &'a SecretString,
        query: SessionQuery<'a>,
    ) -> BoxFuture<'a, Result<VerifiedSession, SessionError>>;
}

/// **Development and tests only.** Tokens and their actors in memory.
#[derive(Default)]
pub struct StaticSessions {
    tokens: HashMap<String, String>,
}

impl fmt::Debug for StaticSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticSessions")
            .field("tokens", &self.tokens.len())
            .finish()
    }
}

impl StaticSessions {
    /// No tokens.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts `token` as `actor`.
    #[must_use]
    pub fn with(mut self, token: &SecretString, actor: impl Into<String>) -> Self {
        self.tokens
            .insert(token.expose_secret().to_owned(), actor.into());
        self
    }
}

impl SessionVerifier for StaticSessions {
    fn verify<'a>(
        &'a self,
        token: &'a SecretString,
        _query: SessionQuery<'a>,
    ) -> BoxFuture<'a, Result<VerifiedSession, SessionError>> {
        let found = self
            .tokens
            .iter()
            .find(|(t, _)| constant_time_eq(t.as_bytes(), token.expose_secret().as_bytes()))
            .map(|(_, actor)| VerifiedSession {
                actor: actor.clone(),
                allowed: None,
            });
        Box::pin(async move { found.ok_or(SessionError::Invalid) })
    }
}

/// Compares two byte strings in time that depends only on their lengths.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Reads `Proxy-Authorization: Bearer <token>`. `None` if the header is
/// missing, repeated, not `Bearer`, or the token is empty or not visible
/// ASCII.
#[must_use]
pub fn bearer_token(headers: &http::HeaderMap) -> Option<SecretString> {
    let mut values = headers.get_all(http::header::PROXY_AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let value = value.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.len() > 4096
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    Some(SecretString::from(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, SanType};

    fn cert(sans: Vec<SanType>, policy: Option<&str>) -> Vec<u8> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names = sans;
        if let Some(oid) = policy {
            // certificatePolicies: SEQUENCE { SEQUENCE { OID } }
            let oid = ObjectIdentifier::new(oid).unwrap();
            let body = oid.as_bytes();
            let mut info = vec![0x06, u8::try_from(body.len()).unwrap()];
            info.extend_from_slice(body);
            let mut seq = vec![0x30, u8::try_from(info.len()).unwrap()];
            seq.extend_from_slice(&info);
            let mut outer = vec![0x30, u8::try_from(seq.len()).unwrap()];
            outer.extend_from_slice(&seq);
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[2, 5, 29, 32],
                    outer,
                ));
        }
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn uri(s: &str) -> SanType {
        SanType::URI(s.try_into().unwrap())
    }

    #[test]
    fn extracts_the_device_id() {
        let der = cert(
            vec![
                SanType::DnsName("pc.example".try_into().unwrap()),
                uri("urn:sinete:device:pc-0042"),
            ],
            None,
        );
        assert_eq!(
            device_from_certificate(&der, None).unwrap(),
            DeviceIdentity {
                id: "pc-0042".into(),
                attested: false
            }
        );
    }

    #[test]
    fn attested_only_with_the_configured_policy() {
        let oid = ObjectIdentifier::new("1.3.6.1.4.1.99999.1.1").unwrap();
        let der = cert(
            vec![uri("urn:sinete:device:pc-1")],
            Some("1.3.6.1.4.1.99999.1.1"),
        );
        assert!(device_from_certificate(&der, Some(&oid)).unwrap().attested);
        assert!(!device_from_certificate(&der, None).unwrap().attested);
        let other = cert(
            vec![uri("urn:sinete:device:pc-1")],
            Some("1.3.6.1.4.1.99999.1.2"),
        );
        assert!(
            !device_from_certificate(&other, Some(&oid))
                .unwrap()
                .attested
        );
    }

    #[test]
    fn rejects_certificates_without_a_single_valid_id() {
        let none = cert(
            vec![SanType::DnsName("pc.example".try_into().unwrap())],
            None,
        );
        assert_eq!(
            device_from_certificate(&none, None),
            Err(DeviceError::NoDeviceId)
        );
        let two = cert(
            vec![uri("urn:sinete:device:a"), uri("urn:sinete:device:b")],
            None,
        );
        assert_eq!(
            device_from_certificate(&two, None),
            Err(DeviceError::SeveralDeviceIds)
        );
        let bad = cert(vec![uri("urn:sinete:device:a/../b")], None);
        assert_eq!(
            device_from_certificate(&bad, None),
            Err(DeviceError::InvalidDeviceId)
        );
        assert_eq!(
            device_from_certificate(b"junk", None),
            Err(DeviceError::Malformed)
        );
    }

    #[test]
    fn parses_bearer_tokens_strictly() {
        let mut h = http::HeaderMap::new();
        assert!(bearer_token(&h).is_none());
        h.insert("proxy-authorization", "Bearer abc.def".parse().unwrap());
        assert_eq!(bearer_token(&h).unwrap().expose_secret(), "abc.def");
        h.insert("proxy-authorization", "Basic abc".parse().unwrap());
        assert!(bearer_token(&h).is_none());
        h.insert("proxy-authorization", "Bearer ".parse().unwrap());
        assert!(bearer_token(&h).is_none());
        h.insert("proxy-authorization", "Bearer a".parse().unwrap());
        h.append("proxy-authorization", "Bearer b".parse().unwrap());
        assert!(bearer_token(&h).is_none());
    }

    #[test]
    fn dev_mode_needs_loopback() {
        assert!(matches!(
            ClientAuth::insecure_dev("dev", false),
            Err(ClientAuthError::InsecureDevNotLoopback)
        ));
        assert!(ClientAuth::insecure_dev("dev", true).is_ok());
        assert!(ClientAuth::insecure_dev("../x", true).is_err());
    }

    #[tokio::test]
    async fn static_sessions_verify_tokens() {
        let token = SecretString::from("tok-1");
        let sessions = StaticSessions::new().with(&token, "user:maria");
        let device = DeviceIdentity {
            id: "d".into(),
            attested: false,
        };
        let app = AppId::new("br/test");
        let q = SessionQuery {
            device: &device,
            app: &app,
            host: "h.example",
            source_ip: None,
            trace_id: "t",
        };
        assert_eq!(
            sessions.verify(&token, q).await.unwrap().actor,
            "user:maria"
        );
        assert!(
            sessions
                .verify(&SecretString::from("tok-2"), q)
                .await
                .is_err()
        );
        assert!(!format!("{sessions:?}").contains("tok-1"));
    }
}
