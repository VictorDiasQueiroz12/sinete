//! Every key and certificate of the test deployment, generated per run.

use std::sync::Arc;

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SignatureAlgorithm,
};
use rustls::ServerConfig;
use rustls::crypto;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Device id in the device certificate's `urn:sinete:device:<id>` URI SAN.
pub const DEVICE_ID: &str = "pc-test-1";
/// Host name of the fake portal, and of its certificate.
pub const PORTAL_HOST: &str = "portal.example.test";

/// A certificate with its private key, in the forms the tests need.
pub struct Identity {
    /// The certificate as PEM.
    pub cert_pem: String,
    /// The private key as PEM.
    pub key_pem: String,
    /// The certificate as DER.
    pub cert_der: CertificateDer<'static>,
    /// The private key as PKCS#8 DER.
    pub key_der: PrivateKeyDer<'static>,
}

/// A certificate authority that can still sign.
struct Authority {
    pem: String,
    spki: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

fn authority() -> Authority {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).unwrap();
    let spki = key.subject_public_key_info();
    Authority {
        pem: certificate.pem(),
        spki,
        issuer: Issuer::new(params, key),
    }
}

fn issue(authority: &Authority, params: &CertificateParams) -> Identity {
    let key = KeyPair::generate().unwrap();
    let certificate = params.signed_by(&key, &authority.issuer).unwrap();
    Identity {
        cert_pem: certificate.pem(),
        key_pem: key.serialize_pem(),
        cert_der: certificate.der().clone(),
        key_der: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    }
}

fn device_params() -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![SanType::URI(
        format!("urn:sinete:device:{DEVICE_ID}").try_into().unwrap(),
    )];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
}

fn device(authority: &Authority) -> Identity {
    issue(authority, &device_params())
}

/// The public half of a P-256 key, the only kind the agent generates.
struct P256Public(Vec<u8>);

impl P256Public {
    /// The point of a 91 byte DER `SubjectPublicKeyInfo` for P-256.
    fn from_spki(spki_der: &[u8]) -> Self {
        assert_eq!(spki_der.len(), 91, "not a P-256 SubjectPublicKeyInfo");
        let point = spki_der[26..].to_vec();
        assert_eq!(point[0], 0x04, "not an uncompressed point");
        Self(point)
    }
}

impl PublicKeyData for P256Public {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// Signs device certificates for public keys the agent sends, as the
/// Vault does at the redeem of a pairing. Clones share the CA.
#[derive(Clone)]
pub struct DeviceIssuer {
    authority: Arc<Authority>,
}

impl DeviceIssuer {
    /// The PEM of a device certificate (SAN `urn:sinete:device:`
    /// [`DEVICE_ID`], client authentication) for the public key
    /// `spki_der` (a DER `SubjectPublicKeyInfo`), signed by this CA.
    pub fn issue(&self, spki_der: &[u8]) -> String {
        let public_key = P256Public::from_spki(spki_der);
        device_params()
            .signed_by(&public_key, &self.authority.issuer)
            .unwrap()
            .pem()
    }
}

/// The certificates of one test deployment: the server CA that signs the
/// Console's and the Edge's TLS certificate (for `127.0.0.1`), the device
/// CA that signs the device certificate, the portal CA that signs the
/// portal's certificate, and a device certificate from a CA the Edge does
/// not trust.
pub struct Pki {
    server_ca_pem: String,
    server: Identity,
    device_ca_pem: String,
    device: Identity,
    rogue_device: Identity,
    issuer: DeviceIssuer,
    rogue_issuer: DeviceIssuer,
    rogue_portal_ca_spki: Vec<u8>,
    rogue_portal_ca_pem: String,
    portal_ca_pem: String,
    portal_ca_spki: Vec<u8>,
    portal: Identity,
}

impl Default for Pki {
    fn default() -> Self {
        Self::new()
    }
}

impl Pki {
    /// Generates a new set of keys and certificates.
    pub fn new() -> Self {
        let server_ca = authority();
        let device_ca = authority();
        let rogue_ca = authority();
        let portal_ca = authority();
        let other_portal_ca = authority();
        let server = issue(
            &server_ca,
            &CertificateParams::new(vec!["127.0.0.1".into()]).unwrap(),
        );
        let portal = issue(
            &portal_ca,
            &CertificateParams::new(vec![PORTAL_HOST.into()]).unwrap(),
        );
        let device_identity = device(&device_ca);
        let rogue_identity = device(&rogue_ca);
        Self {
            server_ca_pem: server_ca.pem,
            server,
            device_ca_pem: device_ca.pem.clone(),
            device: device_identity,
            rogue_device: rogue_identity,
            issuer: DeviceIssuer {
                authority: Arc::new(device_ca),
            },
            rogue_issuer: DeviceIssuer {
                authority: Arc::new(rogue_ca),
            },
            rogue_portal_ca_spki: other_portal_ca.spki,
            rogue_portal_ca_pem: other_portal_ca.pem,
            portal_ca_pem: portal_ca.pem,
            portal_ca_spki: portal_ca.spki,
            portal,
        }
    }

    /// The CA the agent trusts for the Console and the Edge.
    pub fn server_ca_pem(&self) -> &str {
        &self.server_ca_pem
    }

    /// The CA the Edge trusts for device certificates.
    pub fn device_ca_pem(&self) -> &str {
        &self.device_ca_pem
    }

    /// The CA the agent trusts for the portal.
    pub fn portal_ca_pem(&self) -> &str {
        &self.portal_ca_pem
    }

    /// The certificate for the Console and the Edge (`127.0.0.1`).
    pub fn server(&self) -> &Identity {
        &self.server
    }

    /// The signer of device certificates that the Edge trusts.
    pub fn device_issuer(&self) -> DeviceIssuer {
        self.issuer.clone()
    }

    /// A signer of device certificates the Edge does not trust.
    pub fn rogue_device_issuer(&self) -> DeviceIssuer {
        self.rogue_issuer.clone()
    }

    /// The PEM of a CA that did not sign the portal's certificate.
    pub fn other_portal_ca_pem(&self) -> &str {
        &self.rogue_portal_ca_pem
    }

    /// The browser pin of [`Pki::other_portal_ca_pem`].
    pub fn other_portal_ca_pin(&self) -> String {
        STANDARD.encode(digest::digest(&SHA256, &self.rogue_portal_ca_spki))
    }

    /// The device certificate, chained to the device CA.
    pub fn device(&self) -> &Identity {
        &self.device
    }

    /// A device certificate with a valid shape but from another CA.
    pub fn rogue_device(&self) -> &Identity {
        &self.rogue_device
    }

    /// The portal's certificate, chained to the portal CA.
    pub fn portal(&self) -> &Identity {
        &self.portal
    }

    /// What `--ignore-certificate-errors-spki-list` takes for the portal
    /// CA: the base64 SHA-256 of its `SubjectPublicKeyInfo`.
    pub fn portal_ca_pin(&self) -> String {
        STANDARD.encode(digest::digest(&SHA256, &self.portal_ca_spki))
    }

    /// The portal's TLS configuration: its certificate followed by the
    /// portal CA's, as the real Edge presents it, so that a browser that
    /// pins the CA's key (`--ignore-certificate-errors-spki-list`) finds it
    /// in the chain. HTTP/1.1 only.
    pub fn portal_server_config(&self) -> ServerConfig {
        let ca = CertificateDer::from_pem_slice(self.portal_ca_pem.as_bytes()).unwrap();
        ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.portal.cert_der.clone(), ca],
                self.portal.key_der.clone_key(),
            )
            .unwrap()
    }

    /// A TLS server configuration with the server certificate, no client
    /// certificate, and the given ALPN protocols.
    pub fn server_config(&self, identity: &Identity, alpn: &[&[u8]]) -> ServerConfig {
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![identity.cert_der.clone()],
                    identity.key_der.clone_key(),
                )
                .unwrap();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        config
    }
}
