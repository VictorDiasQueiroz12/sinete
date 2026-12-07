//! The discovery document at `GET /.well-known/sinete` (plan 0005, section
//! 4.1).
//!
//! One JSON document, the same for every caller and holding no secret. It tells
//! an agent where the Edge is, which CAs to trust for the Edge and for the
//! portals, and where the pairing routes are. The Vault builds it once at start
//! from `[vault.agent]`; a CA file that does not hold certificates, or holds a
//! private key, stops the Vault.
//!
//! The agent reads it over HTTPS verified with the system roots and refuses a
//! document whose `edge_address` names another host or whose paths leave the
//! origin. It stores the document at its first pairing and never replaces a
//! stored pin from a later fetch.

use std::fs;
use std::io::Read;
use std::path::Path;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::json;
use url::Url;
use x509_cert::Certificate;
use x509_cert::der::Decode;

use super::device_ca;
use crate::AgentConfig;

/// Path of the pairing start route, relative to the origin.
pub(crate) const PAIRING_START: &str = "/agent/pair/start";
/// Path of the pairing redemption route, relative to the origin.
pub(crate) const PAIRING_TOKEN: &str = "/agent/pair/token";
/// Largest CA file read.
const MAX_FILE: u64 = 256 * 1024;
/// Largest document served; the agent refuses a larger one.
const MAX_DOCUMENT: usize = 32 * 1024;
/// Most certificates one CA file may hold.
const MAX_CERTIFICATES: usize = 8;

/// Why the document could not be built. The messages are fixed and name the
/// setting, never the file's contents.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DiscoveryError {
    /// A CA file could not be read.
    #[error("cannot read vault.agent.{setting}")]
    Read {
        /// The setting that names the file.
        setting: &'static str,
    },
    /// A CA file is empty, holds more certificates than a CA bundle needs, or
    /// holds anything but PEM certificates (a private key, for one).
    #[error("vault.agent.{setting} must hold only PEM certificates")]
    NotCertificates {
        /// The setting that names the file.
        setting: &'static str,
    },
    /// The document would be larger than an agent reads.
    #[error("the discovery document is too large")]
    TooLarge,
    /// The portal URL is not a canonical URL.
    #[error("vault.agent.portal_url is not a valid URL")]
    PortalUrl,
}

/// The document, serialized once.
#[derive(Clone, Debug)]
pub(crate) struct Discovery {
    body: String,
}

impl Discovery {
    /// Builds the document from `config`, reading its two public CA files.
    ///
    /// # Errors
    /// [`DiscoveryError`] for a CA file that is missing, unreadable, empty,
    /// holds anything but certificates or is not valid; for a portal URL that
    /// does not parse.
    pub(crate) fn load(config: &AgentConfig) -> Result<Self, DiscoveryError> {
        let portal_url = Url::parse(&config.portal_url).map_err(|_| DiscoveryError::PortalUrl)?;
        let document = Self::new(
            &config.edge_address,
            &read_certificates(&config.edge_ca, "edge_ca")?,
            &read_certificates(&config.portal_ca, "portal_ca")?,
            portal_url.as_str(),
        );
        if document.body.len() > MAX_DOCUMENT {
            return Err(DiscoveryError::TooLarge);
        }
        Ok(document)
    }

    pub(crate) fn new(
        edge_address: &str,
        edge_ca: &str,
        portal_ca: &str,
        portal_url: &str,
    ) -> Self {
        // Six fields, no more: the agent refuses a document it does not know.
        let document = json!({
            "edge_address": edge_address,
            "edge_ca": edge_ca,
            "portal_ca": portal_ca,
            "portal_url": portal_url,
            "pairing_start": PAIRING_START,
            "pairing_token": PAIRING_TOKEN,
        });
        Self {
            body: document.to_string(),
        }
    }

    /// The JSON text.
    pub(crate) fn body(&self) -> &str {
        &self.body
    }
}

/// Reads a PEM file that must hold only certificates and returns them
/// re-encoded, so nothing else that was in the file can reach the document.
fn read_certificates(path: &Path, setting: &'static str) -> Result<String, DiscoveryError> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|_| DiscoveryError::Read { setting })?;
    certificates(&bytes, setting)
}

fn certificates(bytes: &[u8], setting: &'static str) -> Result<String, DiscoveryError> {
    let invalid = || DiscoveryError::NotCertificates { setting };
    if !u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_FILE) {
        return Err(invalid());
    }
    // `pem_slice_iter` skips blocks that are not certificates. Refuse any
    // file that names a key, so a private key mounted by mistake stops the
    // Vault instead of being quietly left out.
    if bytes
        .windows(b"PRIVATE KEY".len())
        .any(|w| w == b"PRIVATE KEY")
    {
        return Err(invalid());
    }
    let ders = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if ders.is_empty() || ders.len() > MAX_CERTIFICATES {
        return Err(invalid());
    }
    let mut out = String::new();
    for der in &ders {
        Certificate::from_der(der.as_ref()).map_err(|_| invalid())?;
        out.push_str(&device_ca::pem_certificate(der.as_ref()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    fn certificate() -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let pem = CertificateParams::default()
            .self_signed(&key)
            .unwrap()
            .pem();
        (pem, key.serialize_pem())
    }

    #[test]
    fn only_certificates_reach_the_document_and_it_has_six_fields() {
        let (pem, key) = certificate();
        let text = certificates(pem.as_bytes(), "edge_ca").unwrap();
        assert_eq!(
            CertificateDer::from_pem_slice(text.as_bytes()).unwrap(),
            CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
        );
        let document = Discovery::new(
            "sinete.example.test:443",
            &text,
            &text,
            "https://p.example/",
        );
        let value: serde_json::Value = serde_json::from_str(document.body()).unwrap();
        let object = value.as_object().unwrap();
        let mut names: Vec<_> = object.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "edge_address",
                "edge_ca",
                "pairing_start",
                "pairing_token",
                "portal_ca",
                "portal_url"
            ]
        );
        assert!(!document.body().contains("PRIVATE"));
        // Text around the certificate is not carried into the document.
        let noisy = format!("# note\n{pem}\nTrailing text\n");
        assert_eq!(certificates(noisy.as_bytes(), "edge_ca").unwrap(), text);
        // A private key anywhere in the file refuses it.
        let with_key = format!("{pem}{key}");
        assert!(matches!(
            certificates(with_key.as_bytes(), "edge_ca"),
            Err(DiscoveryError::NotCertificates { setting: "edge_ca" })
        ));
    }

    #[test]
    fn discovery_refuses_to_start_on_a_bad_ca_file() {
        let config = |edge_ca: &str, portal_ca: &str| AgentConfig {
            edge_address: "sinete.example.test:443".to_owned(),
            edge_ca: edge_ca.into(),
            portal_ca: portal_ca.into(),
            portal_url: "https://portal.example.test/".to_owned(),
            device_ca_cert: "/nonexistent/device-ca.crt".into(),
            device_ca_key: "/nonexistent/device-ca.key".into(),
            device_ca_key_group_readable: false,
        };
        // A file that is missing, and a path that is not a file.
        let missing = config("/nonexistent/edge-ca.crt", "/nonexistent/portal-ca.crt");
        assert!(matches!(
            Discovery::load(&missing),
            Err(DiscoveryError::Read { setting: "edge_ca" })
        ));
        let directory = std::env::temp_dir();
        let directory = directory.to_str().unwrap();
        assert!(matches!(
            Discovery::load(&config(directory, directory)),
            Err(DiscoveryError::Read { setting: "edge_ca" })
        ));
        // A portal URL that does not parse stops it before any file is read.
        let mut bad_url = missing;
        bad_url.portal_url = "not a url".to_owned();
        assert!(matches!(
            Discovery::load(&bad_url),
            Err(DiscoveryError::PortalUrl)
        ));
    }

    #[test]
    fn files_that_are_not_certificates_are_refused() {
        for bad in [
            &b""[..],
            b"not pem",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        ] {
            assert!(
                matches!(
                    certificates(bad, "portal_ca"),
                    Err(DiscoveryError::NotCertificates {
                        setting: "portal_ca"
                    })
                ),
                "{bad:?}"
            );
        }
    }
}
