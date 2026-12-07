use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use url::Url;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use super::Error;

/// The agent's `agent.toml`: Console, Edge, portal and device identity.
///
/// Relative paths resolve from the process's working directory with
/// [`Config::load`] and from the file's own directory with
/// [`Config::load_relative_to_file`]. See the crate README for the fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub(super) console_origin: String,
    pub(super) console_ca: Option<PathBuf>,
    pub(super) edge_address: String,
    pub(super) edge_server_name: Option<String>,
    pub(super) edge_ca: PathBuf,
    pub(super) device_cert: PathBuf,
    pub(super) device_key: PathBuf,
    pub(super) portal_ca: PathBuf,
    pub(super) portal_url: String,
    /// The Edge's portal CA (usually the same file as `portal_ca`) whose
    /// key the isolated browser accepts in the chain the Edge presents.
    pub(super) browser_portal_ca: Option<PathBuf>,
    /// Chromium-compatible executable for the desktop app's isolated
    /// browser. The `portal` command ignores it and uses `--browser`.
    browser: Option<PathBuf>,
}

pub(super) struct Endpoints {
    pub(super) console: Url,
    pub(super) portal: Url,
    pub(super) edge_name: ServerName<'static>,
}

pub(super) struct Identity {
    pub(super) id: String,
    pub(super) edge: Arc<ClientConfig>,
    pub(super) portal: Arc<ClientConfig>,
}

impl Config {
    /// Reads and parses the configuration file at `path`. Endpoints and
    /// files are checked later, by [`super::Portal::new`].
    ///
    /// # Errors
    ///
    /// [`Error::ConfigRead`] if the file cannot be read, [`Error::Config`]
    /// if it is not a valid configuration.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let raw = fs::read_to_string(path).map_err(|_| Error::ConfigRead)?;
        toml::from_str(&raw).map_err(|_| Error::Config)
    }

    /// Reads the configuration at `path` like [`Config::load`], then
    /// resolves every relative file path in it from the directory that
    /// holds `path`, so the result does not depend on the working
    /// directory (the desktop app's is arbitrary).
    ///
    /// # Errors
    ///
    /// As [`Config::load`].
    pub fn load_relative_to_file(path: &Path) -> Result<Self, Error> {
        let mut config = Self::load(path)?;
        if let Some(dir) = path.parent() {
            config.resolve_from(dir);
        }
        Ok(config)
    }

    /// The optional `browser` executable. The desktop app uses it for the
    /// isolated browser; the `portal` command takes `--browser` instead.
    #[must_use]
    pub fn browser(&self) -> Option<&Path> {
        self.browser.as_deref()
    }

    fn resolve_from(&mut self, dir: &Path) {
        let required = [
            &mut self.edge_ca,
            &mut self.device_cert,
            &mut self.device_key,
            &mut self.portal_ca,
        ];
        let optional = [
            self.console_ca.as_mut(),
            self.browser_portal_ca.as_mut(),
            self.browser.as_mut(),
        ];
        for path in required.into_iter().chain(optional.into_iter().flatten()) {
            if path.is_relative() {
                *path = dir.join(&*path);
            }
        }
    }

    pub(super) fn endpoints(&self) -> Result<Endpoints, Error> {
        let console = https_url(&self.console_origin)?;
        if console.origin().ascii_serialization() != self.console_origin {
            return Err(Error::Config);
        }
        let portal = https_url(&self.portal_url)?;
        if !matches!(portal.host(), Some(url::Host::Domain(_))) {
            return Err(Error::Config);
        }
        let edge: http::uri::Authority = self.edge_address.parse().map_err(|_| Error::Config)?;
        if edge.port_u16().is_none_or(|port| port == 0) || edge.as_str().contains('@') {
            return Err(Error::Config);
        }
        let edge_name = self
            .edge_server_name
            .as_deref()
            .unwrap_or_else(|| edge.host());
        let edge_name = ServerName::try_from(edge_name.trim_matches(['[', ']']).to_owned())
            .map_err(|_| Error::Config)?;
        Ok(Endpoints {
            console,
            portal,
            edge_name,
        })
    }

    pub(super) fn identity(&self) -> Result<Identity, Error> {
        let chain = certificates(&self.device_cert)?;
        let id = device_id(chain.first().ok_or(Error::DeviceIdentity)?.as_ref())?;
        let key =
            PrivateKeyDer::from_pem_file(&self.device_key).map_err(|_| Error::DeviceIdentity)?;
        let mut edge = tls_config(&self.edge_ca)?
            .with_client_auth_cert(chain, key)
            .map_err(|_| Error::DeviceIdentity)?;
        edge.alpn_protocols = vec![super::EDGE_ALPN.to_vec()];
        let portal = tls_config(&self.portal_ca)?.with_no_client_auth();
        Ok(Identity {
            id,
            edge: Arc::new(edge),
            portal: Arc::new(portal),
        })
    }
}

/// The `--ignore-certificate-errors-spki-list` value for
/// `browser_portal_ca`: the base64 SHA-256 of each certificate's
/// `SubjectPublicKeyInfo` (DER), comma-separated. `None` when the option is
/// not set.
///
/// # Errors
///
/// [`Error::BrowserPortalCa`] if the file cannot be read, holds no
/// certificate, or holds one that is not a valid X.509 certificate.
pub(super) fn browser_spki_pins(path: Option<&Path>) -> Result<Option<String>, Error> {
    let Some(path) = path else {
        return Ok(None);
    };
    let certificates = CertificateDer::pem_file_iter(path)
        .map_err(|_| Error::BrowserPortalCa)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::BrowserPortalCa)?;
    if certificates.is_empty() {
        return Err(Error::BrowserPortalCa);
    }
    let pins = certificates
        .iter()
        .map(|certificate| spki_sha256(certificate.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(pins.join(",")))
}

/// Base64 (standard, padded) SHA-256 of the DER `SubjectPublicKeyInfo` of the
/// DER certificate `der`: the form Chromium's SPKI list expects.
fn spki_sha256(der: &[u8]) -> Result<String, Error> {
    let certificate = Certificate::from_der(der).map_err(|_| Error::BrowserPortalCa)?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Error::BrowserPortalCa)?;
    Ok(STANDARD.encode(digest::digest(&SHA256, &spki)))
}

fn https_url(value: &str) -> Result<Url, Error> {
    let url = Url::parse(value).map_err(|_| Error::Config)?;
    if !value.starts_with("https://")
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b'\\')
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(Error::Config);
    }
    Ok(url)
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    CertificateDer::pem_file_iter(path)
        .map_err(|_| Error::Certificate)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Certificate)
}

fn tls_config(
    path: &Path,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, Error> {
    let mut roots = RootCertStore::empty();
    for cert in certificates(path)? {
        roots.add(cert).map_err(|_| Error::Certificate)?;
    }
    if roots.is_empty() {
        return Err(Error::Certificate);
    }
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Config)?
        .with_root_certificates(roots),
    )
}

fn device_id(leaf: &[u8]) -> Result<String, Error> {
    let certificate = Certificate::from_der(leaf).map_err(|_| Error::DeviceIdentity)?;
    let (_, names) = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|_| Error::DeviceIdentity)?
        .ok_or(Error::DeviceIdentity)?;
    let mut ids = names.0.iter().filter_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => {
            uri.as_str().strip_prefix("urn:sinete:device:")
        }
        _ => None,
    });
    let id = ids.next().ok_or(Error::DeviceIdentity)?;
    if ids.next().is_some()
        || id.is_empty()
        || id.len() > 128
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(Error::DeviceIdentity);
    }
    Ok(id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_endpoints_refuse_mixed_origins_and_unverified_destinations() {
        let mut config: Config = toml::from_str(
            r#"
console_origin = "https://console.example.test"
edge_address = "edge.example.test:443"
edge_ca = "edge-ca.pem"
device_cert = "device.pem"
device_key = "device-key.pem"
portal_ca = "portal-ca.pem"
portal_url = "https://portal.example.test/files?id=abc"
"#,
        )
        .unwrap();
        let endpoints = config.endpoints().unwrap();
        assert_eq!(endpoints.portal.host_str(), Some("portal.example.test"));
        assert_eq!(endpoints.portal.query(), Some("id=abc"));
        for value in [
            "http://console.example.test",
            "https://console.example.test/",
            "https://console.example.test?next=other",
            "https://@console.example.test",
        ] {
            config.console_origin = value.into();
            assert!(config.endpoints().is_err(), "{value}");
        }
        config.console_origin = "https://console.example.test".into();
        config.portal_url = "https://127.0.0.1/".into();
        assert!(config.endpoints().is_err());
        config.portal_url = "https://portal.example.test".into();
        config.edge_address = "edge.example.test:0".into();
        assert!(config.endpoints().is_err());
        assert!(config.browser_portal_ca.is_none());
    }

    #[test]
    fn relative_paths_resolve_from_the_file_directory_and_browser_is_optional() {
        let dir =
            std::env::temp_dir().join(format!("sinete-agent-config-dir-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let absolute = dir.join("elsewhere").join("edge-ca.pem");
        let file = TempFile(dir.join("agent.toml"));
        fs::write(
            &file.0,
            format!(
                r#"
console_origin = "https://console.example.test"
console_ca = "console-ca.pem"
edge_address = "edge.example.test:443"
edge_ca = {absolute:?}
device_cert = "keys/device.pem"
device_key = "keys/device-key.pem"
portal_ca = "portal-ca.pem"
portal_url = "https://portal.example.test/"
browser = "bin/chromium"
"#
            ),
        )
        .unwrap();
        let config = Config::load_relative_to_file(&file.0).unwrap();
        assert_eq!(config.edge_ca, absolute);
        assert_eq!(config.device_cert, dir.join("keys/device.pem"));
        assert_eq!(config.device_key, dir.join("keys/device-key.pem"));
        assert_eq!(config.portal_ca, dir.join("portal-ca.pem"));
        assert_eq!(config.console_ca, Some(dir.join("console-ca.pem")));
        assert_eq!(config.browser_portal_ca, None);
        assert_eq!(config.browser(), Some(dir.join("bin/chromium").as_path()));

        // `load` keeps paths as written: the CLI resolves them from its
        // working directory, and ignores `browser`.
        let config = Config::load(&file.0).unwrap();
        assert_eq!(config.device_cert, Path::new("keys/device.pem"));
        assert_eq!(config.browser(), Some(Path::new("bin/chromium")));
        drop(file);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A CA certificate generated by OpenSSL (DER, hex), and the SPKI hash
    /// OpenSSL computed for it: `openssl x509 -pubkey -noout | openssl pkey
    /// -pubin -outform der | openssl dgst -sha256 -binary | base64`.
    const OPENSSL_CA_DER: &str = "308201ce30820174a00302010202146e4bfbef3bbbb72e82f197f202f961cb63\
                              6ab0b7300a06082a8648ce3d04030230333120301e06035504030c1753696e65\
                              74652070726f7879204341202870726f6f6629310f300d060355040a0c065369\
                              6e657465301e170d3236313230353138313034335a170d323731323035313831\
                              3034335a30333120301e06035504030c1753696e6574652070726f7879204341\
                              202870726f6f6629310f300d060355040a0c0653696e6574653059301306072a\
                              8648ce3d020106082a8648ce3d030107034200041ad86b72400995de023a39fa\
                              a239bff7495eefa63e5a3a7eef7e06aaa63e6179800c7f7c3f52167dc81404ab\
                              468fca5650a25482d0f1d6cf97f95cfc6b0d8c83a3663064301f0603551d2304\
                              1830168014d2605f5c4e7f3de27412398caf65d494c78a1dce30120603551d13\
                              0101ff040830060101ff020100300e0603551d0f0101ff040403020186301d06\
                              03551d0e04160414d2605f5c4e7f3de27412398caf65d494c78a1dce300a0608\
                              2a8648ce3d0403020348003045022100940935af840dc21cbc4957ecbeae543c\
                              c551590dc955cb07cc9ae6a0b9b357ae022057a11290495e2cef719385eb97f1\
                              7b91a14489fc2b2f6d826814f87f9bfcedb7";
    const OPENSSL_SPKI: &str = "V9toma+DRweD8P5BoZm9ki0pi9alCmYwxyN9io9VnBM=";

    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(name: &str, contents: &[u8]) -> Self {
            let path = std::env::temp_dir()
                .join(format!("sinete-agent-config-{}-{name}", std::process::id()));
            fs::write(&path, contents).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    /// Base64 SHA-256 of `spki`, computed without the code under test.
    fn expected_pin(spki: &[u8]) -> String {
        STANDARD.encode(digest::digest(&SHA256, spki))
    }

    #[test]
    fn browser_pin_is_the_sha256_of_the_ca_subject_public_key_info() {
        // rcgen encodes the SPKI itself, independently of x509-cert.
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let ca = params.self_signed(&key).unwrap();
        let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
        assert_eq!(
            spki_sha256(ca.der()).unwrap(),
            expected_pin(&spki),
            "the pin hashes the SPKI, not the certificate"
        );
        assert_ne!(spki_sha256(ca.der()).unwrap(), expected_pin(ca.der()));
        // A certificate and hash computed by OpenSSL.
        let der = (0..OPENSSL_CA_DER.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&OPENSSL_CA_DER[at..at + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&der)
        );
        let file = TempFile::new("openssl-ca.pem", pem.as_bytes());
        assert_eq!(
            browser_spki_pins(Some(&file.0)).unwrap().as_deref(),
            Some(OPENSSL_SPKI)
        );

        // Every certificate in the file is pinned, in order (CA rotation).
        let other = rcgen::KeyPair::generate().unwrap();
        let other_ca = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&other)
            .unwrap();
        let both = TempFile::new("two-cas.pem", (ca.pem() + &other_ca.pem()).as_bytes());
        let other_spki = rcgen::PublicKeyData::subject_public_key_info(&other);
        assert_eq!(
            browser_spki_pins(Some(&both.0)).unwrap(),
            Some(format!(
                "{},{}",
                expected_pin(&spki),
                expected_pin(&other_spki)
            ))
        );
        assert_eq!(browser_spki_pins(None).unwrap(), None);
    }

    #[test]
    fn browser_pin_refuses_files_without_a_valid_certificate() {
        let key = rcgen::KeyPair::generate().unwrap();
        let corrupt = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(b"not a certificate")
        );
        let cases = [
            TempFile::new("empty.pem", b""),
            TempFile::new("text.pem", b"not a PEM file"),
            TempFile::new("key-only.pem", key.serialize_pem().as_bytes()),
            TempFile::new("corrupt.pem", corrupt.as_bytes()),
        ];
        for case in &cases {
            assert!(
                matches!(
                    browser_spki_pins(Some(&case.0)),
                    Err(Error::BrowserPortalCa)
                ),
                "{}",
                case.0.display()
            );
        }
        let missing = std::env::temp_dir().join("sinete-agent-config-missing-ca.pem");
        assert!(matches!(
            browser_spki_pins(Some(&missing)),
            Err(Error::BrowserPortalCa)
        ));
    }
}
