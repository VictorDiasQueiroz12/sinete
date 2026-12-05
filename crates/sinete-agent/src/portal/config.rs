use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::Deserialize;
use url::Url;
use x509_cert::{
    Certificate,
    der::Decode,
    ext::pkix::{SubjectAltName, name::GeneralName},
};

use super::Error;

/// The agent's `agent.toml`: Console, Edge, portal and device identity.
///
/// Relative paths resolve from the process's working directory. See the
/// crate README for the fields.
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
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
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
    }
}
