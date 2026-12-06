use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use axum::http::{HeaderValue, StatusCode, header};
use reqwest::{Client, Request, Url};
use rustls::{
    ClientConfig, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::auth::{AuthError, Origin};

/// Private Vault deletion endpoint and the Console's mutual TLS credentials.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyGatewayConfig {
    /// Private HTTPS destination ending in `/a1/delete`.
    pub delete_url: String,
    /// PEM CA bundle trusted for the private Vault listener.
    pub ca_path: PathBuf,
    /// PEM client certificate chain whose leaf has the DNS SAN `sinete-custody-console`.
    pub cert_path: PathBuf,
    /// PEM private key matching the client certificate.
    pub key_path: PathBuf,
    /// Private HTTPS destination ending in `/internal/login/v1/session`. The
    /// readiness, devices and approval endpoints are sibling paths on the same
    /// authority.
    pub session_url: String,
}

pub(crate) struct CustodyGateway {
    http: Client,
    delete_url: Url,
    session_url: Url,
    origin: HeaderValue,
}

/// Path of the Vault's internal session lookup (contract `internal-session-v1`).
pub(crate) const SESSION_PATH: &str = "/internal/login/v1/session";
/// Path of the Vault's internal login readiness probe.
pub(crate) const READY_PATH: &str = "/internal/login/v1/ready";
/// Path of the Vault's internal devices lookup (contract `internal-devices-v1`).
pub(crate) const DEVICES_PATH: &str = "/internal/login/v1/devices";
/// Path of the Vault's internal policy facts (contract `internal-policy`), on the
/// same authority as the session lookup.
pub(crate) const POLICY_PATH: &str = "/internal/login/policy";
/// Path of the Vault's internal approval verification (contract
/// `internal-approval-v1`), on the same authority as the session lookup.
pub(crate) const APPROVAL_PATH: &str = "/internal/login/v1/approval";

impl CustodyGateway {
    pub(crate) fn new(config: &CustodyGatewayConfig, origin: &Origin) -> Result<Self, AuthError> {
        let delete_url = delete_url(&config.delete_url, origin)?;
        let session_url = session_url(&config.session_url, origin)?;
        let origin = HeaderValue::from_str(&origin.value).map_err(|_| AuthError::Origin)?;
        let invalid = |_| AuthError::CustodyGateway;

        let roots_pem = fs::read(&config.ca_path).map_err(invalid)?;
        let cert_pem = fs::read(&config.cert_path).map_err(invalid)?;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&roots_pem) {
            let cert = cert.map_err(|_| AuthError::CustodyGateway)?;
            roots.add(cert).map_err(|_| AuthError::CustodyGateway)?;
        }
        if roots.is_empty() {
            return Err(AuthError::CustodyGateway);
        }

        let chain = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AuthError::CustodyGateway)?;
        let key_pem = Zeroizing::new(fs::read(&config.key_path).map_err(invalid)?);
        let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|_| AuthError::CustodyGateway)?;
        let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| AuthError::CustodyGateway)?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .map_err(|_| AuthError::CustodyGateway)?;
        let http = Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .no_proxy()
            .referer(false)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| AuthError::CustodyGateway)?;
        Ok(Self {
            http,
            delete_url,
            session_url,
            origin,
        })
    }

    /// The mutual TLS client and the session lookup URL.
    pub(crate) fn session_transport(&self) -> (Client, Url) {
        (self.http.clone(), self.session_url.clone())
    }

    fn delete_request(&self, grant: &SecretString) -> Result<Request, AuthError> {
        let proof = Zeroizing::new(format!("Bearer {}", grant.expose_secret()));
        let mut authorization =
            HeaderValue::from_str(proof.as_str()).map_err(|_| AuthError::Data)?;
        authorization.set_sensitive(true);
        self.http
            .post(self.delete_url.clone())
            .header(header::ORIGIN, self.origin.clone())
            .header(header::AUTHORIZATION, authorization)
            .build()
            .map_err(|_| AuthError::Data)
    }

    pub(crate) async fn delete(&self, grant: &SecretString) -> Result<StatusCode, AuthError> {
        let request = self.delete_request(grant)?;
        let Ok(response) = self.http.execute(request).await else {
            return Ok(StatusCode::BAD_GATEWAY);
        };
        Ok(match response.status() {
            status @ (StatusCode::NO_CONTENT | StatusCode::CONFLICT) => status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            _ => StatusCode::BAD_GATEWAY,
        })
    }
}

fn delete_url(value: &str, origin: &Origin) -> Result<Url, AuthError> {
    private_url(value, "/a1/delete", origin)
}

fn session_url(value: &str, origin: &Origin) -> Result<Url, AuthError> {
    private_url(value, SESSION_PATH, origin)
}

fn private_url(value: &str, path: &str, origin: &Origin) -> Result<Url, AuthError> {
    let url = Url::parse(value).map_err(|_| AuthError::CustodyGateway)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != path
        || url.query().is_some()
        || url.fragment().is_some()
        || url.origin().ascii_serialization() == origin.value
    {
        return Err(AuthError::CustodyGateway);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    fn console_origin() -> Origin {
        Origin::from_config(&Config {
            origin: Some("https://console.example.test".into()),
            ..Config::default()
        })
        .unwrap()
    }

    #[test]
    fn delete_requires_a_distinct_https_destination() {
        let origin = console_origin();
        assert!(delete_url("https://vault.internal:7404/a1/delete", &origin).is_ok());
        for value in [
            "http://vault.internal/a1/delete",
            "https://vault.internal/a1",
            "https://vault.internal/a1/delete/",
            "https://vault.internal/a1/delete?x=y",
            "https://vault.internal/a1/delete#delete",
            "https://user@vault.internal/a1/delete",
            "https://vault.internal:0/a1/delete",
            "https://console.example.test/a1/delete",
        ] {
            assert!(delete_url(value, &origin).is_err(), "{value}");
        }
    }

    #[test]
    fn custody_gateway_config_requires_explicit_mutual_tls_material() {
        let incomplete = r#"
origin = "https://console.example.test"

[custody_gateway]
delete_url = "https://vault.internal/a1/delete"
ca_path = "/mounted/ca.pem"
cert_path = "/mounted/console.pem"
session_url = "https://vault.internal/internal/login/v1/session"
"#;
        assert!(toml::from_str::<Config>(incomplete).is_err());

        let complete = format!(r#"{incomplete}key_path = "/mounted/console.key""#);
        let config = toml::from_str::<Config>(&complete).unwrap();
        assert!(config.vault_origin.is_none());
        let gateway = config.custody_gateway.unwrap();
        assert_eq!(gateway.key_path, PathBuf::from("/mounted/console.key"));
    }

    #[test]
    fn delete_request_sends_a_sensitive_bearer_and_origin_without_a_body() {
        let origin = console_origin();
        let gateway = CustodyGateway {
            http: Client::new(),
            delete_url: delete_url("https://vault.internal/a1/delete", &origin).unwrap(),
            session_url: session_url("https://vault.internal/internal/login/v1/session", &origin)
                .unwrap(),
            origin: HeaderValue::from_str(&origin.value).unwrap(),
        };
        let proof = SecretString::from("a".repeat(64));
        let request = gateway.delete_request(&proof).unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url(), &gateway.delete_url);
        assert!(request.body().is_none());
        assert!(!request.headers().contains_key(header::COOKIE));
        assert_eq!(request.headers()[header::ORIGIN], gateway.origin);
        let authorization = &request.headers()[header::AUTHORIZATION];
        assert!(authorization.is_sensitive());
        assert_eq!(
            authorization.as_bytes().strip_prefix(b"Bearer "),
            Some(proof.expose_secret().as_bytes())
        );
    }

    #[test]
    fn session_url_requires_the_internal_session_path_on_a_distinct_https_origin() {
        let origin = console_origin();
        assert!(
            session_url(
                "https://vault.internal:7445/internal/login/v1/session",
                &origin
            )
            .is_ok()
        );
        for value in [
            "http://vault.internal/internal/login/v1/session",
            "https://vault.internal/internal/login/v1/ready",
            "https://vault.internal/internal/login/v1/session/",
            "https://vault.internal/internal/login/v1/session?x=y",
            "https://vault.internal/internal/login/v1/session#x",
            "https://user@vault.internal/internal/login/v1/session",
            "https://vault.internal:0/internal/login/v1/session",
            "https://console.example.test/internal/login/v1/session",
            "https://vault.internal/a1/delete",
        ] {
            assert!(session_url(value, &origin).is_err(), "{value}");
        }
    }

    #[test]
    fn session_url_is_required_in_the_gateway_configuration() {
        let config = r#"
origin = "https://console.example.test"

[custody_gateway]
delete_url = "https://vault.internal/a1/delete"
ca_path = "/mounted/ca.pem"
cert_path = "/mounted/console.pem"
key_path = "/mounted/console.key"
"#;
        let error = toml::from_str::<Config>(config).unwrap_err().to_string();
        assert!(error.contains("session_url"), "{error}");
        let with = toml::from_str::<Config>(&format!(
            "{config}session_url = \"https://vault.internal/internal/login/v1/session\"\n"
        ))
        .unwrap();
        assert_eq!(
            with.custody_gateway.unwrap().session_url,
            "https://vault.internal/internal/login/v1/session"
        );
    }
}
