//! A minimal HTTPS client for the console's outbound calls (OIDC discovery,
//! JWKS and the token endpoint): HTTP/1.1 over rustls with aws-lc-rs, the
//! Mozilla roots plus optional extra CAs, no redirects, no cookies, a
//! timeout and a response size limit.
//!
//! [`HttpClient`] is a trait so tests can use an in-process fake provider.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use secrecy::{ExposeSecret, SecretString};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::store::BoxFuture;

/// Largest response body read.
pub const MAX_BODY: usize = 1024 * 1024;
/// Timeout of a whole request.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// A response.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Body (at most [`MAX_BODY`] bytes).
    pub body: Vec<u8>,
}

/// An outbound request failed. Messages hold no secrets.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// Only `https://` URLs with a host are accepted.
    #[error("URL must be https://host[:port]/path")]
    Url,
    /// Connecting, TLS or HTTP failed.
    #[error("request failed: {0}")]
    Transport(String),
    /// The request took longer than [`TIMEOUT`].
    #[error("request timed out")]
    Timeout,
    /// The body was larger than [`MAX_BODY`].
    #[error("response too large")]
    TooLarge,
    /// No outbound HTTP is configured.
    #[error("outbound HTTP is not configured")]
    Disabled,
}

/// Outbound HTTPS.
pub trait HttpClient: Send + Sync {
    /// `GET url` with `Accept: application/json`.
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, HttpError>>;

    /// `POST url` with an `application/x-www-form-urlencoded` body and,
    /// optionally, HTTP Basic client authentication.
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, &'a str)],
        basic: Option<(&'a str, &'a SecretString)>,
    ) -> BoxFuture<'a, Result<HttpResponse, HttpError>>;
}

/// Refuses every request (no SSO configured).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHttp;

impl HttpClient for NoHttp {
    fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Disabled) })
    }

    fn post_form<'a>(
        &'a self,
        _url: &'a str,
        _form: &'a [(&'a str, &'a str)],
        _basic: Option<(&'a str, &'a SecretString)>,
    ) -> BoxFuture<'a, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Disabled) })
    }
}

/// `application/x-www-form-urlencoded` encoding of `form`.
#[must_use]
pub fn form_encode(form: &[(&str, &str)]) -> String {
    form.iter()
        .map(|(k, v)| format!("{}={}", url_escape(k), url_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encoding of everything but RFC 3986 unreserved characters.
#[must_use]
pub fn url_escape(s: &str) -> String {
    crate::auth::totp::percent(s)
}

struct Target {
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<Target, HttpError> {
    let rest = url.strip_prefix("https://").ok_or(HttpError::Url)?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(HttpError::Url);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
            (h, p.parse().map_err(|_| HttpError::Url)?)
        }
        _ => (authority, 443),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Ok(Target {
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        port,
        path,
    })
}

/// [`HttpClient`] over rustls (aws-lc-rs).
pub struct RustlsHttp {
    connector: TlsConnector,
}

impl RustlsHttp {
    /// Trusts the Mozilla roots and, if given, every certificate in the PEM
    /// file `extra_ca` (for an identity provider behind a private CA).
    ///
    /// # Errors
    ///
    /// Fails if the CA file cannot be read or parsed, or TLS cannot be
    /// configured.
    pub fn new(extra_ca: Option<&Path>) -> Result<Self, HttpError> {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(path) = extra_ca {
            let certs = CertificateDer::pem_file_iter(path)
                .map_err(|e| HttpError::Transport(format!("CA file: {e}")))?;
            for cert in certs {
                let cert = cert.map_err(|e| HttpError::Transport(format!("CA file: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| HttpError::Transport(format!("CA file: {e}")))?;
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| HttpError::Transport(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    async fn send(
        &self,
        url: &str,
        req: http::request::Builder,
        body: Bytes,
    ) -> Result<HttpResponse, HttpError> {
        let target = parse_url(url)?;
        let server_name = ServerName::try_from(target.host.clone()).map_err(|_| HttpError::Url)?;
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let host = if target.port == 443 {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let request = req
            .uri(target.path.as_str())
            .header(HOST, host)
            .header(
                USER_AGENT,
                concat!("sinete-console/", env!("CARGO_PKG_VERSION")),
            )
            .header(ACCEPT, "application/json")
            .body(Full::new(body))
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| HttpError::TooLarge)?
            .to_bytes()
            .to_vec();
        driver.abort();
        Ok(HttpResponse { status, body })
    }

    async fn timed(
        &self,
        url: &str,
        req: http::request::Builder,
        body: Bytes,
    ) -> Result<HttpResponse, HttpError> {
        tokio::time::timeout(TIMEOUT, self.send(url, req, body))
            .await
            .map_err(|_| HttpError::Timeout)?
    }
}

impl HttpClient for RustlsHttp {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, HttpError>> {
        Box::pin(self.timed(url, Request::get("/"), Bytes::new()))
    }

    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, &'a str)],
        basic: Option<(&'a str, &'a SecretString)>,
    ) -> BoxFuture<'a, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let mut req =
                Request::post("/").header(CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some((user, secret)) = basic {
                use base64::Engine;
                // RFC 6749 §2.3.1: both parts are form-encoded first.
                let raw = zeroize::Zeroizing::new(format!(
                    "{}:{}",
                    url_escape(user),
                    url_escape(secret.expose_secret())
                ));
                let mut value = http::HeaderValue::from_str(&format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
                ))
                .map_err(|_| HttpError::Url)?;
                value.set_sensitive(true);
                req = req.header(AUTHORIZATION, value);
            }
            let body = Bytes::from(form_encode(form));
            self.timed(url, req, body).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_must_be_https() {
        assert!(parse_url("http://idp.example/x").is_err());
        assert!(parse_url("https://user@idp.example/x").is_err());
        assert!(parse_url("https:///x").is_err());
        let t = parse_url("https://idp.example:8443/a/b?c=d").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("idp.example", 8443, "/a/b?c=d")
        );
        let t = parse_url("https://idp.example").unwrap();
        assert_eq!((t.port, t.path.as_str()), (443, "/"));
    }

    #[test]
    fn form_encoding_escapes() {
        assert_eq!(form_encode(&[("a b", "c&d=é")]), "a%20b=c%26d%3D%C3%A9");
    }

    #[test]
    fn client_builds_with_default_roots() {
        assert!(RustlsHttp::new(None).is_ok());
    }
}
