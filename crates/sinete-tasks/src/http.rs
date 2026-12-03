//! A small HTTPS client over hyper (HTTP/1.1) and rustls (aws-lc-rs), shared
//! by the S3, TSA and OTLP clients.
//!
//! One connection per request: these tasks send a request every few seconds
//! at most, so pooling is not worth its complexity. Every request has a
//! total timeout and a response size limit.
//!
//! Secure defaults: HTTPS only, server certificates verified against the
//! Mozilla roots (or the configured CA), TLS 1.2+. Plain `http://` is only
//! accepted for loopback addresses and only after
//! [`HttpClient::allow_plain_http_on_loopback`], for local development and
//! tests.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Request, Response, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HttpError {
    /// The URL is not usable (scheme, host, or plain HTTP not allowed).
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
    /// TLS configuration (certificates, keys) is invalid.
    #[error("invalid TLS configuration: {0}")]
    TlsConfig(String),
    /// Connecting, the TLS handshake or the HTTP exchange failed.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The whole exchange took longer than the timeout.
    #[error("request timed out")]
    Timeout,
    /// The response body exceeded the size limit.
    #[error("response too large")]
    TooLarge,
}

/// Which certificate authorities verify the server.
#[derive(Clone, Default)]
pub enum Roots {
    /// The Mozilla root store compiled in (`webpki-roots`).
    #[default]
    Mozilla,
    /// Only these CA certificates (PEM). For private collectors and S3.
    Pem(Vec<u8>),
}

impl fmt::Debug for Roots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mozilla => f.write_str("Mozilla"),
            Self::Pem(_) => f.write_str("Pem(..)"),
        }
    }
}

/// A client certificate for mutual TLS. The key is zeroized on drop and
/// never printed.
pub struct ClientIdentity {
    chain_pem: Vec<u8>,
    key_pem: secrecy::SecretSlice<u8>,
}

impl ClientIdentity {
    /// The certificate chain (PEM, leaf first) and its private key (PEM,
    /// PKCS#8, SEC1 or PKCS#1).
    #[must_use]
    pub fn from_pem(chain_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        Self {
            chain_pem,
            key_pem: key_pem.into(),
        }
    }
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientIdentity(..)")
    }
}

/// TLS options for one remote endpoint.
#[derive(Debug, Default)]
pub struct TlsOptions {
    /// Trusted roots.
    pub roots: Roots,
    /// Client certificate, for mTLS.
    pub identity: Option<ClientIdentity>,
}

/// The HTTPS client. Cheap to clone.
#[derive(Clone)]
pub struct HttpClient {
    tls: TlsConnector,
    timeout: Duration,
    max_response: usize,
    plain_loopback: bool,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("timeout", &self.timeout)
            .field("max_response", &self.max_response)
            .field("plain_loopback", &self.plain_loopback)
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// Default total timeout per request.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
    /// Default response size limit.
    pub const DEFAULT_MAX_RESPONSE: usize = 1 << 20;

    /// A client with `tls`, a 30 s timeout and a 1 MiB response limit.
    ///
    /// # Errors
    ///
    /// [`HttpError::TlsConfig`] if a certificate or key does not parse.
    pub fn new(tls: &TlsOptions) -> Result<Self, HttpError> {
        let bad = |e: &dyn fmt::Display| HttpError::TlsConfig(e.to_string());
        let mut roots = rustls::RootCertStore::empty();
        match &tls.roots {
            Roots::Mozilla => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            Roots::Pem(pem) => {
                for cert in CertificateDer::pem_slice_iter(pem) {
                    roots.add(cert.map_err(|e| bad(&e))?).map_err(|e| bad(&e))?;
                }
                if roots.is_empty() {
                    return Err(HttpError::TlsConfig("no CA certificate in PEM".into()));
                }
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| bad(&e))?
            .with_root_certificates(roots);
        let config = match &tls.identity {
            None => builder.with_no_client_auth(),
            Some(id) => {
                use secrecy::ExposeSecret;
                let chain = CertificateDer::pem_slice_iter(&id.chain_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| bad(&e))?;
                if chain.is_empty() {
                    return Err(HttpError::TlsConfig("no client certificate in PEM".into()));
                }
                let key = PrivateKeyDer::from_pem_slice(id.key_pem.expose_secret())
                    .map_err(|_| HttpError::TlsConfig("invalid client key".into()))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| bad(&e))?
            }
        };
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
            timeout: Self::DEFAULT_TIMEOUT,
            max_response: Self::DEFAULT_MAX_RESPONSE,
            plain_loopback: false,
        })
    }

    /// Sets the total timeout per request.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the response size limit.
    #[must_use]
    pub fn with_max_response(mut self, bytes: usize) -> Self {
        self.max_response = bytes;
        self
    }

    /// Accepts `http://` URLs whose host is a loopback address. For local
    /// development and tests only; never for remote endpoints.
    #[must_use]
    pub fn allow_plain_http_on_loopback(mut self) -> Self {
        self.plain_loopback = true;
        self
    }

    /// Sends `req` (absolute URI) and returns the response with its body.
    ///
    /// # Errors
    ///
    /// An [`HttpError`]. HTTP error statuses are not errors here.
    pub async fn send(&self, req: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        tokio::time::timeout(self.timeout, self.send_inner(req))
            .await
            .map_err(|_| HttpError::Timeout)?
    }

    async fn send_inner(&self, req: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        let target = Target::parse(req.uri())?;
        if !(target.tls || self.plain_loopback && target.is_loopback()) {
            return Err(HttpError::InvalidUrl(
                "plain http is only allowed on loopback",
            ));
        }
        let (mut parts, body) = req.into_parts();
        parts.uri = Uri::try_from(target.path_and_query.as_str())
            .map_err(|_| HttpError::InvalidUrl("path"))?;
        if !parts.headers.contains_key(header::HOST) {
            parts.headers.insert(
                header::HOST,
                HeaderValue::from_str(&target.authority)
                    .map_err(|_| HttpError::InvalidUrl("host"))?,
            );
        }
        let req = Request::from_parts(parts, Full::new(body));

        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| HttpError::Connect(e.to_string()))?;
        let _ = tcp.set_nodelay(true);
        if target.tls {
            let name = ServerName::try_from(target.host.clone())
                .map_err(|_| HttpError::InvalidUrl("host"))?;
            let stream = self
                .tls
                .connect(name, tcp)
                .await
                .map_err(|e| HttpError::Connect(e.to_string()))?;
            self.exchange(TokioIo::new(stream), req).await
        } else {
            self.exchange(TokioIo::new(tcp), req).await
        }
    }

    async fn exchange<T>(
        &self,
        io: T,
        req: Request<Full<Bytes>>,
    ) -> Result<Response<Bytes>, HttpError>
    where
        T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| HttpError::Connect(e.to_string()))?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let result = async {
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| HttpError::Connect(e.to_string()))?;
            let (parts, body) = resp.into_parts();
            let body = Limited::new(body, self.max_response)
                .collect()
                .await
                .map_err(|e| {
                    if e.downcast_ref::<http_body_util::LengthLimitError>()
                        .is_some()
                    {
                        HttpError::TooLarge
                    } else {
                        HttpError::Connect(e.to_string())
                    }
                })?
                .to_bytes();
            Ok(Response::from_parts(parts, body))
        }
        .await;
        driver.abort();
        result
    }
}

struct Target {
    tls: bool,
    host: String,
    port: u16,
    authority: String,
    path_and_query: String,
}

impl Target {
    fn parse(uri: &Uri) -> Result<Self, HttpError> {
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(HttpError::InvalidUrl("scheme must be https")),
        };
        let authority = uri.authority().ok_or(HttpError::InvalidUrl("no host"))?;
        if authority.as_str().contains('@') {
            return Err(HttpError::InvalidUrl("credentials in URL"));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if host.is_empty() {
            return Err(HttpError::InvalidUrl("no host"));
        }
        let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
        Ok(Self {
            tls,
            host,
            port,
            authority: authority.as_str().to_owned(),
            path_and_query: uri
                .path_and_query()
                .map_or_else(|| "/".to_owned(), ToString::to_string),
        })
    }

    fn is_loopback(&self) -> bool {
        self.host == "localhost" || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(url: &str) -> Request<Bytes> {
        Request::get(url).body(Bytes::new()).unwrap()
    }

    #[tokio::test]
    async fn plain_http_is_refused_by_default_and_off_loopback() {
        let client = HttpClient::new(&TlsOptions::default()).unwrap();
        assert!(matches!(
            client.send(get("http://127.0.0.1:1/")).await,
            Err(HttpError::InvalidUrl(_))
        ));
        let client = client.allow_plain_http_on_loopback();
        assert!(matches!(
            client.send(get("http://192.0.2.1/")).await,
            Err(HttpError::InvalidUrl(_))
        ));
        assert!(matches!(
            client.send(get("ftp://127.0.0.1/")).await,
            Err(HttpError::InvalidUrl(_))
        ));
        assert!(matches!(
            client.send(get("https://u:p@127.0.0.1/")).await,
            Err(HttpError::InvalidUrl(_))
        ));
    }

    #[test]
    fn bad_pem_is_rejected_and_identity_is_not_printed() {
        let tls = TlsOptions {
            roots: Roots::Pem(b"not pem".to_vec()),
            identity: None,
        };
        assert!(matches!(
            HttpClient::new(&tls),
            Err(HttpError::TlsConfig(_))
        ));
        let id = ClientIdentity::from_pem(b"c".to_vec(), b"SECRET".to_vec());
        assert!(!format!("{id:?}").contains("SECRET"));
    }
}
