//! [`Edge`]: the mTLS tunnel to the Sinete Edge, opened with `CONNECT`.

use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use secrecy::ExposeSecret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use super::{Error, Session};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEADERS: usize = 8192;
/// The ALPN protocol the Edge must negotiate on the agent's mTLS connection.
pub const EDGE_ALPN: &[u8] = b"sinete-edge";
const AUTH_RESULT: &[u8] = b"x-sinete-auth-result";
const ASSURANCE_REQUIRED: &[u8] = b"assurance-required";
const SESSION_INVALID: &[u8] = b"session-invalid";
const DEVICE_NOT_RELEASED: &[u8] = b"device-not-released";

pub(super) struct Edge {
    pub(super) address: String,
    pub(super) name: ServerName<'static>,
    pub(super) tls: Arc<ClientConfig>,
    /// The portal's own `host:port`.
    pub(super) target: String,
    /// Further `host:port` authorities the browser may tunnel to: the other
    /// hosts of the application and its third-party resource hosts.
    pub(super) authorities: Vec<String>,
    pub(super) session: Session,
}

impl Edge {
    /// Whether the browser may ask for a tunnel to `authority`: the portal or
    /// one of the application's other authorities, compared without case.
    pub(super) fn permits(&self, authority: &str) -> bool {
        std::iter::once(&self.target)
            .chain(&self.authorities)
            .any(|allowed| allowed.eq_ignore_ascii_case(authority))
    }

    /// Opens a tunnel to `target`, which the caller has checked with
    /// [`Edge::permits`].
    pub(super) async fn tunnel(&self, target: &str) -> Result<TlsStream<TcpStream>, Error> {
        if self.session.until <= time::Instant::now() {
            return Err(Error::Expired);
        }
        let connect = time::timeout(HANDSHAKE_TIMEOUT, self.connect(target))
            .await
            .map_err(|_| Error::EdgeConnect)?;
        if self.session.until <= time::Instant::now() {
            return Err(Error::Expired);
        }
        connect
    }

    async fn connect(&self, target: &str) -> Result<TlsStream<TcpStream>, Error> {
        let socket = TcpStream::connect(&self.address)
            .await
            .map_err(|_| Error::EdgeConnect)?;
        let mut stream = TlsConnector::from(Arc::clone(&self.tls))
            .connect(self.name.clone(), socket)
            .await
            .map_err(|error| tls_error(&error))?;
        if stream.get_ref().1.alpn_protocol() != Some(EDGE_ALPN) {
            return Err(Error::EdgeConnect);
        }
        let request = Zeroizing::new(format!(
            "CONNECT {0} HTTP/1.1\r\nHost: {0}\r\nProxy-Authorization: Bearer {1}\r\n\r\n",
            target,
            self.session.token.expose_secret()
        ));
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| Error::EdgeConnect)?;
        stream.flush().await.map_err(|_| Error::EdgeConnect)?;
        connect_response(&mut stream).await?;
        Ok(stream)
    }
}

/// A handshake failure. The Edge's certificate not chaining to the CA
/// stored at pairing means the Sinete changed its security settings; any
/// other failure is a connection problem.
fn tls_error(error: &std::io::Error) -> Error {
    let changed = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|inner| {
            matches!(
                inner,
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer
                        | rustls::CertificateError::BadSignature
                )
            )
        });
    if changed {
        Error::SecurityChanged
    } else {
        Error::EdgeConnect
    }
}

async fn connect_response(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<(), Error> {
    // Read the CONNECT head only. The tunnel starts immediately after its empty line.
    let mut head = Vec::with_capacity(512);
    while head.len() < MAX_HEADERS {
        let byte = stream.read_u8().await.map_err(|_| Error::EdgeResponse)?;
        head.push(byte);
        if head.ends_with(b"\r\n\r\n") {
            return edge_response_status(&head);
        }
    }
    Err(Error::EdgeResponse)
}

fn edge_response_status(head: &[u8]) -> Result<(), Error> {
    let mut lines = head.split(|byte| *byte == b'\n');
    let line = lines
        .next()
        .and_then(|line| line.strip_suffix(b"\r"))
        .ok_or(Error::EdgeResponse)?;
    let mut fields = line.split(|byte| *byte == b' ');
    let version = fields.next().ok_or(Error::EdgeResponse)?;
    let status = fields.next().ok_or(Error::EdgeResponse)?;
    if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1") {
        return Err(Error::EdgeResponse);
    }
    let status = StatusCode::from_bytes(status).map_err(|_| Error::EdgeResponse)?;
    if status == StatusCode::OK {
        return Ok(());
    }
    if status == StatusCode::FORBIDDEN {
        // Only the Edge's own CONNECT answer is trusted for this marker, and
        // only as a single exact value; anything else is an ordinary refusal.
        let mut values = lines.filter_map(|line| {
            let mut field = line.splitn(2, |byte| *byte == b':');
            let name = field.next()?;
            let value = field.next()?;
            name.eq_ignore_ascii_case(AUTH_RESULT)
                .then(|| value.trim_ascii())
        });
        match (values.next(), values.next()) {
            (Some(ASSURANCE_REQUIRED), None) => return Err(Error::AssuranceRequired),
            (Some(SESSION_INVALID), None) => return Err(Error::SessionInvalid),
            (Some(DEVICE_NOT_RELEASED), None) => return Err(Error::DeviceNotReleased),
            _ => {}
        }
    }
    Err(Error::EdgeDenied(status.as_u16()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_reads_only_the_header_and_rejects_invalid_responses() {
        let mut response = &b"HTTP/1.1 200 OK\r\n\r\ntunnel"[..];
        assert!(connect_response(&mut response).await.is_ok());
        assert_eq!(response, b"tunnel");
        for invalid in [
            &b"ICY 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 20 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n"[..],
        ] {
            let mut input = invalid;
            assert!(matches!(
                connect_response(&mut input).await,
                Err(Error::EdgeResponse)
            ));
        }
    }

    #[tokio::test]
    async fn only_a_marked_connect_denial_requires_confirmation() {
        let mut challenge =
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: assurance-required\r\n\r\n"[..];
        assert!(matches!(
            connect_response(&mut challenge).await,
            Err(Error::AssuranceRequired)
        ));
        for response in [
            &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: other\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: assurance-required\r\n\
               X-Sinete-Auth-Result: assurance-required\r\n\r\n"[..],
        ] {
            let mut input = response;
            assert!(matches!(
                connect_response(&mut input).await,
                Err(Error::EdgeDenied(403))
            ));
        }
        let mut unavailable =
            &b"HTTP/1.1 503 Unavailable\r\nX-Sinete-Auth-Result: assurance-required\r\n\r\n"[..];
        assert!(matches!(
            connect_response(&mut unavailable).await,
            Err(Error::EdgeDenied(503))
        ));
    }

    #[tokio::test]
    async fn only_a_marked_connect_denial_ends_the_session() {
        let mut ended =
            &b"HTTP/1.1 403 Forbidden\r\nx-sinete-auth-result:  session-invalid \r\n\r\n"[..];
        assert!(matches!(
            connect_response(&mut ended).await,
            Err(Error::SessionInvalid)
        ));
        for response in [
            // An ordinary policy refusal stays a denial.
            &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: session-invalid, other\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: session-invalid\r\n\
               X-Sinete-Auth-Result: session-invalid\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: session-invalid\r\n\
               X-Sinete-Auth-Result: assurance-required\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Session: session-invalid\r\n\r\n"[..],
        ] {
            let mut input = response;
            assert!(matches!(
                connect_response(&mut input).await,
                Err(Error::EdgeDenied(403))
            ));
        }
        for (response, status) in [
            (
                &b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                   X-Sinete-Auth-Result: session-invalid\r\n\r\n"[..],
                407,
            ),
            (
                &b"HTTP/1.1 503 Unavailable\r\nX-Sinete-Auth-Result: session-invalid\r\n\r\n"[..],
                503,
            ),
        ] {
            let mut input = response;
            assert!(matches!(
                connect_response(&mut input).await,
                Err(Error::EdgeDenied(code)) if code == status
            ));
        }
    }

    #[tokio::test]
    async fn only_a_marked_connect_denial_says_the_device_is_not_released() {
        let mut held =
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: device-not-released\r\n\r\n"[..];
        assert!(matches!(
            connect_response(&mut held).await,
            Err(Error::DeviceNotReleased)
        ));
        for response in [
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: device-not-released, other\r\n\r\n"
                [..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: device-not-released\r\n\
               X-Sinete-Auth-Result: session-invalid\r\n\r\n"[..],
            &b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Session: device-not-released\r\n\r\n"[..],
        ] {
            let mut input = response;
            assert!(matches!(
                connect_response(&mut input).await,
                Err(Error::EdgeDenied(403))
            ));
        }
        let mut unavailable =
            &b"HTTP/1.1 503 Unavailable\r\nX-Sinete-Auth-Result: device-not-released\r\n\r\n"[..];
        assert!(matches!(
            connect_response(&mut unavailable).await,
            Err(Error::EdgeDenied(503))
        ));
    }

    #[test]
    fn only_a_certificate_that_does_not_chain_is_a_security_change() {
        let wrap =
            |error: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, error);
        assert!(matches!(
            tls_error(&wrap(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))),
            Error::SecurityChanged
        ));
        assert!(matches!(
            tls_error(&wrap(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired
            ))),
            Error::EdgeConnect
        ));
        assert!(matches!(
            tls_error(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            Error::EdgeConnect
        ));
    }
}
