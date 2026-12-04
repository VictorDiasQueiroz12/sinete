mod browser;
mod config;
mod pair;

use std::{
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, pki_types::ServerName};
use secrecy::ExposeSecret;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::Url;
use zeroize::Zeroizing;

use self::{config::Config, pair::Session};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEADERS: usize = 8192;
const MAX_BODY: usize = 16 * 1024 * 1024;
const EDGE_ALPN: &[u8] = b"sinete-edge/1";
const AUTH_RESULT: &[u8] = b"x-sinete-auth-result";
const ASSURANCE_REQUIRED: &[u8] = b"assurance-required";

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("cannot read the agent configuration")]
    ConfigRead,
    #[error("invalid agent configuration")]
    Config,
    #[error("cannot load a configured TLS CA")]
    Certificate,
    #[error("cannot load the device identity or its device-id URI SAN")]
    DeviceIdentity,
    #[error("cannot generate a secure random value")]
    Random,
    #[error("cannot reach the Sinete pairing service")]
    PairService,
    #[error("the Sinete pairing response is invalid")]
    PairResponse,
    #[error("the device pairing expired or was refused")]
    PairExpired,
    #[error("the Sinete device session expired")]
    Expired,
    #[error("cannot open a verified mTLS connection to the Sinete Edge")]
    EdgeConnect,
    #[error("the Sinete Edge refused the connection (HTTP {0})")]
    EdgeDenied(u16),
    #[error("the certificate requires recent identity confirmation")]
    AssuranceRequired,
    #[error("the Sinete Edge returned an invalid response")]
    EdgeResponse,
    #[error("the TLS certificate presented for the portal is invalid")]
    PortalTls,
    #[error("cannot read the portal response")]
    PortalResponse,
    #[error("the portal request timed out")]
    PortalTimeout,
    #[error("the portal returned HTTP {0}")]
    PortalDenied(u16),
    #[error("cannot write the output file or terminal")]
    Output,
    #[error("cannot start the configured browser or its local proxy")]
    Browser,
    #[error("start browser mode in an interactive terminal for the local proxy prompt")]
    BrowserTerminal,
}

struct Edge {
    address: String,
    name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    target: String,
    session: Session,
}

impl Edge {
    async fn tunnel(&self) -> Result<TlsStream<TcpStream>, Error> {
        if self.session.until <= tokio::time::Instant::now() {
            return Err(Error::Expired);
        }
        let connect = timeout(HANDSHAKE_TIMEOUT, self.connect())
            .await
            .map_err(|_| Error::EdgeConnect)?;
        if self.session.until <= tokio::time::Instant::now() {
            return Err(Error::Expired);
        }
        connect
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>, Error> {
        let socket = TcpStream::connect(&self.address)
            .await
            .map_err(|_| Error::EdgeConnect)?;
        let mut stream = TlsConnector::from(Arc::clone(&self.tls))
            .connect(self.name.clone(), socket)
            .await
            .map_err(|_| Error::EdgeConnect)?;
        if stream.get_ref().1.alpn_protocol() != Some(EDGE_ALPN) {
            return Err(Error::EdgeConnect);
        }
        let request = Zeroizing::new(format!(
            "CONNECT {0} HTTP/1.1\r\nHost: {0}\r\nProxy-Authorization: Bearer {1}\r\n\r\n",
            self.target,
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
        let mut values = lines.filter_map(|line| {
            let mut field = line.splitn(2, |byte| *byte == b':');
            let name = field.next()?;
            let value = field.next()?;
            name.eq_ignore_ascii_case(AUTH_RESULT)
                .then(|| value.trim_ascii())
        });
        if values.next() == Some(ASSURANCE_REQUIRED) && values.next().is_none() {
            return Err(Error::AssuranceRequired);
        }
    }
    Err(Error::EdgeDenied(status.as_u16()))
}

pub(super) async fn run(
    config: &Path,
    browser: Option<&Path>,
    output: Option<&Path>,
    manual_pairing: bool,
) -> Result<(), Error> {
    let config = Config::load(config)?;
    let endpoints = config.endpoints()?;
    let device = config.identity()?;
    let session = pair::pair(
        &endpoints.console,
        config.console_ca.as_deref(),
        &device.id,
        manual_pairing,
    )
    .await?;
    let hostname = endpoints.portal.host_str().ok_or(Error::Config)?;
    let port = endpoints
        .portal
        .port_or_known_default()
        .ok_or(Error::Config)?;
    let edge = Edge {
        address: config.edge_address,
        name: endpoints.edge_name,
        tls: device.edge,
        target: format!("{hostname}:{port}"),
        session,
    };
    let reauth = endpoints
        .console
        .join("/auth/reauth")
        .map_err(|_| Error::Config)?;
    if let Some(executable) = browser {
        return browser::serve(edge, &endpoints.portal, &reauth, executable).await;
    }
    let result = timeout_at(
        edge.session.until,
        timeout(
            REQUEST_TIMEOUT,
            get(&edge, &endpoints.portal, device.portal, output),
        ),
    )
    .await
    .map_err(|_| Error::Expired)?
    .map_err(|_| Error::PortalTimeout)?;
    if matches!(result, Err(Error::AssuranceRequired)) {
        confirmation_link(&reauth)?;
    }
    result
}

async fn get(
    edge: &Edge,
    portal: &Url,
    tls: Arc<ClientConfig>,
    output: Option<&Path>,
) -> Result<(), Error> {
    let host = ServerName::try_from(portal.host_str().ok_or(Error::Config)?.to_owned())
        .map_err(|_| Error::Config)?;
    let tunnel = edge.tunnel().await?;
    let stream = TlsConnector::from(tls)
        .connect(host, tunnel)
        .await
        .map_err(|_| Error::PortalTls)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::PortalResponse)?;
    let drive = tokio::spawn(connection);
    let result = fetch(&mut sender, edge, portal, output).await;
    drive.abort();
    result
}

async fn fetch(
    sender: &mut http1::SendRequest<Empty<Bytes>>,
    edge: &Edge,
    portal: &Url,
    output: Option<&Path>,
) -> Result<(), Error> {
    let path = &portal[url::Position::BeforePath..];
    let request = Request::get(path)
        .header(http::header::HOST, edge.target.as_str())
        .header(http::header::CONNECTION, "close")
        .body(Empty::new())
        .map_err(|_| Error::Config)?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| Error::PortalResponse)?;
    let status = response.status();
    if !status.is_success() {
        return Err(Error::PortalDenied(status.as_u16()));
    }
    if let Some(path) = output {
        let data = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| Error::PortalResponse)?
            .to_bytes();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .and_then(|mut file| file.write_all(&data))
            .map_err(|_| Error::Output)?;
    }
    terminal(format_args!(
        "Portal responded with HTTP {}.",
        status.as_u16()
    ))
}

fn terminal(args: fmt::Arguments<'_>) -> Result<(), Error> {
    let mut terminal = io::stderr().lock();
    writeln!(terminal, "{args}").map_err(|_| Error::Output)?;
    terminal.flush().map_err(|_| Error::Output)
}

fn confirmation_link(reauth: &Url) -> Result<(), Error> {
    terminal(format_args!(
        "Confirm your identity with SSO at {reauth}, then retry the portal."
    ))
}

fn open_default(uri: &Url) -> io::Result<()> {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer.exe"
    } else {
        "xdg-open"
    };
    let mut child = tokio::process::Command::new(program)
        .arg(uri.as_str())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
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
}
