//! The live device flow: pairing, the Edge tunnel and the configured portal.
//!
//! A [`Portal`] is built from an agent [`Config`]. It pairs the device
//! identity with the user's corporate SSO session through the Sinete Console
//! ([`Portal::start_pairing`], then [`Pairing::complete`]), and uses the
//! resulting [`Session`] either for one GET through the Edge
//! ([`Portal::get`]) or for an isolated browser behind a loopback proxy
//! ([`Portal::browse`]).
//!
//! The engine never writes to a terminal and never opens the user's
//! browser. What the user has to see (the pairing code, the proxy
//! credentials, a confirmation link) is reported as a [`PortalEvent`] on the
//! [`EventSender`] the caller passes to each operation; the caller decides
//! how to show it and whether to call [`open_default_browser`].
//!
//! The device session token stays inside [`Session`] and is never exposed.
//! The ephemeral proxy password is handed to the caller once, inside
//! [`ProxyCredentials`], because the user has to type it into the isolated
//! browser's proxy prompt.

mod browser;
mod config;
mod event;
mod pair;

use std::{
    fmt,
    fs::OpenOptions,
    future::Future,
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

pub use self::{
    browser::PROXY_USER,
    config::Config,
    event::{EventSender, PairingCode, PortalEvent, ProxyCredentials},
    pair::{Pairing, Session, TOKEN_PREFIX},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEADERS: usize = 8192;
const MAX_BODY: usize = 16 * 1024 * 1024;
/// The ALPN protocol the Edge must negotiate on the agent's mTLS connection.
pub const EDGE_ALPN: &[u8] = b"sinete-edge/1";
const AUTH_RESULT: &[u8] = b"x-sinete-auth-result";
const ASSURANCE_REQUIRED: &[u8] = b"assurance-required";
const SESSION_INVALID: &[u8] = b"session-invalid";

/// Why a portal operation failed. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The configuration file cannot be read.
    #[error("cannot read the agent configuration")]
    ConfigRead,
    /// The configuration is malformed or names an unacceptable endpoint.
    #[error("invalid agent configuration")]
    Config,
    /// A configured CA file cannot be loaded.
    #[error("cannot load a configured TLS CA")]
    Certificate,
    /// `browser_portal_ca` cannot be read or is not a PEM file of valid
    /// X.509 certificates.
    #[error("cannot load browser_portal_ca: expected a PEM file of X.509 certificates")]
    BrowserPortalCa,
    /// The device certificate, its key or its device-id SAN is invalid.
    #[error("cannot load the device identity or its device-id URI SAN")]
    DeviceIdentity,
    /// The system random number generator failed.
    #[error("cannot generate a secure random value")]
    Random,
    /// The Console's pairing endpoints cannot be reached.
    #[error("cannot reach the Sinete pairing service")]
    PairService,
    /// The Console answered the pairing with something unexpected.
    #[error("the Sinete pairing response is invalid")]
    PairResponse,
    /// The pairing window closed or the Console refused the pairing.
    #[error("the device pairing expired or was refused")]
    PairExpired,
    /// The device session expired.
    #[error("the Sinete device session expired")]
    Expired,
    /// The Edge no longer accepts the device session: pair the device
    /// again. The Edge does not say why (for example, the device was
    /// revoked in the Console).
    #[error("the Sinete device session is no longer valid; pair this device again")]
    SessionInvalid,
    /// No verified mTLS connection to the Edge could be opened.
    #[error("cannot open a verified mTLS connection to the Sinete Edge")]
    EdgeConnect,
    /// The Edge refused the tunnel with this HTTP status.
    #[error("the Sinete Edge refused the connection (HTTP {0})")]
    EdgeDenied(u16),
    /// The certificate rule asks for recent identity confirmation.
    #[error("the certificate requires recent identity confirmation")]
    AssuranceRequired,
    /// The Edge's answer to the tunnel request is malformed.
    #[error("the Sinete Edge returned an invalid response")]
    EdgeResponse,
    /// The portal's TLS certificate does not verify.
    #[error("the TLS certificate presented for the portal is invalid")]
    PortalTls,
    /// The portal's HTTP response cannot be read.
    #[error("cannot read the portal response")]
    PortalResponse,
    /// The portal did not answer in time.
    #[error("the portal request timed out")]
    PortalTimeout,
    /// The portal answered with this non-success HTTP status.
    #[error("the portal returned HTTP {0}")]
    PortalDenied(u16),
    /// The output file or the terminal cannot be written.
    #[error("cannot write the output file or terminal")]
    Output,
    /// The browser or its loopback proxy cannot be started, or it failed.
    #[error("cannot start the configured browser or its local proxy")]
    Browser,
}

/// The device flow for one configured portal.
///
/// Holds the verified endpoints, the device identity's TLS configurations
/// and an HTTPS client for the Console. Share it behind an [`Arc`].
pub struct Portal {
    device_id: String,
    console: Url,
    client: reqwest::Client,
    edge_address: String,
    edge_name: ServerName<'static>,
    edge_tls: Arc<ClientConfig>,
    site: Url,
    site_tls: Arc<ClientConfig>,
    target: String,
    reauth: Url,
    browser_pins: Option<String>,
}

impl fmt::Debug for Portal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Portal")
            .field("device_id", &self.device_id)
            .field("console", &self.console.as_str())
            .field("edge_address", &self.edge_address)
            .field("portal", &self.site.as_str())
            .finish_non_exhaustive()
    }
}

impl Portal {
    /// Validates `config` and loads the device identity and CAs it names.
    ///
    /// # Errors
    ///
    /// [`Error::Config`], [`Error::Certificate`], [`Error::BrowserPortalCa`]
    /// or [`Error::DeviceIdentity`] when the configuration or a file it names
    /// is not acceptable, [`Error::PairService`] if the Console client cannot
    /// be built.
    pub fn new(config: &Config) -> Result<Self, Error> {
        let endpoints = config.endpoints()?;
        let device = config.identity()?;
        let browser_pins = config::browser_spki_pins(config.browser_portal_ca.as_deref())?;
        let client = pair::client(config.console_ca.as_deref())?;
        let hostname = endpoints.portal.host_str().ok_or(Error::Config)?;
        let port = endpoints
            .portal
            .port_or_known_default()
            .ok_or(Error::Config)?;
        let target = format!("{hostname}:{port}");
        let reauth = endpoints
            .console
            .join("/auth/reauth")
            .map_err(|_| Error::Config)?;
        Ok(Self {
            device_id: device.id,
            console: endpoints.console,
            client,
            edge_address: config.edge_address.clone(),
            edge_name: endpoints.edge_name,
            edge_tls: device.edge,
            site: endpoints.portal,
            site_tls: device.portal,
            target,
            reauth,
            browser_pins,
        })
    }

    /// Reads the configuration at `path` and builds the portal from it.
    ///
    /// # Errors
    ///
    /// [`Error::ConfigRead`] if the file cannot be read, otherwise as
    /// [`Portal::new`].
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::new(&Config::load(path)?)
    }

    /// Device identifier from the device certificate's URI SAN.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The configured portal address.
    #[must_use]
    pub fn portal_url(&self) -> &Url {
        &self.site
    }

    /// Console page where the user confirms their identity when a
    /// certificate rule asks for recent MFA.
    #[must_use]
    pub fn confirmation_uri(&self) -> &Url {
        &self.reauth
    }

    /// Asks the Console for a pairing code. Emits
    /// [`PortalEvent::PairingCode`]; the caller shows the code and the
    /// address, then calls [`Pairing::complete`].
    ///
    /// # Errors
    ///
    /// [`Error::Random`], [`Error::PairService`] or [`Error::PairResponse`].
    pub async fn start_pairing(&self, events: &EventSender) -> Result<Pairing, Error> {
        pair::start(&self.client, &self.console, &self.device_id, events).await
    }

    /// Sends one GET for the portal address through the Edge and returns the
    /// portal's HTTP status. With `output`, a successful body is written to
    /// that new file (mode `0600` on Unix).
    ///
    /// Emits [`PortalEvent::AssuranceRequired`], [`PortalEvent::Denied`],
    /// [`PortalEvent::SessionInvalid`] or [`PortalEvent::SessionExpired`]
    /// when the request ends for that reason.
    ///
    /// # Errors
    ///
    /// [`Error::Expired`], [`Error::SessionInvalid`],
    /// [`Error::PortalTimeout`], an Edge or portal error, or
    /// [`Error::Output`] if the file cannot be created.
    pub async fn get(
        &self,
        session: &Session,
        output: Option<&Path>,
        events: &EventSender,
    ) -> Result<StatusCode, Error> {
        let edge = self.edge(session);
        let result = timeout_at(
            session.until,
            timeout(
                REQUEST_TIMEOUT,
                get(&edge, &self.site, Arc::clone(&self.site_tls), output),
            ),
        )
        .await
        .map_err(|_| Error::Expired)
        .and_then(|result| result.map_err(|_| Error::PortalTimeout))
        .and_then(|result| result);
        match &result {
            Err(Error::AssuranceRequired) => event::emit(
                events,
                PortalEvent::AssuranceRequired {
                    confirmation_uri: self.reauth.clone(),
                },
            ),
            Err(Error::EdgeDenied(status)) => {
                event::emit(events, PortalEvent::Denied { status: *status });
            }
            Err(Error::SessionInvalid) => event::emit(events, PortalEvent::SessionInvalid),
            Err(Error::Expired) => event::emit(events, PortalEvent::SessionExpired),
            _ => {}
        }
        result
    }

    /// Starts the Chromium-compatible `browser` with a temporary profile and
    /// a loopback proxy that only tunnels to the portal through the Edge.
    /// With `browser_portal_ca` configured, the browser is told to accept
    /// chains that contain that CA's key; only that browser process is.
    ///
    /// Emits [`PortalEvent::ProxyCredentials`] before the browser starts,
    /// then [`PortalEvent::AssuranceRequired`] or [`PortalEvent::Denied`]
    /// for refused tunnels, which leave the browser open. It ends, closing
    /// the browser and removing its profile, when the browser exits
    /// ([`PortalEvent::BrowserClosed`]), the session expires
    /// ([`PortalEvent::SessionExpired`]), the Edge marks a refused tunnel as
    /// an invalid device session ([`PortalEvent::SessionInvalid`], once,
    /// however many tunnels it refuses) or `shutdown` completes.
    /// The proxy listens on loopback only and needs no terminal.
    ///
    /// # Errors
    ///
    /// [`Error::Browser`] if the browser or the proxy cannot start or the
    /// browser exits with a failure, [`Error::Expired`] when the session
    /// ends first, [`Error::SessionInvalid`] when the Edge no longer accepts
    /// it, or the error `shutdown` returns.
    pub async fn browse(
        &self,
        session: &Session,
        browser: &Path,
        events: &EventSender,
        shutdown: impl Future<Output = Result<(), Error>>,
    ) -> Result<(), Error> {
        browser::serve(
            self.edge(session),
            browser::Launch {
                url: &self.site,
                reauth: &self.reauth,
                executable: browser,
                spki_pins: self.browser_pins.as_deref(),
            },
            events,
            shutdown,
        )
        .await
    }

    fn edge(&self, session: &Session) -> Edge {
        Edge {
            address: self.edge_address.clone(),
            name: self.edge_name.clone(),
            tls: Arc::clone(&self.edge_tls),
            target: self.target.clone(),
            session: session.clone(),
        }
    }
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
            _ => {}
        }
    }
    Err(Error::EdgeDenied(status.as_u16()))
}

async fn get(
    edge: &Edge,
    portal: &Url,
    tls: Arc<ClientConfig>,
    output: Option<&Path>,
) -> Result<StatusCode, Error> {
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
) -> Result<StatusCode, Error> {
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
    Ok(status)
}

/// Opens `uri` in the user's default browser (`open` on macOS,
/// `explorer.exe` on Windows, `xdg-open` elsewhere) without waiting for it.
/// Must run inside a Tokio runtime.
///
/// The engine never calls this: the caller decides whether the pairing page
/// opens by itself.
///
/// # Errors
///
/// The launcher cannot be started.
pub fn open_default_browser(uri: &Url) -> io::Result<()> {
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
}
