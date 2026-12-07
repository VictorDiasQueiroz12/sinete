//! What the isolated browser does with the agent's loopback proxy: a
//! `CONNECT` with Basic credentials, then TLS to the portal through the
//! tunnel and an HTTP request.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::crypto;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;
use tokio_rustls::TlsConnector;

use crate::pki::PORTAL_HOST;

const STEP: Duration = Duration::from_secs(30);

/// The proxy's answer to a `CONNECT`, and the connection it came on.
#[derive(Debug)]
pub struct ConnectReply {
    /// The status line, for example `HTTP/1.1 407 Proxy Authentication
    /// Required`.
    pub status_line: String,
    /// The whole response head.
    pub head: String,
    /// The connection; a tunnel to the portal when the status is 200.
    pub stream: TcpStream,
}

impl ConnectReply {
    /// The status code.
    pub fn status(&self) -> u16 {
        self.status_line
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap()
    }

    /// The value of a response header, if present.
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.split("\r\n").find_map(|line| {
            let (field, value) = line.split_once(':')?;
            field
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }
}

/// Sends `CONNECT <target>` to the proxy at `proxy`, with Basic
/// credentials when `credentials` is given, and reads the answer head.
pub async fn connect(proxy: &str, credentials: Option<(&str, &str)>, target: &str) -> ConnectReply {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let authorization = credentials.map_or_else(String::new, |(user, password)| {
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(format!("{user}:{password}"))
        )
    });
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{authorization}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    time::timeout(STEP, async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .expect("the proxy did not answer the CONNECT");
    let head = String::from_utf8(head).unwrap();
    let status_line = head.lines().next().unwrap().to_owned();
    ConnectReply {
        status_line,
        head,
        stream,
    }
}

/// Sends `request` as it is to the proxy at `proxy` and returns the first
/// line of its answer, for requests a browser would never send.
pub async fn send_raw(proxy: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    time::timeout(STEP, async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .expect("the proxy did not answer");
    String::from_utf8(head)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned()
}

/// What the browser got from the portal through the proxy.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: String,
}

/// Opens a tunnel for the portal's `host:port` (`PORTAL_HOST:443`) through
/// the proxy with `credentials`, verifies the portal's certificate against
/// `portal_ca_pem`, and reads `/`. Returns the proxy's refusal as `Err` when
/// it does not answer 200.
pub async fn fetch_page(
    proxy: &str,
    credentials: Option<(&str, &str)>,
    portal_ca_pem: &str,
) -> Result<Page, ConnectReply> {
    let reply = connect(proxy, credentials, &format!("{PORTAL_HOST}:443")).await;
    if reply.status() != 200 {
        return Err(reply);
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(portal_ca_pem.as_bytes()).unwrap())
        .unwrap();
    let config =
        ClientConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(PORTAL_HOST).unwrap(), reply.stream)
        .await
        .expect("TLS to the portal through the tunnel");
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {PORTAL_HOST}:443\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    time::timeout(STEP, async {
        // The portal closes after the response; a missing close_notify is
        // not an error for this reader.
        let _ = tls.read_to_end(&mut response).await;
    })
    .await
    .expect("the portal did not finish its response");
    let response = String::from_utf8(response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap();
    Ok(Page {
        status,
        body: body.to_owned(),
    })
}
