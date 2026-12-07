//! One GET for the portal address through the Edge tunnel.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use url::Url;

use super::{Edge, Error};

const MAX_BODY: usize = 16 * 1024 * 1024;

pub(super) async fn get(
    edge: &Edge,
    portal: &Url,
    tls: Arc<ClientConfig>,
    output: Option<&Path>,
) -> Result<StatusCode, Error> {
    let host = ServerName::try_from(portal.host_str().ok_or(Error::Config)?.to_owned())
        .map_err(|_| Error::Config)?;
    let tunnel = edge.tunnel(&edge.target).await?;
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
