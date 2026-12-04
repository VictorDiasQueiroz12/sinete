use std::{
    convert::Infallible,
    fs,
    io::IsTerminal,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use aws_lc_rs::hmac::{self, HMAC_SHA256};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Empty;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use secrecy::ExposeSecret;
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::{sleep_until, timeout_at},
};
use url::Url;
use zeroize::Zeroizing;

use super::{Edge, Error, confirmation_link, pair::random_secret, terminal};

const MAX_CLIENTS: usize = 32;
const PROXY_USER: &str = "sinete";

pub(super) async fn serve(
    edge: Edge,
    url: &Url,
    reauth: &Url,
    browser: &Path,
) -> Result<(), Error> {
    if !std::io::stderr().is_terminal() {
        return Err(Error::BrowserTerminal);
    }
    let browser = fs::canonicalize(browser).map_err(|_| Error::Browser)?;
    if !browser.is_file() {
        return Err(Error::Browser);
    }
    let profile = Profile::create()?;
    let password = random_secret::<12>()?;
    let auth = ProxyAuth::new(password.expose_secret())?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| Error::Browser)?;
    let address = listener.local_addr().map_err(|_| Error::Browser)?;
    terminal(format_args!(
        "In the browser proxy prompt use username {PROXY_USER} and password {}.",
        password.expose_secret()
    ))?;
    drop(password);
    let mut browser = launch(&browser, &profile, address, url)?;
    let until = edge.session.until;
    let edge = Arc::new(edge);
    let auth = Arc::new(auth);
    let (cancel, cancelled) = watch::channel(());
    let result = tokio::select! {
        result = browser.wait() => match result {
            Ok(status) if status.success() => Ok(()),
            _ => Err(Error::Browser),
        },
        () = sleep_until(until) => Err(Error::Expired),
        result = tokio::signal::ctrl_c() => result.map_err(|_| Error::Browser),
        result = relay(&listener, edge, auth, Arc::new(reauth.clone()), cancelled) => result,
    };
    drop(cancel);
    let _ = browser.kill().await;
    result
}

struct Profile(PathBuf);

impl Profile {
    fn create() -> Result<Self, Error> {
        let name = random_secret::<16>()?;
        let path = std::env::temp_dir().join(format!("sinete-browser-{}", name.expose_secret()));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|_| Error::Browser)?;
        Ok(Self(path))
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn launch(
    executable: &Path,
    profile: &Profile,
    address: SocketAddr,
    url: &Url,
) -> Result<tokio::process::Child, Error> {
    let mut profile_flag = std::ffi::OsString::from("--user-data-dir=");
    profile_flag.push(&profile.0);
    Command::new(executable)
        .arg(profile_flag)
        .args([
            "--no-first-run",
            "--disable-background-mode",
            "--disable-quic",
            "--proxy-bypass-list=<-loopback>",
        ])
        .arg(format!("--proxy-server=http://{address}"))
        .arg(url.as_str())
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Browser)
}

struct ProxyAuth {
    key: hmac::Key,
    tag: hmac::Tag,
}

impl ProxyAuth {
    fn new(password: &str) -> Result<Self, Error> {
        let key = hmac::Key::generate(HMAC_SHA256, &aws_lc_rs::rand::SystemRandom::new())
            .map_err(|_| Error::Random)?;
        let credentials = Zeroizing::new(format!("{PROXY_USER}:{password}"));
        let encoded = Zeroizing::new(STANDARD.encode(credentials.as_bytes()));
        let tag = hmac::sign(&key, encoded.as_bytes());
        Ok(Self { key, tag })
    }

    fn permits(&self, headers: &http::HeaderMap) -> bool {
        let mut fields = headers.get_all(header::PROXY_AUTHORIZATION).iter();
        let Some(value) = fields.next().and_then(|header| header.to_str().ok()) else {
            return false;
        };
        let Some((scheme, credential)) = value.split_once(' ') else {
            return false;
        };
        fields.next().is_none()
            && scheme.eq_ignore_ascii_case("Basic")
            && hmac::verify(&self.key, credential.as_bytes(), self.tag.as_ref()).is_ok()
    }
}

async fn relay(
    listener: &TcpListener,
    edge: Arc<Edge>,
    auth: Arc<ProxyAuth>,
    reauth: Arc<Url>,
    cancelled: watch::Receiver<()>,
) -> Result<(), Error> {
    let limit = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept() => {
                let (stream, _) = incoming.map_err(|_| Error::Browser)?;
                if let Ok(slot) = Arc::clone(&limit).try_acquire_owned() {
                    clients.spawn(connection(stream, Arc::clone(&edge), Arc::clone(&auth), Arc::clone(&reauth), Arc::new(slot), cancelled.clone()));
                }
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn connection(
    stream: TcpStream,
    edge: Arc<Edge>,
    auth: Arc<ProxyAuth>,
    reauth: Arc<Url>,
    slot: Arc<OwnedSemaphorePermit>,
    cancelled: watch::Receiver<()>,
) {
    let until = edge.session.until;
    let service = service_fn(move |request| {
        handle(
            request,
            Arc::clone(&edge),
            Arc::clone(&auth),
            Arc::clone(&reauth),
            Arc::clone(&slot),
            cancelled.clone(),
        )
    });
    let server = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    let _ = timeout_at(until, server).await;
}

async fn handle(
    mut request: Request<Incoming>,
    edge: Arc<Edge>,
    auth: Arc<ProxyAuth>,
    reauth: Arc<Url>,
    slot: Arc<OwnedSemaphorePermit>,
    mut cancelled: watch::Receiver<()>,
) -> Result<Response<Empty<Bytes>>, Infallible> {
    if !allowed_tunnel(request.method(), request.uri(), &edge.target) {
        return Ok(response(StatusCode::FORBIDDEN));
    }
    if !auth.permits(request.headers()) {
        let mut challenge = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        challenge.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            http::HeaderValue::from_static("Basic realm=\"Sinete\""),
        );
        return Ok(challenge);
    }
    let mut remote = match edge.tunnel().await {
        Ok(remote) => remote,
        Err(Error::AssuranceRequired) => {
            let _ = confirmation_link(&reauth);
            return Ok(response(StatusCode::FORBIDDEN));
        }
        Err(Error::EdgeDenied(code)) => {
            return Ok(response(
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
            ));
        }
        Err(_) => return Ok(response(StatusCode::BAD_GATEWAY)),
    };
    let upgraded = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _slot = slot;
        let tunnel = async {
            if let Ok(upgraded) = upgraded.await {
                let _ = copy_bidirectional(&mut TokioIo::new(upgraded), &mut remote).await;
            }
        };
        tokio::select! {
            _ = timeout_at(edge.session.until, tunnel) => {}
            _ = cancelled.changed() => {}
        }
    });
    Ok(response(StatusCode::OK))
}

fn allowed_tunnel(method: &Method, uri: &http::Uri, target: &str) -> bool {
    *method == Method::CONNECT
        && uri.scheme().is_none()
        && uri.path_and_query().is_none()
        && uri
            .authority()
            .is_some_and(|authority| authority.as_str().eq_ignore_ascii_case(target))
}

fn response(status: StatusCode) -> Response<Empty<Bytes>> {
    let mut response = Response::new(Empty::new());
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_proxy_accepts_only_connect_to_the_configured_portal() {
        let host = "portal.example.test:443";
        let allowed = http::Uri::from_static("PORTAL.example.test:443");
        assert!(allowed_tunnel(&Method::CONNECT, &allowed, host));
        assert!(!allowed_tunnel(&Method::GET, &allowed, host));
        for denied in [
            "portal.example.test:444",
            "different.example.test:443",
            "https://portal.example.test:443/",
        ] {
            assert!(!allowed_tunnel(
                &Method::CONNECT,
                &denied.parse().unwrap(),
                host
            ));
        }
    }

    #[test]
    fn proxy_authentication_rejects_guesses_and_duplicate_credentials() {
        let proof = random_secret::<12>().unwrap();
        let session = ProxyAuth::new(proof.expose_secret()).unwrap();
        let encoded = STANDARD.encode(format!("{PROXY_USER}:{}", proof.expose_secret()));
        let bearer = format!("Bearer {encoded}");
        let mut headers = http::HeaderMap::new();
        assert!(!session.permits(&headers));
        for guess in ["Basic invalid", bearer.as_str()] {
            headers.insert(header::PROXY_AUTHORIZATION, guess.parse().unwrap());
            assert!(!session.permits(&headers));
        }
        headers.insert(
            header::PROXY_AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        assert!(session.permits(&headers));
        headers.append(
            header::PROXY_AUTHORIZATION,
            http::HeaderValue::from_static("Basic invalid"),
        );
        assert!(!session.permits(&headers));
    }
}
