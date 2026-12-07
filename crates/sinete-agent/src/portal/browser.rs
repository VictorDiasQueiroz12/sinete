use std::convert::Infallible;
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::hmac::{self, HMAC_SHA256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service;
use hyper_util::rt::{TokioIo, TokioTimer};
use secrecy::ExposeSecret;
use tokio::io;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{self, Instant};
use url::Url;
use zeroize::Zeroizing;

use super::cdp::{self, Proxy};
use super::event::{self, EventSender, PortalEvent};
use super::pair;
use super::{Edge, Error};

const MAX_CLIENTS: usize = 32;
/// How long [`Profile::remove`] keeps trying after the browser is killed.
const PROFILE_REMOVAL: Duration = Duration::from_secs(5);
/// How long the removed profile must stay gone before [`Profile::remove`]
/// trusts that no helper process writes to it any more.
const PROFILE_SETTLE: Duration = Duration::from_millis(500);
/// How long the end of a session waits for `taskkill` to end the browser's
/// process tree.
const TREE_KILL: Duration = Duration::from_secs(5);
/// How often [`Profile::remove`] looks at the profile.
const PROFILE_POLL: Duration = Duration::from_millis(50);
/// How long the control channel has to open the portal in the browser.
const CONTROL_SETUP: Duration = Duration::from_secs(30);
/// Process creation flag: no console window for a console program started
/// by the agent, which runs inside a GUI program.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// User name of the loopback proxy's Basic credentials.
pub const PROXY_USER: &str = "sinete";

/// Chromium's switch that skips certificate verification for chains that
/// contain a certificate with one of the listed keys.
const SPKI_LIST_SWITCH: &str = "--ignore-certificate-errors-spki-list=";

/// What a proxy connection reports back to the caller.
struct Notify {
    reauth: Url,
    events: EventSender,
    /// Set when the Edge marks a refused tunnel as an invalid session; ends
    /// [`serve`].
    invalid: watch::Sender<bool>,
}

/// What [`serve`] starts.
pub(super) struct Launch<'a> {
    /// The page the control channel opens in the browser's first page.
    pub(super) url: &'a Url,
    /// The Console's confirmation page, for [`PortalEvent::AssuranceRequired`].
    pub(super) reauth: &'a Url,
    /// The Chromium-compatible executable.
    pub(super) executable: &'a Path,
    /// Value for [`SPKI_LIST_SWITCH`], from `browser_portal_ca`.
    pub(super) spki_pins: Option<&'a str>,
}

pub(super) async fn serve(
    edge: Edge,
    launch: Launch<'_>,
    events: &EventSender,
    shutdown: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    let executable =
        without_verbatim_prefix(fs::canonicalize(launch.executable).map_err(|_| Error::Browser)?);
    if !executable.is_file() {
        return Err(Error::Browser);
    }
    let profile = Profile::create()?;
    let password = pair::random_secret::<12>()?;
    let auth = ProxyAuth::new(password.expose_secret())?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| Error::Browser)?;
    let address = listener.local_addr().map_err(|_| Error::Browser)?;
    let mut browser = start(
        &executable,
        arguments(&profile.0, address, launch.spki_pins),
    )?;
    // The browser's end of the control channel: it reads what the agent
    // writes to its standard input and writes to its standard output.
    let (Some(to_browser), Some(from_browser)) = (browser.stdin.take(), browser.stdout.take())
    else {
        return Err(Error::Browser);
    };
    let mut tree = Tree(browser.id());
    event::emit(events, PortalEvent::BrowserStarted);
    let until = edge.session.until;
    let edge = Arc::new(edge);
    let auth = Arc::new(auth);
    let (invalid, mut invalidated) = watch::channel(false);
    let notify = Arc::new(Notify {
        reauth: launch.reauth.clone(),
        events: events.clone(),
        invalid,
    });
    let (cancel, cancelled) = watch::channel(());
    // Every way out kills the browser below, then removes the profile.
    let result = tokio::select! {
        result = browser.wait() => {
            // The process is gone and its id may be reused.
            tree.0 = None;
            event::emit(events, PortalEvent::BrowserClosed);
            match result {
                Ok(status) if status.success() => Ok(()),
                _ => Err(Error::Browser),
            }
        }
        () = time::sleep_until(until) => {
            event::emit(events, PortalEvent::SessionExpired);
            Err(Error::Expired)
        }
        // Only `handle` sends, and only `true`. However many tunnels the
        // Edge refuses, this branch reports the session once.
        Ok(()) = invalidated.changed() => {
            event::emit(events, PortalEvent::SessionInvalid);
            Err(Error::SessionInvalid)
        }
        result = shutdown => result,
        result = relay(&listener, edge, auth, notify, cancelled) => result,
        // Ends only when the control channel fails; it answers the proxy's
        // challenge with the password, which never leaves this function
        // except over the pipe.
        error = cdp::drive(
            from_browser,
            to_browser,
            Proxy { address, password: &password },
            launch.url,
            CONTROL_SETUP,
        ) => Err(error),
    };
    drop(cancel);
    tree.stop().await;
    let _ = browser.kill().await;
    profile.remove().await;
    result
}

/// The id of the browser process while it runs. On Windows, ending that
/// process leaves the browser's helper processes (GPU, renderers) running
/// for a while, holding files of the profile open; [`Tree::kill`], which
/// [`Drop`] calls too, ends the whole tree with `taskkill`. Elsewhere it
/// does nothing and the process kill is left to Tokio.
struct Tree(Option<u32>);

impl Tree {
    /// Ends the tree off the async worker, waiting at most [`TREE_KILL`]
    /// for `taskkill`.
    async fn stop(&mut self) {
        let Some(pid) = self.0.take() else { return };
        let task = tokio::task::spawn_blocking(move || kill_tree(pid));
        if time::timeout(TREE_KILL, task).await.is_err() {
            tracing::warn!(pid, "taskkill did not finish; the browser may still run");
        }
    }

    /// The same, blocking: for [`Drop`], where nothing can be awaited.
    fn kill(&mut self) {
        if let Some(pid) = self.0.take() {
            kill_tree(pid);
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        self.kill();
    }
}

/// The `taskkill` that ends `pid` and every process it started. It is a
/// console program and the agent runs inside a GUI program, so it is
/// created without a console window (`CREATE_NO_WINDOW`); the standard
/// library offers no way to read creation flags back, so only the
/// arguments are tested.
#[cfg(windows)]
fn taskkill_command(pid: u32) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let root = std::env::var_os("SystemRoot")
        .filter(|root| !root.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut command = std::process::Command::new(root.join("System32").join("taskkill.exe"));
    command
        .args(["/PID", pid.to_string().as_str(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    command
}

#[cfg(windows)]
fn kill_tree(pid: u32) {
    let _ = taskkill_command(pid).status();
}

#[cfg(not(windows))]
fn kill_tree(_pid: u32) {}

/// Windows' `canonicalize` returns `\\?\C:\...`, a form some programs
/// cannot cope with as their own path; a plain drive path is the same file.
/// Paths of any other shape, and ones too long for the plain form, stay
/// as they are.
fn without_verbatim_prefix(path: PathBuf) -> PathBuf {
    const MAX_PLAIN: usize = 260;
    let plain = path
        .to_str()
        .and_then(|text| text.strip_prefix(r"\\?\"))
        .filter(|rest| {
            let bytes = rest.as_bytes();
            rest.len() < MAX_PLAIN
                && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(1) == Some(&b':')
                && bytes.get(2) == Some(&b'\\')
        })
        .map(PathBuf::from);
    plain.unwrap_or(path)
}

struct Profile(PathBuf);

impl Profile {
    fn create() -> Result<Self, Error> {
        let name = pair::random_secret::<16>()?;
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

    /// Removes the profile once the browser process is gone. Chromium's
    /// helper processes outlive a killed browser process for a moment and
    /// may still write to (or, on Windows, lock) the profile, so this
    /// removes it again whenever it reappears, until it has stayed gone for
    /// [`PROFILE_SETTLE`] or [`PROFILE_REMOVAL`] has passed. [`Drop`] tries
    /// once more.
    async fn remove(&self) {
        let until = Instant::now() + PROFILE_REMOVAL;
        let mut gone_since = None;
        loop {
            let now = Instant::now();
            if fs::symlink_metadata(&self.0).is_ok() {
                gone_since = None;
                let _ = fs::remove_dir_all(&self.0);
            } else if *gone_since.get_or_insert(now) + PROFILE_SETTLE <= now {
                return;
            }
            if now >= until {
                if fs::symlink_metadata(&self.0).is_ok() {
                    tracing::warn!(
                        profile = %self.0.display(),
                        "the browser profile could not be removed"
                    );
                }
                return;
            }
            time::sleep(PROFILE_POLL).await;
        }
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The browser's command line: the temporary `profile`, every request
/// (loopback included) through the proxy at `proxy`, the control channel on
/// the pipe (the browser reads and writes the descriptors [`start`]
/// provides) and a blank page. The control channel navigates the first page
/// to the portal once it listens for the proxy's challenge, so that no
/// request reaches the proxy before then.
///
/// Nothing secret is on the command line: any local user can read it.
///
/// With `spki_pins`, this browser process (and no other) skips certificate
/// verification for any chain the server presents that contains a
/// certificate with one of those keys. It does not check that the key
/// signed the chain, nor the host name; that is acceptable only because the
/// proxy sends every connection through the tunnel the agent authenticated
/// to the Edge, and the Edge presents the chain. The generic
/// `--ignore-certificate-errors` is never passed.
fn arguments(profile: &Path, proxy: SocketAddr, spki_pins: Option<&str>) -> Vec<OsString> {
    let mut profile_flag = OsString::from("--user-data-dir=");
    profile_flag.push(profile);
    let mut arguments = vec![
        profile_flag,
        "--no-first-run".into(),
        "--disable-background-mode".into(),
        "--disable-quic".into(),
        "--proxy-bypass-list=<-loopback>".into(),
        format!("--proxy-server=http://{proxy}").into(),
        "--remote-debugging-pipe".into(),
    ];
    if let Some(pins) = spki_pins {
        arguments.push(format!("{SPKI_LIST_SWITCH}{pins}").into());
    }
    arguments.push(cdp::BLANK_PAGE.into());
    arguments
}

/// What `/bin/sh` runs to give the browser its pipe: Chromium's
/// `--remote-debugging-pipe` reads descriptor 3 and writes descriptor 4
/// (`devtools_pipe_handler.cc`), and `std::process::Command` cannot place a
/// descriptor there, but it can pipe the standard input and output. The
/// shell moves the child's piped standard input to 3 and its piped standard
/// output to 4, gives the browser nothing on 0 and 1, and replaces itself
/// with the browser (`exec`), so the browser is the very process the agent
/// started. Descriptors 3 and 4 stay open across `exec`. The browser's path
/// and arguments are the shell's positional parameters, never part of the
/// script, so none of them is interpreted.
#[cfg(unix)]
const PIPE_SCRIPT: &str = r#"exec "$@" 3<&0 4>&1 0</dev/null 1>/dev/null"#;

/// Starts the browser with its control channel: the child's standard input
/// carries what the agent writes to it, its standard output what it writes
/// back (see [`PIPE_SCRIPT`]).
#[cfg(unix)]
fn start(executable: &Path, arguments: Vec<OsString>) -> Result<tokio::process::Child, Error> {
    tokio::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(PIPE_SCRIPT)
        .arg("sinete-browser")
        .arg(executable)
        .args(arguments)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Browser)
}

/// Windows: Chrome takes its pipe as two inherited handle numbers, which
/// the standard library cannot hand over directly, so the agent starts a
/// launcher (see [`super::launcher`]) with the pipe as its standard input and
/// output, and the launcher starts the browser. The launcher is the child
/// the agent keeps, and ending its process tree ends the browser too.
#[cfg(not(unix))]
fn start(executable: &Path, arguments: Vec<OsString>) -> Result<tokio::process::Child, Error> {
    tokio::process::Command::new(super::launcher::executable()?)
        .arg(super::LAUNCHER_FLAG)
        .arg(executable)
        .args(arguments)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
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
    notify: Arc<Notify>,
    cancelled: watch::Receiver<()>,
) -> Result<(), Error> {
    let limit = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept() => {
                let (stream, _) = incoming.map_err(|_| Error::Browser)?;
                if let Ok(slot) = Arc::clone(&limit).try_acquire_owned() {
                    clients.spawn(connection(stream, Arc::clone(&edge), Arc::clone(&auth), Arc::clone(&notify), Arc::new(slot), cancelled.clone()));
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
    notify: Arc<Notify>,
    slot: Arc<OwnedSemaphorePermit>,
    cancelled: watch::Receiver<()>,
) {
    let until = edge.session.until;
    let service = service::service_fn(move |request| {
        handle(
            request,
            Arc::clone(&edge),
            Arc::clone(&auth),
            Arc::clone(&notify),
            Arc::clone(&slot),
            cancelled.clone(),
        )
    });
    let server = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    let _ = time::timeout_at(until, server).await;
}

async fn handle(
    mut request: Request<Incoming>,
    edge: Arc<Edge>,
    auth: Arc<ProxyAuth>,
    notify: Arc<Notify>,
    slot: Arc<OwnedSemaphorePermit>,
    mut cancelled: watch::Receiver<()>,
) -> Result<Response<Empty<Bytes>>, Infallible> {
    let Some(target) = allowed_tunnel(request.method(), request.uri(), &edge) else {
        return Ok(response(StatusCode::FORBIDDEN));
    };
    if !auth.permits(request.headers()) {
        let mut challenge = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        challenge.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            http::HeaderValue::from_static("Basic realm=\"Sinete\""),
        );
        return Ok(challenge);
    }
    let mut remote = match edge.tunnel(&target).await {
        Ok(remote) => remote,
        Err(Error::AssuranceRequired) => {
            event::emit(
                &notify.events,
                PortalEvent::AssuranceRequired {
                    confirmation_uri: notify.reauth.clone(),
                },
            );
            return Ok(response(StatusCode::FORBIDDEN));
        }
        Err(Error::SessionInvalid) => {
            // `serve` reports it once and closes the browser.
            notify.invalid.send_replace(true);
            return Ok(response(StatusCode::FORBIDDEN));
        }
        Err(Error::DeviceNotReleased) => {
            event::emit(&notify.events, PortalEvent::DeviceNotReleased);
            return Ok(response(StatusCode::FORBIDDEN));
        }
        Err(Error::SecurityChanged) => {
            event::emit(&notify.events, PortalEvent::SecurityChanged);
            return Ok(response(StatusCode::BAD_GATEWAY));
        }
        Err(Error::EdgeDenied(code)) => {
            event::emit(&notify.events, PortalEvent::Denied { status: code });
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
                let _ = io::copy_bidirectional(&mut TokioIo::new(upgraded), &mut remote).await;
            }
        };
        tokio::select! {
            _ = time::timeout_at(edge.session.until, tunnel) => {}
            _ = cancelled.changed() => {}
        }
    });
    Ok(response(StatusCode::OK))
}

/// The authority a browser `CONNECT` may tunnel to, if the request is a bare
/// `CONNECT host:port` for the portal or one of the application's other
/// authorities.
fn allowed_tunnel(method: &Method, uri: &http::Uri, edge: &Edge) -> Option<String> {
    if *method != Method::CONNECT || uri.scheme().is_some() || uri.path_and_query().is_some() {
        return None;
    }
    let authority = uri.authority()?.as_str();
    edge.permits(authority).then(|| authority.to_owned())
}

fn response(status: StatusCode) -> Response<Empty<Bytes>> {
    let mut response = Response::new(Empty::new());
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use sinete_agent_testkit::{
        browser::{Behavior, FakeBrowser},
        tempdir::TempDir,
    };

    use super::*;
    use crate::portal::Session;

    #[cfg(windows)]
    #[test]
    fn taskkill_ends_the_given_process_and_its_children_by_absolute_path() {
        let command = taskkill_command(4242);
        let program = Path::new(command.get_program());
        assert!(program.is_absolute(), "{program:?}");
        assert!(program.ends_with(r"System32\taskkill.exe"), "{program:?}");
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_str().unwrap())
            .collect();
        assert_eq!(arguments, ["/PID", "4242", "/T", "/F"]);
    }

    #[test]
    fn a_verbatim_drive_path_becomes_a_plain_one_and_nothing_else_changes() {
        let plain = |path: &str| without_verbatim_prefix(PathBuf::from(path));
        assert_eq!(
            plain(r"\\?\C:\Program Files\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        );
        for unchanged in [
            "/usr/bin/google-chrome",
            r"C:\Program Files\chrome.exe",
            r"\\?\UNC\server\share\chrome.exe",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\chrome.exe",
            r"\\?\C:",
        ] {
            assert_eq!(plain(unchanged), PathBuf::from(unchanged), "{unchanged}");
        }
        let long = format!(r"\\?\C:\{}", "a".repeat(300));
        assert_eq!(plain(&long), PathBuf::from(&long));
    }

    fn test_edge(authorities: &[&str]) -> Edge {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        Edge {
            address: "127.0.0.1:9".into(),
            name: rustls::pki_types::ServerName::try_from("edge.example.test").unwrap(),
            tls: Arc::new(tls),
            target: "portal.example.test:443".into(),
            authorities: authorities.iter().map(|a| (*a).to_owned()).collect(),
            session: Session {
                token: Arc::new(String::from("sat.unused").into()),
                until: tokio::time::Instant::now() + Duration::from_secs(60),
                device_id: String::from("pc-test-1"),
            },
        }
    }

    #[test]
    fn browser_proxy_accepts_only_connect_to_the_application_authorities() {
        let edge = test_edge(&["sso.example.test:443", "captcha.third.test:443"]);
        let allowed = http::Uri::from_static("PORTAL.example.test:443");
        assert_eq!(
            allowed_tunnel(&Method::CONNECT, &allowed, &edge).as_deref(),
            Some("PORTAL.example.test:443")
        );
        assert!(allowed_tunnel(&Method::GET, &allowed, &edge).is_none());
        for listed in ["sso.example.test:443", "Captcha.Third.Test:443"] {
            assert!(
                allowed_tunnel(&Method::CONNECT, &listed.parse().unwrap(), &edge).is_some(),
                "{listed}"
            );
        }
        for denied in [
            "portal.example.test:444",
            "sso.example.test:444",
            "different.example.test:443",
            "evil.captcha.third.test:443",
            "https://portal.example.test:443/",
            "https://sso.example.test:443/",
        ] {
            assert!(
                allowed_tunnel(&Method::CONNECT, &denied.parse().unwrap(), &edge).is_none(),
                "{denied}"
            );
        }
        // Without extra authorities only the portal is allowed.
        let alone = test_edge(&[]);
        let other = http::Uri::from_static("sso.example.test:443");
        assert!(allowed_tunnel(&Method::CONNECT, &other, &alone).is_none());
    }

    #[test]
    fn the_authorities_of_the_portal_list_become_the_proxy_allow_set() {
        use crate::portal::site::RawPortals;

        let json = r#"{"released": true, "portals": [{"id": "br.ecac", "name": "e-CAC",
            "url": "https://portal.example.test/",
            "authorities": ["portal.example.test:443", "sso.example.test:443",
                            "captcha.third.test:443"]}]}"#;
        let list = serde_json::from_str::<RawPortals>(json)
            .unwrap()
            .check()
            .unwrap();
        let authorities: Vec<&str> = list.portals[0]
            .authorities()
            .iter()
            .map(String::as_str)
            .collect();
        let edge = test_edge(&authorities);
        for allowed in [
            "portal.example.test:443",
            "sso.example.test:443",
            "captcha.third.test:443",
        ] {
            assert!(
                allowed_tunnel(&Method::CONNECT, &allowed.parse().unwrap(), &edge).is_some(),
                "{allowed}"
            );
        }
        for denied in ["other.example.test:443", "sso.example.test:8443"] {
            assert!(
                allowed_tunnel(&Method::CONNECT, &denied.parse().unwrap(), &edge).is_none(),
                "{denied}"
            );
        }
    }

    #[test]
    fn proxy_authentication_rejects_guesses_and_duplicate_credentials() {
        let proof = pair::random_secret::<12>().unwrap();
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

    #[test]
    fn launch_arguments_carry_the_spki_list_only_when_a_ca_is_pinned() {
        let profile = std::env::temp_dir().join("sinete-browser-test");
        let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 41000));
        let text = |arguments: Vec<OsString>| {
            arguments
                .into_iter()
                .map(|argument| argument.into_string().unwrap())
                .collect::<Vec<_>>()
        };
        let plain = text(arguments(&profile, proxy, None));
        let pin = "4eF4sDFL/+J42katuww0N467F6Dn8UBaBIjFGvRpGdU=,V9toma+DRweD8P5BoZm9ki0pi9alCmYwxyN9io9VnBM=";
        let pinned = text(arguments(&profile, proxy, Some(pin)));
        for arguments in [&plain, &pinned] {
            assert_eq!(
                arguments[0],
                format!("--user-data-dir={}", profile.display())
            );
            assert!(arguments.contains(&"--proxy-server=http://127.0.0.1:41000".to_owned()));
            assert!(arguments.contains(&"--proxy-bypass-list=<-loopback>".to_owned()));
            // The control channel, not the command line, opens the portal.
            assert!(arguments.contains(&"--remote-debugging-pipe".to_owned()));
            assert_eq!(arguments.last().unwrap(), "about:blank");
            // Never the switch that disables verification for every chain.
            assert!(
                arguments
                    .iter()
                    .all(|argument| argument != "--ignore-certificate-errors"
                        && !argument.starts_with("--ignore-certificate-errors=")),
                "{arguments:?}"
            );
        }
        assert!(
            plain
                .iter()
                .all(|argument| !argument.starts_with("--ignore-certificate-errors")),
            "{plain:?}"
        );
        let switches = pinned
            .iter()
            .filter(|argument| argument.starts_with("--ignore-certificate-errors"))
            .collect::<Vec<_>>();
        assert_eq!(
            switches,
            [&format!("--ignore-certificate-errors-spki-list={pin}")]
        );
        assert_eq!(pinned.len(), plain.len() + 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_mode_reports_the_browser_starting_and_closing_and_no_credential() {
        // A helper executable that exits at once stands in for the browser.
        let dir = TempDir::new("browser-unit");
        let fake = FakeBrowser::install(
            dir.path(),
            Behavior {
                exit_at_once: true,
                ..Behavior::default()
            },
        );
        let browser = fake.path();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let token = "sat.never-sent-in-this-test";
        let edge = Edge {
            address: "127.0.0.1:9".into(),
            name: rustls::pki_types::ServerName::try_from("edge.example.test").unwrap(),
            tls: Arc::new(tls),
            target: "portal.example.test:443".into(),
            authorities: Vec::new(),
            session: Session {
                token: Arc::new(String::from(token).into()),
                until: tokio::time::Instant::now() + Duration::from_secs(60),
                device_id: String::from("pc-test-1"),
            },
        };
        let url = Url::parse("https://portal.example.test/").unwrap();
        let reauth = Url::parse("https://console.example.test/auth/reauth").unwrap();
        let (events, mut received) = tokio::sync::mpsc::unbounded_channel();
        let launch = Launch {
            url: &url,
            reauth: &reauth,
            executable: browser,
            spki_pins: None,
        };
        let result = serve(edge, launch, &events, std::future::pending()).await;
        assert!(result.is_ok(), "{result:?}");
        assert!(matches!(
            received.recv().await,
            Some(PortalEvent::BrowserStarted)
        ));
        assert!(matches!(
            received.recv().await,
            Some(PortalEvent::BrowserClosed)
        ));
        assert!(received.try_recv().is_err(), "an event nobody expected");
    }
}
