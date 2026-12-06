//! The live handler against a fake Console and a fake Edge on loopback.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::{
    convert::Infallible,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::pki_types::PrivateKeyDer;
use secrecy::ExposeSecret;
#[cfg(unix)]
use sinete_agent::ipc::protocol::SessionEndReason;
use sinete_agent::ipc::protocol::{
    ErrorCode, Event, ProxyCredential, Request as AgentRequest, Response as AgentResponse,
};
use sinete_agent::portal::Portal;
use sinete_agent::service::{Handler, PortalHandler};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{broadcast, mpsc},
};

const DEVICE_ID: &str = "pc-test-1";
const USER_CODE: &str = "ABCDE-FGH23";

struct Files(PathBuf);

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Pki {
    ca_pem: String,
    /// The CA's `SubjectPublicKeyInfo` (DER), as rcgen encodes it.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "used only by the Unix-only browser test")
    )]
    ca_spki: Vec<u8>,
    server_cert: rustls::pki_types::CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    device_pem: String,
    device_key_pem: String,
}

fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let ca_spki = rcgen::PublicKeyData::subject_public_key_info(&ca_key);
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    let device_key = rcgen::KeyPair::generate().unwrap();
    let mut device = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    device.subject_alt_names = vec![rcgen::SanType::URI(
        format!("urn:sinete:device:{DEVICE_ID}").try_into().unwrap(),
    )];
    device.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let device = device.signed_by(&device_key, &issuer).unwrap();
    Pki {
        ca_pem: ca_cert.pem(),
        ca_spki,
        server_cert: server.der().clone(),
        server_key: PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        device_pem: device.pem(),
        device_key_pem: device_key.serialize_pem(),
    }
}

/// Writes the PKI and an `agent.toml` for a Console at `origin` and an Edge
/// at `edge`; the isolated browser accepts the test CA's key.
fn files(pki: &Pki, origin: &str, edge: &str) -> (Files, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sinete-agent-handler-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let write = |name: &str, contents: &str| {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    };
    let ca = write("ca.pem", &pki.ca_pem);
    let device = write("device.pem", &pki.device_pem);
    let key = write("device-key.pem", &pki.device_key_pem);
    let path = |file: &Path| file.to_str().unwrap().to_owned();
    let config = write(
        "agent.toml",
        &format!(
            "console_origin = {origin:?}\n\
             console_ca = {ca:?}\n\
             edge_address = {edge:?}\n\
             edge_ca = {ca:?}\n\
             device_cert = {device:?}\n\
             device_key = {key:?}\n\
             portal_ca = {ca:?}\n\
             portal_url = \"https://portal.example.test/\"\n\
             browser_portal_ca = {ca:?}\n",
            ca = path(&ca),
            device = path(&device),
            key = path(&key),
        ),
    );
    (Files(dir), config)
}

/// A Console that issues one pairing and approves it at the first poll.
async fn console(pki: &Pki, starts: mpsc::UnboundedSender<serde_json::Value>) -> String {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let base = origin.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let base = base.clone();
            let starts = starts.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service =
                    service_fn(move |request| answer(request, base.clone(), starts.clone()));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    origin
}

async fn answer(
    request: Request<Incoming>,
    origin: String,
    starts: mpsc::UnboundedSender<serde_json::Value>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reply = match path.as_str() {
        "/agent/pair/start" => {
            starts.send(body).unwrap();
            serde_json::json!({
                "pair_id": "0193a5c4-6f1e-7cc2-9a51-2f4e3b6d8a10",
                "user_code": USER_CODE,
                "verification_uri": format!("{origin}/devices"),
            })
        }
        "/agent/pair/token" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            serde_json::json!({
                "token": format!("sat1.{}", URL_SAFE_NO_PAD.encode([7; 32])),
                "expires_at": now + 600,
            })
        }
        _ => {
            let mut missing = Response::new(Full::new(Bytes::new()));
            *missing.status_mut() = StatusCode::NOT_FOUND;
            return Ok(missing);
        }
    };
    Ok(Response::new(Full::new(Bytes::from(reply.to_string()))))
}

#[tokio::test]
async fn start_login_returns_the_console_code_and_reports_completion() {
    let pki = pki();
    let (starts, mut started) = mpsc::unbounded_channel();
    let origin = console(&pki, starts).await;
    let (_files, config) = files(&pki, &origin, "127.0.0.1:9");
    let (events, _) = broadcast::channel(8);
    let mut received = events.subscribe();
    let handler = PortalHandler::new(Portal::load(&config).unwrap(), None, events);

    let AgentResponse::Status(status) = handler.handle(AgentRequest::Status).await else {
        panic!("expected a status reply");
    };
    assert!(status.session.is_none() && !status.edge_connected);
    assert!(matches!(
        handler.handle(AgentRequest::OpenPortal).await,
        AgentResponse::Error(error) if error.code == ErrorCode::Unsupported
    ));

    let AgentResponse::LoginStarted(flow) = handler.handle(AgentRequest::StartLogin).await else {
        panic!("expected the pairing code");
    };
    assert_eq!(flow.user_code, USER_CODE);
    assert_eq!(flow.verification_uri, format!("{origin}/devices"));
    assert!(flow.expires_in_secs > 0 && flow.expires_in_secs <= 300);
    let start = started.recv().await.unwrap();
    assert_eq!(start["device_id"], DEVICE_ID);
    // A second request while the pairing is pending returns the same code.
    let AgentResponse::LoginStarted(again) = handler.handle(AgentRequest::StartLogin).await else {
        panic!("expected the pending pairing code");
    };
    assert_eq!(again.user_code, USER_CODE);
    assert!(started.try_recv().is_err());

    let event = tokio::time::timeout(Duration::from_secs(20), received.recv())
        .await
        .unwrap()
        .unwrap();
    let Event::LoginCompleted(session) = event else {
        panic!("expected the login to complete, got {event:?}");
    };
    assert_eq!(session.device_id, DEVICE_ID);
    assert!(session.expires_in_secs > 0 && session.expires_in_secs <= 600);

    let AgentResponse::Status(status) = handler.handle(AgentRequest::Status).await else {
        panic!("expected a status reply");
    };
    assert_eq!(status.session.unwrap().device_id, DEVICE_ID);
    assert!(!status.edge_connected);
    // The session token never reaches the app.
    let shown = format!("{:?}", handler.handle(AgentRequest::Status).await);
    assert!(!shown.contains("sat1."), "{shown}");
}

/// Edge answers to successive `CONNECT`s: an ordinary refusal, the MFA
/// challenge, then the invalid-session marker.
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "used only by the Unix-only browser test")
)]
const EDGE_ANSWERS: [&[u8]; 3] = [
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: assurance-required\r\n\r\n",
    b"HTTP/1.1 403 Forbidden\r\nX-Sinete-Auth-Result: session-invalid\r\n\r\n",
];

/// A fake Edge (TLS with the Edge ALPN) that answers each `CONNECT` with the
/// next of `answers` and reports the request heads.
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "used only by the Unix-only browser test")
)]
async fn edge(
    pki: &Pki,
    answers: &'static [&'static [u8]],
    heads: mpsc::UnboundedSender<String>,
) -> String {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())
    .unwrap();
    config.alpn_protocols = vec![b"sinete-edge/1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        for answer in answers {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(tls.read_u8().await.unwrap());
            }
            heads.send(String::from_utf8(head).unwrap()).unwrap();
            tls.write_all(answer).await.unwrap();
            // The agent may already have dropped a refused tunnel.
            let _ = tls.shutdown().await;
        }
    });
    address
}

/// An executable that stays up like a browser. It writes its arguments, one
/// per line, to `argv` and its process id to `pid` next to itself. Like
/// Chromium's helper processes, a child outlives it: once the browser
/// process is gone it writes into the profile, then creates `late`.
#[cfg(unix)]
fn browser(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("browser.sh");
    let script = r#"#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$@" > "$dir/argv"
for argument in "$@"; do
    case $argument in --user-data-dir=*) profile=${argument#--user-data-dir=} ;; esac
done
browser=$$
(
    while kill -0 "$browser" 2>/dev/null; do sleep 0.01; done
    mkdir -p "$profile/Default" && echo '{}' > "$profile/Default/Preferences"
    touch "$dir/late"
) &
echo $$ > "$dir/pid.tmp"
mv "$dir/pid.tmp" "$dir/pid"
exec sleep 60
"#;
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Waits for the fake browser to start; returns its arguments and process id.
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "used only by the Unix-only browser test")
)]
async fn started_browser(dir: &Path) -> (Vec<String>, String) {
    for _ in 0..200 {
        if let Ok(pid) = std::fs::read_to_string(dir.join("pid")) {
            let argv = std::fs::read_to_string(dir.join("argv")).unwrap();
            return (
                argv.lines().map(str::to_owned).collect(),
                pid.trim().to_owned(),
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the browser did not start");
}

/// Whether process `pid` still exists.
#[cfg(unix)]
fn running(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// What the isolated browser does: `CONNECT` to the portal through the
/// loopback proxy with its credentials. Returns the status line.
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "used only by the Unix-only browser test")
)]
async fn connect_through(proxy: &ProxyCredential) -> String {
    let mut tcp = TcpStream::connect(&proxy.proxy_address).await.unwrap();
    let basic = STANDARD.encode(format!(
        "{}:{}",
        proxy.username,
        proxy.password.expose_secret()
    ));
    tcp.write_all(
        format!(
            "CONNECT portal.example.test:443 HTTP/1.1\r\nHost: portal.example.test:443\r\n\
             Proxy-Authorization: Basic {basic}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    head.lines().next().unwrap().to_owned()
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "used only by the Unix-only browser test")
)]
async fn next(received: &mut broadcast::Receiver<Event>) -> Event {
    tokio::time::timeout(Duration::from_secs(20), received.recv())
        .await
        .unwrap()
        .unwrap()
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "used only by the Unix-only browser test")
)]
async fn status(handler: &PortalHandler) -> sinete_agent::ipc::protocol::StatusInfo {
    let AgentResponse::Status(status) = handler.handle(AgentRequest::Status).await else {
        panic!("expected a status reply");
    };
    status
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_edge_invalid_session_marker_ends_the_session_and_closes_the_browser() {
    let pki = pki();
    let (starts, _started) = mpsc::unbounded_channel();
    let origin = console(&pki, starts).await;
    let (heads, mut connects) = mpsc::unbounded_channel();
    let edge = edge(&pki, &EDGE_ANSWERS, heads).await;
    let (files, config) = files(&pki, &origin, &edge);
    let (events, _) = broadcast::channel(16);
    let mut received = events.subscribe();
    let handler = PortalHandler::new(
        Portal::load(&config).unwrap(),
        Some(browser(&files.0)),
        events,
    );

    assert!(matches!(
        handler.handle(AgentRequest::StartLogin).await,
        AgentResponse::LoginStarted(_)
    ));
    let event = next(&mut received).await;
    assert!(matches!(event, Event::LoginCompleted(_)), "{event:?}");
    let AgentResponse::PortalOpened(proxy) = handler.handle(AgentRequest::OpenPortal).await else {
        panic!("expected the proxy credentials");
    };
    let (argv, pid) = started_browser(&files.0).await;
    // The browser accepts the configured CA's key, in its own profile only.
    let pin = format!(
        "--ignore-certificate-errors-spki-list={}",
        STANDARD.encode(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &pki.ca_spki
        ))
    );
    assert_eq!(
        argv.iter()
            .filter(|argument| argument.starts_with("--ignore-certificate-errors"))
            .collect::<Vec<_>>(),
        [&pin],
        "{argv:?}"
    );
    let profile = argv
        .iter()
        .find_map(|argument| argument.strip_prefix("--user-data-dir="))
        .map(PathBuf::from)
        .unwrap();
    assert!(profile.is_dir() && running(&pid));

    // An ordinary refusal, then the MFA challenge: the browser sees 403
    // both times and the session stays open. The challenge is the first
    // event, so the refusal before it emitted none.
    for _ in 0..2 {
        assert_eq!(connect_through(&proxy).await, "HTTP/1.1 403 Forbidden");
    }
    let event = next(&mut received).await;
    assert!(
        matches!(event, Event::AssuranceRequired { .. }),
        "{event:?}"
    );
    let open = status(&handler).await;
    assert!(open.session.is_some() && open.edge_connected);
    assert!(
        profile.is_dir() && running(&pid),
        "a refusal keeps the browser"
    );

    // The marked refusal ends the session: the browser is closed and its
    // profile removed before the app hears of it, and it hears once.
    assert_eq!(connect_through(&proxy).await, "HTTP/1.1 403 Forbidden");
    assert_eq!(
        next(&mut received).await,
        Event::SessionEnded {
            reason: SessionEndReason::Invalid
        }
    );
    assert!(!running(&pid), "the browser is closed");
    for _ in 0..100 {
        if files.0.join("late").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(files.0.join("late").exists(), "the helper wrote late");
    assert!(
        !profile.exists(),
        "the temporary profile is removed, including what a helper wrote late"
    );
    assert!(
        matches!(
            received.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ),
        "the end is reported once"
    );
    let ended = status(&handler).await;
    assert!(ended.session.is_none() && !ended.edge_connected);
    assert!(matches!(
        handler.handle(AgentRequest::OpenPortal).await,
        AgentResponse::Error(error) if error.code == ErrorCode::NotLoggedIn
    ));

    // Each tunnel went to the configured portal with the paired session.
    for _ in EDGE_ANSWERS {
        let head = connects.recv().await.unwrap();
        assert!(
            head.starts_with("CONNECT portal.example.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("Proxy-Authorization: Bearer sat1."));
    }
}
