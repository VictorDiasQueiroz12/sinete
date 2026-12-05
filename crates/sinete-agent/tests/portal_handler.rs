//! The live handler against a fake Console on loopback.
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::{
    convert::Infallible,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::pki_types::PrivateKeyDer;
use sinete_agent::ipc::protocol::{
    ErrorCode, Event, Request as AgentRequest, Response as AgentResponse,
};
use sinete_agent::portal::Portal;
use sinete_agent::service::{Handler, PortalHandler};
use tokio::{
    net::TcpListener,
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
        server_cert: server.der().clone(),
        server_key: PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        device_pem: device.pem(),
        device_key_pem: device_key.serialize_pem(),
    }
}

/// Writes the PKI and an `agent.toml` for a Console at `origin`.
fn files(pki: &Pki, origin: &str) -> (Files, PathBuf) {
    let dir = std::env::temp_dir().join(format!("sinete-agent-handler-{}", std::process::id()));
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
             edge_address = \"127.0.0.1:9\"\n\
             edge_ca = {ca:?}\n\
             device_cert = {device:?}\n\
             device_key = {key:?}\n\
             portal_ca = {ca:?}\n\
             portal_url = \"https://portal.example.test/\"\n",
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
    let (_files, config) = files(&pki, &origin);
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
