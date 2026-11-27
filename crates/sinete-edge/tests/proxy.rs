//! End-to-end proxy tests, all on loopback: a fake portal that requires a
//! client certificate, the edge proxy, and a browser-like client that sends
//! `CONNECT` and trusts only the company CA.

// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use sinete_edge::apps::AppRegistry;
use sinete_edge::ca::{DevCa, LeafIssuer};
use sinete_edge::config::AppConfig;
use sinete_edge::proxy::Proxy;
use sinete_edge::recorder::{
    MemoryRecorder, RecordError, RecordedValue, RequestRecord, RequestRecorder, ResponseRecord,
    sha256_hex,
};
use sinete_edge::signer::{BoxFuture, CertificateId, Denial, InMemorySigner};

const PORTAL_HOST: &str = "portal.test";
const BROWSER_COOKIE: &str = "SESSION=browser-secret-cookie";
const BROWSER_AUTH: &str = "Bearer browser-secret-token";
const PORTAL_SET_COOKIE: &str = "PORTAL=portal-secret-cookie; Secure; HttpOnly";

type Events = Arc<Mutex<Vec<String>>>;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn ca(name: &str) -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let cert = params.self_signed(&key).unwrap();
    (cert.der().clone(), Issuer::new(params, key))
}

fn leaf(
    issuer: &Issuer<'static, KeyPair>,
    sans: Vec<String>,
    cn: &str,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(sans).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    let cert = params.signed_by(&key, issuer).unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert.der().clone(), der)
}

fn roots(cert: &CertificateDer<'static>) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    Arc::new(roots)
}

/// What the fake portal saw.
#[derive(Default)]
struct PortalLog {
    client_certs: Vec<CertificateDer<'static>>,
    cookies: Vec<String>,
    versions: Vec<rustls::ProtocolVersion>,
}

/// A portal that requires a client certificate from `client_ca`.
async fn fake_portal(
    events: Events,
    client_ca: &CertificateDer<'static>,
    tls12_only: bool,
) -> (SocketAddr, CertificateDer<'static>, Arc<Mutex<PortalLog>>) {
    let (portal_ca, portal_issuer) = ca("Portal Root CA");
    let (cert, key) = leaf(&portal_issuer, vec![PORTAL_HOST.into()], PORTAL_HOST);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(client_ca), provider())
        .build()
        .unwrap();
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(PortalLog::default()));
    let log2 = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let log = Arc::clone(&log2);
            let events = Arc::clone(&events);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let conn = tls.get_ref().1;
                let peer = conn.peer_certificates().unwrap()[0].clone();
                let version = conn.protocol_version().unwrap();
                log.lock().unwrap().client_certs.push(peer);
                log.lock().unwrap().versions.push(version);
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let log = Arc::clone(&log);
                    let events = Arc::clone(&events);
                    async move {
                        events
                            .lock()
                            .unwrap()
                            .push(format!("portal {}", req.uri().path()));
                        if let Some(c) = req.headers().get("cookie") {
                            log.lock()
                                .unwrap()
                                .cookies
                                .push(c.to_str().unwrap().to_owned());
                        }
                        let res = hyper::Response::builder()
                            .status(200)
                            .header("set-cookie", PORTAL_SET_COOKIE)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from_static(b"hello from portal")))
                            .unwrap();
                        Ok::<_, Infallible>(res)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (addr, portal_ca, log)
}

/// Records into memory and the shared event log; can be told to fail.
struct TestRecorder {
    inner: MemoryRecorder,
    events: Events,
    fail: bool,
}

impl RequestRecorder for TestRecorder {
    fn record_request<'a>(
        &'a self,
        record: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            if self.fail {
                return Err(RecordError("ledger unavailable".into()));
            }
            self.inner.record_request(record).await?;
            self.events
                .lock()
                .unwrap()
                .push(format!("recorded {}", record.target));
            Ok(())
        })
    }

    fn record_response<'a>(
        &'a self,
        record: &'a ResponseRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        self.inner.record_response(record)
    }
}

struct Harness {
    proxy: SocketAddr,
    company_ca: CertificateDer<'static>,
    client_cert: CertificateDer<'static>,
    portal: Arc<Mutex<PortalLog>>,
    signer: Arc<InMemorySigner>,
    recorder: Arc<TestRecorder>,
    events: Events,
}

async fn harness(recorder_fails: bool) -> Harness {
    harness_with(recorder_fails, false, None).await
}

async fn harness_with(recorder_fails: bool, tls12_only: bool, deny: Option<Denial>) -> Harness {
    let events: Events = Arc::default();

    // The A1 certificate, held by the (test) vault.
    let (client_ca, client_issuer) = ca("Test ICP-Brasil AC");
    let (client_cert, client_key) = leaf(&client_issuer, vec![], "EMPRESA TESTE:00000000000191");
    let mut signer = InMemorySigner::new();
    signer
        .insert(
            CertificateId::new("cert-1"),
            vec![client_cert.clone()],
            &client_key,
        )
        .unwrap();
    if let Some(denial) = deny {
        signer.deny(CertificateId::new("cert-1"), denial);
    }
    let signer = Arc::new(signer);

    let (portal_addr, portal_ca, portal) =
        fake_portal(Arc::clone(&events), &client_ca, tls12_only).await;

    let apps = AppRegistry::new([
        AppConfig {
            host: PORTAL_HOST.into(),
            id: "br/test".into(),
            port: 443,
            connect_to: Some(portal_addr.to_string()),
            certificate: "cert-1".into(),
            legacy_tls: false,
        },
        AppConfig {
            host: "legacy.test".into(),
            id: "br/legacy".into(),
            port: 443,
            connect_to: Some(portal_addr.to_string()),
            certificate: "cert-1".into(),
            legacy_tls: true,
        },
    ])
    .unwrap();
    let company = Arc::new(DevCa::generate("Company CA").unwrap());
    let company_ca = company.ca_certificate().clone();
    let recorder = Arc::new(TestRecorder {
        inner: MemoryRecorder::new(),
        events: Arc::clone(&events),
        fail: recorder_fails,
    });
    let proxy = Proxy::builder(apps, company, signer.clone(), recorder.clone())
        .upstream_roots(roots(&portal_ca))
        .build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(proxy.serve(listener, std::future::pending()));

    Harness {
        proxy: proxy_addr,
        company_ca,
        client_cert,
        portal,
        signer,
        recorder,
        events,
    }
}

/// Sends `CONNECT target` and returns the status and the open stream.
async fn connect(proxy: SocketAddr, target: &str) -> (u16, TcpStream) {
    let ((code, _), tcp) = connect_raw(proxy, target).await;
    (code, tcp)
}

/// Sends `CONNECT target` and reads the whole response: status, lower-case
/// head and body (the proxy always sends `content-length` on refusals).
async fn connect_full(proxy: SocketAddr, target: &str) -> (u16, String, String) {
    let ((code, head), mut tcp) = connect_raw(proxy, target).await;
    let head = head.to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body).await.unwrap();
    (code, head, String::from_utf8(body).unwrap())
}

async fn connect_raw(proxy: SocketAddr, target: &str) -> ((u16, String), TcpStream) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tcp.read(&mut byte).await.unwrap();
        assert_eq!(n, 1, "proxy closed during CONNECT response");
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let code = head.split(' ').nth(1).unwrap().parse().unwrap();
    ((code, head), tcp)
}

/// Asserts the block page invariants: HTML, strict CSP, nothing external.
fn assert_block_page(head: &str, body: &str) {
    assert!(
        head.contains("content-type: text/html; charset=utf-8"),
        "{head}"
    );
    assert!(
        head.contains("content-security-policy: default-src 'none'; style-src 'sha256-"),
        "{head}"
    );
    assert!(body.starts_with("<!doctype html>"));
    for needle in [
        "http:", "https:", "src=", "href=", "url(", "<script", "<link",
    ] {
        assert!(!body.contains(needle), "block page contains {needle}");
    }
    assert!(body.contains("Nenhuma assinatura foi feita e nada foi enviado ao portal"));
}

/// Browser side: TLS through the tunnel, trusting only the company CA, then
/// one GET with credentials.
async fn browse(h: &Harness, path: &str) -> (StatusCode, Vec<String>, String) {
    let (status, head, body) = browse_full(h, path).await;
    let set_cookies = head
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    (status, set_cookies, body)
}

/// [`browse`], returning the response headers.
async fn browse_full(h: &Harness, path: &str) -> (StatusCode, http::HeaderMap, String) {
    let (code, tcp) = connect(h.proxy, &format!("{PORTAL_HOST}:443")).await;
    assert_eq!(code, 200);
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&h.company_ca))
        .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(PORTAL_HOST).unwrap(), tcp)
        .await
        .expect("browser must trust the leaf minted by the company CA");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::get(path)
        .header("host", PORTAL_HOST)
        .header("cookie", BROWSER_COOKIE)
        .header("authorization", BROWSER_AUTH)
        .header("accept", "text/html")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxies_with_remote_client_auth_and_records_first() {
    let h = harness(false).await;
    let (status, set_cookies, body) = browse(&h, "/ecac/inicio?x=1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello from portal");
    assert_eq!(set_cookies, vec![PORTAL_SET_COOKIE.to_owned()]);

    // The portal saw the vault's certificate and the browser's cookie.
    {
        let portal = h.portal.lock().unwrap();
        assert_eq!(portal.client_certs, vec![h.client_cert.clone()]);
        assert_eq!(portal.cookies, vec![BROWSER_COOKIE.to_owned()]);
    }

    // The handshake was signed remotely, for the right site.
    let sigs = h.signer.signatures();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].certificate.as_str(), "cert-1");
    assert_eq!(sigs[0].app.as_str(), "br/test");
    assert_eq!(sigs[0].host, PORTAL_HOST);

    // Recorded before the portal received it.
    assert_eq!(
        *h.events.lock().unwrap(),
        vec![
            "recorded /ecac/inicio?x=1".to_owned(),
            "portal /ecac/inicio".to_owned()
        ]
    );

    // Records hold hashes, never credential values.
    let requests = h.recorder.inner.requests();
    assert_eq!(requests.len(), 1);
    let r = &requests[0];
    assert_eq!(r.app.as_str(), "br/test");
    assert_eq!(r.method, "GET");
    assert_eq!(r.target, "/ecac/inicio?x=1");
    assert_eq!(r.body_len, 0);
    let value = |name: &str| {
        r.headers
            .iter()
            .find(|x| x.name == name)
            .map(|x| x.value.clone())
            .unwrap()
    };
    assert!(value("cookie") == RecordedValue::Sha256(sha256_hex(BROWSER_COOKIE.as_bytes())));
    assert!(value("authorization") == RecordedValue::Sha256(sha256_hex(BROWSER_AUTH.as_bytes())));
    assert!(value("accept") == RecordedValue::Plain("text/html".into()));

    let responses = h.recorder.inner.responses();
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].status, 200);
    let set_cookie = responses[0]
        .headers
        .iter()
        .find(|x| x.name == "set-cookie")
        .unwrap();
    assert!(set_cookie.value == RecordedValue::Sha256(sha256_hex(PORTAL_SET_COOKIE.as_bytes())));

    for header in requests[0].headers.iter().chain(&responses[0].headers) {
        if let RecordedValue::Plain(v) = &header.value {
            assert!(
                !v.contains("secret"),
                "credential leaked in {}",
                header.name
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_client_auth_works_over_tls12() {
    let h = harness_with(false, true, None).await;
    let (status, _, body) = browse(&h, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello from portal");
    let portal = h.portal.lock().unwrap();
    assert_eq!(portal.versions, vec![rustls::ProtocolVersion::TLSv1_2]);
    assert_eq!(portal.client_certs, vec![h.client_cert.clone()]);
    assert_eq!(h.signer.signatures().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_unknown_hosts() {
    let h = harness(false).await;
    for target in [
        "evil.test:443",
        "x.portal.test:443",
        "portal.test.evil:443",
        "127.0.0.1:443",
        "portal.test:8443",
    ] {
        let (code, _) = connect(h.proxy, target).await;
        assert_eq!(code, 403, "{target}");
    }
    assert!(h.signer.signatures().is_empty());
    assert!(h.portal.lock().unwrap().client_certs.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_legacy_apps_without_a_legacy_connector() {
    let h = harness(false).await;
    let (code, head, body) = connect_full(h.proxy, "legacy.test:443").await;
    assert_eq!(code, 501);
    assert_block_page(&head, &body);
    assert!(body.contains("Portal ainda não suportado"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_host_gets_the_block_page() {
    let h = harness(false).await;
    let (code, head, body) = connect_full(h.proxy, "evil.test:443").await;
    assert_eq!(code, 403);
    assert_block_page(&head, &body);
    assert!(body.contains("Site não liberado"));
    assert!(body.contains("evil.test:443"));
    let (code, _, body) = connect_full(h.proxy, "portal.test:8443").await;
    assert_eq!(code, 403);
    assert!(body.contains("Porta não liberada"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_denial_gets_an_escaped_block_page() {
    let denial = Denial {
        title: Some("Fora do horário liberado".into()),
        detail: Some("Permitido das 8h às 19h. <b>Agora</b> são 22:47.".into()),
        rule: Some("fiscal-<img alt=x>".into()),
        event: Some("evt 01JDQ9T2 & seq 184.488".into()),
    };
    let h = harness_with(false, false, Some(denial)).await;
    let (status, headers, body) = browse_full(&h, "/ecac/inicio").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key("set-cookie"));
    let mut head = String::new();
    for (k, v) in &headers {
        writeln!(head, "{k}: {}", v.to_str().unwrap()).unwrap();
    }
    assert_block_page(&head, &body);
    assert!(body.contains("<h1>Fora do horário liberado</h1>"));
    assert!(body.contains("&lt;b&gt;Agora&lt;/b&gt; são 22:47."));
    assert!(body.contains("fiscal-&lt;img alt=x&gt;"));
    assert!(body.contains("evt 01JDQ9T2 &amp; seq 184.488"));
    assert!(body.contains(PORTAL_HOST));
    assert!(body.contains("cert-1"));
    assert!(body.contains("A tentativa foi registrada."));
    assert!(!body.contains("<img"));
    // Recorded, but nothing reached the portal and nothing was signed.
    assert_eq!(
        *h.events.lock().unwrap(),
        vec!["recorded /ecac/inicio".to_owned()]
    );
    assert!(h.portal.lock().unwrap().client_certs.is_empty());
    assert!(h.signer.signatures().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_recorder_blocks_forwarding() {
    let h = harness(true).await;
    let (status, set_cookies, _) = browse(&h, "/ecac/inicio").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(set_cookies.is_empty());
    // Nothing reached the portal, and the vault signed nothing.
    assert!(h.events.lock().unwrap().is_empty());
    assert!(h.portal.lock().unwrap().client_certs.is_empty());
    assert!(h.signer.signatures().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_requests_are_not_proxied() {
    let h = harness(false).await;
    let mut tcp = TcpStream::connect(h.proxy).await.unwrap();
    tcp.write_all(b"GET http://portal.test/ HTTP/1.1\r\nHost: portal.test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 12];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 405");
}
