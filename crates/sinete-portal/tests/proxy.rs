//! End-to-end proxy tests, all on loopback and in process:
//!
//! - a fake portal that asks for a client certificate;
//! - a fake vault implementing the generated `Vault` gRPC service, called
//!   through [`GrpcRemoteSigner`] (`ListAllowedCertificates`, `Sign`);
//! - the edge proxy, with device mTLS or the development mode, the session
//!   token check, and the ledger recorder over an in-memory ledger;
//! - a PC-agent-like client that sends `CONNECT` and a browser-like client
//!   inside it that trusts only the company CA.

// Test helpers outside `#[test]` functions may unwrap too.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::struct_excessive_bools
)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use secrecy::{SecretSlice, SecretString};
use sinete_core::audit::EventKind;
use sinete_core::signing::{KeyAlgorithm, SignatureAlgorithm, SigningKey};
use sinete_proto::sinete::vault_server::{Vault, VaultServer};
use sinete_proto::sinete::{
    ApplySignedChangeRequest, ApplySignedChangeResponse, CertificateSummary,
    ListAllowedCertificatesRequest, ListAllowedCertificatesResponse, SignRequest, SignResponse,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::metadata::MetadataValue;

use sinete_packs::apps::{AppId, AppRegistry, Application, CertificateId};
use sinete_packs::config::AppConfig;
use sinete_packs::packs::ApplicationPack;
use sinete_portal::ca::{DevCa, LeafIssuer};
use sinete_portal::grpc::{
    DENIAL_DETAIL_KEY, DENIAL_EVENT_KEY, DENIAL_RULE_KEY, DENIAL_TITLE_KEY, GrpcRemoteSigner,
    StaticChains, VaultClientOptions,
};
use sinete_portal::identity::ClientAuth;
use sinete_portal::ledger::{LedgerRecorder, MemoryAuditStore};
use sinete_portal::proxy::{Proxy, ProxyDeps, RenegotiatingConnector, UpstreamConnector};
use sinete_portal::recorder::{
    ExchangeRecord, RecordError, RequestRecord, RequestRecorder, SessionInfo, SessionRecorder,
    SessionSummary,
};
use sinete_portal::signer::{BoxFuture, NoClientCert};

const PORTAL_HOST: &str = "portal.test";
const OBSERVED_HOST: &str = "static.portal.test";
const QUIET_HOST: &str = "quiet.test";
const THIRD_PARTY_HOST: &str = "captcha.third.test";
const EDGE_HOST: &str = "edge.test";
const TOKEN: &str = "sinete-session-token-secret";
const BROWSER_COOKIE: &str = "SESSION=browser-secret-cookie";
const PORTAL_SET_COOKIE: &str = "PORTAL=portal-secret-cookie; Secure; HttpOnly";
const DEVICE_ID: &str = "pc-0042";
const ATTESTED_OID: &str = "1.3.6.1.4.1.99999.7.1";
const BIG_LEN: usize = 100 * 1024;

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

fn leaf_with(
    issuer: &Issuer<'static, KeyPair>,
    params: &CertificateParams,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>) {
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    let pkcs8 = key.serialize_der();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.clone()));
    (cert.der().clone(), der, pkcs8)
}

fn leaf(
    issuer: &Issuer<'static, KeyPair>,
    sans: Vec<String>,
    cn: &str,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>) {
    let mut params = CertificateParams::new(sans).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    leaf_with(issuer, &params)
}

/// A device certificate with the device id URI and, optionally, the
/// attested policy OID.
fn device_cert(
    issuer: &Issuer<'static, KeyPair>,
    attested: bool,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, DEVICE_ID);
    params.subject_alt_names = vec![SanType::URI(
        format!("urn:sinete:device:{DEVICE_ID}").try_into().unwrap(),
    )];
    if attested {
        let oid = x509_oid(ATTESTED_OID);
        let mut info = vec![0x06, u8::try_from(oid.len()).unwrap()];
        info.extend_from_slice(&oid);
        let mut seq = vec![0x30, u8::try_from(info.len()).unwrap()];
        seq.extend_from_slice(&info);
        let mut outer = vec![0x30, u8::try_from(seq.len()).unwrap()];
        outer.extend_from_slice(&seq);
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 32],
                outer,
            ));
    }
    let (cert, key, _) = leaf_with(issuer, &params);
    (cert, key)
}

/// DER content of a dotted OID (small arcs only, enough for tests).
fn x509_oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut out = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &arc in &arcs[2..] {
        let mut bytes = vec![u8::try_from(arc & 0x7f).unwrap()];
        let mut rest = arc >> 7;
        while rest > 0 {
            bytes.push(u8::try_from(rest & 0x7f).unwrap() | 0x80);
            rest >>= 7;
        }
        bytes.reverse();
        out.extend(bytes);
    }
    out
}

fn roots(certs: &[&CertificateDer<'static>]) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add((*cert).clone()).unwrap();
    }
    Arc::new(roots)
}

// ---------------------------------------------------------------- portal

/// What the fake portal saw.
#[derive(Default)]
struct PortalLog {
    /// Client certificate of each TLS connection (`None`: none presented).
    client_certs: Vec<Option<CertificateDer<'static>>>,
    cookies: Vec<String>,
    /// `Host` header values of the requests, one entry per header.
    hosts: Vec<Vec<String>>,
    bodies: Vec<Vec<u8>>,
    /// Bytes of the `/upload` request body received so far.
    upload_received: usize,
    versions: Vec<rustls::ProtocolVersion>,
}

/// A portal that asks for (but does not require) a client certificate from
/// `client_ca`, for `portal.test` and `static.portal.test`.
async fn fake_portal(
    events: Events,
    client_ca: &CertificateDer<'static>,
    tls12_only: bool,
) -> (SocketAddr, CertificateDer<'static>, Arc<Mutex<PortalLog>>) {
    let (portal_ca, portal_issuer) = ca("Portal Root CA");
    let (cert, key, _) = leaf(
        &portal_issuer,
        vec![PORTAL_HOST.into(), OBSERVED_HOST.into()],
        PORTAL_HOST,
    );
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(&[client_ca]), provider())
        .allow_unauthenticated()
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
                let peer = conn.peer_certificates().map(|c| c[0].clone());
                let version = conn.protocol_version().unwrap();
                log.lock().unwrap().client_certs.push(peer);
                log.lock().unwrap().versions.push(version);
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let log = Arc::clone(&log);
                    let events = Arc::clone(&events);
                    async move {
                        let path = req.uri().path().to_owned();
                        events.lock().unwrap().push(format!("portal {path}"));
                        if let Some(c) = req.headers().get("cookie") {
                            log.lock()
                                .unwrap()
                                .cookies
                                .push(c.to_str().unwrap().to_owned());
                        }
                        log.lock().unwrap().hosts.push(
                            req.headers()
                                .get_all("host")
                                .iter()
                                .map(|h| h.to_str().unwrap().to_owned())
                                .collect(),
                        );
                        if path == "/upload" {
                            // Read frame by frame, so a test can see what arrived
                            // while the sender is still sending.
                            let mut incoming = req.into_body();
                            let mut total = 0usize;
                            while let Some(frame) = incoming.frame().await {
                                let frame = frame.unwrap();
                                if let Some(data) = frame.data_ref() {
                                    total += data.len();
                                    log.lock().unwrap().upload_received = total;
                                }
                            }
                            let res = hyper::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from(total.to_string())))
                                .unwrap();
                            return Ok::<_, Infallible>(res);
                        }
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        log.lock().unwrap().bodies.push(body.to_vec());
                        let content = if path == "/big" {
                            Bytes::from(vec![b'x'; BIG_LEN])
                        } else {
                            Bytes::from_static(b"hello from portal")
                        };
                        let res = hyper::Response::builder()
                            .status(200)
                            .header("set-cookie", PORTAL_SET_COOKIE)
                            .header("content-type", "text/plain")
                            .body(Full::new(content))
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

/// A portal that never asks for a client certificate, for `quiet.test` and
/// the third-party `captcha.third.test`.
async fn quiet_portal() -> (SocketAddr, CertificateDer<'static>, Arc<Mutex<PortalLog>>) {
    let (portal_ca, portal_issuer) = ca("Quiet Root CA");
    let (cert, key, _) = leaf(
        &portal_issuer,
        vec![QUIET_HOST.into(), THIRD_PARTY_HOST.into()],
        QUIET_HOST,
    );
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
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
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let peer = tls.get_ref().1.peer_certificates().map(|c| c[0].clone());
                log.lock().unwrap().client_certs.push(peer);
                let service = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from_static(
                        b"hello from the quiet portal",
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (addr, portal_ca, log)
}

// ------------------------------------------------- renegotiating portal

/// How the Apache httpd fixture (the portal that renegotiates) behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Renegotiation {
    /// TLS 1.2 only; `/secure` asks for the client certificate in a
    /// renegotiation after the request; `/other` renegotiates once more (a
    /// per-location cipher list).
    Tls12,
    /// Offers only TLS 1.3.
    Tls13Only,
    /// TLS 1.2 with only a CBC cipher suite (ECDHE-ECDSA-AES128-SHA).
    CbcOnly,
    /// TLS 1.2, but the portal's certificate comes from a CA the Edge does
    /// not trust.
    UntrustedCertificate,
}

/// A running Apache httpd, killed and removed on drop.
struct Apache {
    child: Child,
    dir: PathBuf,
}

impl Drop for Apache {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The Apache httpd of the fixture. CI installs it and sets
/// `SINETE_TEST_APACHE` to its path; elsewhere the tests that need it skip.
#[allow(clippy::print_stderr)]
fn apache_binary() -> Option<std::ffi::OsString> {
    let path = std::env::var_os("SINETE_TEST_APACHE");
    if path.is_none() {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must install Apache httpd and set SINETE_TEST_APACHE"
        );
        eprintln!("skipped: SINETE_TEST_APACHE is not set");
    }
    path
}

/// PEM text of one DER object.
fn pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                text.push('=');
            }
        }
    }
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

static APACHE_DIRS: AtomicU32 = AtomicU32::new(0);

/// Starts Apache httpd on loopback as the portal: a certificate for
/// `portal.test`, `client_ca` trusted for client certificates, TLS 1.2
/// renegotiation for `/secure` and `/other`. Returns it, its address and the
/// CA the Edge must trust for it.
async fn start_apache(
    client_ca: &CertificateDer<'static>,
    mode: Renegotiation,
) -> (Apache, SocketAddr, CertificateDer<'static>) {
    let binary = apache_binary().expect("the caller checked the fixture is available");
    let modules = std::env::var("SINETE_TEST_APACHE_MODULES")
        .unwrap_or_else(|_| "/usr/lib/apache2/modules".to_owned());
    let dir = std::env::temp_dir().join(format!(
        "sinete-apache-{}-{}",
        std::process::id(),
        APACHE_DIRS.fetch_add(1, Ordering::SeqCst)
    ));
    for sub in ["www/secure", "www/other", "run"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("www/public.html"), "PUBLIC-PAGE").unwrap();
    std::fs::write(dir.join("www/secure/index.html"), "SECURE-PAGE").unwrap();
    std::fs::write(dir.join("www/other/index.html"), "OTHER-PAGE").unwrap();

    let (portal_ca, portal_issuer) = ca("Portal Root CA");
    let (_, stranger_issuer) = ca("Stranger CA");
    let issuer = if mode == Renegotiation::UntrustedCertificate {
        &stranger_issuer
    } else {
        &portal_issuer
    };
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![PORTAL_HOST.to_owned()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, PORTAL_HOST);
    let cert = params.signed_by(&key, issuer).unwrap();
    std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("server.key"), key.serialize_pem()).unwrap();
    std::fs::write(dir.join("client-ca.pem"), pem("CERTIFICATE", client_ca)).unwrap();

    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let protocol = if mode == Renegotiation::Tls13Only {
        "-all +TLSv1.3"
    } else {
        "-all +TLSv1.2"
    };
    let cipher = if mode == Renegotiation::CbcOnly {
        "ECDHE-ECDSA-AES128-SHA"
    } else {
        "ECDHE-ECDSA-AES128-GCM-SHA256"
    };
    let root = dir.display();
    let config = format!(
        r#"ServerName portal.test
ServerRoot "{root}"
DefaultRuntimeDir "{root}/run"
PidFile "{root}/run/apache.pid"
Mutex "file:{root}/run"
ErrorLog "{root}/error.log"
LogLevel warn
Listen 127.0.0.1:{port}
LoadModule mpm_event_module {modules}/mod_mpm_event.so
LoadModule authz_core_module {modules}/mod_authz_core.so
LoadModule socache_shmcb_module {modules}/mod_socache_shmcb.so
LoadModule ssl_module {modules}/mod_ssl.so
DocumentRoot "{root}/www"
<Directory "{root}/www">
    Require all granted
</Directory>
KeepAlive On
MaxKeepAliveRequests 100
SSLSessionCache "shmcb:{root}/run/scache(512000)"
<VirtualHost 127.0.0.1:{port}>
    SSLEngine on
    SSLProtocol {protocol}
    SSLCipherSuite {cipher}
    SSLSessionTickets off
    SSLCertificateFile "{root}/server.pem"
    SSLCertificateKeyFile "{root}/server.key"
    SSLCACertificateFile "{root}/client-ca.pem"
    <Location "/secure">
        SSLVerifyClient require
        SSLVerifyDepth 2
    </Location>
    <Location "/other">
        SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384
    </Location>
</VirtualHost>
"#
    );
    std::fs::write(dir.join("httpd.conf"), config).unwrap();

    let child = Command::new(binary)
        .arg("-f")
        .arg(dir.join("httpd.conf"))
        .arg("-DFOREGROUND")
        .arg("-E")
        .arg(dir.join("startup.log"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut apache = Apache { child, dir };
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for _ in 0..200 {
        if let Some(status) = apache.child.try_wait().unwrap() {
            let read = |name| std::fs::read_to_string(apache.dir.join(name)).unwrap_or_default();
            panic!(
                "Apache exited with {status}:\n{}\n{}",
                read("startup.log"),
                read("error.log")
            );
        }
        if TcpStream::connect(addr).await.is_ok() {
            return (apache, addr, portal_ca);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Apache did not listen on {addr}");
}

// ----------------------------------------------------------------- vault

/// One `Sign` the fake vault received.
#[derive(Clone, Debug)]
struct SignLog {
    certificate: String,
    algorithm: String,
    token: String,
    device: String,
    attested: bool,
    app: String,
    host: String,
    source_ip: String,
    trace_id: String,
}

/// A fake vault: one token, keys held in memory, optional denial.
struct FakeVault {
    keys: HashMap<String, Vec<u8>>,
    summaries: Vec<CertificateSummary>,
    deny: Option<String>,
    down: AtomicBool,
    /// Refuse the listing by policy, as the custody vault does for a portal
    /// outside its pack.
    deny_list: AtomicBool,
    lists: AtomicUsize,
    /// The host each listing (session verification) was asked about.
    list_hosts: Mutex<Vec<String>>,
    signs: Mutex<Vec<SignLog>>,
}

impl FakeVault {
    fn check(&self, token: &str) -> Result<(), tonic::Status> {
        if self.down.load(Ordering::SeqCst) {
            return Err(tonic::Status::unavailable("vault down"));
        }
        if token == TOKEN {
            Ok(())
        } else {
            Err(tonic::Status::unauthenticated("invalid session"))
        }
    }
}

#[tonic::async_trait]
impl Vault for FakeVault {
    async fn list_allowed_certificates(
        &self,
        request: tonic::Request<ListAllowedCertificatesRequest>,
    ) -> Result<tonic::Response<ListAllowedCertificatesResponse>, tonic::Status> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        let ctx = request.into_inner().context.unwrap();
        self.list_hosts.lock().unwrap().push(ctx.host.clone());
        self.check(&ctx.session_token)?;
        if self.deny_list.load(Ordering::SeqCst) {
            return Err(tonic::Status::permission_denied("portal not allowed"));
        }
        Ok(tonic::Response::new(ListAllowedCertificatesResponse {
            certificates: self.summaries.clone(),
        }))
    }

    async fn sign(
        &self,
        request: tonic::Request<SignRequest>,
    ) -> Result<tonic::Response<SignResponse>, tonic::Status> {
        let req = request.into_inner();
        let ctx = req.context.clone().unwrap();
        self.check(&ctx.session_token)?;
        if self.deny.as_deref() == Some(req.certificate_id.as_str()) {
            let mut status = tonic::Status::permission_denied("denied by policy");
            let md = status.metadata_mut();
            md.insert_bin(
                DENIAL_TITLE_KEY,
                MetadataValue::from_bytes("Fora do horário liberado".as_bytes()),
            );
            md.insert_bin(
                DENIAL_DETAIL_KEY,
                MetadataValue::from_bytes(
                    "Permitido das 8h às 19h. <b>Agora</b> são 22:47.".as_bytes(),
                ),
            );
            md.insert_bin(
                DENIAL_RULE_KEY,
                MetadataValue::from_bytes(b"fiscal-<img alt=x>"),
            );
            md.insert_bin(
                DENIAL_EVENT_KEY,
                MetadataValue::from_bytes(b"evt 01JDQ9T2 & seq 184.488"),
            );
            return Err(status);
        }
        let pkcs8 = self
            .keys
            .get(&req.certificate_id)
            .ok_or_else(|| tonic::Status::not_found("no such certificate"))?;
        let algorithm: SignatureAlgorithm = req.algorithm.parse().unwrap();
        let key =
            SigningKey::from_pkcs8(KeyAlgorithm::EcdsaP256, &SecretSlice::from(pkcs8.clone()))
                .unwrap();
        let signature = key.sign_digest(algorithm, &req.digest).unwrap();
        self.signs.lock().unwrap().push(SignLog {
            certificate: req.certificate_id,
            algorithm: req.algorithm,
            token: ctx.session_token,
            device: ctx.device_id,
            attested: ctx.device_attested,
            app: ctx.app_id,
            host: ctx.host,
            source_ip: ctx.source_ip,
            trace_id: ctx.trace_id,
        });
        Ok(tonic::Response::new(SignResponse {
            signature,
            ledger_seq: 1,
        }))
    }

    async fn apply_signed_change(
        &self,
        _request: tonic::Request<ApplySignedChangeRequest>,
    ) -> Result<tonic::Response<ApplySignedChangeResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not in tests"))
    }
}

// -------------------------------------------------------------- recorder

/// Wraps the ledger recorder: logs to the shared events and can fail.
struct Probe {
    inner: LedgerRecorder<MemoryAuditStore>,
    events: Events,
    fail_requests: AtomicBool,
}

struct ProbeSession {
    inner: Arc<dyn SessionRecorder>,
    events: Events,
    fail: bool,
}

impl RequestRecorder for Probe {
    fn open_session<'a>(
        &'a self,
        session: &'a SessionInfo,
    ) -> BoxFuture<'a, Result<Arc<dyn SessionRecorder>, RecordError>> {
        Box::pin(async move {
            let inner = self.inner.open_session(session).await?;
            Ok(Arc::new(ProbeSession {
                inner,
                events: Arc::clone(&self.events),
                fail: self.fail_requests.load(Ordering::SeqCst),
            }) as Arc<dyn SessionRecorder>)
        })
    }
}

impl SessionRecorder for ProbeSession {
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
                .push(format!("recorded {}", record.path));
            Ok(())
        })
    }

    fn record_exchange(&self, record: ExchangeRecord) -> BoxFuture<'_, Result<(), RecordError>> {
        self.inner.record_exchange(record)
    }

    fn close(&self, summary: SessionSummary) -> BoxFuture<'_, Result<(), RecordError>> {
        self.inner.close(summary)
    }
}

// --------------------------------------------------------------- harness

#[derive(Clone)]
struct Opts {
    mtls: bool,
    tls12_only: bool,
    allowed: Vec<&'static str>,
    deny: Option<&'static str>,
    observation: bool,
    application_pack: Option<&'static str>,
    fail_ledger: bool,
    fail_requests: bool,
    /// Add `quiet.test` (a host of `br/test` whose portal never asks for a
    /// certificate) and `captcha.third.test` (a pass-through host of
    /// `br/test`).
    multi: bool,
    /// Use the Apache httpd fixture as a portal that renegotiates, and mark
    /// the application `renegotiates`.
    renegotiating: Option<Renegotiation>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            mtls: false,
            tls12_only: false,
            allowed: vec!["cert-1"],
            deny: None,
            observation: false,
            application_pack: None,
            fail_ledger: false,
            fail_requests: false,
            multi: false,
            renegotiating: None,
        }
    }
}

struct Agent {
    edge_ca: CertificateDer<'static>,
    device: (CertificateDer<'static>, PrivateKeyDer<'static>),
    foreign: (CertificateDer<'static>, PrivateKeyDer<'static>),
}

struct Harness {
    proxy: SocketAddr,
    company_ca: CertificateDer<'static>,
    client_certs: HashMap<&'static str, CertificateDer<'static>>,
    portal: Arc<Mutex<PortalLog>>,
    /// The portal behind `quiet.test`, with [`Opts::multi`].
    quiet: Option<Arc<Mutex<PortalLog>>>,
    vault: Arc<FakeVault>,
    store: Arc<MemoryAuditStore>,
    events: Events,
    agent: Option<Agent>,
    /// Keeps the Apache fixture alive.
    _apache: Option<Apache>,
}

async fn harness(opts: Opts) -> Harness {
    let events: Events = Arc::default();

    // The A1 certificates, held by the (fake) vault.
    let (client_ca, client_issuer) = ca("Test ICP-Brasil AC");
    let mut keys = HashMap::new();
    let mut client_certs = HashMap::new();
    let mut chains = StaticChains::new();
    let mut summaries = Vec::new();
    for (id, name) in [
        ("cert-1", "EMPRESA UM LTDA"),
        ("cert-2", "EMPRESA DOIS LTDA"),
    ] {
        let (cert, _, pkcs8) = leaf(&client_issuer, vec![], name);
        keys.insert(id.to_owned(), pkcs8);
        chains = chains.with(CertificateId::new(id), vec![cert.clone()]);
        client_certs.insert(id, cert);
        if opts.allowed.contains(&id) {
            summaries.push(CertificateSummary {
                id: id.into(),
                holder_name: name.into(),
                holder_document: "00.000.000/0001-91".into(),
                serial: "01".into(),
                not_after_unix: 1_798_761_600,
                chain: Vec::new(),
            });
        }
    }
    let vault = Arc::new(FakeVault {
        keys,
        summaries,
        deny: opts.deny.map(str::to_owned),
        down: AtomicBool::new(false),
        deny_list: AtomicBool::new(false),
        lists: AtomicUsize::new(0),
        list_hosts: Mutex::default(),
        signs: Mutex::default(),
    });
    let options = VaultClientOptions {
        call_timeout: Duration::from_secs(5),
        sign_timeout: Duration::from_secs(5),
        attempts: 2,
        backoff: Duration::from_millis(5),
    };
    let signer = Arc::new(GrpcRemoteSigner::new(
        VaultServer::from_arc(Arc::clone(&vault)),
        Arc::new(chains),
        options,
    ));

    let (portal_addr, portal_ca, portal, apache) = if let Some(mode) = opts.renegotiating {
        let (apache, addr, portal_ca) = start_apache(&client_ca, mode).await;
        (addr, portal_ca, Arc::default(), Some(apache))
    } else {
        let (addr, portal_ca, log) =
            fake_portal(Arc::clone(&events), &client_ca, opts.tls12_only).await;
        (addr, portal_ca, log, None)
    };

    let mut configs = vec![
        AppConfig {
            host: PORTAL_HOST.into(),
            id: "br/test".into(),
            port: 443,
            connect_to: Some(portal_addr.to_string()),
            certificate: None,
            observation: opts.observation,
            observe_domains: if opts.observation {
                vec![PORTAL_HOST.into()]
            } else {
                Vec::new()
            },
            passthrough_for: None,
            renegotiates: opts.renegotiating.is_some(),
        },
        AppConfig {
            host: "draft.test".into(),
            id: "br/draft".into(),
            port: 443,
            connect_to: Some(portal_addr.to_string()),
            certificate: None,
            observation: false,
            observe_domains: Vec::new(),
            passthrough_for: None,
            renegotiates: false,
        },
    ];
    let mut upstream_cas = vec![portal_ca];
    let mut quiet = None;
    if opts.multi {
        let (addr, quiet_ca, log) = quiet_portal().await;
        upstream_cas.push(quiet_ca);
        quiet = Some(log);
        for (host, passthrough_for) in [(QUIET_HOST, None), (THIRD_PARTY_HOST, Some(PORTAL_HOST))] {
            configs.push(AppConfig {
                host: host.into(),
                id: "br/test".into(),
                port: 443,
                connect_to: Some(addr.to_string()),
                certificate: None,
                observation: false,
                observe_domains: Vec::new(),
                passthrough_for: passthrough_for.map(str::to_owned),
                renegotiates: false,
            });
        }
    }
    let apps = AppRegistry::new(configs).unwrap();

    let store = Arc::new(MemoryAuditStore::new());
    store.fail_commits(opts.fail_ledger);
    let recorder = Arc::new(Probe {
        inner: LedgerRecorder::new(Arc::clone(&store)),
        events: Arc::clone(&events),
        fail_requests: AtomicBool::new(opts.fail_requests),
    });

    let (client_auth, agent) = if opts.mtls {
        let (device_ca, device_issuer) = ca("Device CA");
        let (foreign_ca, foreign_issuer) = ca("Foreign CA");
        let _ = foreign_ca;
        let (edge_ca, edge_issuer) = ca("Edge listener CA");
        let (server_cert, server_key, _) = leaf(&edge_issuer, vec![EDGE_HOST.into()], EDGE_HOST);
        let auth = ClientAuth::mtls(
            provider(),
            vec![device_ca],
            Vec::new(),
            vec![server_cert],
            server_key,
            Some(ATTESTED_OID.parse().unwrap()),
        )
        .unwrap();
        let agent = Agent {
            edge_ca,
            device: device_cert(&device_issuer, true),
            foreign: device_cert(&foreign_issuer, false),
        };
        (auth, Some(agent))
    } else {
        (ClientAuth::insecure_dev("dev-pc", true).unwrap(), None)
    };

    let company = Arc::new(DevCa::generate("Company CA").unwrap());
    let company_ca = company.ca_certificate().clone();
    let deps = ProxyDeps {
        signer: Arc::clone(&signer) as _,
        sessions: signer,
        recorder,
    };
    let mut proxy = Proxy::builder(apps, company, deps, client_auth)
        .upstream_roots(roots(&upstream_cas.iter().collect::<Vec<_>>()))
        .connect_override(OBSERVED_HOST, portal_addr.to_string())
        .build();
    if let Some(text) = opts.application_pack {
        proxy = proxy.with_application_pack(ApplicationPack::from_toml(text).unwrap());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(proxy.serve(listener, std::future::pending()));

    Harness {
        proxy: proxy_addr,
        company_ca,
        client_certs,
        portal,
        quiet,
        vault,
        store,
        events,
        agent,
        _apache: apache,
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Which device credential the agent presents.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Device {
    Registered,
    None,
    Foreign,
}

/// Connects like the PC agent: TCP, plus TLS with a device certificate in
/// mTLS mode.
async fn agent_io(h: &Harness, device: Device) -> std::io::Result<Box<dyn Io>> {
    let tcp = TcpStream::connect(h.proxy).await?;
    let Some(agent) = &h.agent else {
        return Ok(Box::new(tcp));
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&[&agent.edge_ca]));
    let config = match device {
        Device::Registered => builder
            .with_client_auth_cert(vec![agent.device.0.clone()], agent.device.1.clone_key())
            .unwrap(),
        Device::Foreign => builder
            .with_client_auth_cert(vec![agent.foreign.0.clone()], agent.foreign.1.clone_key())
            .unwrap(),
        Device::None => builder.with_no_client_auth(),
    };
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(EDGE_HOST).unwrap(), tcp)
        .await?;
    Ok(Box::new(tls))
}

/// Sends `CONNECT target` and reads the response head and, for refusals,
/// the body (the proxy always sends `content-length` on refusals).
async fn connect_via(
    mut io: Box<dyn Io>,
    target: &str,
    token: Option<&str>,
) -> std::io::Result<(u16, String, String, Box<dyn Io>)> {
    let auth = token.map_or(String::new(), |t| {
        format!("Proxy-Authorization: Bearer {t}\r\n")
    });
    io.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n").as_bytes())
        .await?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = io.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let mut body = String::new();
    if code != 200 {
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().unwrap());
        let mut buf = vec![0u8; len];
        io.read_exact(&mut buf).await?;
        body = String::from_utf8(buf).unwrap();
    }
    Ok((code, head, body, io))
}

async fn connect(
    h: &Harness,
    target: &str,
    token: Option<&str>,
) -> (u16, String, String, Box<dyn Io>) {
    let io = agent_io(h, Device::Registered).await.unwrap();
    connect_via(io, target, token).await.unwrap()
}

/// The browser inside an open tunnel: TLS to `host`, trusting only the
/// company CA.
async fn browser(h: &Harness, io: Box<dyn Io>, host: &str) -> SendRequest<Full<Bytes>> {
    browser_sending(h, io, host).await
}

/// The same browser, sending request bodies of type `B`.
async fn browser_sending<B>(h: &Harness, io: Box<dyn Io>, host: &str) -> SendRequest<B>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&[&h.company_ca]))
        .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), io)
        .await
        .expect("browser must trust the leaf minted by the company CA");
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    sender
}

/// Opens a tunnel to `host` (with the token) and returns the browser.
async fn tunnel(h: &Harness, host: &str) -> SendRequest<Full<Bytes>> {
    let (code, _, body, io) = connect(h, &format!("{host}:443"), Some(TOKEN)).await;
    assert_eq!(code, 200, "{body}");
    browser(h, io, host).await
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8(self.body.to_vec()).unwrap()
    }

    fn head(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.headers {
            writeln!(out, "{k}: {}", v.to_str().unwrap()).unwrap();
        }
        out
    }
}

async fn send(
    sender: &mut SendRequest<Full<Bytes>>,
    host: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> Reply {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .header("cookie", BROWSER_COOKIE)
        .header("accept", "text/html");
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    // Collecting the previous body can finish before the dispatcher is ready again.
    sender.ready().await.unwrap();
    let res = sender
        .send_request(req.body(Full::new(Bytes::copy_from_slice(body))).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        headers,
        body,
    }
}

async fn get(sender: &mut SendRequest<Full<Bytes>>, path: &str) -> Reply {
    send(sender, PORTAL_HOST, "GET", path, b"", &[]).await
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

/// The `x-sinete-auth-result` values of a lowercased response head.
fn auth_results(head: &str) -> Vec<&str> {
    head.lines()
        .filter_map(|line| line.strip_prefix("x-sinete-auth-result:"))
        .map(str::trim)
        .collect()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// Waits until `n` ledger events are linked (the outcome of an exchange is
/// recorded after its response body was streamed).
async fn ledger_events(h: &Harness, n: usize) -> Vec<(EventKind, Vec<u8>)> {
    for _ in 0..200 {
        let entries = h.store.entries();
        if entries.len() >= n {
            return entries;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected {n} ledger events, got {}",
        h.store.entries().len()
    );
}

/// A ledger event with its actor and attributes read back.
struct Decoded {
    actor: String,
    attrs: HashMap<String, String>,
}

fn decoded_events(entries: &[(EventKind, Vec<u8>)]) -> Vec<Decoded> {
    entries
        .iter()
        .map(|(_, payload)| {
            let event = sinete_core::audit::decode(payload).unwrap();
            Decoded {
                actor: event.actor.as_str().to_owned(),
                attrs: event.attributes.into_iter().collect(),
            }
        })
        .collect()
}

/// A request body fed by a channel: it streams until the sender is dropped,
/// and has no length known in advance.
struct ChannelBody(tokio::sync::mpsc::Receiver<Bytes>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|chunk| chunk.map(|bytes| Ok(Frame::data(bytes))))
    }
}

// ----------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_flow_signs_via_grpc_and_records_first() {
    let h = harness(Opts::default()).await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/ecac/inicio?x=1").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.text(), "hello from portal");
    assert_eq!(reply.headers["set-cookie"], PORTAL_SET_COOKIE);

    // The portal saw the vault's certificate and the browser's cookie.
    {
        let portal = h.portal.lock().unwrap();
        assert_eq!(
            portal.client_certs,
            vec![Some(h.client_certs["cert-1"].clone())]
        );
        assert_eq!(portal.cookies, vec![BROWSER_COOKIE.to_owned()]);
    }

    // The handshake was signed by the vault over gRPC, with the full context.
    let signs = h.vault.signs.lock().unwrap().clone();
    assert_eq!(signs.len(), 1);
    let s = &signs[0];
    assert_eq!(s.certificate, "cert-1");
    assert_eq!(s.algorithm, "ecdsa-p256-sha256");
    assert_eq!(s.token, TOKEN);
    assert_eq!(s.device, "dev-pc");
    assert!(!s.attested);
    assert_eq!(s.app, "br/test");
    assert_eq!(s.host, PORTAL_HOST);
    assert_eq!(s.source_ip, "127.0.0.1");
    assert_eq!(s.trace_id.len(), 32);
    // Once to verify the token on CONNECT; the tunnel reuses that list.
    assert_eq!(h.vault.lists.load(Ordering::SeqCst), 1);

    // Recorded before the portal received it.
    assert_eq!(
        *h.events.lock().unwrap(),
        vec![
            "recorded /ecac/inicio".to_owned(),
            "portal /ecac/inicio".to_owned()
        ]
    );

    // The ledger holds the session, the request and its outcome, never
    // credentials, the query or the token.
    drop(b);
    let entries = ledger_events(&h, 3).await;
    assert_eq!(entries[0].0, EventKind::SessionOpened);
    assert_eq!(entries[1].0, EventKind::RequestForwarded);
    assert_eq!(entries[2].0, EventKind::RequestForwarded);
    assert!(contains(&entries[1].1, "/ecac/inicio"));
    assert!(contains(&entries[1].1, "cert-1"));
    for (_, payload) in &entries {
        for secret in [
            TOKEN,
            "browser-secret-cookie",
            "portal-secret-cookie",
            "x=1",
        ] {
            assert!(
                !contains(payload, secret),
                "a secret value is in the ledger"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_client_auth_works_over_tls12() {
    let h = harness(Opts {
        tls12_only: true,
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/").await;
    assert_eq!(reply.status, StatusCode::OK);
    let portal = h.portal.lock().unwrap();
    assert_eq!(portal.versions, vec![rustls::ProtocolVersion::TLSv1_2]);
    assert_eq!(
        portal.client_certs,
        vec![Some(h.client_certs["cert-1"].clone())]
    );
    assert_eq!(h.vault.signs.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_denial_shows_the_vault_reason() {
    let h = harness(Opts {
        deny: Some("cert-1"),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/ecac/inicio").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(!reply.headers.contains_key("set-cookie"));
    let body = reply.text();
    assert_block_page(&reply.head(), &body);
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
    assert!(h.portal.lock().unwrap().bodies.is_empty());
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_needs_a_valid_session_token() {
    let h = harness(Opts::default()).await;
    let (code, head, body, _) = connect(&h, "portal.test:443", None).await;
    assert_eq!(code, 407);
    assert!(
        head.contains("proxy-authenticate: bearer realm=\"sinete\""),
        "{head}"
    );
    assert_block_page(&head, &body);
    assert!(body.contains("Entre no Sinete"));

    let (code, head, body, _) = connect(&h, "portal.test:443", Some("not-a-session")).await;
    assert_eq!(code, 403);
    assert_block_page(&head, &body);
    assert!(body.contains("Sessão expirada"));
    // The agent learns only that the session ended, never why.
    assert_eq!(auth_results(&head), ["session-invalid"], "{head}");
    assert!(!head.contains("invalid session"), "{head}");

    h.vault.down.store(true, Ordering::SeqCst);
    let (code, head, body, _) = connect(&h, "portal.test:443", Some(TOKEN)).await;
    assert_eq!(code, 503);
    assert!(body.contains("Sinete indisponível"));
    assert!(auth_results(&head).is_empty(), "{head}");
    // Bounded retries of the idempotent call: 3 lists (1 + 2 attempts).
    assert_eq!(h.vault.lists.load(Ordering::SeqCst), 3);

    assert!(h.portal.lock().unwrap().client_certs.is_empty());
    assert!(h.vault.signs.lock().unwrap().is_empty());
    assert!(h.store.entries().is_empty(), "no tunnel was opened");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_refusal_on_connect_is_not_an_invalid_session() {
    let h = harness(Opts::default()).await;
    h.vault.deny_list.store(true, Ordering::SeqCst);
    let (code, head, body, _) = connect(&h, "portal.test:443", Some(TOKEN)).await;
    assert_eq!(code, 403);
    assert_block_page(&head, &body);
    assert!(auth_results(&head).is_empty(), "{head}");
    assert!(!head.contains("portal not allowed"), "{head}");
    // Unknown hosts and ports are refused before the vault, also unmarked.
    for target in ["evil.test:443", "portal.test:8443"] {
        let (code, head, _, _) = connect(&h, target, Some(TOKEN)).await;
        assert_eq!(code, 403, "{target}");
        assert!(auth_results(&head).is_empty(), "{head}");
    }

    // A token the vault does not accept is marked, on the same edge.
    h.vault.deny_list.store(false, Ordering::SeqCst);
    let (code, head, _, _) = connect(&h, "portal.test:443", Some("revoked-session")).await;
    assert_eq!(code, 403);
    assert_eq!(auth_results(&head), ["session-invalid"], "{head}");

    assert!(h.portal.lock().unwrap().client_certs.is_empty());
    assert!(h.vault.signs.lock().unwrap().is_empty());
    assert!(h.store.entries().is_empty(), "no tunnel was opened");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_mtls_identifies_the_device() {
    let h = harness(Opts {
        mtls: true,
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(get(&mut b, "/").await.status, StatusCode::OK);
    let signs = h.vault.signs.lock().unwrap().clone();
    assert_eq!(signs[0].device, DEVICE_ID);
    assert!(
        signs[0].attested,
        "the device certificate carries the attested OID"
    );

    // No device certificate: the CONNECT is refused with the block page.
    let io = agent_io(&h, Device::None).await.unwrap();
    let (code, head, body, _) = connect_via(io, "portal.test:443", Some(TOKEN))
        .await
        .unwrap();
    assert_eq!(code, 403);
    assert_block_page(&head, &body);
    assert!(body.contains("Computador não reconhecido"));

    // A certificate from another CA never gets a CONNECT answered.
    let refused = match agent_io(&h, Device::Foreign).await {
        Err(_) => true,
        Ok(io) => connect_via(io, "portal.test:443", Some(TOKEN))
            .await
            .is_err(),
    };
    assert!(refused);
    assert_eq!(h.vault.signs.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_unknown_hosts_with_the_block_page() {
    let h = harness(Opts::default()).await;
    for target in [
        "evil.test:443",
        "x.portal.test:443",
        "portal.test.evil:443",
        "127.0.0.1:443",
        "portal.test:8443",
    ] {
        let (code, head, body, _) = connect(&h, target, Some(TOKEN)).await;
        assert_eq!(code, 403, "{target}");
        assert_block_page(&head, &body);
    }
    let (_, _, body, _) = connect(&h, "evil.test:443", Some(TOKEN)).await;
    assert!(body.contains("Site não liberado"));
    assert!(body.contains("evil.test:443"));
    let (_, _, body, _) = connect(&h, "portal.test:8443", Some(TOKEN)).await;
    assert!(body.contains("Porta não liberada"));
    assert!(h.vault.signs.lock().unwrap().is_empty());
    assert!(h.portal.lock().unwrap().client_certs.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_allowlist_blocks_drafts_and_observation_before_the_vault() {
    let h = harness(Opts {
        observation: true,
        application_pack: Some(
            r#"
            id = "test"
            name = "Test"
            [[application]]
            id = "br/test"
            name = "Portal"
            hosts = ["Portal.Test.", "static.portal.test"]
            status = "active"
            [[application]]
            id = "br/draft"
            name = "Draft"
            hosts = ["draft.test"]
            status = "draft"
            [[application]]
            id = "br/unused"
            name = "Not configured in the proxy"
            hosts = ["unused.test"]
            status = "active"
            "#,
        ),
        ..Opts::default()
    })
    .await;

    for target in [
        "draft.test:443",
        "static.portal.test:443",
        "unused.test:443",
    ] {
        let (code, head, body, _) = connect(&h, target, Some(TOKEN)).await;
        assert_eq!(code, 403, "{target}");
        assert_block_page(&head, &body);
    }
    assert_eq!(h.vault.lists.load(Ordering::SeqCst), 0);
    assert!(h.vault.signs.lock().unwrap().is_empty());
    assert!(h.portal.lock().unwrap().client_certs.is_empty());

    let mut browser = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(get(&mut browser, "/").await.status, StatusCode::OK);
    assert_eq!(h.vault.signs.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chooser_flow_remembers_the_choice() {
    let h = harness(Opts {
        allowed: vec!["cert-1", "cert-2"],
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;

    // Several certificates: the chooser page, served by the edge.
    let page = get(&mut b, "/inicio?a=1").await;
    assert_eq!(page.status, StatusCode::OK);
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.starts_with("default-src 'none'; style-src 'sha256-"),
        "{csp}"
    );
    assert!(csp.contains("form-action 'self'"));
    let html = page.text();
    assert!(html.contains("Escolha o certificado"));
    assert!(html.contains("EMPRESA UM LTDA") && html.contains("EMPRESA DOIS LTDA"));
    for needle in ["http:", "https:", "src=", "href=", "<script", "<link"] {
        assert!(!html.contains(needle), "chooser contains {needle}");
    }
    let start = html.find("name=\"token\" value=\"").unwrap() + "name=\"token\" value=\"".len();
    let token = html[start..start + 64].to_owned();
    // Nothing was recorded or forwarded for the chooser.
    assert!(h.events.lock().unwrap().is_empty());

    let form = |t: &str, c: &str| -> &'static [u8] {
        Box::leak(
            format!("token={t}&certificate={c}")
                .into_bytes()
                .into_boxed_slice(),
        )
    };
    let post = |body| {
        (
            "POST",
            "/.sinete/choose",
            body,
            [("content-type", "application/x-www-form-urlencoded")],
        )
    };

    // A wrong token, a foreign origin or a certificate not allowed: refused.
    let (m, p, body, hdr) = post(form("0".repeat(64).as_str(), "cert-2"));
    let bad = send(&mut b, PORTAL_HOST, m, p, body, &hdr).await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    assert!(bad.text().contains("Escolha inválida"));
    let (m, p, body, _) = post(form(&token, "cert-2"));
    let foreign = send(
        &mut b,
        PORTAL_HOST,
        m,
        p,
        body,
        &[("origin", "https://evil.test")],
    )
    .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    let (m, p, body, hdr) = post(form(&token, "cert-9"));
    let unknown = send(&mut b, PORTAL_HOST, m, p, body, &hdr).await;
    assert_eq!(unknown.status, StatusCode::FORBIDDEN);

    // The right token: back to the page first asked for.
    let (m, p, body, _) = post(form(&token, "cert-2"));
    let chosen = send(
        &mut b,
        PORTAL_HOST,
        m,
        p,
        body,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", "https://portal.test"),
        ],
    )
    .await;
    assert_eq!(chosen.status, StatusCode::SEE_OTHER);
    assert_eq!(chosen.headers["location"], "/inicio?a=1");
    // A token is good for one choice.
    let (m, p, body, hdr) = post(form(&token, "cert-1"));
    assert_eq!(
        send(&mut b, PORTAL_HOST, m, p, body, &hdr).await.status,
        StatusCode::FORBIDDEN
    );

    let reply = get(&mut b, "/inicio?a=1").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.text(), "hello from portal");
    // A new tunnel (another browser connection) keeps the choice.
    let mut b2 = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(get(&mut b2, "/outra").await.status, StatusCode::OK);

    let portal = h.portal.lock().unwrap();
    let cert2 = Some(h.client_certs["cert-2"].clone());
    assert_eq!(portal.client_certs, vec![cert2.clone(), cert2]);
    let signs = h.vault.signs.lock().unwrap();
    assert!(signs.iter().all(|s| s.certificate == "cert-2"));
    assert_eq!(
        *h.events.lock().unwrap(),
        vec![
            "recorded /inicio".to_owned(),
            "portal /inicio".to_owned(),
            "recorded /outra".to_owned(),
            "portal /outra".to_owned(),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observation_mode_records_and_forwards_without_signing_for_unlisted_hosts() {
    let h = harness(Opts {
        observation: true,
        allowed: Vec::new(),
        ..Opts::default()
    })
    .await;
    // Listed host, no certificate allowed: forwarded without one.
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/login").await;
    assert_eq!(reply.status, StatusCode::OK);
    // Unlisted host under the observed domain: tunneled and recorded.
    let mut o = tunnel(&h, OBSERVED_HOST).await;
    let reply = send(&mut o, OBSERVED_HOST, "GET", "/app.js", b"", &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    // Outside the observed domain: still refused.
    let (code, _, _, _) = connect(&h, "other.test:443", Some(TOKEN)).await;
    assert_eq!(code, 403);

    assert_eq!(h.portal.lock().unwrap().client_certs, vec![None, None]);
    assert!(h.vault.signs.lock().unwrap().is_empty());
    assert_eq!(
        *h.events.lock().unwrap(),
        vec![
            "recorded /login".to_owned(),
            "portal /login".to_owned(),
            "recorded /app.js".to_owned(),
            "portal /app.js".to_owned(),
        ]
    );
    let opened: Vec<Vec<u8>> = h
        .store
        .entries()
        .into_iter()
        .filter(|(k, p)| *k == EventKind::SessionOpened && contains(p, "opened"))
        .map(|(_, p)| p)
        .collect();
    assert_eq!(opened.len(), 2);
    assert!(opened.iter().any(|p| contains(p, OBSERVED_HOST)));
    assert!(opened.iter().all(|p| contains(p, "observation")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observation_mode_still_obeys_vault_denials() {
    let h = harness(Opts {
        observation: true,
        deny: Some("cert-1"),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/login").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(reply.text().contains("Fora do horário liberado"));
    assert!(h.portal.lock().unwrap().bodies.is_empty());
}

/// A value that cannot occur by chance and differs on every run.
fn marker(label: &str) -> String {
    format!("{label}-{}", uuid::Uuid::now_v7().simple())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_body_or_query_string_is_ever_recorded() {
    let h = harness(Opts::default()).await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let query = marker("query");
    let body = marker("body");
    let bearer = marker("bearer");
    let header = marker("header");
    let param = marker("jsessionid");
    let form = format!("cpf=12345678909&senha={body}");
    let reply = send(
        &mut b,
        PORTAL_HOST,
        "POST",
        &format!("/login;jsessionid={param}?cpf=12345678909&q={query}"),
        form.as_bytes(),
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &format!("Bearer {bearer}")),
            ("x-custom", &header),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    // The portal got the whole body: nothing is withheld, only not recorded.
    assert_eq!(
        h.portal.lock().unwrap().bodies,
        vec![form.clone().into_bytes()]
    );
    drop(b);

    let entries = ledger_events(&h, 3).await;
    // Every stored byte, scanned for each value that must never be stored:
    // in the clear and as the SHA-256 of the value.
    let secrets = [
        query,
        body.clone(),
        form.clone(),
        bearer,
        header,
        param,
        "12345678909".to_owned(),
        "hello from portal".to_owned(),
        "browser-secret-cookie".to_owned(),
        "portal-secret-cookie".to_owned(),
        TOKEN.to_owned(),
        sinete_portal::recorder::sha256_hex(form.as_bytes()),
        sinete_portal::recorder::sha256_hex(body.as_bytes()),
        sinete_portal::recorder::sha256_hex(BROWSER_COOKIE.as_bytes()),
        sinete_portal::recorder::sha256_hex(PORTAL_SET_COOKIE.as_bytes()),
    ];
    for (_, payload) in &entries {
        for secret in &secrets {
            assert!(!contains(payload, secret), "a secret value was recorded");
        }
    }
    // What is recorded: the path, without query or path parameters.
    assert!(contains(&entries[1].1, "/login"));
    assert!(!contains(&entries[1].1, "jsessionid"));
    // The record comes first; the portal still gets the target as sent,
    // path parameter included.
    let order = h.events.lock().unwrap().clone();
    assert_eq!(order.len(), 2);
    assert_eq!(order[0], "recorded /login");
    assert!(order[1].starts_with("portal /login"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metadata_is_recorded_for_each_exchange() {
    let h = harness(Opts::default()).await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let before = sinete_portal::recorder::unix_millis();
    assert_eq!(get(&mut b, "/ecac/inicio?x=1").await.status, StatusCode::OK);
    let reply = send(&mut b, PORTAL_HOST, "POST", "/nfse/emitir", b"12345", &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    drop(b);
    let after = sinete_portal::recorder::unix_millis();

    // Session opened, then a request and an outcome per exchange. The outcome
    // of one exchange and the request of the next may be linked in either
    // order, so the events are read by phase and sequence.
    let events = decoded_events(&ledger_events(&h, 5).await);
    let actor = sinete_portal::grpc::session_actor(&SecretString::from(TOKEN));
    for event in &events {
        assert_eq!(event.actor, actor, "the person is on every event");
        assert_eq!(event.attrs["device"], "dev-pc");
        assert_eq!(event.attrs["host"], PORTAL_HOST);
        assert_eq!(event.attrs["app"], "br/test");
        assert_eq!(event.attrs["session"].len(), 36);
    }
    let find = |phase: &str, sequence: &str| {
        events
            .iter()
            .find(|e| {
                e.attrs.get("phase").map(String::as_str) == Some(phase)
                    && e.attrs.get("sequence").map(String::as_str) == Some(sequence)
            })
            .unwrap_or_else(|| panic!("no {phase} event for sequence {sequence}"))
    };
    for (sequence, method, path, request_bytes) in [
        ("0", "GET", "/ecac/inicio", "0"),
        ("1", "POST", "/nfse/emitir", "5"),
    ] {
        let request = find("request", sequence);
        assert_eq!(request.attrs["method"], method);
        assert_eq!(request.attrs["path"], path);
        assert_eq!(request.attrs["certificate"], "cert-1");
        let outcome = find("response", sequence);
        assert_eq!(outcome.attrs["status"], "200");
        assert_eq!(outcome.attrs["request_bytes"], request_bytes);
        assert_eq!(outcome.attrs["response_bytes"], "17");
        assert_eq!(outcome.attrs["complete"], "true");
        // Start time and duration, within the test's window.
        let started: u64 = outcome.attrs["started_unix_ms"].parse().unwrap();
        assert!((before..=after).contains(&started));
        assert_eq!(
            request.attrs["started_unix_ms"],
            outcome.attrs["started_unix_ms"]
        );
        assert!(outcome.attrs["duration_ms"].parse::<u64>().is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_responses_are_forwarded_whole_and_only_counted() {
    let h = harness(Opts::default()).await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/big").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body.len(), BIG_LEN);
    let events = decoded_events(&ledger_events(&h, 3).await);
    let outcome = events
        .iter()
        .find(|e| e.attrs.get("phase").map(String::as_str) == Some("response"))
        .unwrap();
    assert_eq!(outcome.attrs["response_bytes"], BIG_LEN.to_string());
    assert_eq!(outcome.attrs["complete"], "true");
    assert!(!outcome.attrs.contains_key("truncated"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_request_bodies_stream_to_the_portal() {
    const CHUNK: usize = 1024 * 1024;
    // 18 MiB: over the 16 MiB the proxy used to buffer, and then refuse with 413.
    const CHUNKS: usize = 18;
    let h = harness(Opts::default()).await;
    let (code, _, text, io) = connect(&h, &format!("{PORTAL_HOST}:443"), Some(TOKEN)).await;
    assert_eq!(code, 200, "{text}");
    let mut sender = browser_sending::<ChannelBody>(&h, io, PORTAL_HOST).await;
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
    let request = Request::builder()
        .method("POST")
        .uri("/upload")
        .header("host", PORTAL_HOST)
        .header("cookie", BROWSER_COOKIE)
        .body(ChannelBody(rx))
        .unwrap();
    sender.ready().await.unwrap();
    let response = tokio::spawn(async move {
        let res = sender.send_request(request).await.unwrap();
        let status = res.status();
        (status, res.into_body().collect().await.unwrap().to_bytes())
    });

    let chunk = Bytes::from(vec![b'u'; CHUNK]);
    tx.send(chunk.clone()).await.unwrap();
    // The portal has the first chunk while the browser is still sending: a
    // proxy that buffered the body first would never get here.
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.portal.lock().unwrap().upload_received < CHUNK {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the portal got nothing while the body was still being sent");
    assert!(!response.is_finished());

    for _ in 1..CHUNKS {
        tx.send(chunk.clone()).await.unwrap();
    }
    drop(tx);
    let (status, body) = response.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let total = CHUNK * CHUNKS;
    assert_eq!(body.as_ref(), total.to_string().as_bytes());
    assert_eq!(h.portal.lock().unwrap().upload_received, total);

    // Counted, not kept.
    let events = decoded_events(&ledger_events(&h, 3).await);
    let outcome = events
        .iter()
        .find(|e| e.attrs.get("phase").map(String::as_str) == Some("response"))
        .unwrap();
    assert_eq!(outcome.attrs["request_bytes"], total.to_string());
    assert_eq!(outcome.attrs["status"], "200");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_failure_blocks_the_exchange() {
    let h = harness(Opts {
        fail_requests: true,
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = send(
        &mut b,
        PORTAL_HOST,
        "POST",
        "/login?x=1",
        b"cpf=12345678909",
        &[],
    )
    .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    // Nothing reached the portal, and the vault was not asked to sign.
    assert!(h.events.lock().unwrap().is_empty());
    {
        let portal = h.portal.lock().unwrap();
        assert!(portal.client_certs.is_empty());
        assert!(portal.bodies.is_empty());
        assert_eq!(portal.upload_received, 0);
    }
    assert!(h.vault.signs.lock().unwrap().is_empty());
    // And nothing of the exchange is in the ledger: only the session opening.
    let kinds: Vec<EventKind> = h.store.entries().into_iter().map(|(k, _)| k).collect();
    assert_eq!(kinds, vec![EventKind::SessionOpened]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_recorder_blocks_forwarding() {
    // The ledger is down: the session cannot be opened.
    let h = harness(Opts {
        fail_ledger: true,
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(
        get(&mut b, "/ecac/inicio").await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(h.portal.lock().unwrap().client_certs.is_empty());
    assert!(h.vault.signs.lock().unwrap().is_empty());

    // The request record fails: not forwarded, nothing signed.
    let h = harness(Opts {
        fail_requests: true,
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(
        get(&mut b, "/ecac/inicio").await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(h.events.lock().unwrap().is_empty());
    assert!(h.portal.lock().unwrap().client_certs.is_empty());
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_requests_are_not_proxied() {
    let h = harness(Opts::default()).await;
    let mut tcp = TcpStream::connect(h.proxy).await.unwrap();
    tcp.write_all(b"GET http://portal.test/ HTTP/1.1\r\nHost: portal.test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 12];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 405");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_close_is_recorded() {
    let h = harness(Opts::default()).await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(get(&mut b, "/").await.status, StatusCode::OK);
    drop(b);
    for _ in 0..200 {
        if h.store
            .entries()
            .iter()
            .any(|(k, p)| *k == EventKind::SessionOpened && contains(p, "closed"))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("session close not recorded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_host_that_asks_costs_a_signature() {
    let h = harness(Opts {
        multi: true,
        ..Opts::default()
    })
    .await;

    // The host that asks for a certificate: listed, recorded, signed.
    let mut asking = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(get(&mut asking, "/").await.status, StatusCode::OK);
    // The host that does not ask: served, with no signature and no certificate.
    let mut quiet = tunnel(&h, QUIET_HOST).await;
    let reply = send(&mut quiet, QUIET_HOST, "GET", "/a", b"", &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.text(), "hello from the quiet portal");
    // A second request reuses the probe's connection.
    let reply = send(&mut quiet, QUIET_HOST, "GET", "/b", b"", &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    // The third-party host: served, never signed for.
    let mut third = tunnel(&h, THIRD_PARTY_HOST).await;
    let reply = send(&mut third, THIRD_PARTY_HOST, "GET", "/c", b"", &[]).await;
    assert_eq!(reply.status, StatusCode::OK);

    let signs = h.vault.signs.lock().unwrap().clone();
    assert_eq!(signs.len(), 1, "{signs:?}");
    assert_eq!(signs[0].host, PORTAL_HOST);
    assert_eq!(
        h.portal.lock().unwrap().client_certs,
        vec![Some(h.client_certs["cert-1"].clone())]
    );
    // The quiet portal saw one completed connection per tunnel, none with a
    // certificate; the aborted probe at the asking host was never logged.
    let quiet_log = h.quiet.as_ref().unwrap().lock().unwrap();
    assert_eq!(quiet_log.client_certs, vec![None, None]);
    drop(quiet_log);

    // Recorded before it went upstream, with no certificate on the record
    // for the hosts that do not ask.
    let events = h.events.lock().unwrap().clone();
    assert!(events.contains(&"recorded /a".to_owned()), "{events:?}");
    assert!(events.contains(&"recorded /c".to_owned()), "{events:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pass_through_hosts_are_verified_as_the_application_and_others_are_refused() {
    let h = harness(Opts {
        multi: true,
        ..Opts::default()
    })
    .await;
    let mut third = tunnel(&h, THIRD_PARTY_HOST).await;
    assert_eq!(
        send(&mut third, THIRD_PARTY_HOST, "GET", "/", b"", &[])
            .await
            .status,
        StatusCode::OK
    );
    // The session was checked against the application's own host.
    assert_eq!(*h.vault.list_hosts.lock().unwrap(), [PORTAL_HOST]);
    assert!(h.vault.signs.lock().unwrap().is_empty());

    // A host that is neither the application's nor a pass-through host.
    for target in ["hcaptcha.evil.test:443", "captcha.third.test:8443"] {
        let (code, head, body, _) = connect(&h, target, Some(TOKEN)).await;
        assert_eq!(code, 403, "{target}");
        assert_block_page(&head, &body);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_with_no_certificate_is_blocked_only_where_the_portal_asks() {
    let h = harness(Opts {
        multi: true,
        allowed: Vec::new(),
        ..Opts::default()
    })
    .await;
    let mut asking = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut asking, "/").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_block_page(&reply.head(), &reply.text());
    // Hosts that do not ask, and the third-party host, still load.
    let mut quiet = tunnel(&h, QUIET_HOST).await;
    assert_eq!(
        send(&mut quiet, QUIET_HOST, "GET", "/", b"", &[])
            .await
            .status,
        StatusCode::OK
    );
    let mut third = tunnel(&h, THIRD_PARTY_HOST).await;
    assert_eq!(
        send(&mut third, THIRD_PARTY_HOST, "GET", "/", b"", &[])
            .await
            .status,
        StatusCode::OK
    );
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_duplicate_host_header_is_refused_and_the_portal_gets_the_apps_own_host() {
    let h = harness(Opts::default()).await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    // Two `Host` headers: refused before anything is recorded or forwarded.
    let reply = send(
        &mut b,
        PORTAL_HOST,
        "GET",
        "/dup",
        b"",
        &[("host", "evil.example")],
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(h.events.lock().unwrap().is_empty());
    assert!(h.portal.lock().unwrap().hosts.is_empty());

    // One `Host`, spelled differently: the portal is sent the app's host.
    let spelled = format!("{}:443", PORTAL_HOST.to_ascii_uppercase());
    let reply = send(&mut b, &spelled, "GET", "/one", b"", &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        h.portal.lock().unwrap().hosts,
        vec![vec![PORTAL_HOST.to_owned()]]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_of_a_third_party_host_are_marked_and_the_applications_own_are_not() {
    let h = harness(Opts {
        multi: true,
        ..Opts::default()
    })
    .await;
    let mut third = tunnel(&h, THIRD_PARTY_HOST).await;
    assert_eq!(
        send(&mut third, THIRD_PARTY_HOST, "GET", "/api.js", b"", &[])
            .await
            .status,
        StatusCode::OK
    );
    let mut own = tunnel(&h, PORTAL_HOST).await;
    assert_eq!(get(&mut own, "/").await.status, StatusCode::OK);
    drop((third, own));
    // Both sessions' events, including the closes.
    for _ in 0..200 {
        if h.store.entries().len() >= 8 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let entries = h.store.entries();
    let marked = entries
        .iter()
        .filter(|(_, p)| contains(p, "passthrough_for"))
        .count();
    assert_eq!(marked, 4, "one session of four events is marked");
    assert!(
        entries
            .iter()
            .filter(|(_, p)| contains(p, THIRD_PARTY_HOST))
            .all(|(_, p)| contains(p, "passthrough_for"))
    );
}

// ------------------------------------------------- renegotiating portal tests

/// Skips (outside CI) when the Apache fixture is not installed.
macro_rules! need_apache {
    () => {
        if apache_binary().is_none() {
            return;
        }
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renegotiating_portal_is_reached_with_one_vault_signature() {
    need_apache!();
    let h = harness(Opts {
        renegotiating: Some(Renegotiation::Tls12),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;

    // A page that never asks for the certificate: reached, nothing signed.
    let public = get(&mut b, "/public.html").await;
    assert_eq!(public.status, StatusCode::OK, "{}", public.text());
    assert_eq!(public.text(), "PUBLIC-PAGE");
    assert!(h.vault.signs.lock().unwrap().is_empty());

    // The protected page: the portal renegotiates and asks, the vault signs
    // once, and the page comes back on the same connection.
    let secure = get(&mut b, "/secure/index.html").await;
    assert_eq!(secure.status, StatusCode::OK, "{}", secure.text());
    assert_eq!(secure.text(), "SECURE-PAGE");
    let signs = h.vault.signs.lock().unwrap().clone();
    assert_eq!(signs.len(), 1, "{signs:?}");
    assert_eq!(signs[0].certificate, "cert-1");
    assert_eq!(signs[0].algorithm, "ecdsa-p256-sha256");
    assert_eq!(signs[0].app, "br/test");
    assert_eq!(signs[0].host, PORTAL_HOST);
    assert_eq!(signs[0].token, TOKEN);

    // The same connection serves the next request without another signature.
    let again = get(&mut b, "/secure/index.html").await;
    assert_eq!(again.text(), "SECURE-PAGE");
    assert_eq!(h.vault.signs.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renegotiating_portal_without_a_rule_gets_the_sinete_page() {
    need_apache!();
    // No published rule: the vault lists no certificate, so the Sinete page
    // answers before anything is sent to the portal.
    let h = harness(Opts {
        renegotiating: Some(Renegotiation::Tls12),
        allowed: Vec::new(),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/secure/index.html").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_block_page(&reply.head(), &reply.text());
    assert!(!contains(&reply.body, "SECURE-PAGE"));
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renegotiating_portal_shows_the_vault_denial_raised_during_the_renegotiation() {
    need_apache!();
    // The rule exists, the vault refuses the signature when the portal asks:
    // the browser gets the Sinete page with the vault's reason, not the
    // portal's page and not a bare 502.
    let h = harness(Opts {
        renegotiating: Some(Renegotiation::Tls12),
        deny: Some("cert-1"),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/secure/index.html").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
    assert!(reply.text().contains("<h1>Fora do horário liberado</h1>"));
    assert!(
        reply
            .text()
            .contains("A requisição chegou ao portal sem certificado.")
    );
    assert!(!reply.text().contains("nada foi enviado ao portal"));
    assert!(!contains(&reply.body, "SECURE-PAGE"));
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_portal_that_renegotiates_twice_is_cut() {
    need_apache!();
    let h = harness(Opts {
        renegotiating: Some(Renegotiation::Tls12),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let first = get(&mut b, "/secure/index.html").await;
    assert_eq!(first.text(), "SECURE-PAGE");
    // `/other` makes Apache renegotiate again (a per-location cipher list):
    // the connector allows one renegotiation per connection.
    let second = tokio::time::timeout(Duration::from_secs(30), get(&mut b, "/other/index.html"))
        .await
        .expect("a second renegotiation must end the connection, not hang it");
    assert_ne!(second.status, StatusCode::OK, "{}", second.text());
    assert!(!contains(&second.body, "OTHER-PAGE"));
    assert_eq!(h.vault.signs.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_portal_that_offers_only_tls13_is_refused() {
    need_apache!();
    let h = harness(Opts {
        renegotiating: Some(Renegotiation::Tls13Only),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/public.html").await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert!(!contains(&reply.body, "PUBLIC-PAGE"));
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renegotiating_portal_with_an_untrusted_certificate_is_refused() {
    need_apache!();
    let h = harness(Opts {
        renegotiating: Some(Renegotiation::UntrustedCertificate),
        ..Opts::default()
    })
    .await;
    let mut b = tunnel(&h, PORTAL_HOST).await;
    let reply = get(&mut b, "/secure/index.html").await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert!(!contains(&reply.body, "SECURE-PAGE"));
    assert!(h.vault.signs.lock().unwrap().is_empty());
}

/// One request through the renegotiating connector alone, with no client
/// certificate to offer, to the portal at `addr`. The error says which step
/// failed.
async fn through_the_connector(
    addr: SocketAddr,
    portal_ca: &CertificateDer<'static>,
    path: &str,
    client_auth: Arc<dyn rustls::client::ResolvesClientCert>,
) -> Result<(StatusCode, String), String> {
    let app = Application {
        id: AppId::new("br/test"),
        host: PORTAL_HOST.into(),
        port: 443,
        connect_to: Some(addr.to_string()),
        certificate: None,
        observation: false,
        listed: true,
        renegotiates: true,
        passthrough_for: None,
    };
    let connector =
        RenegotiatingConnector::new(provider(), roots(&[portal_ca]), Duration::from_secs(10));
    let io = connector
        .connect(&app, client_auth)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| format!("http handshake: {e:?}"))?;
    tokio::spawn(conn);
    let request = Request::builder()
        .uri(path)
        .header("host", PORTAL_HOST)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let reply = sender.send_request(request).await.map_err(|e| {
        format!(
            "request: {e:?}, caused by {:?}",
            std::error::Error::source(&e)
        )
    })?;
    let status = reply.status();
    let body = reply
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("body: {e:?}"))?;
    Ok((
        status,
        String::from_utf8_lossy(&body.to_bytes()).into_owned(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connector_reaches_a_rustls_tls12_portal() {
    // The same certificates the other tests use, served by rustls: the
    // connector's handshake works against a server that does not renegotiate.
    let (client_ca, _) = ca("Test ICP-Brasil AC");
    let (addr, portal_ca, _log) = fake_portal(Events::default(), &client_ca, true).await;
    let (status, body) =
        through_the_connector(addr, &portal_ca, "/anything", Arc::new(NoClientCert))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello from portal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connector_reaches_a_page_that_never_asks_for_the_certificate() {
    need_apache!();
    let (client_ca, _) = ca("Test ICP-Brasil AC");
    let (_apache, addr, portal_ca) = start_apache(&client_ca, Renegotiation::Tls12).await;
    let (status, body) =
        through_the_connector(addr, &portal_ca, "/public.html", Arc::new(NoClientCert))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "PUBLIC-PAGE");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connector_offers_no_certificate_when_it_has_none() {
    need_apache!();
    // The portal renegotiates and asks; there is nothing to present, so the
    // portal refuses (a TLS failure or a refusal page), never the page.
    let (client_ca, _) = ca("Test ICP-Brasil AC");
    let (_apache, addr, portal_ca) = start_apache(&client_ca, Renegotiation::Tls12).await;
    match through_the_connector(
        addr,
        &portal_ca,
        "/secure/index.html",
        Arc::new(NoClientCert),
    )
    .await
    {
        Ok((status, body)) => {
            assert_ne!(status, StatusCode::OK, "{body}");
            assert!(!body.contains("SECURE-PAGE"));
        }
        Err(reason) => assert!(!reason.contains("SECURE-PAGE"), "{reason}"),
    }
}

/// A client certificate held in the test process, to drive the connector
/// without the proxy and the vault.
#[derive(Debug)]
struct HeldCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for HeldCert {
    fn resolve(
        &self,
        _: &[&[u8]],
        _: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connector_answers_the_certificate_request_of_the_renegotiation() {
    need_apache!();
    let (client_ca, client_issuer) = ca("Test ICP-Brasil AC");
    let (_apache, addr, portal_ca) = start_apache(&client_ca, Renegotiation::Tls12).await;
    let (cert, key, _) = leaf(&client_issuer, vec![], "EMPRESA UM LTDA");
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
    let held = HeldCert(Arc::new(rustls::sign::CertifiedKey::new(
        vec![cert],
        signing,
    )));
    let (status, body) =
        through_the_connector(addr, &portal_ca, "/secure/index.html", Arc::new(held))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, "SECURE-PAGE");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_portal_that_offers_only_a_cbc_suite_is_refused() {
    need_apache!();
    // The connector offers ECDHE with an AEAD only (no CBC, no static RSA
    // key exchange): a server with nothing else is refused.
    let (client_ca, _) = ca("Test ICP-Brasil AC");
    let (_apache, addr, portal_ca) = start_apache(&client_ca, Renegotiation::CbcOnly).await;
    let result =
        through_the_connector(addr, &portal_ca, "/public.html", Arc::new(NoClientCert)).await;
    let reason = result.unwrap_err();
    assert!(reason.starts_with("connect:"), "{reason}");
}
