//! Test support: a Sinete Console on loopback that answers the pairing
//! endpoints, and an agent profile that points at it.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Device id in the test device certificate.
pub(crate) const DEVICE_ID: &str = "pc-ui-test-1";
/// Pairing code the Console issues.
pub(crate) const USER_CODE: &str = "ABCDE-FGH23";
/// A well-formed device session token (`sat1.` and 32 bytes, base64url).
const TOKEN: &str = "sat1.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

/// A throwaway CA, a server certificate for `127.0.0.1` and a device
/// certificate with the device-id URI SAN.
pub(crate) struct Pki {
    ca_pem: String,
    server_cert: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    device_pem: String,
    device_key_pem: String,
}

pub(crate) fn pki() -> Pki {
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

/// A profile directory, removed when dropped.
pub(crate) struct Profile {
    dir: PathBuf,
    /// The `agent.toml`.
    pub(crate) path: PathBuf,
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Writes the PKI and an `agent.toml` for a Console at `origin`, with paths
/// relative to the profile (as an operator would ship them) and an existing
/// file as the browser, which these tests never start.
pub(crate) fn profile(pki: &Pki, origin: &str) -> Profile {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sinete-agent-ui-profile-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let write = |name: &str, contents: &str| std::fs::write(dir.join(name), contents).unwrap();
    write("ca.pem", &pki.ca_pem);
    write("device.pem", &pki.device_pem);
    write("device-key.pem", &pki.device_key_pem);
    write("browser", "not started by these tests");
    write(
        "agent.toml",
        &format!(
            "console_origin = {origin:?}\n\
             console_ca = \"ca.pem\"\n\
             edge_address = \"127.0.0.1:9\"\n\
             edge_ca = \"ca.pem\"\n\
             device_cert = \"device.pem\"\n\
             device_key = \"device-key.pem\"\n\
             portal_ca = \"ca.pem\"\n\
             portal_url = \"https://portal.example.test/\"\n\
             browser = \"browser\"\n"
        ),
    );
    let path = dir.join("agent.toml");
    Profile { dir, path }
}

/// An `https://` origin on loopback where nothing listens.
pub(crate) async fn closed_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    drop(listener);
    origin
}

/// Starts a Console that issues one pairing code and approves it at the
/// first poll. Returns its origin.
pub(crate) async fn console(pki: &Pki) -> String {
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
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    answer(tls, &base).await;
                }
            });
        }
    });
    origin
}

/// Answers one HTTP/1.1 request and closes the connection.
async fn answer(mut stream: impl AsyncReadExt + AsyncWriteExt + Unpin, origin: &str) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let Ok(byte) = stream.read_u8().await else {
            return;
        };
        head.push(byte);
    }
    let head = String::from_utf8(head).unwrap();
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    let (status, reply) = match path.as_str() {
        "/agent/pair/start" => (
            "200 OK",
            format!(
                r#"{{"pair_id":"0193a5c4-6f1e-7cc2-9a51-2f4e3b6d8a10","user_code":"{USER_CODE}","verification_uri":"{origin}/devices"}}"#
            ),
        ),
        "/agent/pair/token" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            (
                "200 OK",
                format!(r#"{{"token":"{TOKEN}","expires_at":{}}}"#, now + 600),
            )
        }
        _ => ("404 Not Found", String::new()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{reply}",
        reply.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}
