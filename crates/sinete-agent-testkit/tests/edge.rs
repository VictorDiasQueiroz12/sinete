//! The fake Edge is strict: these tests drive it with raw TLS clients, so
//! that the agent's tests can rely on its refusals meaning something.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::{io, sync::Arc};

use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs::default_provider};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use sinete_agent_testkit::{
    edge::{Outcome, Refusal},
    lab::{Lab, LabSpec},
    pki::{DEVICE_ID, Identity, PORTAL_HOST},
    wait,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const ALPN: &[u8] = b"testkit-edge";
const PREFIX: &str = "tk.";

async fn lab() -> Lab {
    Lab::start(LabSpec::new(ALPN, PREFIX)).await
}

fn roots(pem: &str) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
        .unwrap();
    roots
}

/// A TLS connection to the Edge, with `identity` as client certificate and
/// `alpn` as the protocol offered.
async fn dial(
    lab: &Lab,
    identity: Option<&Identity>,
    alpn: &[u8],
) -> io::Result<TlsStream<TcpStream>> {
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(lab.pki.server_ca_pem()));
    let mut config = match identity {
        Some(identity) => builder
            .with_client_auth_cert(
                vec![identity.cert_der.clone()],
                identity.key_der.clone_key(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(lab.edge.address()).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
}

/// Sends a `CONNECT` and returns the answer head, or an error if the Edge
/// closed the connection without one.
async fn connect_head(
    stream: &mut TlsStream<TcpStream>,
    target: &str,
    token: Option<&str>,
) -> io::Result<String> {
    let authorization = token.map_or_else(String::new, |token| {
        format!("Proxy-Authorization: Bearer {token}\r\n")
    });
    stream
        .write_all(
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{authorization}\r\n")
                .as_bytes(),
        )
        .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8(head).unwrap())
}

fn portal_target() -> String {
    format!("{PORTAL_HOST}:443")
}

#[tokio::test]
async fn a_valid_client_is_tunnelled_to_the_portal_and_reads_the_page() {
    let lab = lab().await;
    let token = lab.tokens.issue(PREFIX, true);
    let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
    let head = connect_head(&mut stream, &portal_target(), Some(&token))
        .await
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");

    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(lab.pki.portal_ca_pem()))
        .with_no_client_auth();
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(PORTAL_HOST).unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {PORTAL_HOST}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response).await;
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with(lab.portal.body()), "{response}");

    let seen = lab.edge.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].device_id.as_deref(), Some(DEVICE_ID));
    assert_eq!(seen[0].target, portal_target());
    assert_eq!(seen[0].outcome, Outcome::Tunnelled);
    assert_eq!(lab.portal.connections(), 1);
}

#[tokio::test]
async fn a_connection_without_a_verified_device_certificate_never_gets_a_request_read() {
    let lab = lab().await;
    let token = lab.tokens.issue(PREFIX, true);
    let rogue = lab.pki.rogue_device();
    for identity in [None, Some(rogue)] {
        // With TLS 1.3 the client may finish its side of the handshake
        // before the server rejects the certificate; either way no answer
        // to a CONNECT ever arrives.
        let answered = match dial(&lab, identity, ALPN).await {
            Ok(mut stream) => connect_head(&mut stream, &portal_target(), Some(&token))
                .await
                .is_ok(),
            Err(_) => false,
        };
        assert!(!answered, "the Edge answered a client it must refuse");
    }
    wait::until("both handshakes to be counted as refused", || {
        lab.edge.failed_handshakes() == 2
    })
    .await;
    assert_eq!(lab.edge.handshakes(), 0);
    assert!(lab.edge.seen().is_empty());
    assert_eq!(lab.portal.connections(), 0);
}

#[tokio::test]
async fn a_client_that_does_not_offer_the_edge_alpn_is_refused() {
    let lab = lab().await;
    let token = lab.tokens.issue(PREFIX, true);
    let answered = match dial(&lab, Some(lab.pki.device()), b"another-protocol").await {
        Ok(mut stream) => connect_head(&mut stream, &portal_target(), Some(&token))
            .await
            .is_ok(),
        Err(_) => false,
    };
    assert!(!answered);
    wait::until("the handshake to be counted as refused", || {
        lab.edge.failed_handshakes() == 1
    })
    .await;
    assert!(lab.edge.seen().is_empty());
    assert_eq!(lab.portal.connections(), 0);
}

#[tokio::test]
async fn the_edge_refuses_a_missing_wrong_or_expired_token_and_a_wrong_target() {
    let lab = lab().await;
    let good = lab.tokens.issue(PREFIX, true);
    let unknown = lab.tokens.issue(PREFIX, false);
    let target = portal_target();
    let marked = |head: &str| head.contains("X-Sinete-Auth-Result: session-invalid");

    let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
    let head = connect_head(&mut stream, &target, None).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 407 "), "{head}");

    let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
    let head = connect_head(&mut stream, &target, Some(&unknown))
        .await
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 403 ") && marked(&head), "{head}");

    let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
    let head = connect_head(&mut stream, "other.example.test:443", Some(&good))
        .await
        .unwrap();
    assert!(
        head.starts_with("HTTP/1.1 403 ") && !marked(&head),
        "{head}"
    );

    lab.tokens.expire_all();
    let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
    let head = connect_head(&mut stream, &target, Some(&good))
        .await
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 403 ") && marked(&head), "{head}");

    let outcomes: Vec<Outcome> = lab
        .edge
        .seen()
        .into_iter()
        .map(|seen| seen.outcome)
        .collect();
    assert_eq!(
        outcomes,
        [
            Outcome::NoToken,
            Outcome::BadToken,
            Outcome::WrongTarget,
            Outcome::BadToken
        ]
    );
    assert_eq!(lab.portal.connections(), 0);
}

#[tokio::test]
async fn scripted_refusals_come_one_each_and_then_the_edge_tunnels_again() {
    let lab = lab().await;
    let token = lab.tokens.issue(PREFIX, true);
    lab.edge.script([
        Refusal::Status(503),
        Refusal::AssuranceRequired,
        Refusal::SessionInvalid,
    ]);
    let target = portal_target();
    let mut answers = Vec::new();
    for _ in 0..3 {
        let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
        answers.push(
            connect_head(&mut stream, &target, Some(&token))
                .await
                .unwrap(),
        );
    }
    assert!(answers[0].starts_with("HTTP/1.1 503 ") && !answers[0].contains("X-Sinete"));
    assert!(answers[1].starts_with("HTTP/1.1 403 ") && answers[1].contains("assurance-required"));
    assert!(answers[2].starts_with("HTTP/1.1 403 ") && answers[2].contains("session-invalid"));
    assert_eq!(lab.portal.connections(), 0);
    let mut stream = dial(&lab, Some(lab.pki.device()), ALPN).await.unwrap();
    let head = connect_head(&mut stream, &target, Some(&token))
        .await
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
}
