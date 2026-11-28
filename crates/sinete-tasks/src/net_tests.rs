//! Tests of the S3, TSA and OTLP clients against the in-process fakes in
//! [`crate::testing`].

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use bytes::Bytes;
use http::StatusCode;
use secrecy::SecretString;
use sinete_core::tsa::{self, TimeStampRequest};
use sinete_db::export::ExportRow;
use time::OffsetDateTime;

use crate::TaskError;
use crate::export::{Exporter, OtlpDestination};
use crate::http::{ClientIdentity, HttpClient, Roots, TlsOptions};
use crate::s3::{Credentials, S3Client, S3Config, S3Error};
use crate::testing::{fake_otlp, fake_s3, fake_tsa};
use crate::tsa_client::{HttpTsaClient, TsaClient};
use crate::upload::{ContentUploader, UploaderConfig};

/// A database handle that never connects (for code paths that do not
/// touch the database).
pub(crate) fn lazy_db() -> sinete_db::Db {
    sinete_db::Db::from_pool(
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap(),
    )
}

/// A plain-HTTP loopback client.
pub(crate) fn loopback_client() -> HttpClient {
    HttpClient::new(&TlsOptions::default())
        .unwrap()
        .allow_plain_http_on_loopback()
}

/// An S3 client for the fake at `addr`.
pub(crate) fn s3_client(addr: SocketAddr, secret: &str) -> S3Client {
    S3Client::new(
        loopback_client(),
        S3Config {
            endpoint: format!("http://{addr}").parse().unwrap(),
            region: "sa-east-1".into(),
            bucket: "audit".into(),
            path_style: true,
            credentials: Credentials {
                access_key_id: "AKIDTEST".into(),
                secret_access_key: SecretString::from(secret.to_owned()),
                session_token: None,
            },
        },
    )
    .unwrap()
}

#[tokio::test]
async fn s3_put_is_signed_checksummed_and_locked() {
    let (addr, state) = fake_s3("s3cr3t", true).await;
    let s3 = s3_client(addr, "s3cr3t");
    assert!(s3.object_lock_enabled().await.unwrap());

    let body = Bytes::from_static(b"ciphertext");
    let mut sha = [0u8; 32];
    sha.copy_from_slice(digest::digest(&digest::SHA256, &body).as_ref());
    let until = OffsetDateTime::now_utc() + Duration::from_hours(24);
    let out = s3
        .put_locked(
            "sessions/a b.bin",
            body.clone(),
            &sha,
            "application/octet-stream",
            until,
        )
        .await
        .unwrap();
    assert_eq!(out.version_id.as_deref(), Some("v1"));
    let s = state.lock().unwrap();
    let obj = &s.objects["/audit/sessions/a%20b.bin"];
    assert_eq!(obj.body, body);
    assert_eq!(obj.headers["x-amz-object-lock-mode"], "COMPLIANCE");
    assert!(
        obj.headers["x-amz-object-lock-retain-until-date"]
            .to_str()
            .unwrap()
            .ends_with('Z')
    );
    assert_eq!(s.rejected, 0);
}

#[tokio::test]
async fn s3_rejects_wrong_secret_and_wrong_checksum() {
    let (addr, state) = fake_s3("s3cr3t", true).await;
    let bad = s3_client(addr, "other");
    assert!(matches!(
        bad.object_lock_enabled().await,
        Err(S3Error::Status { status: 403, .. })
    ));
    let good = s3_client(addr, "s3cr3t");
    let r = good
        .put_locked(
            "k",
            Bytes::from_static(b"x"),
            &[0; 32],
            "a/b",
            OffsetDateTime::now_utc(),
        )
        .await;
    assert!(matches!(r, Err(S3Error::Status { status: 400, .. })));
    assert_eq!(state.lock().unwrap().objects.len(), 0);
}

#[tokio::test]
async fn s3_server_errors_are_not_confirmations() {
    let (addr, state) = fake_s3("s3cr3t", true).await;
    state.lock().unwrap().fail_puts = 1;
    let s3 = s3_client(addr, "s3cr3t");
    let body = Bytes::from_static(b"x");
    let mut sha = [0u8; 32];
    sha.copy_from_slice(digest::digest(&digest::SHA256, &body).as_ref());
    let now = OffsetDateTime::now_utc();
    assert!(matches!(
        s3.put_locked("k", body.clone(), &sha, "a/b", now).await,
        Err(S3Error::Status { status: 503, .. })
    ));
    assert!(s3.put_locked("k", body, &sha, "a/b", now).await.is_ok());
}

#[tokio::test]
async fn uploader_refuses_a_bucket_without_object_lock() {
    let (addr, _) = fake_s3("s3cr3t", false).await;
    let s3 = s3_client(addr, "s3cr3t");
    assert!(!s3.object_lock_enabled().await.unwrap());
    let up = ContentUploader::new(lazy_db(), s3, UploaderConfig::new(Duration::from_secs(60)));
    assert!(matches!(
        up.ensure_object_lock().await,
        Err(TaskError::ObjectLockDisabled)
    ));
    assert!(matches!(
        up.run(std::future::pending()).await,
        Err(TaskError::ObjectLockDisabled)
    ));
}

#[tokio::test]
async fn tsa_client_round_trip() {
    let test_tsa = Arc::new(crate::verify::tests::TestTsa::new());
    let addr = fake_tsa(test_tsa.clone()).await;
    let client = HttpTsaClient::new(
        loopback_client(),
        format!("http://{addr}/tsa").parse().unwrap(),
    );
    let req = TimeStampRequest::new([3; 32]).unwrap();
    let resp = client.timestamp(req.to_der().unwrap()).await.unwrap();
    let v = tsa::verify_response(&resp, &req, &test_tsa.trust()).unwrap();
    assert!(v.gen_time.unix_seconds > 1_700_000_000);
}

fn rows(n: u64) -> Vec<ExportRow> {
    crate::verify::tests::chain(n)
        .into_iter()
        .map(|e| ExportRow {
            chain: "main".into(),
            seq: e.seq,
            event_id: e.id,
            kind: "sinete.certificate.used".into(),
            prev_hash: e.prev,
            hash: e.hash,
            payload: e.payload().to_vec(),
            recorded_at: OffsetDateTime::now_utc(),
        })
        .collect()
}

fn exporter(
    http: HttpClient,
    url: &str,
    headers: Vec<(http::HeaderName, SecretString)>,
) -> Exporter {
    let mut d = OtlpDestination::new("siem", url.parse().unwrap());
    d.headers = headers;
    Exporter::new(lazy_db(), http, d, "main", vec!["siem".into()])
}

#[tokio::test]
async fn otlp_delivery_succeeds_only_on_full_acceptance() {
    let (addr, state) = fake_otlp().await;
    state.lock().unwrap().require_header = Some(("x-api-key".into(), "k3y".into()));
    let url = format!("http://{addr}/v1/logs");
    let ok = exporter(
        loopback_client(),
        &url,
        vec![(
            http::HeaderName::from_static("x-api-key"),
            SecretString::from("k3y"),
        )],
    );
    ok.deliver(&rows(3)).await.unwrap();
    {
        let s = state.lock().unwrap();
        let recs = &s.requests[0].resource_logs[0].scope_logs[0].log_records;
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].event_name, "sinete.certificate.used");
    }

    // Missing API key: 401.
    let no_key = exporter(loopback_client(), &url, Vec::new());
    assert!(matches!(
        no_key.deliver(&rows(1)).await,
        Err(TaskError::Otlp { status: 401 })
    ));

    // Partial success counts as failure: nothing may be lost.
    state.lock().unwrap().reject = 1;
    assert!(matches!(
        ok.deliver(&rows(2)).await,
        Err(TaskError::Otlp { status: 200 })
    ));
    state.lock().unwrap().reject = 0;

    state.lock().unwrap().status = Some(StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(
        ok.deliver(&rows(1)).await,
        Err(TaskError::Otlp { status: 503 })
    ));
}

/// The console spawns the tasks with `tokio::spawn`: their futures must be
/// `Send + 'static`.
#[tokio::test]
async fn task_futures_are_send() {
    fn assert_send<T: Send + 'static>(_: &T) {}
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let up = ContentUploader::new(
        lazy_db(),
        s3_client(addr, "x"),
        UploaderConfig::new(Duration::ZERO),
    );
    let f = up.run(std::future::pending());
    assert_send(&f);
    let ex = exporter(loopback_client(), "http://127.0.0.1:1/v1/logs", Vec::new());
    let f = ex.run(std::future::pending());
    assert_send(&f);
    let tsa = crate::verify::tests::TestTsa::new();
    let (signer, _) = crate::signer::LocalP256Signer::generate("k").unwrap();
    let cp = crate::checkpoint::Checkpointer::new(
        lazy_db(),
        Arc::new(signer),
        Arc::new(HttpTsaClient::new(
            loopback_client(),
            "http://127.0.0.1:1/".parse().unwrap(),
        )),
        s3_client(addr, "x"),
        crate::checkpoint::CheckpointerConfig::new("main", Duration::ZERO, tsa.trust()),
    );
    let f = cp.run(std::future::pending());
    assert_send(&f);
}

struct Pki {
    ca_pem: String,
    ca_der: rustls_pki_types::CertificateDer<'static>,
    server_chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    server_key: rustls_pki_types::PrivateKeyDer<'static>,
    client_pem: (String, String),
}

fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    let client_key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let client = cp.signed_by(&client_key, &issuer).unwrap();
    Pki {
        ca_pem: ca_cert.pem(),
        ca_der: ca_cert.der().clone(),
        server_chain: vec![server.der().clone()],
        server_key: rustls_pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        client_pem: (client.pem(), client_key.serialize_pem()),
    }
}

/// The fake OTLP receiver behind TLS that requires a client certificate.
async fn mtls_otlp(p: &Pki) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(p.ca_der.clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(p.server_chain.clone(), p.server_key.clone_key())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (plain, _) = fake_otlp().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Terminate TLS and forward the bytes to the plain fake.
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(plain).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn otlp_over_mutual_tls() {
    let p = pki();
    let addr = mtls_otlp(&p).await;
    let url = format!("https://localhost:{}/v1/logs", addr.port());
    let with_cert = HttpClient::new(&TlsOptions {
        roots: Roots::Pem(p.ca_pem.clone().into_bytes()),
        identity: Some(ClientIdentity::from_pem(
            p.client_pem.0.clone().into_bytes(),
            p.client_pem.1.clone().into_bytes(),
        )),
    })
    .unwrap();
    exporter(with_cert, &url, Vec::new())
        .deliver(&rows(1))
        .await
        .unwrap();

    let without = HttpClient::new(&TlsOptions {
        roots: Roots::Pem(p.ca_pem.clone().into_bytes()),
        identity: None,
    })
    .unwrap();
    assert!(
        exporter(without, &url, Vec::new())
            .deliver(&rows(1))
            .await
            .is_err()
    );

    // The server's CA is not trusted by default.
    let mozilla = HttpClient::new(&TlsOptions::default()).unwrap();
    assert!(matches!(
        exporter(mozilla, &url, Vec::new()).deliver(&rows(1)).await,
        Err(TaskError::Http(_))
    ));
}
