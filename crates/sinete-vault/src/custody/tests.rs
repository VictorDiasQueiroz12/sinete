#![allow(clippy::unwrap_used)]

use std::path::Path;

use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_rustls::TlsConnector;

use super::*;

const PUBLIC_ORIGIN: &str = "https://console.example.test";
const LEGACY_ORIGIN: &str = "https://vault.example.test";

#[test]
fn custody_gateway_requires_an_exact_canonical_https_origin() {
    assert!(validate_origins(PUBLIC_ORIGIN, PUBLIC_ORIGIN, true).is_ok());
    assert!(validate_origins(PUBLIC_ORIGIN, LEGACY_ORIGIN, false).is_ok());
    assert!(validate_origins(PUBLIC_ORIGIN, PUBLIC_ORIGIN, false).is_err());
    assert!(validate_origins(PUBLIC_ORIGIN, LEGACY_ORIGIN, true).is_err());
    let other_port = "https://console.example.test:8443";
    assert!(validate_origins(PUBLIC_ORIGIN, other_port, true).is_err());
    assert!(validate_origins(PUBLIC_ORIGIN, other_port, false).is_err());
    for origin in [
        "http://console.example.test",
        "https://CONSOLE.example.test",
        "https://console.example.test:0",
        "https://console.example.test:443",
        "https://console.example.test/",
        "https://console.example.test?test=1",
    ] {
        assert!(validate_origins(origin, origin, true).is_err());
    }
}

fn custody_config(extra: &str) -> CustodyConfig {
    toml::from_str(&format!(
        r#"
        database_url_file = "/test/database-url"
        kek_path = "/test/wrapping-key"
        kek_id = "fbb33842-0676-49ed-82e5-716201c442db"
        cert_path = "/test/custody.pem"
        key_path = "/test/custody.key"
        console_origin = "https://console.example.test"
        public_origin = "https://console.example.test"
        {extra}
        "#
    ))
    .unwrap()
}

#[test]
fn the_database_pool_defaults_to_ten_connections_and_follows_the_setting() {
    let default = custody_config("");
    assert_eq!(default.database_max_connections, 10);
    assert_eq!(pool_options(&default).get_max_connections(), 10);
    let configured = custody_config("database_max_connections = 25");
    assert_eq!(pool_options(&configured).get_max_connections(), 25);
}

#[test]
fn browser_login_routes_get_half_the_pool_and_at_least_one_connection() {
    for (pool, permits) in [(1, 1), (2, 1), (3, 1), (10, 5), (11, 5), (100, 50)] {
        assert_eq!(browser_permits(pool), permits, "{pool}");
    }
}

#[test]
fn oidc_inputs_come_from_the_settings_or_the_vaults_own_variables() {
    let paths = |files: Option<OidcFiles>| files.map(|files| (files.policy, files.ca));
    let unset = custody_config("");
    assert!(oidc_files_from(&unset, None, None).is_none());
    assert!(oidc_files_from(&unset, Some(OsString::new()), None).is_none());
    // Without a policy there is nothing to enable, whatever the CA says.
    assert!(oidc_files_from(&unset, None, Some("/env/ca.pem".into())).is_none());

    let from_env = oidc_files_from(
        &unset,
        Some("/env/policy.toml".into()),
        Some("/env/ca.pem".into()),
    );
    assert_eq!(
        paths(from_env),
        Some((
            PathBuf::from("/env/policy.toml"),
            Some(PathBuf::from("/env/ca.pem"))
        ))
    );
    let empty_ca = oidc_files_from(
        &unset,
        Some("/env/policy.toml".into()),
        Some(OsString::new()),
    );
    assert_eq!(
        paths(empty_ca),
        Some((PathBuf::from("/env/policy.toml"), None))
    );

    let set =
        custody_config("oidc_config_file = \"/etc/policy.toml\"\noidc_ca_file = \"/etc/ca.pem\"");
    let from_file = oidc_files_from(
        &set,
        Some("/env/policy.toml".into()),
        Some("/env/ca.pem".into()),
    );
    assert_eq!(
        paths(from_file),
        Some((
            PathBuf::from("/etc/policy.toml"),
            Some(PathBuf::from("/etc/ca.pem"))
        ))
    );
}

#[test]
fn the_login_code_reads_no_environment_variable() {
    // The Vault must not read the console's OIDC variables, or any other: the
    // inputs reach the login code as paths from `CustodyConfig`.
    for (file, source) in [
        ("login/oidc.rs", include_str!("../login/oidc.rs")),
        (
            "login/oidc/settings.rs",
            include_str!("../login/oidc/settings.rs"),
        ),
        ("login/fetch.rs", include_str!("../login/fetch.rs")),
        ("login/session.rs", include_str!("../login/session.rs")),
        ("login/store.rs", include_str!("../login/store.rs")),
        ("custody/login_http.rs", include_str!("login_http.rs")),
    ] {
        assert!(!source.contains(concat!("env", "::var")), "{file}");
        assert!(
            !source.contains(concat!("SINETE_CONSOLE", "_OIDC")),
            "{file}"
        );
    }
}

pub(super) struct TestMount(pub(super) PathBuf);

impl TestMount {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(format!("sinete-custody-{}", Uuid::now_v7()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestMount {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ca(name: &str) -> (Certificate, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    (params.self_signed(&key).unwrap(), Issuer::new(params, key))
}

fn client(
    server_ca: &Certificate,
    identity: Option<(&Issuer<'_, KeyPair>, &[&str])>,
) -> TlsConnector {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(server_ca.der().clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = if let Some((issuer, names)) = identity {
        let mut params =
            CertificateParams::new(names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, issuer).unwrap();
        builder
            .with_client_auth_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap()
    } else {
        builder.with_no_client_auth()
    };
    TlsConnector::from(Arc::new(config))
}

async fn request(
    address: SocketAddr,
    tls: &TlsConnector,
    method: &str,
    path: &str,
    headers: &str,
) -> io::Result<String> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = TcpStream::connect(address).await?;
        let mut stream = tls
            .connect(ServerName::try_from("localhost").unwrap(), socket)
            .await?;
        stream
            .write_all(
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await?;
        Ok(reply)
    })
    .await?
}

fn test_state(path: &Path, gateway_mode: bool, db: sqlx::PgPool) -> Arc<Custody> {
    let kek = path.join("test-kek");
    fs::write(&kek, [7_u8; 32]).unwrap();
    Arc::new(Custody {
        db,
        vault: Arc::new(LocalA1Vault::from_mounted_kek(Uuid::now_v7(), &kek).unwrap()),
        console_origin: HeaderValue::from_static(PUBLIC_ORIGIN),
        vault_origin: HeaderValue::from_static(if gateway_mode {
            PUBLIC_ORIGIN
        } else {
            LEGACY_ORIGIN
        }),
        gateway_mode,
        agent_mode: false,
        in_flight: Arc::new(Semaphore::new(2)),
        login: None,
        login_permits: Arc::new(Semaphore::new(1)),
        approval_permits: Arc::new(Semaphore::new(1)),
    })
}

fn test_router(path: &Path, gateway_mode: bool) -> axum::Router {
    let db = PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused_in_custody_http_tests")
        .unwrap();
    http::router(test_state(path, gateway_mode, db))
}

async fn start_server(
    config: axum_server::tls_rustls::RustlsConfig,
    app: axum::Router,
) -> (
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(tls::serve(listener, config, app, async move {
        let _ = stopped.await;
    }));
    (address, stop, server)
}

#[tokio::test]
async fn custody_https_enforces_client_identities_routes_and_exact_origin() {
    let mounts = TestMount::new();
    let (server_ca, server_issuer) = ca("server");
    let (client_ca, client_issuer) = ca("clients");
    let (_, foreign_issuer) = ca("foreign");
    let server_key = KeyPair::generate().unwrap();
    let server_cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&server_key, &server_issuer)
        .unwrap();
    let cert = mounts.0.join("server.pem");
    let key = mounts.0.join("server.key");
    let client_roots = mounts.0.join("clients.pem");
    fs::write(&cert, server_cert.pem()).unwrap();
    fs::write(&key, Zeroizing::new(server_key.serialize_pem()).as_bytes()).unwrap();
    assert!(tls::load(&cert, &key, Some(&client_roots)).is_err());
    fs::write(&client_roots, b"invalid CA").unwrap();
    assert!(tls::load(&cert, &key, Some(&client_roots)).is_err());
    fs::write(&client_roots, client_ca.pem()).unwrap();

    let (address, stop, server) = start_server(
        tls::load(&cert, &key, Some(&client_roots)).unwrap(),
        test_router(&mounts.0, true),
    )
    .await;
    let none = client(&server_ca, None);
    let foreign = client(
        &server_ca,
        Some((&foreign_issuer, &["sinete-custody-gateway"])),
    );
    for identity in [&none, &foreign] {
        for (method, path) in [
            ("GET", "/livez"),
            ("GET", "/a1/upload"),
            ("POST", "/a1"),
            ("POST", "/a1/delete"),
        ] {
            assert!(request(address, identity, method, path, "").await.is_err());
        }
    }

    assert_gateway_routes(address, &server_ca, &client_issuer).await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();

    let (address, stop, server) = start_server(
        tls::load(&cert, &key, None).unwrap(),
        test_router(&mounts.0, false),
    )
    .await;
    let reply = request(
        address,
        &none,
        "OPTIONS",
        "/a1",
        &format!("Origin: {PUBLIC_ORIGIN}\r\nAccess-Control-Request-Method: POST\r\n"),
    )
    .await
    .unwrap()
    .to_ascii_lowercase();
    assert!(reply.starts_with("http/1.1 204 "));
    assert!(reply.contains(&format!("access-control-allow-origin: {PUBLIC_ORIGIN}")));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

async fn assert_gateway_routes(
    address: SocketAddr,
    server_ca: &Certificate,
    client_issuer: &Issuer<'_, KeyPair>,
) {
    let gateway = client(
        server_ca,
        Some((client_issuer, &["sinete-custody-gateway"])),
    );
    let console = client(
        server_ca,
        Some((client_issuer, &["sinete-custody-console"])),
    );
    let ambiguous = client(
        server_ca,
        Some((
            client_issuer,
            &["sinete-custody-gateway", "sinete-custody-console"],
        )),
    );
    let origin = format!("Origin: {PUBLIC_ORIGIN}\r\n");
    let foreign_origin = format!("Origin: {LEGACY_ORIGIN}\r\n");
    let duplicate_origin = origin.repeat(2);
    for (identity, method, path, headers, status) in [
        (&gateway, "GET", "/livez", "", 200),
        (&gateway, "GET", "/a1/upload", "", 200),
        (&gateway, "GET", "/a1/upload.js", "", 200),
        (&gateway, "GET", "/a1/upload.css", "", 200),
        (&gateway, "GET", "/a1/upload/", "", 404),
        (&gateway, "HEAD", "/a1/upload", "", 405),
        (&gateway, "OPTIONS", "/a1", "", 405),
        (&gateway, "POST", "/a1", "", 403),
        (&gateway, "POST", "/a1", foreign_origin.as_str(), 403),
        (&gateway, "POST", "/a1", duplicate_origin.as_str(), 403),
        (&gateway, "POST", "/a1", origin.as_str(), 401),
        (&console, "POST", "/a1", origin.as_str(), 403),
        (&console, "GET", "/a1/upload", "", 403),
        (&gateway, "POST", "/a1/delete", origin.as_str(), 403),
        (&console, "POST", "/a1/delete", origin.as_str(), 401),
        (&console, "POST", "/a1/delete", "", 403),
        (&ambiguous, "GET", "/livez", "", 403),
    ] {
        let reply = request(address, identity, method, path, headers)
            .await
            .unwrap();
        assert!(
            reply.starts_with(&format!("HTTP/1.1 {status} ")),
            "{method} {path}: {reply}"
        );
        assert!(
            !reply
                .to_ascii_lowercase()
                .contains("access-control-allow-origin:")
        );
    }
}

#[cfg(sinete_db_tests)]
#[derive(sqlx::FromRow)]
struct ImportedRecord {
    id: Uuid,
    organization_id: Uuid,
    version_id: Uuid,
    certificate_der: Vec<u8>,
    envelope: Vec<u8>,
}

#[cfg(sinete_db_tests)]
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn custody_gateway_imports_real_pkcs12_once_and_records_the_ledger(pool: sqlx::PgPool) {
    use ::aws_lc_rs::digest::{SHA256, digest};
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use axum_server::tls::TlsInfo;
    use sinete_core::audit::{EventKind, decode};
    use tower::ServiceExt as _;

    use sinete_keys::a1::{CertificateContext, SignRequest, SignatureScheme, synthetic_pkcs12};
    use store::tests::{seed_create_grant, vault_pool};

    let mounts = TestMount::new();
    let state = test_state(&mounts.0, true, vault_pool(&pool).await);
    let app = http::router(Arc::clone(&state));
    let (pfx, password) = synthetic_pkcs12();
    let password_len = u16::try_from(password.len()).unwrap();
    let mut payload = Zeroizing::new(Vec::with_capacity(2 + password.len() + pfx.len()));
    payload.extend_from_slice(&password_len.to_be_bytes());
    payload.extend_from_slice(password.as_bytes());
    payload.extend_from_slice(pfx);

    let key = KeyPair::generate().unwrap();
    let gateway = CertificateParams::new(vec!["sinete-custody-gateway".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    // Simulate the TLS extension supplied to the router after the handshake.
    let mut connection = TlsInfo::default();
    connection.peer_certificates.push(gateway.der().to_vec());
    let connection = Arc::new(connection);

    let proof = "ab".repeat(32);
    let grant = seed_create_grant(&pool, digest(&SHA256, proof.as_bytes()).as_ref()).await;
    let submit = || {
        Request::post("/a1")
            .header(header::ORIGIN, PUBLIC_ORIGIN)
            .header(header::AUTHORIZATION, format!("Bearer {proof}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .extension(Arc::clone(&connection))
            .body(Body::from(payload.to_vec()))
            .unwrap()
    };
    let response = app.clone().oneshot(submit()).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::NO_CONTENT,
        "upload rejection: {:?}",
        response.headers().get("x-sinete-a1-error")
    );
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    assert_eq!(
        app.oneshot(submit()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let records: Vec<ImportedRecord> = sqlx::query_as(
        "SELECT id, organization_id, version_id, certificate_der, envelope
         FROM custody.vault_a1_inventory",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.organization_id, grant.organization);
    assert_ne!(record.id, record.version_id);
    assert!(
        state
            .vault
            .sign_authorized(
                SignRequest {
                    context: CertificateContext {
                        organization_id: record.organization_id,
                        certificate_id: record.version_id,
                    },
                    scheme: SignatureScheme::RsaPkcs1Sha256,
                    digest: &[42; 32],
                },
                &record.certificate_der,
                &record.envelope,
                |_, _| true,
            )
            .is_ok()
    );

    let entries: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT payload FROM public.ledger_entries WHERE chain = 'main'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(entries.len(), 1);
    let event = decode(&entries[0]).unwrap();
    assert_eq!(event.kind, Some(EventKind::RuleChanged));
    assert_eq!(event.actor.as_str(), format!("user:{}", grant.user));
    assert_eq!(event.get("action"), Some("vault.a1.imported"));
    assert_eq!(
        event.get("organization_id"),
        Some(record.organization_id.to_string().as_str())
    );
    assert_eq!(
        event.get("certificate_id"),
        Some(record.id.to_string().as_str())
    );
    // Model the first startup after upgrading a database populated by legacy intake.
    store::establish_kek(&state.db, &state.vault).await.unwrap();
}
