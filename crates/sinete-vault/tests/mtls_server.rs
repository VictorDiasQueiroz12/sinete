//! The vault process end to end: gRPC over mTLS with per-RPC peer
//! identities, sealed start, unseal over `VaultAdmin`, and `/readyz`.

// Test helpers outside `#[test]` functions: unwrap is fine here.
#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use sinete_core::crypto::KekRef;
use sinete_core::id::ActorId;
use sinete_core::pki::{
    self, CA_LIFETIME, Identity, InternalCa, LEAF_LIFETIME, LeafCertificate, RotatingCert,
};
use sinete_core::policy::{EXAMPLE_POLICIES, PolicyEngine};
use sinete_core::sealed_kek::SealedKekFile;
use sinete_keys::kek::KekSlot;
use sinete_proto::sinete::vault_admin_client::VaultAdminClient;
use sinete_proto::sinete::{ListAllowedCertificatesRequest, SealStatusRequest, UnsealRequest};
use sinete_vault::Config;
use sinete_vault::admin::{AdminError, CertificateAdmin, Imported};
use sinete_vault::audit::InMemoryAuditSink;
use sinete_vault::changes::InMemoryChangeStore;
use sinete_vault::client::{self, admin_client, vault_client};
use sinete_vault::policy::PolicyHandle;
use sinete_vault::server::{TlsMaterial, VaultDeps, VaultServer};
use sinete_vault::service::{SystemClock, UnknownGeoIp};
use sinete_vault::session::InMemorySessions;
use sinete_vault::store::InMemoryCertificateStore;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::Code;
use zeroize::Zeroizing;

struct NoAdmin;
impl CertificateAdmin for NoAdmin {
    fn import(
        &self,
        _: Arc<KekSlot>,
        _: Zeroizing<Vec<u8>>,
        _: SecretString,
        _: Vec<String>,
        _: ActorId,
    ) -> impl Future<Output = Result<Imported, AdminError>> + Send {
        std::future::ready(Err(AdminError::Unavailable))
    }
    fn revoke(
        &self,
        _: String,
        _: String,
        _: ActorId,
    ) -> impl Future<Output = Result<u64, AdminError>> + Send {
        std::future::ready(Err(AdminError::NotFound))
    }
    fn record_rotation(
        &self,
        _: KekRef,
        _: ActorId,
    ) -> impl Future<Output = Result<u64, AdminError>> + Send {
        std::future::ready(Ok(1))
    }
    fn rewrap_all(
        &self,
        _: Arc<KekSlot>,
        _: ActorId,
    ) -> impl Future<Output = Result<u64, AdminError>> + Send {
        std::future::ready(Ok(0))
    }
}

struct Running {
    grpc: SocketAddr,
    health: SocketAddr,
    ca: InternalCa,
    shares: Vec<sinete_core::shamir::Share>,
    _stop: tokio::sync::oneshot::Sender<()>,
    _task: tokio::task::JoinHandle<Result<(), sinete_vault::server::ServeError>>,
}

async fn start() -> Running {
    let ca = InternalCa::generate(OffsetDateTime::now_utc(), CA_LIFETIME).unwrap();
    start_on(ca, "127.0.0.1:0".parse().unwrap()).await
}

async fn start_on(ca: InternalCa, grpc_listen: SocketAddr) -> Running {
    let leaf = leaf(&ca, Identity::Vault);
    let (file, shares) = SealedKekFile::create("sealed:test", 2, 3).unwrap();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        grpc_listen,
        organization: "acme".into(),
        ..Config::default()
    };
    let deps = VaultDeps {
        store: InMemoryCertificateStore::new(),
        audit: Arc::new(InMemoryAuditSink::new()),
        sessions: InMemorySessions::new(),
        changes: InMemoryChangeStore::new(),
        admin: NoAdmin,
        kek: Arc::new(KekSlot::sealed(file, None)),
        policy: Arc::new(PolicyHandle::fixed(
            1,
            PolicyEngine::new(EXAMPLE_POLICIES).unwrap(),
        )),
        policy_source: None,
        clock: Arc::new(SystemClock),
        geoip: Arc::new(UnknownGeoIp),
        tls: TlsMaterial {
            ca: ca.certificate().clone(),
            cert: RotatingCert::new(&leaf).unwrap(),
            reload_from: None,
        },
    };
    let server = VaultServer::bind(config).await.unwrap();
    let grpc = server.grpc_addr().unwrap();
    let health = server.health_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(deps, async move {
        let _ = stopped.await;
    }));
    Running {
        grpc,
        health,
        ca,
        shares,
        _stop: stop,
        _task: task,
    }
}

fn tls_for(
    ca: &InternalCa,
    leaf: &LeafCertificate,
    expected: Identity,
) -> Arc<rustls::ClientConfig> {
    Arc::new(
        pki::client_config(ca.certificate(), RotatingCert::new(leaf).unwrap(), expected).unwrap(),
    )
}

fn leaf(ca: &InternalCa, id: Identity) -> LeafCertificate {
    ca.issue_leaf(id, OffsetDateTime::now_utc(), LEAF_LIFETIME)
        .unwrap()
}

async fn readyz(addr: SocketAddr) -> String {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /readyz HTTP/1.1\r\nHost: vault\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    out.lines().next().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn sealed_start_unseal_and_readiness() {
    let vault = start().await;
    assert!(readyz(vault.health).await.contains("503"));

    let op = leaf(&vault.ca, Identity::Operator);
    let channel = client::connect(vault.grpc, tls_for(&vault.ca, &op, Identity::Vault))
        .await
        .unwrap();
    let mut admin = admin_client(channel);
    let st = admin
        .seal_status(SealStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(st.sealed);
    assert_eq!(st.threshold, 2);
    for (i, share) in vault.shares[..2].iter().enumerate() {
        let r = admin
            .unseal(UnsealRequest {
                share: share.encode().to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.sealed, i == 0);
    }
    assert!(readyz(vault.health).await.contains("200"));
}

#[tokio::test]
async fn runtime_channel_can_call_vault_again_after_restart() {
    let Running {
        grpc,
        ca,
        _stop: stop,
        _task: task,
        ..
    } = start().await;
    let op = leaf(&ca, Identity::Operator);
    let channel =
        client::connect_endpoint("localhost", grpc.port(), tls_for(&ca, &op, Identity::Vault))
            .await
            .unwrap();
    // The runtime clients construct their tonic stub without an explicit origin.
    let mut admin = VaultAdminClient::new(channel.clone());
    assert!(
        admin
            .seal_status(SealStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .sealed
    );

    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(admin.seal_status(SealStatusRequest {}).await.is_err());

    let _restarted = start_on(ca, grpc).await;
    let status = admin
        .seal_status(SealStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(status.sealed);
    let status = VaultAdminClient::new(channel)
        .seal_status(SealStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.threshold, 2);
}

#[tokio::test]
async fn rpcs_are_limited_to_their_peer_identities() {
    let vault = start().await;
    let edge = leaf(&vault.ca, Identity::Edge);
    let channel = client::connect(vault.grpc, tls_for(&vault.ca, &edge, Identity::Vault))
        .await
        .unwrap();
    // The edge may list (it reaches the service: the session is invalid).
    let err = vault_client(channel.clone())
        .list_allowed_certificates(ListAllowedCertificatesRequest { context: None })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    // But it may not unseal or read the seal status.
    let err = admin_client(channel)
        .seal_status(SealStatusRequest {})
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn wrong_ca_wrong_identity_and_expired_are_rejected() {
    let vault = start().await;
    let call = |tls: Arc<rustls::ClientConfig>| async move {
        let channel =
            tokio::time::timeout(Duration::from_secs(5), client::connect(vault.grpc, tls))
                .await
                .unwrap()?;
        let r = admin_client(channel)
            .seal_status(SealStatusRequest {})
            .await;
        Ok::<_, Box<dyn std::error::Error>>(r.is_ok())
    };

    // Operator leaf from another CA: the vault refuses the client cert.
    let rogue = InternalCa::generate(OffsetDateTime::now_utc(), CA_LIFETIME).unwrap();
    let foreign = leaf(&rogue, Identity::Operator);
    let tls = Arc::new(
        pki::client_config(
            vault.ca.certificate(),
            RotatingCert::new(&foreign).unwrap(),
            Identity::Vault,
        )
        .unwrap(),
    );
    assert!(!call(tls).await.unwrap_or(false));

    // Expired operator leaf.
    let old = vault
        .ca
        .issue_leaf(
            Identity::Operator,
            OffsetDateTime::now_utc() - time::Duration::days(2),
            LEAF_LIFETIME,
        )
        .unwrap();
    assert!(
        !call(tls_for(&vault.ca, &old, Identity::Vault))
            .await
            .unwrap_or(false)
    );

    // A client expecting another server identity refuses the vault.
    let op = leaf(&vault.ca, Identity::Operator);
    assert!(
        !call(tls_for(&vault.ca, &op, Identity::Console))
            .await
            .unwrap_or(false)
    );

    // A client that trusts another CA refuses the vault.
    let tls = Arc::new(
        pki::client_config(
            rogue.certificate(),
            RotatingCert::new(&op).unwrap(),
            Identity::Vault,
        )
        .unwrap(),
    );
    assert!(!call(tls).await.unwrap_or(false));

    // The right material works.
    assert!(
        call(tls_for(&vault.ca, &op, Identity::Vault))
            .await
            .unwrap()
    );
}
