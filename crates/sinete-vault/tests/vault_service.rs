//! Security properties of the `Vault` gRPC service, with in-memory store,
//! ledger and sessions.

// Test helpers outside `#[test]` functions: unwrap is fine here.
#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair, UnparsedPublicKey};
use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::crypto::{self, LocalKekProvider};
use sinete_core::policy::{EXAMPLE_POLICIES, PolicyEngine};
use sinete_core::signing::KeyAlgorithm;
use sinete_proto::v1::vault_server::Vault;
use sinete_proto::v1::{
    ApplySignedChangeRequest, ListAllowedCertificatesRequest, RequestContext, SignPurpose,
    SignRequest,
};
use sinete_vault::audit::{AuditError, AuditSink, InMemoryAuditSink};
use sinete_vault::service::{Clock, GeoIp, Parts, VaultService};
use sinete_vault::session::{InMemorySessions, Session};
use sinete_vault::store::{InMemoryCertificateStore, StoredCertificate};
use time::{OffsetDateTime, UtcOffset};
use tonic::{Code, Request};

const TOKEN: &str = "session-token-maria";
/// Wednesday 2026-11-25 13:00 UTC, 10:00 in Sao Paulo.
const WEDNESDAY_10H_BRT: i64 = 1_795_611_600;

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

/// 200.0.0.0/8 is Brazil, everything else is the US.
struct TestGeoIp;
impl GeoIp for TestGeoIp {
    fn country(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) if v4.octets()[0] == 200 => Some("BR".into()),
            _ => Some("US".into()),
        }
    }
}

/// A ledger that is down.
#[derive(Default)]
struct FailingAuditSink;
impl AuditSink for FailingAuditSink {
    fn commit(&self, _event: AuditEvent) -> impl Future<Output = Result<u64, AuditError>> + Send {
        std::future::ready(Err(AuditError))
    }
}

struct Keys {
    ecdsa_public: Vec<u8>,
    rsa_public: Vec<u8>,
}

fn store(kek: &LocalKekProvider) -> (InMemoryCertificateStore, Keys) {
    let rng = SystemRandom::new();
    let ec =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ec_pub = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, ec.as_ref())
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let rsa = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let rsa_pub = rsa.public_key().as_ref().to_vec();
    let rsa_der = AsDer::<Pkcs8V1Der<'_>>::as_der(&rsa).unwrap();

    let store = InMemoryCertificateStore::new();
    for (id, groups, alg, public, pkcs8) in [
        (
            "company-ec",
            vec!["company".to_owned()],
            KeyAlgorithm::EcdsaP256,
            ec_pub.clone(),
            ec.as_ref().to_vec(),
        ),
        (
            "company-rsa",
            vec!["company".to_owned()],
            KeyAlgorithm::Rsa,
            rsa_pub.clone(),
            rsa_der.as_ref().to_vec(),
        ),
        (
            "personal",
            vec!["personal".to_owned()],
            KeyAlgorithm::EcdsaP256,
            ec_pub.clone(),
            ec.as_ref().to_vec(),
        ),
    ] {
        store
            .insert(StoredCertificate {
                id: id.into(),
                holder_name: "EMPRESA TESTE LTDA".into(),
                holder_document: "12345678000199".into(),
                serial: "01".into(),
                not_after_unix: WEDNESDAY_10H_BRT + 86_400 * 365,
                groups,
                key_algorithm: alg,
                public_key: public,
                chain: Vec::new(),
                sealed_key: crypto::seal(kek, id, &pkcs8).unwrap(),
            })
            .unwrap();
    }
    (
        store,
        Keys {
            ecdsa_public: ec_pub,
            rsa_public: rsa_pub,
        },
    )
}

fn sessions(now: OffsetDateTime) -> InMemorySessions {
    let sessions = InMemorySessions::new();
    sessions
        .insert(
            &SecretString::from(TOKEN),
            Session {
                user: "maria".into(),
                groups: vec!["fiscal".into()],
                auth_method: "passkey".into(),
                mfa: true,
                authenticated_at: now - time::Duration::minutes(10),
            },
        )
        .unwrap();
    sessions
}

fn service_with<A: AuditSink>(
    audit: A,
    unix_time: i64,
) -> (
    VaultService<InMemoryCertificateStore, A, InMemorySessions>,
    Keys,
) {
    let now = OffsetDateTime::from_unix_timestamp(unix_time).unwrap();
    let kek = LocalKekProvider::generate("local:test").unwrap();
    let (store, keys) = store(&kek);
    let service = VaultService::new(Parts {
        store,
        audit,
        sessions: sessions(now),
        policy: Arc::new(PolicyEngine::new(EXAMPLE_POLICIES).unwrap()),
        kek: Arc::new(kek),
        clock: Arc::new(FixedClock(now)),
        geoip: Arc::new(TestGeoIp),
        utc_offset: UtcOffset::from_hms(-3, 0, 0).unwrap(),
    });
    (service, keys)
}

fn context(source_ip: &str) -> RequestContext {
    RequestContext {
        session_token: TOKEN.into(),
        device_id: "dev-1".into(),
        device_attested: true,
        app_id: "br/ecac".into(),
        host: "cav.receita.fazenda.gov.br".into(),
        source_ip: source_ip.into(),
        trace_id: "trace-1".into(),
    }
}

fn sign_request(certificate_id: &str, algorithm: &str, message: &[u8]) -> SignRequest {
    let alg = if algorithm.ends_with("sha256") {
        &digest::SHA256
    } else {
        &digest::SHA384
    };
    SignRequest {
        context: Some(context("200.1.2.3")),
        certificate_id: certificate_id.into(),
        purpose: SignPurpose::TlsClientAuth as i32,
        algorithm: algorithm.into(),
        digest: digest::digest(alg, message).as_ref().to_vec(),
        process: None,
    }
}

#[tokio::test]
async fn allowed_ecdsa_sign_returns_a_verifiable_signature() {
    let (svc, keys) = service_with(InMemoryAuditSink::new(), WEDNESDAY_10H_BRT);
    let res = svc
        .sign(Request::new(sign_request(
            "company-ec",
            "ecdsa-p256-sha256",
            b"handshake",
        )))
        .await
        .unwrap()
        .into_inner();
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &keys.ecdsa_public)
        .verify(b"handshake", &res.signature)
        .unwrap();
    assert_eq!(res.ledger_seq, 1);
}

#[tokio::test]
async fn allowed_rsa_sign_returns_a_verifiable_signature() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, keys) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    for (alg, verify) in [
        (
            "rsa-pkcs1-sha256",
            &signature::RSA_PKCS1_2048_8192_SHA256 as &dyn signature::VerificationAlgorithm,
        ),
        ("rsa-pss-sha256", &signature::RSA_PSS_2048_8192_SHA256),
        ("rsa-pkcs1-sha384", &signature::RSA_PKCS1_2048_8192_SHA384),
    ] {
        let res = svc
            .sign(Request::new(sign_request("company-rsa", alg, b"hello")))
            .await
            .unwrap()
            .into_inner();
        UnparsedPublicKey::new(verify, &keys.rsa_public)
            .verify(b"hello", &res.signature)
            .unwrap();
    }
    assert_eq!(audit.kinds(), vec![EventKind::CertificateUsed; 3]);
    assert_eq!(audit.verify().unwrap().seq, 3);
}

/// Lets a test keep a handle on the in-memory ledger.
struct SharedSink(Arc<InMemoryAuditSink>);
impl AuditSink for SharedSink {
    fn commit(&self, event: AuditEvent) -> impl Future<Output = Result<u64, AuditError>> + Send {
        self.0.commit(event)
    }
}

#[tokio::test]
async fn denied_policy_returns_permission_denied_and_records_policy_denied() {
    // Saturday 2026-11-28 13:00 UTC: outside business hours.
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT + 3 * 86_400);
    let err = svc
        .sign(Request::new(sign_request(
            "company-ec",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert_eq!(audit.kinds(), vec![EventKind::PolicyDenied]);
    audit.verify().unwrap();
}

#[tokio::test]
async fn forbid_outside_brazil_wins_and_is_recorded() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    for ip in ["8.8.8.8", "", "not-an-ip"] {
        let mut req = sign_request("company-ec", "ecdsa-p256-sha256", b"x");
        req.context = Some(context(ip));
        let err = svc.sign(Request::new(req)).await.unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied, "{ip:?}");
    }
    assert_eq!(audit.kinds(), vec![EventKind::PolicyDenied; 3]);
}

#[tokio::test]
async fn certificate_outside_the_grant_is_denied() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    let err = svc
        .sign(Request::new(sign_request(
            "personal",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    // Unknown ids get the same answer, and are recorded too.
    let err = svc
        .sign(Request::new(sign_request(
            "does-not-exist",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert_eq!(audit.kinds(), vec![EventKind::PolicyDenied; 2]);
}

#[tokio::test]
async fn failing_audit_sink_returns_no_signature() {
    let (svc, _) = service_with(FailingAuditSink, WEDNESDAY_10H_BRT);
    let err = svc
        .sign(Request::new(sign_request(
            "company-ec",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    // A denial that cannot be recorded also fails closed.
    let err = svc
        .sign(Request::new(sign_request(
            "personal",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
}

#[tokio::test]
async fn invalid_session_is_unauthenticated_and_signs_nothing() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    for token in ["", "forged"] {
        let mut req = sign_request("company-ec", "ecdsa-p256-sha256", b"x");
        if let Some(ctx) = req.context.as_mut() {
            ctx.session_token = token.into();
        }
        let err = svc.sign(Request::new(req)).await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
    }
    let mut req = sign_request("company-ec", "ecdsa-p256-sha256", b"x");
    req.context = None;
    assert_eq!(
        svc.sign(Request::new(req)).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    assert!(audit.kinds().is_empty());
}

#[tokio::test]
async fn malformed_requests_are_rejected() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);

    let mut req = sign_request("company-ec", "ecdsa-p256-sha256", b"x");
    req.purpose = SignPurpose::Unspecified as i32;
    assert_eq!(
        svc.sign(Request::new(req)).await.unwrap_err().code(),
        Code::InvalidArgument
    );

    let mut req = sign_request("company-ec", "ecdsa-p256-sha256", b"x");
    req.digest.pop();
    assert_eq!(
        svc.sign(Request::new(req)).await.unwrap_err().code(),
        Code::InvalidArgument
    );

    let req = sign_request("company-ec", "rsa-pkcs1-md5", b"x");
    assert_eq!(
        svc.sign(Request::new(req)).await.unwrap_err().code(),
        Code::InvalidArgument
    );

    // RSA scheme on an ECDSA key.
    let req = sign_request("company-ec", "rsa-pkcs1-sha256", b"x");
    assert_eq!(
        svc.sign(Request::new(req)).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    assert!(!audit.kinds().contains(&EventKind::CertificateUsed));
}

#[tokio::test]
async fn envelope_under_another_kek_does_not_sign() {
    let now = OffsetDateTime::from_unix_timestamp(WEDNESDAY_10H_BRT).unwrap();
    let audit = Arc::new(InMemoryAuditSink::new());
    let sealed_with = LocalKekProvider::generate("local:test").unwrap();
    let (store, _) = store(&sealed_with);
    let svc = VaultService::new(Parts {
        store,
        audit: SharedSink(audit.clone()),
        sessions: sessions(now),
        policy: Arc::new(PolicyEngine::new(EXAMPLE_POLICIES).unwrap()),
        // Same id and version, different key.
        kek: Arc::new(LocalKekProvider::generate("local:test").unwrap()),
        clock: Arc::new(FixedClock(now)),
        geoip: Arc::new(TestGeoIp),
        utc_offset: UtcOffset::from_hms(-3, 0, 0).unwrap(),
    });
    let err = svc
        .sign(Request::new(sign_request(
            "company-ec",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Internal);
    assert!(!audit.kinds().contains(&EventKind::CertificateUsed));
}

#[tokio::test]
async fn list_shows_only_allowed_certificates() {
    let (svc, _) = service_with(InMemoryAuditSink::new(), WEDNESDAY_10H_BRT);
    let res = svc
        .list_allowed_certificates(Request::new(ListAllowedCertificatesRequest {
            context: Some(context("200.1.2.3")),
        }))
        .await
        .unwrap()
        .into_inner();
    let mut ids: Vec<_> = res.certificates.iter().map(|c| c.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["company-ec", "company-rsa"]);

    let res = svc
        .list_allowed_certificates(Request::new(ListAllowedCertificatesRequest {
            context: Some(context("8.8.8.8")),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(res.certificates.is_empty());

    let mut ctx = context("200.1.2.3");
    ctx.session_token = "forged".into();
    let err = svc
        .list_allowed_certificates(Request::new(ListAllowedCertificatesRequest {
            context: Some(ctx),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

#[tokio::test]
async fn apply_signed_change_is_unimplemented() {
    let (svc, _) = service_with(InMemoryAuditSink::new(), WEDNESDAY_10H_BRT);
    let err = svc
        .apply_signed_change(Request::new(ApplySignedChangeRequest {
            change: Vec::new(),
            approvals: Vec::new(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unimplemented);
}
