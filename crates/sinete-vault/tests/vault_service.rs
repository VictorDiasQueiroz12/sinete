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
use sinete_core::change::{
    A1UsageChange, A1UsageConfirmation, CERTIFICATE_IMPORT, CONTENT_ACCESS, Change, PasskeyChange,
    RULE_SET,
};
use sinete_core::crypto::{self, LocalKekProvider};
use sinete_core::policy::{EXAMPLE_POLICIES, PolicyEngine};
use sinete_core::signing::KeyAlgorithm;
use sinete_core::webauthn::{AdminCredential, RelyingParty, base64url};
use sinete_keys::kek::KekSlot;
use sinete_proto::sinete::WebAuthnAssertion;
use sinete_proto::sinete::vault_server::Vault;
use sinete_proto::sinete::{
    ApplySignedChangeRequest, ListAllowedCertificatesRequest, RequestContext, SignPurpose,
    SignRequest,
};
use sinete_vault::audit::{AuditError, AuditSink, InMemoryAuditSink};
use sinete_vault::changes::{ApprovalSettings, InMemoryChangeStore};
use sinete_vault::policy::PolicyHandle;
use sinete_vault::service::{Clock, GeoIp, Parts, VaultService};
use sinete_vault::session::{InMemorySessions, Session, SessionError, SessionVerifier};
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

fn store(kek: &dyn sinete_core::crypto::KekProvider) -> (InMemoryCertificateStore, Keys) {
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

type Service<A, V = InMemorySessions> =
    VaultService<InMemoryCertificateStore, A, V, Arc<InMemoryChangeStore>>;

const RP_ID: &str = "sinete.example.com";
const ORIGIN: &str = "https://sinete.example.com";

fn approvals() -> ApprovalSettings {
    ApprovalSettings {
        org: "acme".into(),
        rp: RelyingParty {
            id: RP_ID.into(),
            origins: vec![ORIGIN.into()],
        },
        required: 2,
    }
}

fn parts<A: AuditSink, V: SessionVerifier>(
    audit: A,
    sessions: V,
    unix_time: i64,
    kek: Arc<KekSlot>,
    store: InMemoryCertificateStore,
    changes: Arc<InMemoryChangeStore>,
) -> Parts<InMemoryCertificateStore, A, V, Arc<InMemoryChangeStore>> {
    let now = OffsetDateTime::from_unix_timestamp(unix_time).unwrap();
    Parts {
        store,
        audit,
        sessions,
        changes,
        approvals: approvals(),
        policy: Arc::new(PolicyHandle::fixed(
            0,
            PolicyEngine::new(EXAMPLE_POLICIES).unwrap(),
        )),
        kek,
        clock: Arc::new(FixedClock(now)),
        geoip: Arc::new(TestGeoIp),
        utc_offset: UtcOffset::from_hms(-3, 0, 0).unwrap(),
    }
}

fn service_with<A: AuditSink>(audit: A, unix_time: i64) -> (Service<A>, Keys) {
    let (svc, keys, _) = service_with_changes(audit, unix_time);
    (svc, keys)
}

fn service_with_changes<A: AuditSink>(
    audit: A,
    unix_time: i64,
) -> (Service<A>, Keys, Arc<InMemoryChangeStore>) {
    let now = OffsetDateTime::from_unix_timestamp(unix_time).unwrap();
    let kek = LocalKekProvider::generate("local:test").unwrap();
    let (store, keys) = store(&kek);
    let changes = Arc::new(InMemoryChangeStore::new());
    let service = VaultService::new(parts(
        audit,
        sessions(now),
        unix_time,
        Arc::new(KekSlot::unsealed(Arc::new(kek))),
        store,
        Arc::clone(&changes),
    ));
    (service, keys, changes)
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

fn oidc_member_sessions(now: OffsetDateTime) -> InMemorySessions {
    let sessions = InMemorySessions::new();
    for (token, user, mfa, minutes) in [
        ("oidc-member", "maria", false, 1),
        ("oidc-stale", "maria", true, 10),
        ("oidc-recent", "maria", true, 2),
        ("oidc-peer", "bruno", true, 2),
    ] {
        sessions
            .insert(
                &SecretString::from(token),
                Session {
                    user: user.into(),
                    groups: vec!["members".into()],
                    auth_method: "oidc".into(),
                    mfa,
                    authenticated_at: now - time::Duration::minutes(minutes),
                },
            )
            .unwrap();
    }
    sessions
}

#[tokio::test]
async fn scoped_signing_rules_can_require_recent_mfa_per_application() {
    let now = OffsetDateTime::from_unix_timestamp(WEDNESDAY_10H_BRT).unwrap();
    let kek = LocalKekProvider::generate("local:test").unwrap();
    let (store, keys) = store(&kek);
    let audit = Arc::new(InMemoryAuditSink::new());
    let mut parts = parts(
        SharedSink(audit.clone()),
        oidc_member_sessions(now),
        WEDNESDAY_10H_BRT,
        Arc::new(KekSlot::unsealed(Arc::new(kek))),
        store,
        Arc::new(InMemoryChangeStore::new()),
    );
    parts.policy = Arc::new(PolicyHandle::fixed(
        1,
        PolicyEngine::new(
            r#"
            permit (
                principal == User::"maria",
                action == Action::"tls_client_auth",
                resource == Certificate::"company-ec"
            ) when { context.app == App::"br/ecac" };
            permit (
                principal == User::"maria",
                action == Action::"tls_client_auth",
                resource == Certificate::"company-ec"
            ) when {
                context.app == App::"br/esocial" &&
                context.auth.mfa &&
                context.auth.age_minutes < 5
            };
            "#,
        )
        .unwrap(),
    ));
    let service = VaultService::new(parts);
    let message = b"synthetic TLS transcript";
    let request = |token: &str, cert: &str, app: &str, purpose: SignPurpose| {
        let mut request = sign_request(cert, "ecdsa-p256-sha256", message);
        let context = request.context.as_mut().unwrap();
        context.session_token = token.into();
        context.app_id = app.into();
        context.host = match app {
            "br/ecac" => "cav.receita.fazenda.gov.br",
            "br/esocial" => "login.esocial.gov.br",
            _ => "other.example.invalid",
        }
        .into();
        request.purpose = purpose as i32;
        Request::new(request)
    };
    let verify = UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &keys.ecdsa_public);
    let tls = SignPurpose::TlsClientAuth;
    let plain = service
        .sign(request("oidc-member", "company-ec", "br/ecac", tls))
        .await
        .unwrap()
        .into_inner();
    verify.verify(message, &plain.signature).unwrap();
    assert_eq!(plain.ledger_seq, 1);

    for (token, cert, app, purpose) in [
        ("oidc-member", "company-ec", "br/esocial", tls),
        ("oidc-stale", "company-ec", "br/esocial", tls),
        ("oidc-peer", "company-ec", "br/ecac", tls),
        ("oidc-recent", "personal", "br/ecac", tls),
        ("oidc-recent", "company-ec", "br/other", tls),
        (
            "oidc-recent",
            "company-ec",
            "br/ecac",
            SignPurpose::Document,
        ),
    ] {
        let denied = service
            .sign(request(token, cert, app, purpose))
            .await
            .unwrap_err();
        assert_eq!(denied.code(), Code::PermissionDenied);
    }
    let confirmed = service
        .sign(request("oidc-recent", "company-ec", "br/esocial", tls))
        .await
        .unwrap()
        .into_inner();
    verify.verify(message, &confirmed.signature).unwrap();
    assert_eq!(confirmed.ledger_seq, 8);
    let mut expected = vec![EventKind::CertificateUsed];
    expected.extend([EventKind::PolicyDenied; 6]);
    expected.push(EventKind::CertificateUsed);
    assert_eq!(audit.kinds(), expected);
    assert_eq!(audit.verify().unwrap().seq, confirmed.ledger_seq);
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
    let svc = VaultService::new(parts(
        SharedSink(audit.clone()),
        sessions(now),
        WEDNESDAY_10H_BRT,
        // Same id and version, different key.
        Arc::new(KekSlot::unsealed(Arc::new(
            LocalKekProvider::generate("local:test").unwrap(),
        ))),
        store,
        Arc::new(InMemoryChangeStore::new()),
    ));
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
async fn denial_carries_block_page_metadata() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _) = service_with(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    let mut req = sign_request("company-ec", "ecdsa-p256-sha256", b"x");
    req.context = Some(context("8.8.8.8"));
    let err = svc.sign(Request::new(req)).await.unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    let get = |key: &str| {
        let v = err.metadata().get_bin(key).unwrap().to_bytes().unwrap();
        String::from_utf8(v.to_vec()).unwrap()
    };
    assert!(!get("sinete-denial-title-bin").is_empty());
    assert!(!get("sinete-denial-detail-bin").is_empty());
    assert!(get("sinete-denial-rule-bin").contains("forbid-outside-br"));
    assert_eq!(get("sinete-denial-event-bin").len(), 36);
    // Unknown certificate: same texts as a default deny, no rule.
    let err = svc
        .sign(Request::new(sign_request(
            "does-not-exist",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    let rule = err
        .metadata()
        .get_bin("sinete-denial-rule-bin")
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(rule.is_empty());
}

/// A session backend that is down.
struct DownSessions;
impl SessionVerifier for DownSessions {
    fn verify(
        &self,
        _token: &SecretString,
    ) -> impl Future<Output = Result<Session, SessionError>> + Send {
        std::future::ready(Err(SessionError::Unavailable))
    }
}

#[tokio::test]
async fn session_outage_is_unavailable_not_unauthenticated() {
    let kek = LocalKekProvider::generate("local:test").unwrap();
    let (store, _) = store(&kek);
    let svc = VaultService::new(parts(
        InMemoryAuditSink::new(),
        DownSessions,
        WEDNESDAY_10H_BRT,
        Arc::new(KekSlot::unsealed(Arc::new(kek))),
        store,
        Arc::new(InMemoryChangeStore::new()),
    ));
    let err = svc
        .sign(Request::new(sign_request(
            "company-ec",
            "ecdsa-p256-sha256",
            b"x",
        )))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
}

#[tokio::test]
async fn sealed_vault_signs_nothing_until_unsealed() {
    let (file, shares) = sinete_core::sealed_kek::SealedKekFile::create("sealed:t", 2, 2).unwrap();
    let opened = file.open(&shares).unwrap();
    let (store, _) = store(&opened);
    drop(opened);
    let now = OffsetDateTime::from_unix_timestamp(WEDNESDAY_10H_BRT).unwrap();
    let audit = Arc::new(InMemoryAuditSink::new());
    let kek = Arc::new(KekSlot::sealed(file, None));
    let svc = VaultService::new(parts(
        SharedSink(audit.clone()),
        sessions(now),
        WEDNESDAY_10H_BRT,
        Arc::clone(&kek),
        store,
        Arc::new(InMemoryChangeStore::new()),
    ));
    let req = || Request::new(sign_request("company-ec", "ecdsa-p256-sha256", b"x"));
    assert_eq!(svc.sign(req()).await.unwrap_err().code(), Code::Unavailable);
    kek.submit_share(&shares[0].encode()).unwrap();
    assert_eq!(svc.sign(req()).await.unwrap_err().code(), Code::Unavailable);
    assert!(audit.kinds().is_empty());
    kek.submit_share(&shares[1].encode()).unwrap();
    assert!(svc.sign(req()).await.is_ok());
}

/// A software passkey.
struct Passkey {
    key: signature::EcdsaKeyPair,
    credential: AdminCredential,
}

impl Passkey {
    fn new(admin: &str, id: u8) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                .unwrap();
        let credential = AdminCredential {
            credential_id: vec![id; 16],
            admin_id: admin.into(),
            public_key: key.public_key().as_ref().to_vec(),
            sign_count: 0,
        };
        Self { key, credential }
    }

    fn approve(&self, change: &[u8], count: u32) -> WebAuthnAssertion {
        let challenge = sinete_core::change::challenge_of(change);
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#,
            base64url(&challenge)
        )
        .into_bytes();
        let mut auth = digest::digest(&digest::SHA256, RP_ID.as_bytes())
            .as_ref()
            .to_vec();
        auth.push(0x05); // UP | UV
        auth.extend_from_slice(&count.to_be_bytes());
        let mut signed = auth.clone();
        signed.extend_from_slice(digest::digest(&digest::SHA256, &client).as_ref());
        let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        WebAuthnAssertion {
            credential_id: base64url(&self.credential.credential_id),
            authenticator_data: auth,
            client_data_json: client,
            signature: sig.as_ref().to_vec(),
        }
    }
}

/// A `rule.set` proposed by user:ana, as the console encodes it.
fn rule_change(proposal: &str, base_version: u64, cedar: &str) -> Vec<u8> {
    Change::new(RULE_SET, proposal, "user:ana")
        .with("rule_id", b"fiscal")
        .with("cedar", cedar.as_bytes())
        .with("base_version", base_version.to_string().as_bytes())
        .canonical_bytes()
        .to_vec()
}

const RULE: &str = r#"@id("fiscal") permit(principal, action, resource);"#;

#[tokio::test]
async fn a_custody_publication_requires_an_exposed_application_even_with_quorum() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _, changes) = service_with_changes(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    let approvers = [Passkey::new("user:bia", 2), Passkey::new("user:caio", 3)];
    for key in &approvers {
        changes.add_credential("acme", key.credential.clone());
    }
    let mut grant = A1UsageChange {
        organization_id: uuid::Uuid::now_v7(),
        user_id: uuid::Uuid::now_v7(),
        certificate_id: uuid::Uuid::now_v7(),
        version_id: uuid::Uuid::now_v7(),
        application_id: "br/govbr-certificado".into(),
        confirmation: A1UsageConfirmation::ProviderSession,
        active: true,
        base_revision: 1,
    };
    let apply = |id: &str, grant: &A1UsageChange| {
        let change = grant.proposal(id, "user:ana").canonical_bytes().to_vec();
        let approvals = approvers
            .iter()
            .map(|key| key.approve(&change, 1))
            .collect();
        svc.apply_signed_change(Request::new(ApplySignedChangeRequest { change, approvals }))
    };
    let err = apply(&uuid::Uuid::now_v7().to_string(), &grant)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert_eq!(audit.kinds(), vec![EventKind::PolicyDenied]);

    grant.active = false;
    let err = apply(&uuid::Uuid::now_v7().to_string(), &grant)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "custody usage requires a database");
    assert_eq!(audit.kinds(), vec![EventKind::PolicyDenied]);
}

#[tokio::test]
async fn apply_signed_change_needs_a_quorum_of_distinct_admins() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _, changes) = service_with_changes(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    let ana = Passkey::new("user:ana", 1);
    let bia = Passkey::new("user:bia", 2);
    let bia2 = Passkey::new("user:bia", 3);
    let caio = Passkey::new("user:caio", 4);
    for p in [&ana, &bia, &bia2, &caio] {
        changes.add_credential("acme", p.credential.clone());
    }
    let apply = |change: Vec<u8>, approvals: Vec<WebAuthnAssertion>| {
        svc.apply_signed_change(Request::new(ApplySignedChangeRequest { change, approvals }))
    };
    let change = rule_change("p1", 0, RULE);

    // One admin (even with two passkeys) is not a quorum.
    let err = apply(change.clone(), vec![bia.approve(&change, 1)])
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    let err = apply(
        change.clone(),
        vec![bia.approve(&change, 1), bia2.approve(&change, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    // The proposer's own approval never counts.
    let err = apply(
        change.clone(),
        vec![ana.approve(&change, 1), bia.approve(&change, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    // Approvals of another change (another proposal) do not transfer.
    let other = rule_change("p2", 0, RULE);
    let err = apply(
        change.clone(),
        vec![bia.approve(&other, 1), caio.approve(&other, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    // Unknown credential, malformed change, malformed credential id.
    let eve = Passkey::new("user:eve", 9);
    let err = apply(
        change.clone(),
        vec![bia.approve(&change, 1), eve.approve(&change, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    let mut truncated = change.clone();
    truncated.pop();
    assert_eq!(
        apply(truncated, vec![]).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let mut bad_id = bia.approve(&change, 1);
    bad_id.credential_id = "not base64!".into();
    assert_eq!(
        apply(change.clone(), vec![bad_id, caio.approve(&change, 1)])
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Two distinct admins other than the proposer: applied.
    let ok = apply(
        change.clone(),
        vec![bia.approve(&change, 1), caio.approve(&change, 1)],
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(ok.policy_version, 1);
    assert!(ok.ledger_seq >= 1);

    // Replay is refused.
    let err = apply(
        change.clone(),
        vec![bia.approve(&change, 2), caio.approve(&change, 2)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::AlreadyExists);
    // The console already stored these counters; the vault does not
    // compare against them (the change hash is single use).
    let next = rule_change("p3", 1, RULE);
    apply(
        next.clone(),
        vec![bia.approve(&next, 1), caio.approve(&next, 1)],
    )
    .await
    .unwrap();
    assert_eq!(changes.applied_kinds(), vec!["rule.set", "rule.set"]);
    // Refusals are in the ledger.
    assert!(audit.kinds().contains(&EventKind::PolicyDenied));
    audit.verify().unwrap();
}

#[tokio::test]
async fn stale_or_invalid_rules_are_refused() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _, changes) = service_with_changes(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    let bia = Passkey::new("user:bia", 2);
    let caio = Passkey::new("user:caio", 4);
    changes.add_credential("acme", bia.credential.clone());
    changes.add_credential("acme", caio.credential.clone());
    let apply = |change: Vec<u8>, approvals: Vec<WebAuthnAssertion>| {
        svc.apply_signed_change(Request::new(ApplySignedChangeRequest { change, approvals }))
    };
    let first = rule_change("p1", 0, RULE);
    apply(
        first.clone(),
        vec![bia.approve(&first, 1), caio.approve(&first, 1)],
    )
    .await
    .unwrap();
    // Stale base version.
    let stale = rule_change("p4", 0, RULE);
    let err = apply(
        stale.clone(),
        vec![bia.approve(&stale, 3), caio.approve(&stale, 3)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    // Invalid Cedar, or a rule not named after its id, never reaches the
    // store.
    for cedar in [
        r#"@id("fiscal") permit(principal, action, resource) when { nope };"#,
        "permit(principal, action, resource);",
        r#"@id("other") permit(principal, action, resource);"#,
    ] {
        let invalid = rule_change("p5", 1, cedar);
        let err = apply(
            invalid.clone(),
            vec![bia.approve(&invalid, 7), caio.approve(&invalid, 7)],
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
    }
    assert_eq!(changes.applied_kinds(), vec!["rule.set"]);
    assert!(audit.kinds().contains(&EventKind::PolicyDenied));
}

#[tokio::test]
async fn console_only_and_unknown_kinds_are_refused() {
    let (svc, _, changes) = service_with_changes(InMemoryAuditSink::new(), WEDNESDAY_10H_BRT);
    let bia = Passkey::new("user:bia", 2);
    let caio = Passkey::new("user:caio", 4);
    changes.add_credential("acme", bia.credential.clone());
    changes.add_credential("acme", caio.credential.clone());
    let access = Change::new(CONTENT_ACCESS, "p1", "user:ana")
        .with("grantee", b"user:ana")
        .with("target", b"session:1")
        .with("valid_secs", b"3600")
        .canonical_bytes()
        .to_vec();
    let unknown = Change::new("admin.credential.add", "p2", "user:ana")
        .canonical_bytes()
        .to_vec();
    let extra = Change::new(RULE_SET, "p3", "user:ana")
        .with("rule_id", b"fiscal")
        .with("cedar", RULE.as_bytes())
        .with("base_version", b"0")
        .with("org", b"other")
        .canonical_bytes()
        .to_vec();
    for change in [access, unknown, extra] {
        let approvals = vec![bia.approve(&change, 1), caio.approve(&change, 1)];
        let err = svc
            .apply_signed_change(Request::new(ApplySignedChangeRequest { change, approvals }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
    }
    assert!(changes.applied_kinds().is_empty());
}

#[tokio::test]
async fn approved_import_reaches_the_store() {
    let (svc, _, changes) = service_with_changes(InMemoryAuditSink::new(), WEDNESDAY_10H_BRT);
    let bia = Passkey::new("user:bia", 2);
    let caio = Passkey::new("user:caio", 4);
    changes.add_credential("acme", bia.credential.clone());
    changes.add_credential("acme", caio.credential.clone());
    let import = Change::new(CERTIFICATE_IMPORT, "p1", "user:ana")
        .with("pfx", &[0x30, 0x03, 0x02, 0x01, 0x03])
        .with("password", b"secret")
        .with("file_name", b"empresa.pfx")
        .canonical_bytes()
        .to_vec();
    let approvals = vec![bia.approve(&import, 1), caio.approve(&import, 1)];
    svc.apply_signed_change(Request::new(ApplySignedChangeRequest {
        change: import,
        approvals,
    }))
    .await
    .unwrap();
    assert_eq!(changes.applied_kinds(), vec!["certificate.import"]);
}

/// A passkey change proposed by user:ana for one of her own passkeys.
fn passkey_enrolment(proposal: &str) -> Vec<u8> {
    PasskeyChange {
        organization_id: uuid::Uuid::now_v7(),
        user_id: uuid::Uuid::now_v7(),
        credential_id: vec![5; 16],
        public_key_sha256: [6; 32],
    }
    .enrol(proposal, "user:ana")
    .canonical_bytes()
    .to_vec()
}

#[tokio::test]
async fn a_proposers_own_passkey_never_counts_toward_their_own_passkey_enrolment() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (svc, _, changes) = service_with_changes(SharedSink(audit.clone()), WEDNESDAY_10H_BRT);
    let ana = Passkey::new("user:ana", 1);
    let bia = Passkey::new("user:bia", 2);
    let caio = Passkey::new("user:caio", 4);
    for p in [&ana, &bia, &caio] {
        changes.add_credential("acme", p.credential.clone());
    }
    let apply = |change: Vec<u8>, approvals: Vec<WebAuthnAssertion>| {
        svc.apply_signed_change(Request::new(ApplySignedChangeRequest { change, approvals }))
    };
    let change = passkey_enrolment("p1");
    // The quorum is two other administrators: the proposer's own passkey is
    // not one of them, however many she signs with.
    let err = apply(
        change.clone(),
        vec![ana.approve(&change, 1), bia.approve(&change, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    // Approvals of another change do not transfer to this one.
    let other = passkey_enrolment("p2");
    let err = apply(
        change.clone(),
        vec![bia.approve(&other, 1), caio.approve(&other, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    // Two other administrators pass the checks of the vault service and reach
    // the store, which here has no database to apply a passkey change to: the
    // kind is known, so it was not refused for its kind.
    let err = apply(
        change.clone(),
        vec![bia.approve(&change, 1), caio.approve(&change, 1)],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "passkey changes require a database");
    assert!(changes.applied_kinds().is_empty());
}
