#![allow(clippy::unwrap_used, reason = "a failed fixture must fail its test")]

use aws_lc_rs::signature::{RSA_PSS_2048_8192_SHA256, UnparsedPublicKey};
use sinete_db::custody_sso;
use tonic::Code;
use zeroize::Zeroizing;

use sinete_keys::a1::{A1Error, SealedA1};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const ORIGIN: &str = "https://console.example.test";
const ORGANIZATION: &str = "Agent fixture";
const ISSUER: &str = "https://idp.example.test";
const SUBJECT: &str = "actor-fixture";
const APP: &str = "test/portal";
const HOST: &str = "portal.example.test";
const DEVICE: &str = "device-fixture";
const TOKEN: &str = "sat.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PACK: &str = r#"
    [[application]]
    id = "test/portal"
    hosts = ["portal.example.test"]
    status = "active"

    [[application]]
    id = "test/other"
    hosts = ["other.example.test"]
    status = "confirmed"

    [[application]]
    id = "test/draft"
    hosts = ["draft.example.test"]
    status = "draft"
"#;

struct Fixture {
    signer: CustodySigner,
    organization: Uuid,
    user: Uuid,
    session: Uuid,
    cert: Uuid,
    version: Uuid,
}

async fn fixture(pool: &PgPool) -> Result<Fixture, Box<dyn std::error::Error + Send + Sync>> {
    let organization = Uuid::now_v7();
    let user = Uuid::now_v7();
    let session = Uuid::now_v7();
    let cert = Uuid::now_v7();
    let version = Uuid::now_v7();
    sqlx::query("INSERT INTO custody.console_organizations (id,name,origin) VALUES ($1,$2,$3)")
        .bind(organization)
        .bind(ORGANIZATION)
        .bind(ORIGIN)
        .execute(pool)
        .await?;
    sqlx::query("UPDATE custody.console_installation SET organization_id=$1 WHERE singleton")
        .bind(organization)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO custody.console_users (id,organization_id,username,display_name,is_admin)
         VALUES ($1,$2,'fixture-member','Fixture member',FALSE)",
    )
    .bind(user)
    .bind(organization)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links (issuer,subject,user_id,last_oidc_issued_at)
         VALUES ($1,$2,$3,42)",
    )
    .bind(ISSUER)
    .bind(SUBJECT)
    .bind(user)
    .execute(pool)
    .await?;
    let fingerprint = [42_u8; 32];
    custody_sso::activate(
        pool,
        &fingerprint,
        ORIGIN,
        ORGANIZATION,
        0,
        &ActorId::new("operator:fixture"),
    )
    .await?;
    let registration = custody_sso::binding(pool, &fingerprint).await?;
    sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash,id,user_id,expires_at,oidc_registration)
         VALUES (pg_catalog.sha256(pg_catalog.uuid_send($1)),$1,$2,
                 pg_catalog.clock_timestamp()+interval '1 hour',$3)",
    )
    .bind(session)
    .bind(user)
    .bind(registration.as_slice())
    .execute(pool)
    .await?;
    let proof_hash = digest::digest(&SHA256, TOKEN.as_bytes());
    sqlx::query(
        "INSERT INTO custody.agent_sessions
           (proof_hash,device_id,session_id,issuer,subject,registration,expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,pg_catalog.clock_timestamp()+interval '1 hour')",
    )
    .bind(proof_hash.as_ref())
    .bind(DEVICE)
    .bind(session)
    .bind(ISSUER)
    .bind(SUBJECT)
    .bind(registration.as_slice())
    .execute(pool)
    .await?;
    // The device of that session is one an administrator released.
    sqlx::query(
        "INSERT INTO custody.devices
           (organization_id,device_id,public_key_sha256,name,os,first_paired_by,released_at,released_by)
         VALUES ($1,$2,pg_catalog.sha256(pg_catalog.uuid_send($3)),'Fixture computer','Fixture OS',$3,
                 pg_catalog.clock_timestamp(),$3)",
    )
    .bind(organization)
    .bind(DEVICE)
    .bind(user)
    .execute(pool)
    .await?;

    let mount = super::super::tests::TestMount::new();
    let file = mount.0.join("wrapping.key");
    fs::write(&file, [7_u8; 32])?;
    let vault = Arc::new(LocalA1Vault::from_mounted_kek(Uuid::now_v7(), &file)?);
    let sealed = seal_version(&vault, organization, version)?;
    sqlx::query(
        "INSERT INTO custody.vault_a1_inventory
            (id,organization_id,label,version_id,certificate_der,envelope,fingerprint)
         VALUES ($1,$2,'Fixture A1',$3,$4,$5,repeat('a',64))",
    )
    .bind(cert)
    .bind(organization)
    .bind(version)
    .bind(sealed.certificate_der)
    .bind(sealed.envelope)
    .execute(pool)
    .await?;
    let runtime = super::super::store::tests::vault_pool(pool).await;
    let signer = CustodySigner {
        db: runtime,
        vault,
        portals: PortalHosts::parse(PACK, None)?,
        registration: Arc::new(OnceLock::from(registration)),
    };
    Ok(Fixture {
        signer,
        organization,
        user,
        session,
        cert,
        version,
    })
}

fn seal_version(
    vault: &LocalA1Vault,
    organization: Uuid,
    version: Uuid,
) -> Result<SealedA1, A1Error> {
    let (bundle, password) = sinete_keys::a1::synthetic_pkcs12();
    vault.import_pkcs12(
        CertificateContext {
            organization_id: organization,
            certificate_id: version,
        },
        &Zeroizing::new(bundle.to_vec()),
        &password.into(),
    )
}

impl Fixture {
    async fn grant(&self, pool: &PgPool, confirmation: &str) -> TestResult {
        sqlx::query(
            "INSERT INTO custody.a1_usage_grants
               (organization_id,user_id,certificate_id,application_id,confirmation,active,revision)
             VALUES ($1,$2,$3,$4,$5,TRUE,1)",
        )
        .bind(self.organization)
        .bind(self.user)
        .bind(self.cert)
        .bind(APP)
        .bind(confirmation)
        .execute(pool)
        .await?;
        Ok(())
    }

    fn selected(&self, revision: i64) -> String {
        SelectedCertificate {
            id: self.cert,
            version: self.version,
            revision,
        }
        .reference()
    }
}

fn context() -> RequestContext {
    RequestContext {
        session_token: TOKEN.into(),
        device_id: DEVICE.into(),
        app_id: APP.into(),
        host: HOST.into(),
        ..RequestContext::default()
    }
}

fn sign_request(id: String) -> SignRequest {
    let bytes = digest::digest(&SHA256, b"synthetic authorized TLS handshake");
    SignRequest {
        certificate_id: id,
        purpose: i32::from(SignPurpose::TlsClientAuth),
        algorithm: "rsa-pss-sha256".into(),
        digest: bytes.as_ref().to_vec(),
        ..SignRequest::default()
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_unbound_or_stale_replica_cannot_use_an_otherwise_authorized_a1(
    pool: PgPool,
) -> TestResult {
    let mut fixture = fixture(&pool).await?;
    fixture.grant(&pool, "provider_session").await?;
    let request = sign_request(fixture.selected(1));
    let ctx = context();
    let before = sinete_db::custody_ledger::verify(&pool).await?;
    for registration in [OnceLock::new(), OnceLock::from([0; 32])] {
        fixture.signer.registration = Arc::new(registration);
        assert_eq!(
            fixture.signer.list(&ctx).await.unwrap_err().code(),
            Code::Unavailable
        );
        assert_eq!(
            fixture
                .signer
                .sign(&request, &ctx)
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
    }
    assert_eq!(
        sinete_db::custody_ledger::verify(&pool).await?.seq,
        before.seq
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn active_scoped_grant_signs_the_tls_digest_and_audits_before_returning(
    pool: PgPool,
) -> TestResult {
    let fixture = fixture(&pool).await?;
    let mut ctx = context();
    let vault = &fixture.signer;
    assert!(vault.list(&ctx).await?.certificates.is_empty());
    ctx.device_id = "other-device".into();
    assert_eq!(
        vault.list(&ctx).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    ctx = context();
    fixture.grant(&pool, "provider_session").await?;
    ctx.host = "other.example.test".into();
    let wrong_host = vault.list(&ctx).await.unwrap_err();
    assert_eq!(wrong_host.code(), Code::PermissionDenied);
    assert!(!wrong_host.metadata().contains_key(AUTH_RESULT));
    ctx = context();

    let certificates = vault.list(&ctx).await?.certificates;
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0].id, fixture.selected(1));
    let leaf = Certificate::from_der(&certificates[0].chain[0])?;
    let key = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap();
    let mut request = sign_request(certificates[0].id.clone());
    request.purpose = i32::from(SignPurpose::Document);
    assert_eq!(
        vault.sign(&request, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    request.purpose = i32::from(SignPurpose::TlsClientAuth);
    let response = vault.sign(&request, &ctx).await?;
    assert!(
        UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA256, key)
            .verify(b"synthetic authorized TLS handshake", &response.signature)
            .is_ok()
    );
    assert_eq!(
        sinete_db::custody_ledger::verify(&pool).await?.seq,
        response.ledger_seq
    );

    sqlx::query("UPDATE custody.a1_usage_grants SET active=FALSE, revision=2")
        .execute(&pool)
        .await?;
    assert_eq!(
        vault.sign(&request, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    sqlx::query("UPDATE custody.a1_usage_grants SET active=TRUE, revision=3")
        .execute(&pool)
        .await?;
    assert_eq!(
        vault.sign(&request, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(
        vault.list(&ctx).await?.certificates[0].id,
        fixture.selected(3)
    );
    // Decision G12: the rule names the certificate, so a new version is
    // listed under the same rule; only a selection of the old version is
    // refused.
    let renewed = Uuid::now_v7();
    sqlx::query("UPDATE custody.vault_a1_inventory SET version_id=$1 WHERE id=$2")
        .bind(renewed)
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    let listed = vault.list(&ctx).await?.certificates;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].id,
        SelectedCertificate {
            id: fixture.cert,
            version: renewed,
            revision: 3
        }
        .reference()
    );
    assert_eq!(
        vault
            .sign(&sign_request(fixture.selected(3)), &ctx)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn only_live_user_confirmation_satisfies_a_grant_with_mfa(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    let vault = &fixture.signer;
    let ctx = context();
    fixture.grant(&pool, "verified_mfa").await?;
    let req = sign_request(fixture.selected(1));
    assert_confirmation_required(&vault.list(&ctx).await.unwrap_err());
    let out_of_scope = RequestContext {
        app_id: "test/other".into(),
        host: "other.example.test".into(),
        ..context()
    };
    assert!(vault.list(&out_of_scope).await?.certificates.is_empty());
    assert_eq!(
        vault.sign(&req, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    sqlx::query(
        "UPDATE custody.console_sessions
         SET oidc_use_confirmed_until=pg_catalog.clock_timestamp()+interval '1 minute'
         WHERE id=$1",
    )
    .bind(fixture.session)
    .execute(&pool)
    .await?;
    assert_eq!(vault.list(&ctx).await?.certificates.len(), 1);
    assert!(!vault.sign(&req, &ctx).await?.signature.is_empty());
    sqlx::query(
        "UPDATE custody.console_sessions
         SET oidc_use_confirmed_until=pg_catalog.clock_timestamp()-interval '1 second'
         WHERE id=$1",
    )
    .bind(fixture.session)
    .execute(&pool)
    .await?;
    assert_confirmation_required(&vault.list(&ctx).await.unwrap_err());
    assert_eq!(
        vault.sign(&req, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    sqlx::query("UPDATE custody.a1_usage_grants SET active=FALSE")
        .execute(&pool)
        .await?;
    assert!(vault.list(&ctx).await?.certificates.is_empty());
    sqlx::query("UPDATE custody.a1_usage_grants SET active=TRUE")
        .execute(&pool)
        .await?;
    // The rule follows a renewed version, so the confirmation is still needed.
    sqlx::query("UPDATE custody.vault_a1_inventory SET version_id=$1 WHERE id=$2")
        .bind(Uuid::now_v7())
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    assert_confirmation_required(&vault.list(&ctx).await.unwrap_err());
    sqlx::query("UPDATE custody.agent_sessions SET revoked_at=pg_catalog.clock_timestamp()")
        .execute(&pool)
        .await?;
    assert_eq!(
        vault.list(&ctx).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    assert_eq!(
        vault.sign(&req, &ctx).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn replacement_requires_the_envelope_for_the_current_version(pool: PgPool) -> TestResult {
    let mut fixture = fixture(&pool).await?;
    let ctx = context();
    fixture.grant(&pool, "provider_session").await?;
    let old = sign_request(fixture.selected(1));
    let vault = &fixture.signer;
    assert!(!vault.sign(&old, &ctx).await?.signature.is_empty());

    // Simulate a version change that incorrectly keeps the previous envelope.
    fixture.version = Uuid::now_v7();
    sqlx::query("UPDATE custody.vault_a1_inventory SET version_id=$1 WHERE id=$2")
        .bind(fixture.version)
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    // The rule follows the certificate, and the old selection is refused.
    assert_eq!(vault.list(&ctx).await?.certificates.len(), 1);
    assert_eq!(
        vault.sign(&old, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    let current = sign_request(fixture.selected(1));
    assert_eq!(
        vault.sign(&current, &ctx).await.unwrap_err().code(),
        Code::FailedPrecondition
    );

    let sealed = seal_version(&vault.vault, fixture.organization, fixture.version)?;
    sqlx::query("UPDATE custody.vault_a1_inventory SET envelope=$1 WHERE id=$2")
        .bind(sealed.envelope)
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    assert!(!vault.sign(&current, &ctx).await?.signature.is_empty());
    Ok(())
}

/// Replaces the certificate's key material with a new version, as an import
/// with `operation = update` does.
async fn renew(pool: &PgPool, fixture: &mut Fixture) -> TestResult {
    fixture.version = Uuid::now_v7();
    let sealed = seal_version(&fixture.signer.vault, fixture.organization, fixture.version)?;
    sqlx::query(
        "UPDATE custody.vault_a1_inventory
         SET version_id=$1, certificate_der=$2, envelope=$3 WHERE id=$4",
    )
    .bind(fixture.version)
    .bind(sealed.certificate_der)
    .bind(sealed.envelope)
    .bind(fixture.cert)
    .execute(pool)
    .await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_rule_survives_a_certificate_renewal(pool: PgPool) -> TestResult {
    let mut fixture = fixture(&pool).await?;
    let ctx = context();
    fixture.grant(&pool, "provider_session").await?;
    let first = fixture.signer.list(&ctx).await?.certificates;
    assert_eq!(first[0].id, fixture.selected(1));
    assert!(
        !fixture
            .signer
            .sign(&sign_request(first[0].id.clone()), &ctx)
            .await?
            .signature
            .is_empty()
    );

    renew(&pool, &mut fixture).await?;
    let renewed = fixture.signer.list(&ctx).await?.certificates;
    assert_eq!(renewed.len(), 1, "no new rule was needed for the renewal");
    assert_eq!(renewed[0].id, fixture.selected(1));
    assert_ne!(
        renewed[0].id, first[0].id,
        "the listing names the new version"
    );
    let response = fixture
        .signer
        .sign(&sign_request(renewed[0].id.clone()), &ctx)
        .await?;
    let leaf = Certificate::from_der(&renewed[0].chain[0])?;
    let key = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap();
    assert!(
        UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA256, key)
            .verify(b"synthetic authorized TLS handshake", &response.signature)
            .is_ok()
    );
    let rules: Vec<(bool, i64)> =
        sqlx::query_as("SELECT active, revision FROM custody.a1_usage_grants")
            .fetch_all(&pool)
            .await?;
    assert_eq!(
        rules,
        vec![(true, 1)],
        "the renewal left the rule untouched"
    );
    Ok(())
}

async fn ledger_uses_naming(pool: &PgPool, version: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM public.ledger_entries
         WHERE position(convert_to('sinete.certificate.used', 'UTF8') in payload) > 0
           AND position(convert_to($1, 'UTF8') in payload) > 0",
    )
    .bind(version.to_string())
    .fetch_one(pool)
    .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_ledger_records_the_version_that_signed(pool: PgPool) -> TestResult {
    let mut fixture = fixture(&pool).await?;
    let ctx = context();
    fixture.grant(&pool, "provider_session").await?;
    let before = fixture.version;
    let request = sign_request(fixture.selected(1));
    fixture.signer.sign(&request, &ctx).await?;
    assert_eq!(ledger_uses_naming(&pool, before).await?, 1);

    renew(&pool, &mut fixture).await?;
    let after = fixture.version;
    assert_eq!(ledger_uses_naming(&pool, after).await?, 0);
    fixture
        .signer
        .sign(&sign_request(fixture.selected(1)), &ctx)
        .await?;
    assert_eq!(ledger_uses_naming(&pool, after).await?, 1);
    assert_eq!(
        ledger_uses_naming(&pool, before).await?,
        1,
        "the earlier use still names the earlier version"
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_withdrawn_rule_stops_the_next_signature(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    let ctx = context();
    fixture.grant(&pool, "provider_session").await?;
    let request = sign_request(fixture.selected(1));
    assert!(
        !fixture
            .signer
            .sign(&request, &ctx)
            .await?
            .signature
            .is_empty()
    );

    sqlx::query("UPDATE custody.a1_usage_grants SET active=FALSE, revision=2")
        .execute(&pool)
        .await?;
    assert_eq!(
        fixture
            .signer
            .sign(&request, &ctx)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert!(fixture.signer.list(&ctx).await?.certificates.is_empty());
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn deleting_a_certificate_deletes_its_rules_and_drafts(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    fixture.grant(&pool, "provider_session").await?;
    sqlx::query(
        "INSERT INTO custody.console_a1_usage_drafts
           (id,organization_id,certificate_id,user_id,application_id)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(Uuid::now_v7())
    .bind(fixture.organization)
    .bind(fixture.cert)
    .bind(fixture.user)
    .bind(APP)
    .execute(&pool)
    .await?;
    // The Vault role deletes the inventory row, as the delete operation does.
    sqlx::query("DELETE FROM custody.vault_a1_inventory WHERE id=$1")
        .bind(fixture.cert)
        .execute(&fixture.signer.db)
        .await?;
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM custody.a1_usage_grants")
        .fetch_one(&pool)
        .await?;
    assert_eq!(rules, 0);
    let drafts: i64 = sqlx::query_scalar("SELECT count(*) FROM custody.console_a1_usage_drafts")
        .fetch_one(&pool)
        .await?;
    assert_eq!(drafts, 0);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn expired_and_corrupt_entries_neither_hide_a_valid_certificate_nor_prompt_for_mfa(
    pool: PgPool,
) -> TestResult {
    let fixture = fixture(&pool).await?;
    fixture.grant(&pool, "provider_session").await?;
    let mut expired = rcgen::CertificateParams::new(vec!["expired.example.test".to_owned()])?;
    expired.not_before = rcgen::date_time_ymd(2000, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let expired = expired.self_signed(&rcgen::KeyPair::generate()?)?;
    sqlx::query(
        "WITH inserted AS (
             INSERT INTO custody.vault_a1_inventory
                 (id,organization_id,label,version_id,certificate_der,envelope,fingerprint,
                  certificate_intermediates)
             SELECT ('00000000-0000-0000-0000-' || lpad(n::text,12,'0'))::uuid,
                    organization_id,'Unusable fixture',
                    ('00000000-0000-0001-0000-' || lpad(n::text,12,'0'))::uuid,
                    CASE WHEN n <= 128 THEN $2 WHEN n = 129 THEN decode('00','hex')
                         ELSE certificate_der END,
                    envelope,fingerprint,
                    CASE n WHEN 130 THEN ARRAY[decode('00','hex')]
                           WHEN 131 THEN ARRAY[NULL::bytea]
                           WHEN 132 THEN ARRAY[decode(repeat('00',262145),'hex')]
                           ELSE ARRAY[]::bytea[] END
             FROM custody.vault_a1_inventory CROSS JOIN generate_series(1,132) AS n
             WHERE id=$1
             RETURNING id,organization_id,version_id
         )
         INSERT INTO custody.a1_usage_grants
             (organization_id,user_id,certificate_id,application_id,confirmation,active,revision)
         SELECT organization_id,$3,id,$4,'provider_session',TRUE,1 FROM inserted",
    )
    .bind(fixture.cert)
    .bind(expired.der().as_ref())
    .bind(fixture.user)
    .bind(APP)
    .execute(&pool)
    .await?;

    let vault = &fixture.signer;
    let ctx = context();
    let listed = vault.list(&ctx).await?.certificates;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, fixture.selected(1));

    sqlx::query("UPDATE custody.a1_usage_grants SET confirmation='verified_mfa'")
        .execute(&pool)
        .await?;
    assert_confirmation_required(&vault.list(&ctx).await.unwrap_err());

    sqlx::query("UPDATE custody.a1_usage_grants SET active=FALSE WHERE certificate_id=$1")
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    assert!(vault.list(&ctx).await?.certificates.is_empty());
    Ok(())
}

fn assert_confirmation_required(status: &Status) {
    assert_eq!(status.code(), Code::PermissionDenied);
    assert_eq!(
        status
            .metadata()
            .get(AUTH_RESULT)
            .unwrap()
            .as_encoded_bytes(),
        ASSURANCE_REQUIRED.as_bytes()
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_second_grant_without_confirmation_avoids_an_mfa_prompt(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    fixture.grant(&pool, "verified_mfa").await?;
    let cert = Uuid::now_v7();
    let version = Uuid::now_v7();
    let sealed = seal_version(&fixture.signer.vault, fixture.organization, version)?;
    sqlx::query(
        "INSERT INTO custody.vault_a1_inventory
            (id,organization_id,label,version_id,certificate_der,envelope,fingerprint)
         VALUES ($1,$2,'Another A1',$3,$4,$5,repeat('b',64))",
    )
    .bind(cert)
    .bind(fixture.organization)
    .bind(version)
    .bind(sealed.certificate_der)
    .bind(sealed.envelope)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.a1_usage_grants
           (organization_id,user_id,certificate_id,application_id,confirmation,active,revision)
         VALUES ($1,$2,$3,$4,'provider_session',TRUE,1)",
    )
    .bind(fixture.organization)
    .bind(fixture.user)
    .bind(cert)
    .bind(APP)
    .execute(&pool)
    .await?;
    let certificates = fixture.signer.list(&context()).await?.certificates;
    assert_eq!(certificates.len(), 1);
    assert_eq!(
        certificates[0].id,
        SelectedCertificate {
            id: cert,
            version,
            revision: 1
        }
        .reference()
    );
    Ok(())
}

/// A person of `organization` with a live agent session on a device of their
/// own. `tag` is short, alphanumeric and unique per person.
async fn person(
    pool: &PgPool,
    fixture: &Fixture,
    organization: Uuid,
    tag: &str,
) -> Result<(Uuid, RequestContext), Box<dyn std::error::Error + Send + Sync>> {
    let user = Uuid::now_v7();
    let session = Uuid::now_v7();
    let subject = format!("subject-{tag}");
    let device = format!("device-{tag}");
    let token = format!("sat.{tag:A<43}");
    sqlx::query(
        "INSERT INTO custody.console_users (id,organization_id,username,display_name,is_admin)
         VALUES ($1,$2,$3,$3,FALSE)",
    )
    .bind(user)
    .bind(organization)
    .bind(format!("person-{tag}"))
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links (issuer,subject,user_id,last_oidc_issued_at)
         VALUES ($1,$2,$3,42)",
    )
    .bind(ISSUER)
    .bind(&subject)
    .bind(user)
    .execute(pool)
    .await?;
    let registration: Vec<u8> =
        sqlx::query_scalar("SELECT oidc_registration FROM custody.console_sessions WHERE id=$1")
            .bind(fixture.session)
            .fetch_one(pool)
            .await?;
    sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash,id,user_id,expires_at,oidc_registration)
         VALUES (pg_catalog.sha256(pg_catalog.uuid_send($1)),$1,$2,
                 pg_catalog.clock_timestamp()+interval '1 hour',$3)",
    )
    .bind(session)
    .bind(user)
    .bind(&registration)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.agent_sessions
           (proof_hash,device_id,session_id,issuer,subject,registration,expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,pg_catalog.clock_timestamp()+interval '1 hour')",
    )
    .bind(digest::digest(&SHA256, token.as_bytes()).as_ref())
    .bind(&device)
    .bind(session)
    .bind(ISSUER)
    .bind(&subject)
    .bind(&registration)
    .execute(pool)
    .await?;
    // The person's computer is one an administrator released.
    sqlx::query(
        "INSERT INTO custody.devices
           (organization_id,device_id,public_key_sha256,name,os,first_paired_by,released_at,released_by)
         VALUES ($1,$2,pg_catalog.sha256(pg_catalog.uuid_send($3)),'Fixture computer','Fixture OS',$3,
                 pg_catalog.clock_timestamp(),$3)",
    )
    .bind(organization)
    .bind(&device)
    .bind(user)
    .execute(pool)
    .await?;
    Ok((
        user,
        RequestContext {
            session_token: token,
            device_id: device,
            app_id: APP.into(),
            host: HOST.into(),
            ..RequestContext::default()
        },
    ))
}

/// Publishes the organization's own rule (`user_id` NULL) for the fixture's
/// certificate and portal.
async fn organization_rule(pool: &PgPool, fixture: &Fixture, confirmation: &str) -> TestResult {
    sqlx::query(
        "INSERT INTO custody.a1_usage_grants
           (organization_id,user_id,certificate_id,application_id,confirmation,active,revision)
         VALUES ($1,NULL,$2,$3,$4,TRUE,1)",
    )
    .bind(fixture.organization)
    .bind(fixture.cert)
    .bind(APP)
    .bind(confirmation)
    .execute(pool)
    .await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_organization_rule_covers_every_admitted_member(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    let vault = &fixture.signer;
    let (_, second) = person(&pool, &fixture, fixture.organization, "second").await?;
    let first = context();
    assert!(vault.list(&first).await?.certificates.is_empty());
    organization_rule(&pool, &fixture, "provider_session").await?;
    // No per-person row exists, and each person is covered.
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.a1_usage_grants WHERE user_id IS NOT NULL",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(rows, 0);
    for ctx in [&first, &second] {
        let listed = vault.list(ctx).await?.certificates;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, fixture.selected(1));
        let signed = vault.sign(&sign_request(listed[0].id.clone()), ctx).await?;
        assert!(!signed.signature.is_empty());
    }
    // Each use names the person who signed, not the organization.
    let uses: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.ledger_entries
         WHERE position(convert_to('sinete.certificate.used', 'UTF8') in payload) > 0
           AND position(convert_to($1, 'UTF8') in payload) > 0
           AND position(convert_to('device-second', 'UTF8') in payload) > 0",
    )
    .bind(format!("user:{}", fixture.user))
    .fetch_one(&pool)
    .await?;
    assert_eq!(uses, 0, "the second person's use does not name the first");
    // A person's own rule keeps working next to the organization's.
    fixture.grant(&pool, "provider_session").await?;
    assert_eq!(vault.list(&first).await?.certificates.len(), 1);
    // Withdrawing the organization's rule leaves the person's own.
    sqlx::query(
        "UPDATE custody.a1_usage_grants SET active=FALSE, revision=2 WHERE user_id IS NULL",
    )
    .execute(&pool)
    .await?;
    assert_eq!(vault.list(&first).await?.certificates.len(), 1);
    assert!(vault.list(&second).await?.certificates.is_empty());
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_organization_rule_does_not_cover_a_disabled_or_unadmitted_user(
    pool: PgPool,
) -> TestResult {
    let fixture = fixture(&pool).await?;
    organization_rule(&pool, &fixture, "provider_session").await?;
    let vault = &fixture.signer;
    let (disabled, disabled_ctx) = person(&pool, &fixture, fixture.organization, "off").await?;
    let (_, unadmitted_ctx) = person(&pool, &fixture, fixture.organization, "out").await?;
    let (_, admitted_ctx) = person(&pool, &fixture, fixture.organization, "in").await?;
    assert_eq!(vault.list(&admitted_ctx).await?.certificates.len(), 1);

    sqlx::query(
        "UPDATE custody.console_users SET disabled_at=pg_catalog.clock_timestamp() WHERE id=$1",
    )
    .bind(disabled)
    .execute(&pool)
    .await?;
    sqlx::query("UPDATE custody.console_oidc_links SET last_oidc_admitted=FALSE WHERE subject=$1")
        .bind("subject-out")
        .execute(&pool)
        .await?;
    let request = sign_request(fixture.selected(1));
    for ctx in [&disabled_ctx, &unadmitted_ctx] {
        assert_eq!(
            vault.list(ctx).await.unwrap_err().code(),
            Code::Unauthenticated
        );
        assert_eq!(
            vault.sign(&request, ctx).await.unwrap_err().code(),
            Code::Unauthenticated
        );
    }
    assert_eq!(vault.list(&admitted_ctx).await?.certificates.len(), 1);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_organization_rule_does_not_cross_organizations(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    organization_rule(&pool, &fixture, "provider_session").await?;
    let other = Uuid::now_v7();
    sqlx::query("INSERT INTO custody.console_organizations (id,name,origin) VALUES ($1,$2,$3)")
        .bind(other)
        .bind("Another organization")
        .bind("https://other.example.test")
        .execute(&pool)
        .await?;
    let (stranger, stranger_ctx) = person(&pool, &fixture, other, "far").await?;
    let vault = &fixture.signer;
    // The installation serves one organization: the stranger has no session.
    assert_eq!(
        vault.list(&stranger_ctx).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    assert_eq!(
        vault
            .sign(&sign_request(fixture.selected(1)), &stranger_ctx)
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    // And the rule itself is keyed by organization: asked for by the other
    // organization it matches nothing, asked for by this one it matches.
    let rows = |organization: Uuid, user: Uuid| {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM custody.lock_a1_usage_rule($1,$2,$3,$4)")
            .bind(organization)
            .bind(user)
            .bind(fixture.cert)
            .bind(APP)
            .fetch_one(&vault.db)
    };
    assert_eq!(rows(other, stranger).await?, 0);
    assert_eq!(rows(fixture.organization, fixture.user).await?, 1);
    Ok(())
}

fn assert_not_released(status: &Status) {
    assert_eq!(status.code(), Code::PermissionDenied);
    let values: Vec<_> = status.metadata().get_all(AUTH_RESULT).iter().collect();
    assert_eq!(values, [DEVICE_NOT_RELEASED]);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn paired_but_unreleased_device_is_refused_with_the_marker(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    fixture.grant(&pool, "provider_session").await?;
    let vault = &fixture.signer;
    let ctx = context();
    let req = sign_request(fixture.selected(1));
    assert_eq!(vault.list(&ctx).await?.certificates.len(), 1);

    // Paired and not released: a valid session, refused with the marker, for
    // listing and for signing, and never as a plain invalid session.
    sqlx::query("UPDATE custody.devices SET released_at = NULL, released_by = NULL")
        .execute(&pool)
        .await?;
    assert_not_released(&vault.list(&ctx).await.unwrap_err());
    assert_not_released(&vault.sign(&req, &ctx).await.unwrap_err());
    // Another device's name gets no marker: it is not this session's device.
    let mut other = context();
    other.device_id = "another-device".into();
    assert_eq!(
        vault.list(&other).await.unwrap_err().code(),
        Code::Unauthenticated
    );

    // Released again: it works.
    sqlx::query(
        "UPDATE custody.devices SET released_at = pg_catalog.clock_timestamp(), released_by = first_paired_by",
    )
    .execute(&pool)
    .await?;
    assert_eq!(vault.list(&ctx).await?.certificates.len(), 1);

    // Revoked: an invalid session, with no marker and no reason.
    sqlx::query(
        "UPDATE custody.devices SET revoked_at = pg_catalog.clock_timestamp(), revoked_by = first_paired_by",
    )
    .execute(&pool)
    .await?;
    for status in [
        vault.list(&ctx).await.unwrap_err(),
        vault.sign(&req, &ctx).await.unwrap_err(),
    ] {
        assert_eq!(status.code(), Code::Unauthenticated);
        assert!(status.metadata().get(AUTH_RESULT).is_none());
    }
    // A session with no device record at all (one issued before the device
    // table existed) is a device nobody released: the marker, so the agent
    // waits for an administrator.
    sqlx::query("DELETE FROM custody.devices")
        .execute(&pool)
        .await?;
    assert_not_released(&vault.list(&ctx).await.unwrap_err());
    Ok(())
}

/// Sets the revision of the person's own rule and the organization's rule,
/// both letting the person sign now.
async fn two_rules(pool: &PgPool, fixture: &Fixture, own: i64, organization: i64) -> TestResult {
    organization_rule(pool, fixture, "provider_session").await?;
    fixture.grant(pool, "provider_session").await?;
    for (is_person, revision) in [(true, own), (false, organization)] {
        sqlx::query(
            "UPDATE custody.a1_usage_grants SET revision=$1
             WHERE (user_id IS NOT NULL) = $2",
        )
        .bind(revision)
        .bind(is_person)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn uses_recorded(pool: &PgPool, needle: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM public.ledger_entries
         WHERE position(convert_to('sinete.certificate.used', 'UTF8') in payload) > 0
           AND position(convert_to('usage_audience', 'UTF8') in payload) > 0
           AND position(convert_to($1, 'UTF8') in payload) > 0",
    )
    .bind(needle)
    .fetch_one(pool)
    .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_signature_uses_the_rule_the_listing_chose(pool: PgPool) -> TestResult {
    let fixture = fixture(&pool).await?;
    let vault = &fixture.signer;
    let ctx = context();
    two_rules(&pool, &fixture, 4040, 7070).await?;

    // The person's own rule wins, and the listing names its revision.
    let listed = vault.list(&ctx).await?.certificates;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, fixture.selected(4040));
    // The organization's revision is not the person's rule: it no longer signs.
    assert_eq!(
        vault
            .sign(&sign_request(fixture.selected(7070)), &ctx)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(uses_recorded(&pool, "7070").await?, 0);
    vault
        .sign(&sign_request(listed[0].id.clone()), &ctx)
        .await?;
    assert_eq!(uses_recorded(&pool, "4040").await?, 1);
    assert_eq!(uses_recorded(&pool, "7070").await?, 0);

    // With the person's rule withdrawn, the organization's is the one listed
    // and the one that signs, and the ledger says whose rule it was.
    sqlx::query("UPDATE custody.a1_usage_grants SET active=FALSE WHERE user_id IS NOT NULL")
        .execute(&pool)
        .await?;
    let listed = vault.list(&ctx).await?.certificates;
    assert_eq!(listed[0].id, fixture.selected(7070));
    assert_eq!(
        vault
            .sign(&sign_request(fixture.selected(4040)), &ctx)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    vault
        .sign(&sign_request(listed[0].id.clone()), &ctx)
        .await?;
    assert_eq!(uses_recorded(&pool, "7070").await?, 1);
    assert_eq!(uses_recorded(&pool, "usage_audience").await?, 2);
    Ok(())
}
