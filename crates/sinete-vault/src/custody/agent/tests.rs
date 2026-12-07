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
               (organization_id,user_id,certificate_id,version_id,application_id,confirmation,active,revision)
             VALUES ($1,$2,$3,$4,$5,$6,TRUE,1)",
        )
        .bind(self.organization)
        .bind(self.user)
        .bind(self.cert)
        .bind(self.version)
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
    sqlx::query("UPDATE custody.vault_a1_inventory SET version_id=$1 WHERE id=$2")
        .bind(Uuid::now_v7())
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    assert!(vault.list(&ctx).await?.certificates.is_empty());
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
    sqlx::query("UPDATE custody.vault_a1_inventory SET version_id=$1 WHERE id=$2")
        .bind(Uuid::now_v7())
        .bind(fixture.cert)
        .execute(&pool)
        .await?;
    assert!(vault.list(&ctx).await?.certificates.is_empty());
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
async fn replacement_requires_the_envelope_and_grant_for_the_current_version(
    pool: PgPool,
) -> TestResult {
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
    assert!(vault.list(&ctx).await?.certificates.is_empty());
    assert_eq!(
        vault.sign(&old, &ctx).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    fixture.grant(&pool, "provider_session").await?;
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
             (organization_id,user_id,certificate_id,version_id,application_id,confirmation,active,revision)
         SELECT organization_id,$3,id,version_id,$4,'provider_session',TRUE,1 FROM inserted",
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
           (organization_id,user_id,certificate_id,version_id,application_id,confirmation,active,revision)
         VALUES ($1,$2,$3,$4,$5,'provider_session',TRUE,1)",
    )
    .bind(fixture.organization)
    .bind(fixture.user)
    .bind(cert)
    .bind(version)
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
