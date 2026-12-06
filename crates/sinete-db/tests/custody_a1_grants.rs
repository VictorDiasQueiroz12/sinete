//! Custody grant application and owner-only quorum membership on PostgreSQL.
#![cfg(sinete_db_tests)]

use secrecy::SecretString;
use sinete_core::{
    change::{A1UsageChange, A1UsageConfirmation, ApprovedChange, challenge_of},
    id::ActorId,
    webauthn::VerifiedApproval,
};
use sinete_db::{
    Db,
    certificates::{CertificateError, ImportSealer, SealedCertificate},
    changes::{ChangeApplyError, apply_change},
    console_store::{ConsoleStore, NewProposal},
    custody_quorum::{self, Error},
    ledger::LedgerStore,
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

/// Grant changes never import a certificate; sealing is refused if one tries.
struct NoImport;

impl ImportSealer for NoImport {
    fn seal_import(
        &self,
        _pfx: &[u8],
        _password: &SecretString,
    ) -> Result<SealedCertificate, CertificateError> {
        Err(CertificateError::Corrupt("import"))
    }
}

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
const ISSUER: &str = "https://mfa.example.invalid";

async fn peer(pool: &PgPool, org: Uuid) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'peer', 'Peer', FALSE)",
    )
    .bind(id)
    .bind(org)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
         VALUES ($1, 'fixture-peer', $2, TRUE, 42)",
    )
    .bind(ISSUER)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(id)
}

async fn queue(
    pool: &PgPool,
    grant: &A1UsageChange,
    author: &str,
) -> Result<(Uuid, ApprovedChange, [u8; 32]), Box<dyn std::error::Error + Send + Sync>> {
    let id = Uuid::now_v7();
    let bytes = grant.proposal(&id.to_string(), author).canonical_bytes();
    let hash = challenge_of(&bytes);
    let mut tx = pool.begin().await?;
    ConsoleStore::insert_proposal_in(
        &mut tx,
        &NewProposal {
            id,
            kind: "rule-change",
            applies_in: "vault",
            title: "Synthetic rule",
            target: None,
            subject: None,
            diff: "",
            impact: "[]",
            proposed_by: author,
            required: 1,
            change_plain: Some(bytes.as_slice()),
            change_sealed: None,
            change_sha256: &hash,
            grant_user: None,
            grant_target: None,
        },
    )
    .await?;
    sqlx::query(
        "INSERT INTO custody.a1_usage_proposals (proposal_id, draft_id, active, issuer, sso_revision)
         SELECT $1, $2, $3, $4, revision FROM custody.sso_policy",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(grant.active)
    .bind(ISSUER)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE public.console_proposals SET status = 'quorum' WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((id, ApprovedChange::parse(&bytes)?, hash))
}

async fn fixture(pool: &PgPool) -> Result<A1UsageChange, sqlx::Error> {
    let grant = A1UsageChange {
        organization_id: Uuid::now_v7(),
        user_id: Uuid::now_v7(),
        certificate_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
        application_id: "br/ecac".into(),
        confirmation: A1UsageConfirmation::VerifiedMfa,
        active: true,
        base_revision: 0,
    };
    sqlx::query(
        "INSERT INTO custody.console_organizations VALUES ($1, 'Grants', 'https://console.example.invalid')",
    )
    .bind(grant.organization_id)
    .execute(pool)
    .await?;
    sqlx::query("UPDATE custody.console_installation SET organization_id = $1")
        .bind(grant.organization_id)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'operator', 'Operator', FALSE)",
    )
    .bind(grant.user_id)
    .bind(grant.organization_id)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
         VALUES ($1, 'fixture-owner', $2, TRUE, 42)",
    )
    .bind(ISSUER)
    .bind(grant.user_id)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO custody.vault_a1_inventory
         (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
         VALUES ($1, $2, 'Synthetic', $3, sha256('certificate'::bytea), sha256('envelope'::bytea), repeat('a', 64))",
    )
    .bind(grant.certificate_id)
    .bind(grant.organization_id)
    .bind(grant.version_id)
    .execute(pool)
    .await?;
    Ok(grant)
}

struct Fixture {
    db: Db,
    grant: A1UsageChange,
    author: String,
    reviewer: Uuid,
    quorum: [VerifiedApproval; 1],
    org: String,
    sealer: NoImport,
}

impl Fixture {
    async fn new(pool: &PgPool) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let grant = fixture(pool).await?;
        let reviewer = peer(pool, grant.organization_id).await?;
        let operator = ActorId::new("operator:fixture");
        custody_quorum::set_membership(pool, ISSUER, "fixture-owner", true, &operator).await?;
        custody_quorum::set_membership(pool, ISSUER, "fixture-peer", true, &operator).await?;
        let vault = PgPoolOptions::new()
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE sinete_vault").execute(conn).await?;
                    Ok(())
                })
            })
            .connect_with(pool.connect_options().as_ref().clone())
            .await?;
        let author = format!("user:{}", grant.user_id);
        let org = grant.organization_id.to_string();
        // Database tests enter after gRPC has verified the quorum.
        let quorum = [VerifiedApproval {
            admin_id: format!("user:{reviewer}"),
            credential_id: vec![7; 32],
            sign_count: 1,
        }];
        Ok(Self {
            db: Db::from_pool(vault),
            grant,
            author,
            reviewer,
            quorum,
            org,
            sealer: NoImport,
        })
    }

    async fn apply(
        &self,
        change: &ApprovedChange,
        hash: &[u8; 32],
    ) -> Result<sinete_db::changes::AppliedChange, ChangeApplyError> {
        apply_change(
            &self.db,
            &LedgerStore::main(),
            &self.sealer,
            &self.org,
            change,
            hash,
            &self.quorum,
        )
        .await
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn active_vault_grant_requires_exact_organization_scope_and_revision(
    pool: PgPool,
) -> TestResult {
    let local = Fixture::new(&pool).await?;
    let grant = &local.grant;
    let (id, change, hash) = queue(&pool, grant, &local.author).await?;
    assert!(matches!(
        apply_change(
            &local.db,
            &LedgerStore::main(),
            &local.sealer,
            "another-org",
            &change,
            &hash,
            &local.quorum
        )
        .await,
        Err(ChangeApplyError::StaleA1Usage)
    ));
    let console = ConsoleStore::new(Db::from_pool(pool.clone()));
    console
        .mark_apply_failed(id, "transient fixture failure")
        .await?;
    let pending = console.proposal(id).await?.ok_or("proposal missing")?;
    assert_eq!(pending.status, "quorum");
    assert!(pending.last_error.is_some());

    let receipt = local.apply(&change, &hash).await?;
    assert_eq!(receipt.policy_version, Some(1));
    let row: (bool, i64, String) =
        sqlx::query_as("SELECT active, revision, confirmation FROM custody.a1_usage_grants")
            .fetch_one(local.db.pool())
            .await?;
    assert_eq!(row, (true, 1, "verified_mfa".to_owned()));
    assert!(matches!(
        local.apply(&change, &hash).await,
        Err(ChangeApplyError::AlreadyApplied)
    ));
    let sequence = Some(i64::try_from(receipt.ledger_seq)?);
    assert!(
        console
            .mark_applied(id, Some(1), sequence, None, None)
            .await?
    );
    assert!(
        !console
            .mark_applied(id, Some(1), sequence, None, None)
            .await?
    );
    assert!(
        console
            .proposal(id)
            .await?
            .ok_or("proposal missing")?
            .last_error
            .is_none()
    );

    let (_, competing, competing_hash) = queue(&pool, grant, &local.author).await?;
    assert!(matches!(
        local.apply(&competing, &competing_hash).await,
        Err(ChangeApplyError::StaleA1Usage)
    ));
    let available: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custody.lock_a1_usage_grant($1,$2,$3,$4,$5)")
            .bind(grant.organization_id)
            .bind(grant.user_id)
            .bind(grant.certificate_id)
            .bind(Uuid::now_v7())
            .bind(&grant.application_id)
            .fetch_one(local.db.pool())
            .await?;
    assert_eq!(available, 0);
    assert_eq!(sinete_db::custody_ledger::verify(&pool).await?.seq, 3);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn approval_loses_effect_after_role_change_or_policy_revision(pool: PgPool) -> TestResult {
    let mut local = Fixture::new(&pool).await?;
    let (_, initial, hash) = queue(&pool, &local.grant, &local.author).await?;
    local.apply(&initial, &hash).await?;
    local.grant.active = false;
    local.grant.base_revision = 1;
    let (_, change, hash) = queue(&pool, &local.grant, &local.author).await?;
    sqlx::query("UPDATE custody.console_oidc_links SET last_oidc_admin = FALSE WHERE user_id = $1")
        .bind(local.reviewer)
        .execute(&pool)
        .await?;
    assert!(matches!(
        local.apply(&change, &hash).await,
        Err(ChangeApplyError::StaleA1Usage)
    ));
    sqlx::query("UPDATE custody.console_oidc_links SET last_oidc_admin = TRUE WHERE user_id = $1")
        .bind(local.reviewer)
        .execute(&pool)
        .await?;

    let operator = ActorId::new("operator:fixture");
    sinete_db::custody_sso::activate(
        &pool,
        &[1; 32],
        "https://console.example.invalid",
        "Grants",
        0,
        &operator,
    )
    .await?;
    assert!(matches!(
        local.apply(&change, &hash).await,
        Err(ChangeApplyError::StaleA1Usage)
    ));
    let (_, change, hash) = queue(&pool, &local.grant, &local.author).await?;
    let withdrawn = local.apply(&change, &hash).await?;
    assert_eq!(withdrawn.policy_version, Some(2));
    let active: bool = sqlx::query_scalar("SELECT active FROM custody.a1_usage_grants")
        .fetch_one(local.db.pool())
        .await?;
    assert!(!active);
    assert_eq!(sinete_db::custody_ledger::verify(&pool).await?.seq, 5);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn owner_enrolls_and_removes_exact_quorum_member(pool: PgPool) -> TestResult {
    fixture(&pool).await?;
    let operator = ActorId::new("operator:fixture");
    assert!(matches!(
        custody_quorum::set_membership(&pool, ISSUER, "wrong-subject", true, &operator).await,
        Err(Error::Ineligible)
    ));
    let console = PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE sinete_console").execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(pool.connect_options().as_ref().clone())
        .await?;
    assert!(matches!(
        custody_quorum::set_membership(&console, ISSUER, "fixture-owner", true, &operator).await,
        Err(Error::Storage)
    ));
    assert!(custody_quorum::set_membership(&pool, ISSUER, "fixture-owner", true, &operator).await?);
    assert!(
        !custody_quorum::set_membership(&pool, ISSUER, "fixture-owner", true, &operator).await?
    );
    assert!(
        custody_quorum::set_membership(&pool, ISSUER, "fixture-owner", false, &operator).await?
    );
    assert_eq!(sinete_db::custody_ledger::verify(&pool).await?.seq, 2);
    Ok(())
}
