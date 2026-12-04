//! Session and vault authorization fencing against real PostgreSQL.
#![cfg(sinete_db_tests)]

use sinete_core::{audit::decode, id::ActorId};
use sinete_db::{
    custody_ledger,
    custody_sso::{self, Error},
    history::{self, Action},
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
const FIRST: [u8; 32] = [1; 32];
const NEXT: [u8; 32] = [2; 32];
const ISSUER: &str = "https://idp.example.invalid";
const ORIGIN: &str = "https://sinete.example.invalid";
const ORGANIZATION: &str = "SSO revision test";

struct Actor {
    organization: Uuid,
    user: Uuid,
}

async fn actor(pool: &PgPool) -> Result<Actor, sqlx::Error> {
    let organization = Uuid::now_v7();
    let user = Uuid::now_v7();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO custody.console_organizations (id, name, origin)
         VALUES ($1, $2, $3)",
    )
    .bind(organization)
    .bind(ORGANIZATION)
    .bind(ORIGIN)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE custody.console_installation SET organization_id = $1")
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'owner', 'Owner', false)",
    )
    .bind(user)
    .bind(organization)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_admin, last_oidc_issued_at)
         VALUES ($1, 'owner-id', $2, true, 42)",
    )
    .bind(ISSUER)
    .bind(user)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Actor { organization, user })
}

async fn insert_session(
    db: &mut PgConnection,
    actor: &Actor,
    registration: &[u8; 32],
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_sessions
             (proof_hash, id, user_id, expires_at, oidc_registration,
              oidc_admin_issued_at, oidc_privileged_until)
         VALUES (sha256(uuid_send($1)), $1, $2, clock_timestamp() + interval '1 hour',
                 $3, 42, clock_timestamp() + interval '1 minute')",
    )
    .bind(id)
    .bind(actor.user)
    .bind(registration.as_slice())
    .execute(db)
    .await?;
    Ok(id)
}

async fn session(
    pool: &PgPool,
    actor: &Actor,
    registration: &[u8; 32],
) -> Result<Uuid, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    // Grant fixtures attach to this session and expire according to the same
    // constraints as the normal console flow.
    let id = insert_session(&mut tx, actor, registration).await?;
    sqlx::query(
        "INSERT INTO custody.vault_a1_grants
             (proof_hash, organization_id, actor_user_id, actor_session_id, actor_issuer,
              operation, label, expires_at)
         VALUES (sha256(uuid_send($1)), $2, $3, $1, $4,
                 'create', 'Test A1 custody', clock_timestamp() + interval '1 minute')",
    )
    .bind(id)
    .bind(actor.organization)
    .bind(actor.user)
    .bind(ISSUER)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

async fn vault_authorize(pool: &PgPool, actor: &Actor, session: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_vault")
        .execute(&mut *tx)
        .await?;
    let allowed = sqlx::query_scalar("SELECT custody.vault_a1_authorize($1, $2, $3, $4)")
        .bind(actor.organization)
        .bind(actor.user)
        .bind(session)
        .bind(ISSUER)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(allowed)
}

async fn counts(pool: &PgPool) -> Result<(i64, i64, i64), sqlx::Error> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM custody.console_sessions),
                (SELECT count(*) FROM custody.console_oidc_pending),
                (SELECT count(*) FROM custody.vault_a1_grants)",
    )
    .fetch_one(pool)
    .await
}

async fn pending(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO custody.console_oidc_pending (state_hash, browser_hash, pending, expires_at)
         VALUES (sha256('sample state'::bytea), sha256('sample browser'::bytea),
                 sha256('sample pending'::bytea),
                 clock_timestamp() + interval '5 minutes')",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn activate(
    pool: &PgPool,
    fingerprint: &[u8; 32],
    expected_revision: i64,
    operator: &ActorId,
) -> Result<i64, Error> {
    custody_sso::activate(
        pool,
        fingerprint,
        ORIGIN,
        ORGANIZATION,
        expected_revision,
        operator,
    )
    .await
}

async fn reject_wrong_installation(
    pool: &PgPool,
    fingerprint: &[u8; 32],
    expected_revision: i64,
    operator: &ActorId,
) -> TestResult {
    for (origin, organization) in [
        ("https://other-sinete.example.invalid", ORGANIZATION),
        (ORIGIN, "Different organization"),
    ] {
        assert!(matches!(
            custody_sso::activate(
                pool,
                fingerprint,
                origin,
                organization,
                expected_revision,
                operator,
            )
            .await,
            Err(Error::InstallationMismatch)
        ));
        assert_eq!(custody_sso::active_revision(pool).await?, expected_revision);
        assert_eq!(counts(pool).await?, (1, 1, 1));
        assert_eq!(
            custody_ledger::verify(pool).await?.seq,
            u64::try_from(expected_revision)?
        );
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn activation_revokes_previous_sessions_grants_and_pending_logins(
    pool: PgPool,
) -> TestResult {
    let alpha2 = sqlx::migrate::Migrator::with_migrations(
        sinete_db::MIGRATOR
            .iter()
            .filter(|migration| migration.version <= 20_261_128_010_003)
            .cloned()
            .collect(),
    );
    alpha2.run(&pool).await?;
    let actor = actor(&pool).await?;
    let operator = ActorId::new("operator:test");
    let legacy_session = session(&pool, &actor, &FIRST).await?;
    assert!(vault_authorize(&pool, &actor, legacy_session).await?);
    pending(&pool).await?;

    sinete_db::migrate_with_custody(&pool).await?;
    assert_eq!(custody_sso::active_revision(&pool).await?, 0);
    assert_eq!(custody_sso::binding(&pool, &FIRST, false).await?, FIRST);
    assert!(matches!(
        custody_sso::binding(&pool, &FIRST, true).await,
        Err(Error::Inactive)
    ));
    assert!(vault_authorize(&pool, &actor, legacy_session).await?);
    assert_eq!(counts(&pool).await?, (1, 1, 1));
    reject_wrong_installation(&pool, &FIRST, 0, &operator).await?;
    assert!(vault_authorize(&pool, &actor, legacy_session).await?);

    assert_eq!(activate(&pool, &FIRST, 0, &operator).await?, 1);
    assert_eq!(counts(&pool).await?, (0, 0, 0));
    assert!(!vault_authorize(&pool, &actor, legacy_session).await?);
    let first = custody_sso::binding(&pool, &FIRST, true).await?;
    assert_ne!(first, FIRST);
    let first_session = session(&pool, &actor, &first).await?;
    assert!(vault_authorize(&pool, &actor, first_session).await?);

    assert_eq!(activate(&pool, &NEXT, 1, &operator).await?, 2);
    let next = custody_sso::binding(&pool, &NEXT, true).await?;
    assert_ne!(first, next);
    let next_session = session(&pool, &actor, &next).await?;
    pending(&pool).await?;
    reject_wrong_installation(&pool, &FIRST, 2, &operator).await?;
    assert_eq!(custody_sso::binding(&pool, &NEXT, true).await?, next);
    assert!(vault_authorize(&pool, &actor, next_session).await?);
    assert_eq!(activate(&pool, &FIRST, 2, &operator).await?, 3);
    let restored = custody_sso::binding(&pool, &FIRST, true).await?;
    assert_ne!(first, restored);
    assert!(!vault_authorize(&pool, &actor, first_session).await?);

    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    assert!(matches!(
        custody_sso::require_current(&mut tx, &first).await,
        Err(Error::Inactive)
    ));
    assert!(matches!(
        insert_session(&mut tx, &actor, &first).await,
        Err(error) if error.as_database_error().is_some_and(sqlx::error::DatabaseError::is_check_violation)
    ));
    tx.rollback().await?;
    let restored_session = session(&pool, &actor, &restored).await?;
    assert!(vault_authorize(&pool, &actor, restored_session).await?);

    let events: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT payload FROM public.ledger_entries ORDER BY seq")
            .fetch_all(&pool)
            .await?;
    assert_eq!(events.len(), 3);
    for (entry, revision) in events.iter().zip(["1", "2", "3"]) {
        let event = decode(entry)?;
        assert_eq!(event.actor.as_str(), "operator:test");
        assert_eq!(event.get("revision"), Some(revision));
    }
    assert_eq!(custody_ledger::verify(&pool).await?.seq, 3);
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    let history = history::load(&mut tx, actor.organization, None).await?;
    assert_eq!(history.entries.len(), 3);
    assert!(
        history
            .entries
            .iter()
            .all(|entry| entry.action == Action::SsoPolicyActivated && entry.actor_id.is_none())
    );
    tx.commit().await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn activation_rejected_by_ledger_preserves_live_authorization(pool: PgPool) -> TestResult {
    let actor = actor(&pool).await?;
    let session = session(&pool, &actor, &FIRST).await?;
    pending(&pool).await?;
    sqlx::query(
        "ALTER TABLE public.ledger_entries ADD CONSTRAINT fixture_reject_event
         CHECK (kind <> 'sinete.rule.changed')",
    )
    .execute(&pool)
    .await?;
    assert!(matches!(
        activate(&pool, &FIRST, 0, &ActorId::new("operator:test")).await,
        Err(Error::Audit)
    ));
    assert_eq!(custody_sso::active_revision(&pool).await?, 0);
    assert_eq!(counts(&pool).await?, (1, 1, 1));
    assert!(vault_authorize(&pool, &actor, session).await?);
    assert_eq!(custody_ledger::verify(&pool).await?.seq, 0);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn concurrent_operators_cannot_overwrite_a_revision(pool: PgPool) -> TestResult {
    let operator = ActorId::new("operator:one");
    let other = ActorId::new("operator:two");
    let (first, next) = tokio::join!(
        activate(&pool, &FIRST, 0, &operator),
        activate(&pool, &NEXT, 0, &other),
    );
    match (first, next) {
        (Ok(1), Err(Error::Conflict)) | (Err(Error::Conflict), Ok(1)) => {}
        outcomes => return Err(format!("expected one activation, got {outcomes:?}").into()),
    }
    assert_eq!(custody_sso::active_revision(&pool).await?, 1);
    assert_eq!(custody_ledger::verify(&pool).await?.seq, 1);
    Ok(())
}
