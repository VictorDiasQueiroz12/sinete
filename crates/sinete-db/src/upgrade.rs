//! Transactional upgrade of the browser custody database.
use sqlx::migrate::Migrate as _;
use sqlx::{Acquire as _, PgConnection, PgPool};

use crate::{Error, MIGRATOR};

const FIRST_PRIMARY_MIGRATION: i64 = 20_261_127_000_001;

static LEGACY_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./upgrade/v8");

/// Applies the unified migrations, including an in-place upgrade from browser
/// custody database version 8. Connect as the schema owner with every old
/// process stopped. The upgraded inventory continues to require its original
/// vault KEK.
///
/// # Errors
/// Returns an error for an unrecognized legacy schema, a corrupt legacy audit
/// chain or a failed migration. All database changes roll back together.
pub async fn migrate_with_custody(pool: &PgPool) -> Result<(), Error> {
    let mut connection = pool.acquire().await?;
    // SQLx's migrator uses a session advisory lock and may leave it held after
    // an error. Dispose of this connection even if the migration is cancelled.
    connection.close_on_drop();
    let mut tx = connection.begin().await?;

    sqlx::query("SET LOCAL search_path = public, pg_temp")
        .execute(&mut *tx)
        .await?;
    // Take the same session lock SQLx uses before reading the legacy journal.
    // PostgreSQL permits the inner migrator to reacquire it on this connection.
    tx.lock().await?;

    prepare_custody_upgrade(&mut tx).await?;
    // Use this exact connection so SQLx migration transactions are savepoints
    // of the upgrade. A failed new migration rolls back the original schema
    // move, ledger import and SQLx bookkeeping.
    MIGRATOR.run(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn prepare_custody_upgrade(connection: &mut PgConnection) -> Result<(), Error> {
    let has_migration_history: bool =
        sqlx::query_scalar("SELECT pg_catalog.to_regclass('public._sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut *connection)
            .await?;
    if !has_migration_history {
        return Ok(());
    }

    let has_legacy_history: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public._sqlx_migrations WHERE version < $1)",
    )
    .bind(FIRST_PRIMARY_MIGRATION)
    .fetch_one(&mut *connection)
    .await?;
    if !has_legacy_history {
        return Ok(());
    }

    sqlx::query("LOCK TABLE public._sqlx_migrations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *connection)
        .await?;
    let applied: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut *connection)
    .await?;
    let expected = LEGACY_MIGRATOR.iter();
    if applied.len() != expected.len()
        || applied
            .iter()
            .zip(expected)
            .any(|((version, success, checksum), migration)| {
                *version != migration.version
                    || !success
                    || checksum.as_slice() != migration.checksum.as_ref()
            })
    {
        return Err(Error::UnknownCustodySchema);
    }

    sqlx::raw_sql(include_str!("../upgrade/move_v8.sql"))
        .execute(&mut *connection)
        .await?;
    Ok(())
}

#[cfg(all(test, sinete_db_tests))]
mod tests {
    use sinete_core::{
        audit::{AuditEvent, EventKind},
        id::ActorId,
        ledger::{self, Entry, Head},
    };
    use uuid::Uuid;

    use super::*;
    use crate::ledger::LedgerStore;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    fn audit_event() -> AuditEvent {
        AuditEvent::new(EventKind::RuleChanged, ActorId::new("user:test"))
            .with("action", "test.legacy_custody")
    }

    async fn append_legacy(pool: &PgPool) -> Result<Entry, sqlx::Error> {
        let entry = ledger::link(Head::EMPTY, &audit_event());
        sqlx::query("SELECT public.ledger_append(1, $1, $2, $3, $4)")
            .bind(uuid::Uuid::from_bytes(*entry.id.as_bytes()))
            .bind(entry.prev.0.as_slice())
            .bind(entry.hash.0.as_slice())
            .bind(entry.payload())
            .execute(pool)
            .await?;
        Ok(entry)
    }

    #[sqlx::test(migrations = false)]
    async fn preserves_custody_inventory_and_continues_the_original_chain(
        pool: PgPool,
    ) -> TestResult {
        LEGACY_MIGRATOR.run(&pool).await?;
        let organization = Uuid::now_v7();
        let user = Uuid::now_v7();
        let certificate = Uuid::now_v7();
        let version = Uuid::now_v7();
        let original_envelope = b"synthetic-envelope";
        sqlx::query(
            "INSERT INTO console_organizations (id, name, origin)
             VALUES ($1, 'Legacy fixture', 'https://example.invalid')",
        )
        .bind(organization)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'tester', 'Tester', false)",
        )
        .bind(user)
        .bind(organization)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO console_oidc_links (user_id, issuer, subject)
             VALUES ($1, 'https://issuer.invalid', 'legacy-subject')",
        )
        .bind(user)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO vault_a1_inventory
               (id, organization_id, version_id, label, certificate_der, envelope, fingerprint)
             VALUES ($1, $2, $3, 'Legacy A1', decode('01', 'hex'), $4, repeat('0', 64))",
        )
        .bind(certificate)
        .bind(organization)
        .bind(version)
        .bind(original_envelope.as_slice())
        .execute(&pool)
        .await?;
        let legacy = append_legacy(&pool).await?;
        migrate_with_custody(&pool).await?;
        migrate_with_custody(&pool).await?;

        let mut conn = pool.acquire().await?;
        let inventory: (Uuid, Uuid, Uuid, Vec<u8>) = sqlx::query_as(
            "SELECT id, organization_id, version_id, envelope FROM custody.vault_a1_inventory",
        )
        .fetch_one(&mut *conn)
        .await?;
        assert_eq!(
            inventory,
            (
                certificate,
                organization,
                version,
                original_envelope.to_vec()
            )
        );
        let identity: (Uuid, String) =
            sqlx::query_as("SELECT user_id, subject FROM custody.console_oidc_links")
                .fetch_one(&mut *conn)
                .await?;
        assert_eq!(identity, (user, "legacy-subject".to_owned()));

        let projected: (String, String, String, Option<String>) = sqlx::query_as(
            "SELECT u.id, u.org_id, u.origin, u.password_hash
             FROM public.console_users AS u JOIN public.console_sso_identities AS i ON u.id = i.user_id
             WHERE i.issuer = 'https://issuer.invalid' AND i.subject = 'legacy-subject'",
        )
        .fetch_one(&mut *conn)
        .await?;
        assert_eq!(
            projected,
            (
                format!("user:{user}"),
                organization.to_string(),
                "sso".to_owned(),
                None,
            )
        );

        let public_events = LedgerStore::main();
        assert_eq!(public_events.head(&mut conn).await?, legacy.head());
        let next = ledger::link(legacy.head(), &audit_event());
        let mut tx = conn.begin().await?;
        sqlx::query("SET LOCAL ROLE sinete_vault")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT custody.ledger_append(2, $1, $2, $3, $4)")
            .bind(Uuid::from_bytes(*next.id.as_bytes()))
            .bind(next.prev.0.as_slice())
            .bind(next.hash.0.as_slice())
            .bind(next.payload())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let verified = public_events
            .verify_range(&mut conn, Head::EMPTY, 2)
            .await?;
        assert_eq!(verified, next.head());
        assert_eq!(public_events.head(&mut conn).await?, verified);
        let outbox: Vec<i64> = sqlx::query_scalar(
            "SELECT seq FROM public.export_outbox WHERE chain = 'main' ORDER BY seq",
        )
        .fetch_all(&mut *conn)
        .await?;
        assert_eq!(outbox, [1, 2]);
        let archive_can_be_read: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('sinete_console', 'custody.legacy_ledger_entries', 'SELECT')",
        )
        .fetch_one(&mut *conn)
        .await?;
        assert!(!archive_can_be_read);
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn corrupt_legacy_ledger_rolls_back_schema_moves_and_migration_journal(
        pool: PgPool,
    ) -> TestResult {
        LEGACY_MIGRATOR.run(&pool).await?;
        append_legacy(&pool).await?;
        sqlx::query("UPDATE ledger_entries SET hash = decode(repeat('ab', 32), 'hex')")
            .execute(&pool)
            .await?;

        assert!(migrate_with_custody(&pool).await.is_err());

        let restored: (i64, bool) = sqlx::query_as(
            "SELECT max(version), to_regnamespace('custody') IS NULL FROM _sqlx_migrations",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(restored, (8, true));
        let tables_are_legacy: bool = sqlx::query_scalar(
            "SELECT to_regclass('public.vault_a1_inventory') IS NOT NULL
                 AND to_regclass('public.certificates') IS NULL",
        )
        .fetch_one(&pool)
        .await?;
        assert!(tables_are_legacy);
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn refuses_legacy_migration_checksum_mismatch_without_moving_objects(
        pool: PgPool,
    ) -> TestResult {
        LEGACY_MIGRATOR.run(&pool).await?;
        sqlx::query("UPDATE _sqlx_migrations SET checksum = decode('00', 'hex') WHERE version = 1")
            .execute(&pool)
            .await?;

        assert!(matches!(
            migrate_with_custody(&pool).await,
            Err(Error::UnknownCustodySchema)
        ));

        let unchanged: bool = sqlx::query_scalar(
            "SELECT to_regnamespace('custody') IS NULL
                 AND to_regclass('public.vault_a1_inventory') IS NOT NULL",
        )
        .fetch_one(&pool)
        .await?;
        assert!(unchanged);
        Ok(())
    }
}
