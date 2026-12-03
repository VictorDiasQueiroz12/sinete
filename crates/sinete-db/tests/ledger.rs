//! Ledger store against a real Postgres.
//!
//! Compiled only when `DATABASE_URL` is set at build time (see `build.rs`).
//! Each `#[sqlx::test]` gets a fresh database with the migrations applied.
//! The `DATABASE_URL` user must be a superuser (as in `compose.yaml` and the
//! CI service), so that tests can `SET ROLE` to the process roles.
#![cfg(sinete_db_tests)]

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_core::ledger::{Hash, Head, VerifyError};
use sinete_db::Error;
use sinete_db::ledger::LedgerStore;
use sqlx::{AssertSqlSafe, PgPool};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const PROCESS_ROLES: [&str; 3] = ["sinete_vault", "sinete_edge", "sinete_console"];

fn event(n: usize) -> AuditEvent {
    AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:maria"))
        .with("app", "br/ecac")
        .with("n", n.to_string())
}

async fn append_committed(pool: &PgPool, n: usize) -> Result<(), Error> {
    let store = LedgerStore::main();
    for i in 0..n {
        let mut tx = pool.begin().await?;
        store.append(&mut tx, &event(i)).await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn count(pool: &PgPool, table: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(pool)
        .await
}

/// `SET LOCAL ROLE`; `role` is always one of the role names above.
fn set_role(role: &str) -> AssertSqlSafe<String> {
    AssertSqlSafe(format!("SET LOCAL ROLE {role}"))
}

/// SQLSTATE of a database error, if `result` is one.
fn sqlstate<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Ok(_) => None,
        Err(e) => e
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned),
    }
}

/// Runs `sql` as `role` in its own transaction and returns the SQLSTATE.
async fn sqlstate_as(
    pool: &PgPool,
    role: &str,
    sql: &'static str,
) -> Result<Option<String>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(set_role(role)).execute(&mut *tx).await?;
    let state = sqlstate(sqlx::query(sql).execute(&mut *tx).await);
    tx.rollback().await?;
    Ok(state)
}

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const RESTRICT_VIOLATION: &str = "23001";

#[sqlx::test]
async fn append_links_after_the_head(pool: PgPool) -> TestResult {
    let store = LedgerStore::main();
    let mut conn = pool.acquire().await?;
    assert_eq!(store.head(&mut conn).await?, Head::EMPTY);

    let mut tx = pool.begin().await?;
    let first = store.append(&mut tx, &event(1)).await?;
    let second = store.append(&mut tx, &event(2)).await?;
    tx.commit().await?;

    assert_eq!(first.seq, 1);
    assert_eq!(first.prev, Hash::GENESIS);
    assert_eq!(second.seq, 2);
    assert_eq!(second.prev, first.hash);

    let head = store.head(&mut conn).await?;
    assert_eq!(
        head,
        Head {
            seq: 2,
            hash: second.hash
        }
    );
    assert_eq!(store.verify_range(&mut conn, Head::EMPTY, 2).await?, head);
    assert_eq!(count(&pool, "export_outbox").await?, 2);
    Ok(())
}

#[sqlx::test]
async fn append_all_links_a_batch_under_one_lock(pool: PgPool) -> TestResult {
    let store = LedgerStore::main();
    let events: Vec<AuditEvent> = (0..5).map(event).collect();

    let mut tx = pool.begin().await?;
    assert!(store.append_all(&mut tx, &[]).await?.is_empty());
    let receipts = store.append_all(&mut tx, &events).await?;
    tx.commit().await?;

    let seqs: Vec<u64> = receipts.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5]);
    for pair in receipts.windows(2) {
        assert_eq!(pair[1].prev, pair[0].hash);
    }
    let mut conn = pool.acquire().await?;
    let head = store.verify_range(&mut conn, Head::EMPTY, 5).await?;
    assert_eq!(head, store.head(&mut conn).await?);
    assert_eq!(count(&pool, "export_outbox").await?, 5);
    Ok(())
}

#[sqlx::test]
async fn concurrent_appends_form_a_gapless_valid_chain(pool: PgPool) -> TestResult {
    const TASKS: usize = 8;
    const PER_TASK: usize = 10;

    let mut handles = Vec::new();
    for _ in 0..TASKS {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            append_committed(&pool, PER_TASK).await
        }));
    }
    for handle in handles {
        handle.await??;
    }

    let total = u64::try_from(TASKS * PER_TASK)?;
    let store = LedgerStore::main();
    let mut conn = pool.acquire().await?;
    let head = store.verify_range(&mut conn, Head::EMPTY, total).await?;
    assert_eq!(head.seq, total);
    assert_eq!(head, store.head(&mut conn).await?);
    assert_eq!(count(&pool, "ledger_entries").await?, i64::try_from(total)?);
    assert_eq!(count(&pool, "export_outbox").await?, i64::try_from(total)?);
    Ok(())
}

#[sqlx::test]
async fn rollback_leaves_no_entry_and_the_head_unchanged(pool: PgPool) -> TestResult {
    append_committed(&pool, 1).await?;
    let store = LedgerStore::main();
    let mut conn = pool.acquire().await?;
    let before = store.head(&mut conn).await?;

    let mut tx = pool.begin().await?;
    store.append(&mut tx, &event(2)).await?;
    tx.rollback().await?;

    assert_eq!(store.head(&mut conn).await?, before);
    assert_eq!(count(&pool, "ledger_entries").await?, 1);
    assert_eq!(count(&pool, "export_outbox").await?, 1);

    // The next append continues right after the committed entry.
    let mut tx = pool.begin().await?;
    let receipt = store.append(&mut tx, &event(4)).await?;
    tx.commit().await?;
    assert_eq!(receipt.seq, 2);
    assert_eq!(receipt.prev, before.hash);
    Ok(())
}

#[sqlx::test]
async fn ledger_entries_reject_update_delete_truncate_even_for_the_owner(
    pool: PgPool,
) -> TestResult {
    append_committed(&pool, 2).await?;

    for sql in [
        "UPDATE ledger_entries SET kind = 'forged'",
        "UPDATE ledger_entries SET payload = '\\x00'::bytea WHERE seq = 1",
        "DELETE FROM ledger_entries WHERE seq = 2",
        "TRUNCATE ledger_entries CASCADE",
    ] {
        let state = sqlstate(sqlx::query(sql).execute(&pool).await);
        assert_eq!(state.as_deref(), Some(RESTRICT_VIOLATION), "{sql}");
    }

    let mut conn = pool.acquire().await?;
    let head = LedgerStore::main()
        .verify_range(&mut conn, Head::EMPTY, 2)
        .await?;
    assert_eq!(head.seq, 2);
    Ok(())
}

#[sqlx::test]
async fn process_roles_cannot_change_the_ledger(pool: PgPool) -> TestResult {
    append_committed(&pool, 1).await?;

    for role in PROCESS_ROLES {
        for sql in [
            "UPDATE ledger_entries SET kind = 'forged'",
            "DELETE FROM ledger_entries",
            "TRUNCATE ledger_entries",
            "DELETE FROM ledger_head",
            "UPDATE ledger_head SET chain = 'other'",
            "INSERT INTO ledger_head (chain) VALUES ('other')",
            "UPDATE export_outbox SET seq = 7",
        ] {
            let state = sqlstate_as(&pool, role, sql).await?;
            assert_eq!(
                state.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{role}: {sql}"
            );
        }
    }
    assert_eq!(count(&pool, "ledger_entries").await?, 1);
    Ok(())
}

#[sqlx::test]
async fn every_process_role_can_append(pool: PgPool) -> TestResult {
    let store = LedgerStore::main();
    for (i, role) in PROCESS_ROLES.into_iter().enumerate() {
        let mut tx = pool.begin().await?;
        sqlx::query(set_role(role)).execute(&mut *tx).await?;
        let receipt = store.append(&mut tx, &event(i)).await?;
        tx.commit().await?;
        assert_eq!(receipt.seq, u64::try_from(i + 1)?);
    }
    let mut conn = pool.acquire().await?;
    store.verify_range(&mut conn, Head::EMPTY, 3).await?;
    Ok(())
}

#[sqlx::test]
async fn only_the_console_reads_payloads(pool: PgPool) -> TestResult {
    append_committed(&pool, 1).await?;
    let read = "SELECT payload FROM ledger_entries";
    for role in ["sinete_vault", "sinete_edge"] {
        let state = sqlstate_as(&pool, role, read).await?;
        assert_eq!(state.as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{role}");
    }
    assert_eq!(sqlstate_as(&pool, "sinete_console", read).await?, None);

    // The console verifies the chain with its own role.
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    LedgerStore::main()
        .verify_range(&mut tx, Head::EMPTY, 1)
        .await?;
    tx.rollback().await?;
    Ok(())
}

#[sqlx::test]
async fn the_head_only_moves_forward_onto_a_stored_entry(pool: PgPool) -> TestResult {
    append_committed(&pool, 2).await?;

    let backwards = "UPDATE ledger_head SET seq = 1 WHERE chain = 'main'";
    let dangling = "UPDATE ledger_head SET seq = 3 WHERE chain = 'main'";
    let forged = "UPDATE ledger_head SET seq = 3, hash = decode(repeat('ab', 32), 'hex') \
                  WHERE chain = 'main'";
    for sql in [backwards, dangling, forged] {
        let owner = sqlstate(sqlx::query(sql).execute(&pool).await);
        assert_eq!(owner.as_deref(), Some(RESTRICT_VIOLATION), "owner: {sql}");
        let vault = sqlstate_as(&pool, "sinete_vault", sql).await?;
        assert_eq!(vault.as_deref(), Some(RESTRICT_VIOLATION), "vault: {sql}");
    }
    let delete = sqlstate(sqlx::query("DELETE FROM ledger_head").execute(&pool).await);
    assert_eq!(delete.as_deref(), Some(RESTRICT_VIOLATION));

    let mut conn = pool.acquire().await?;
    assert_eq!(LedgerStore::main().head(&mut conn).await?.seq, 2);
    Ok(())
}

/// The owner can disable the trigger (as documented in the migration); the
/// chain still exposes what it then does.
#[sqlx::test]
async fn changes_that_bypass_the_trigger_are_detected(pool: PgPool) -> TestResult {
    append_committed(&pool, 3).await?;
    let store = LedgerStore::main();

    let cases = [
        (
            "UPDATE ledger_entries SET payload = payload || '\\x00'::bytea WHERE seq = 2",
            "tampered",
        ),
        ("DELETE FROM ledger_entries WHERE seq = 2", "gap"),
        ("DELETE FROM ledger_entries WHERE seq = 3", "truncated"),
    ];
    for (sql, expected) in cases {
        let mut tx = pool.begin().await?;
        sqlx::query("ALTER TABLE ledger_entries DISABLE TRIGGER ledger_entries_append_only")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM export_outbox")
            .execute(&mut *tx)
            .await?;
        sqlx::query(sql).execute(&mut *tx).await?;
        let result = store.verify_range(&mut tx, Head::EMPTY, 3).await;
        tx.rollback().await?;

        match (expected, result) {
            ("tampered", Err(Error::Verify(VerifyError::Tampered { seq: 2 })))
            | (
                "gap",
                Err(Error::Verify(VerifyError::Gap {
                    expected: 2,
                    found: 3,
                })),
            )
            | (
                "truncated",
                Err(Error::Truncated {
                    expected: 3,
                    found: 2,
                }),
            ) => {}
            (expected, other) => panic!("{sql}: expected {expected}, got {other:?}"),
        }
    }

    let mut conn = pool.acquire().await?;
    assert_eq!(store.verify_range(&mut conn, Head::EMPTY, 3).await?.seq, 3);
    Ok(())
}

#[sqlx::test]
async fn unknown_chain_is_an_error(pool: PgPool) -> TestResult {
    let mut tx = pool.begin().await?;
    let result = LedgerStore::for_chain("nope")
        .append(&mut tx, &event(0))
        .await;
    assert!(matches!(result, Err(Error::UnknownChain(c)) if c == "nope"));
    Ok(())
}
