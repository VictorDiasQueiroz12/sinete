//! Checkpoint, export and content stores against a real Postgres.
//!
//! Compiled only when `DATABASE_URL` is set at build time (see `build.rs`).
#![cfg(sinete_db_tests)]

use std::time::Duration;

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_core::ledger::{Hash, Head};
use sinete_core::merkle;
use sinete_db::checkpoint::{CheckpointStore, NewCheckpoint};
use sinete_db::content::ContentStore;
use sinete_db::export::{ExportStore, prune_outbox};
use sinete_db::ledger::{LedgerStore, Receipt};
use sinete_db::lock::{self, LockClass};
use sqlx::{AssertSqlSafe, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const RESTRICT_VIOLATION: &str = "23001";
const UNIQUE_VIOLATION: &str = "23505";

async fn append(pool: &PgPool, n: usize) -> Result<Vec<Receipt>, sinete_db::Error> {
    let store = LedgerStore::main();
    let mut out = Vec::new();
    for i in 0..n {
        let mut tx = pool.begin().await?;
        let event = AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:maria"))
            .with("n", i.to_string());
        out.push(store.append(&mut tx, &event).await?);
        tx.commit().await?;
    }
    Ok(out)
}

fn sqlstate<T>(result: Result<T, sinete_db::Error>) -> Option<String> {
    match result {
        Err(sinete_db::Error::Sqlx(e)) => e
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned),
        _ => None,
    }
}

fn checkpoint(receipts: &[Receipt], from: usize, to: usize, prev: Hash) -> NewCheckpoint {
    let leaves: Vec<Hash> = receipts[from - 1..to]
        .iter()
        .map(|r| merkle::leaf_hash(&r.hash))
        .collect();
    NewCheckpoint {
        from_seq: from as u64,
        to_seq: to as u64,
        prev_hash: prev,
        head_hash: receipts[to - 1].hash,
        merkle_root: merkle::root(&leaves),
        key_id: "test".into(),
        signature: vec![0x30; 70],
        tsa_token: vec![0x30; 10],
        tsa_time: OffsetDateTime::now_utc(),
    }
}

#[sqlx::test]
async fn checkpoints_are_contiguous_and_match_the_chain(pool: PgPool) -> TestResult {
    let receipts = append(&pool, 6).await?;
    let store = CheckpointStore::for_chain("main");
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;

    assert!(store.last(&mut tx).await?.is_none());
    // Must start at 1.
    let skip = checkpoint(&receipts, 2, 3, receipts[0].hash);
    assert_eq!(
        sqlstate(store.insert(&mut tx, &skip).await).as_deref(),
        Some(RESTRICT_VIOLATION)
    );
    tx.rollback().await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await?;
    let first = checkpoint(&receipts, 1, 3, Hash::GENESIS);
    store.insert(&mut tx, &first).await?;
    tx.commit().await?;

    // Wrong head hash, wrong prev hash and an overlap are rejected.
    let mut bad_head = checkpoint(&receipts, 4, 6, receipts[2].hash);
    bad_head.head_hash = receipts[4].hash;
    let bad_prev = checkpoint(&receipts, 4, 6, receipts[1].hash);
    let overlap = checkpoint(&receipts, 3, 6, receipts[1].hash);
    for cp in [bad_head, bad_prev, overlap] {
        let mut conn = pool.acquire().await?;
        assert_eq!(
            sqlstate(store.insert(&mut conn, &cp).await).as_deref(),
            Some(RESTRICT_VIOLATION)
        );
    }

    let mut conn = pool.acquire().await?;
    let second = checkpoint(&receipts, 4, 6, receipts[2].hash);
    store.insert(&mut conn, &second).await?;
    let last = store.last(&mut conn).await?.ok_or("no checkpoint")?;
    assert_eq!((last.from_seq, last.to_seq), (4, 6));
    assert_eq!(last.merkle_root, second.merkle_root);
    assert_eq!(store.list(&mut conn, 0, 10).await?.len(), 2);
    assert_eq!(
        store.starting_at(&mut conn, 4).await?.map(|c| c.to_seq),
        Some(6)
    );

    // Checkpoints are insert-only, even for the owner.
    for sql in [
        "UPDATE ledger_checkpoints SET key_id = 'x'",
        "DELETE FROM ledger_checkpoints",
        "TRUNCATE ledger_checkpoints CASCADE",
    ] {
        let r = sqlx::query(sql).execute(&pool).await;
        let state = r.err().and_then(|e| {
            e.as_database_error()
                .and_then(|d| d.code().map(std::borrow::Cow::into_owned))
        });
        assert_eq!(state.as_deref(), Some(RESTRICT_VIOLATION), "{sql}");
    }

    // Uploads: pending until marked, marking twice is fine.
    assert_eq!(store.pending_uploads(&mut conn, 10).await?.len(), 2);
    store
        .mark_uploaded(&mut conn, 3, "checkpoints/main/3", None)
        .await?;
    store
        .mark_uploaded(&mut conn, 3, "checkpoints/main/3", None)
        .await?;
    let pending = store.pending_uploads(&mut conn, 10).await?;
    assert_eq!(pending.iter().map(|c| c.to_seq).collect::<Vec<_>>(), [6]);

    // Entry pages.
    let entries = store.entries(&mut conn, 2, 5, 2).await?;
    assert_eq!(entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4]);
    sinete_core::ledger::verify(
        Head {
            seq: 2,
            hash: receipts[1].hash,
        },
        &entries,
    )?;
    Ok(())
}

#[sqlx::test]
async fn concurrent_duplicate_checkpoint_fails(pool: PgPool) -> TestResult {
    let receipts = append(&pool, 2).await?;
    let store = CheckpointStore::for_chain("main");
    let cp = checkpoint(&receipts, 1, 2, Hash::GENESIS);
    let mut a = pool.begin().await?;
    store.insert(&mut a, &cp).await?;
    let pool2 = pool.clone();
    let store2 = store.clone();
    let cp2 = cp.clone();
    let other = tokio::spawn(async move {
        let mut b = pool2.begin().await?;
        let r = store2.insert(&mut b, &cp2).await;
        b.rollback().await?;
        Ok::<_, sinete_db::Error>(sqlstate(r))
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.commit().await?;
    assert_eq!(other.await??.as_deref(), Some(UNIQUE_VIOLATION));
    Ok(())
}

#[sqlx::test]
async fn vault_and_edge_cannot_touch_checkpoints(pool: PgPool) -> TestResult {
    for role in ["sinete_vault", "sinete_edge"] {
        for sql in [
            "SELECT * FROM ledger_checkpoints",
            "INSERT INTO ledger_checkpoint_uploads (chain, to_seq, object_key) VALUES ('main', 1, 'k')",
        ] {
            let mut tx = pool.begin().await?;
            sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
                .execute(&mut *tx)
                .await?;
            let r = sqlx::query(sql).execute(&mut *tx).await;
            let state = r.err().and_then(|e| {
                e.as_database_error()
                    .and_then(|d| d.code().map(std::borrow::Cow::into_owned))
            });
            tx.rollback().await?;
            assert_eq!(
                state.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{role} {sql}"
            );
        }
    }
    Ok(())
}

#[sqlx::test]
async fn export_cursor_advances_by_compare_and_set_and_prunes(pool: PgPool) -> TestResult {
    append(&pool, 5).await?;
    let a = ExportStore::new("siem", "main");
    let b = ExportStore::new("backup", "main");
    let mut conn = pool.acquire().await?;
    sqlx::query("SET ROLE sinete_console")
        .execute(&mut *conn)
        .await?;
    assert_eq!(a.ensure_cursor(&mut conn).await?, 0);
    assert_eq!(a.ensure_cursor(&mut conn).await?, 0);

    let rows = a.fetch(&mut conn, 0, 3).await?;
    assert_eq!(rows.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2, 3]);
    let decoded = sinete_core::audit::decode::decode(&rows[0].payload)?;
    assert_eq!(decoded.kind, rows[0].kind);

    assert!(a.advance(&mut conn, 0, 3).await?);
    assert!(!a.advance(&mut conn, 0, 4).await?, "stale expected value");
    assert!(!a.advance(&mut conn, 3, 2).await?, "backwards");
    assert_eq!(a.cursor(&mut conn).await?, 3);
    assert_eq!(
        a.fetch(&mut conn, 3, 10)
            .await?
            .iter()
            .map(|r| r.seq)
            .collect::<Vec<_>>(),
        [4, 5]
    );

    let dests = vec!["siem".to_owned(), "backup".to_owned()];
    // "backup" has no cursor yet: nothing is pruned.
    assert_eq!(prune_outbox(&mut conn, "main", &dests).await?, 0);
    b.ensure_cursor(&mut conn).await?;
    assert!(b.advance(&mut conn, 0, 2).await?);
    assert_eq!(prune_outbox(&mut conn, "main", &dests).await?, 2);
    assert_eq!(a.fetch(&mut conn, 0, 10).await?.len(), 3);

    assert!(matches!(
        ExportStore::new("Bad Name", "main")
            .ensure_cursor(&mut conn)
            .await,
        Err(sinete_db::Error::Sqlx(_))
    ));
    Ok(())
}

#[sqlx::test]
async fn advisory_locks_have_one_owner(pool: PgPool) -> TestResult {
    let mut one = pool.acquire().await?;
    let mut two = pool.acquire().await?;
    assert!(lock::try_lock(&mut one, LockClass::Exporter, "siem").await?);
    assert!(!lock::try_lock(&mut two, LockClass::Exporter, "siem").await?);
    assert!(lock::try_lock(&mut two, LockClass::Exporter, "backup").await?);
    assert!(lock::try_lock(&mut two, LockClass::Checkpointer, "siem").await?);
    assert!(lock::unlock(&mut one, LockClass::Exporter, "siem").await?);
    assert!(lock::try_lock(&mut two, LockClass::Exporter, "siem").await?);
    Ok(())
}

#[sqlx::test]
async fn content_is_claimed_once_and_deleted_after_upload(pool: PgPool) -> TestResult {
    for i in 0..3u8 {
        sqlx::query(
            "INSERT INTO content_staging (id, object_key, ciphertext, ciphertext_sha256) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(format!("sessions/{i}"))
        .bind(vec![i; 4])
        .bind(vec![i; 32])
        .execute(&pool)
        .await?;
    }
    let store = ContentStore;
    let mut one = pool.acquire().await?;
    sqlx::query("SET ROLE sinete_console")
        .execute(&mut *one)
        .await?;
    let claimed = store.claim(&mut one, 2, Duration::from_secs(60)).await?;
    assert_eq!(claimed.len(), 2);
    assert!(claimed.iter().all(|c| c.attempts == 1));
    assert!(!format!("{:?}", claimed[0]).contains("ciphertext:"));

    // Leased rows are not due again; the third one is.
    let rest = store.claim(&mut one, 10, Duration::from_secs(60)).await?;
    assert_eq!(rest.len(), 1);
    assert!(
        store
            .claim(&mut one, 10, Duration::from_secs(60))
            .await?
            .is_empty()
    );

    // A failure makes the row due again after the delay.
    store
        .retry_after(&mut one, rest[0].id, Duration::ZERO)
        .await?;
    let again = store.claim(&mut one, 10, Duration::from_secs(60)).await?;
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].attempts, 2);

    assert!(store.delete(&mut one, claimed[0].id).await?);
    assert!(!store.delete(&mut one, claimed[0].id).await?);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM content_staging")
        .fetch_one(&pool)
        .await?;
    assert_eq!(left, 2);
    Ok(())
}
