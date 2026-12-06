//! End-to-end task tests against a real Postgres and the in-process fakes.
//! Compiled only when `DATABASE_URL` is set at build time (`build.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_db::Db;
use sinete_db::content::ContentStore;
use sinete_db::ledger::LedgerStore;
use sqlx::PgPool;
use uuid::Uuid;

use crate::bundle::{verify_bundle, write_bundle};
use crate::checkpoint::{Checkpointer, CheckpointerConfig};
use crate::export::{Exporter, OtlpDestination};
use crate::net_tests::{loopback_client, s3_client};
use crate::signer::{CheckpointKeys, CheckpointSigner, LocalP256Signer};
use crate::testing::{fake_otlp, fake_s3, fake_tsa};
use crate::tsa_client::HttpTsaClient;
use crate::upload::{ContentUploader, UploaderConfig};
use crate::verify::{Problem, VerifyConfig, VerifyRange, verify_db};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

async fn append(pool: &PgPool, n: usize) -> TestResult {
    for i in 0..n {
        let mut tx = pool.begin().await?;
        LedgerStore::main()
            .append(
                &mut tx,
                &AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:12345678909"))
                    .with("n", i.to_string()),
            )
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn console(pool: &PgPool) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    sqlx::query("SET ROLE sinete_console")
        .execute(&mut *conn)
        .await?;
    Ok(conn)
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn checkpoints_are_made_uploaded_and_verified(pool: PgPool) -> TestResult {
    append(&pool, 7).await?;
    let (s3_addr, s3_state) = fake_s3("s3cr3t", true).await;
    let test_tsa = Arc::new(crate::verify::tests::TestTsa::new());
    let tsa_addr = fake_tsa(test_tsa.clone()).await;
    let (signer, _) = LocalP256Signer::generate("k1")?;
    let keys = CheckpointKeys::new().with("k1", signer.public_key());
    let mut config = CheckpointerConfig::new("main", Duration::from_secs(3600), test_tsa.trust());
    config.max_entries = 4;
    let cp = Checkpointer::new(
        Db::from_pool(pool.clone()),
        Arc::new(signer),
        Arc::new(HttpTsaClient::new(
            loopback_client(),
            format!("http://{tsa_addr}/").parse()?,
        )),
        s3_client(s3_addr, "s3cr3t"),
        config,
    );
    let mut conn = console(&pool).await?;
    let first = cp
        .checkpoint_once(&mut conn)
        .await?
        .ok_or("no checkpoint")?;
    assert_eq!((first.from_seq, first.to_seq), (1, 4));
    let second = cp
        .checkpoint_once(&mut conn)
        .await?
        .ok_or("no checkpoint")?;
    assert_eq!((second.from_seq, second.to_seq), (5, 7));
    assert!(cp.checkpoint_once(&mut conn).await?.is_none());
    cp.upload_pending(&mut conn).await?;
    assert_eq!(s3_state.lock().unwrap().objects.len(), 2);
    cp.upload_pending(&mut conn).await?;
    assert_eq!(s3_state.lock().unwrap().objects.len(), 2);

    append(&pool, 2).await?;
    let vc = VerifyConfig {
        keys,
        tsa_trust: test_tsa.trust(),
    };
    let report = verify_db(&mut conn, &vc, &VerifyRange::all("main")).await?;
    assert!(report.is_ok(), "{:?}", report.problems);
    assert_eq!(
        (report.entries, report.checkpoints, report.anchored_through),
        (9, 2, 7)
    );

    // From a checkpoint boundary.
    let range = VerifyRange {
        chain: "main".into(),
        from_seq: 5,
        through: Some(6),
    };
    let report = verify_db(&mut conn, &vc, &range).await?;
    assert!(report.is_ok(), "{:?}", report.problems);
    assert_eq!((report.from_seq, report.through), (5, 7));

    // Bundle round trip.
    let mut file = Vec::new();
    write_bundle(&mut conn, &VerifyRange::all("main"), &mut file).await?;
    let report = verify_bundle(file.as_slice(), &vc)?;
    assert!(report.is_ok(), "{:?}", report.problems);
    assert_eq!(report.entries, 9);

    // The owner rewrites a payload behind the trigger: verification sees it.
    // `console` left `SET ROLE sinete_console` on this session, and a pooled
    // connection keeps its role when dropped. Reset it so that the connection
    // the transaction below may reuse is the owner, whichever one it gets.
    sqlx::query("RESET ROLE").execute(&mut *conn).await?;
    drop(conn);
    let mut tx = pool.begin().await?;
    sqlx::query("ALTER TABLE ledger_entries DISABLE TRIGGER ledger_entries_append_only")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE ledger_entries SET payload = payload || '\\x00'::bytea WHERE seq = 2")
        .execute(&mut *tx)
        .await?;
    let report = verify_db(&mut tx, &vc, &VerifyRange::all("main")).await?;
    tx.rollback().await?;
    assert!(
        report
            .problems
            .iter()
            .any(|p| matches!(p, Problem::Chain(_)))
    );
    assert_eq!(report.anchored_through, 0);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn uploader_deletes_only_after_a_confirmed_put(pool: PgPool) -> TestResult {
    let good = b"sealed".to_vec();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &good);
    for (key, body, sha) in [
        ("sessions/ok", good.clone(), digest.as_ref().to_vec()),
        (
            "sessions/corrupt",
            b"edited".to_vec(),
            digest.as_ref().to_vec(),
        ),
    ] {
        sqlx::query(
            "INSERT INTO content_staging (id, object_key, ciphertext, ciphertext_sha256) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(key)
        .bind(body)
        .bind(sha)
        .execute(&pool)
        .await?;
    }
    let (addr, state) = fake_s3("s3cr3t", true).await;
    state.lock().unwrap().fail_puts = 1;
    let up = ContentUploader::new(
        Db::from_pool(pool.clone()),
        s3_client(addr, "s3cr3t"),
        UploaderConfig::new(Duration::from_secs(3600)),
    );
    let mut conn = console(&pool).await?;
    let round = up.upload_once(&mut conn).await?;
    assert_eq!((round.uploaded, round.failed), (0, 2));
    // Make both due again.
    sqlx::query("RESET ROLE").execute(&mut *conn).await?;
    sqlx::query("UPDATE content_staging SET next_attempt_at = now()")
        .execute(&mut *conn)
        .await?;
    sqlx::query("SET ROLE sinete_console")
        .execute(&mut *conn)
        .await?;
    let round = up.upload_once(&mut conn).await?;
    assert_eq!((round.uploaded, round.failed), (1, 1));
    let left: Vec<String> = sqlx::query_scalar("SELECT object_key FROM content_staging")
        .fetch_all(&pool)
        .await?;
    assert_eq!(left, ["sessions/corrupt"]);
    assert!(
        state
            .lock()
            .unwrap()
            .objects
            .contains_key("/audit/sessions/ok")
    );
    assert!(
        ContentStore
            .claim(&mut conn, 10, Duration::ZERO)
            .await?
            .is_empty()
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn exporter_advances_the_cursor_only_on_success(pool: PgPool) -> TestResult {
    append(&pool, 5).await?;
    let (addr, state) = fake_otlp().await;
    let mut dest = OtlpDestination::new("siem", format!("http://{addr}/v1/logs").parse()?);
    dest.batch = 2;
    let ex = Exporter::new(
        Db::from_pool(pool.clone()),
        loopback_client(),
        dest,
        "main",
        vec!["siem".into()],
    );
    let mut conn = console(&pool).await?;
    state.lock().unwrap().status = Some(http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(ex.export_once(&mut conn).await.is_err());
    let store = sinete_db::export::ExportStore::new("siem", "main");
    assert_eq!(store.cursor(&mut conn).await?, 0);

    state.lock().unwrap().status = None;
    assert_eq!(ex.export_once(&mut conn).await?, 5);
    assert_eq!(store.cursor(&mut conn).await?, 5);
    assert_eq!(state.lock().unwrap().requests.len(), 3);
    let outbox: i64 = sqlx::query_scalar("SELECT count(*) FROM export_outbox")
        .fetch_one(&pool)
        .await?;
    assert_eq!(outbox, 0);
    assert_eq!(ex.export_once(&mut conn).await?, 0);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn only_one_exporter_owns_a_destination(pool: PgPool) -> TestResult {
    use sinete_db::lock::{LockClass, try_lock};
    let mut a = pool.acquire().await?;
    let mut b = pool.acquire().await?;
    assert!(try_lock(&mut a, LockClass::Exporter, "siem").await?);
    assert!(!try_lock(&mut b, LockClass::Exporter, "siem").await?);
    Ok(())
}
