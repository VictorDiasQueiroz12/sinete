//! The Postgres recorder against a real database, connected as the
//! `sinete_edge` role.
//!
//! Compiled only when `DATABASE_URL` is set at build time (see `build.rs`).
//! Each `#[sqlx::test]` gets a fresh database with the `sinete-db`
//! migrations applied; the `DATABASE_URL` user must be a superuser so that
//! the pool can `SET ROLE sinete_edge`.
#![cfg(sinete_portal_db_tests)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bytes::Bytes;
use sinete_core::crypto::LocalKekProvider;
use sinete_core::ledger::Head;
use sinete_db::Db;
use sinete_db::ledger::LedgerStore;
use sinete_portal::apps::AppId;
use sinete_portal::content::open_exchange;
use sinete_portal::identity::DeviceIdentity;
use sinete_portal::ledger::PostgresRecorder;
use sinete_portal::recorder::{
    RequestRecord, RequestRecorder, ResponseBodyRecord, ResponseRecord, SessionId, SessionInfo,
    SessionSummary, sha256_hex,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// A pool on the same database whose connections act as `sinete_edge`.
async fn edge_pool(pool: &PgPool) -> Result<PgPool, sqlx::Error> {
    let options = (*pool.connect_options()).clone();
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _| {
            Box::pin(async move {
                conn.execute("SET ROLE sinete_edge").await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
}

fn info() -> SessionInfo {
    SessionInfo {
        session: SessionId::new(),
        app: AppId::new("br/test"),
        host: "portal.example".into(),
        listed: true,
        observation: false,
        actor: "user:maria".into(),
        device: DeviceIdentity {
            id: "pc-1".into(),
            attested: false,
        },
        source_ip: None,
        trace_id: "trace".into(),
    }
}

fn request(info: &SessionInfo, sequence: u64) -> RequestRecord {
    RequestRecord {
        session: info.session,
        sequence,
        app: info.app.clone(),
        host: info.host.clone(),
        method: "POST".into(),
        target: "/login?cpf=1".into(),
        headers: Vec::new(),
        body: Bytes::from_static(b"senha=hunter2"),
        body_sha256: sha256_hex(b"senha=hunter2"),
        body_len: 13,
        certificate: None,
    }
}

async fn count(pool: &PgPool, table: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(pool)
        .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn records_into_the_ledger_and_staging_as_the_edge_role(pool: PgPool) -> TestResult {
    let kek = Arc::new(LocalKekProvider::generate("local:audit")?);
    let recorder = PostgresRecorder::postgres(Db::from_pool(edge_pool(&pool).await?), kek.clone());
    let info = info();
    let session = recorder.open_session(&info).await?;
    session.record_request(&request(&info, 0)).await?;
    let response = ResponseRecord {
        session: info.session,
        sequence: 0,
        app: info.app.clone(),
        status: 200,
        headers: Vec::new(),
    };
    session
        .record_response_body(ResponseBodyRecord {
            response,
            captured: Bytes::from_static(b"ok"),
            body_len: 2,
            body_sha256: sha256_hex(b"ok"),
            truncated: false,
            complete: true,
        })
        .await?;
    session.close(SessionSummary { requests: 1 }).await?;

    assert_eq!(count(&pool, "ledger_entries").await?, 4);
    assert_eq!(count(&pool, "export_outbox").await?, 4);
    assert_eq!(count(&pool, "content_staging").await?, 2);
    let mut conn = pool.acquire().await?;
    LedgerStore::main()
        .verify_range(&mut conn, Head::EMPTY, 4)
        .await?;

    let rows: Vec<(String, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT object_key, ciphertext, ciphertext_sha256 FROM content_staging ORDER BY object_key",
    )
    .fetch_all(&pool)
    .await?;
    let (key, ciphertext, sha) = &rows[0];
    assert!(key.ends_with("-request"));
    assert_eq!(
        sha.as_slice(),
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ciphertext).as_ref()
    );
    let (meta, body) = open_exchange(kek.as_ref(), key, ciphertext)?;
    assert_eq!(body.as_slice(), b"senha=hunter2");
    assert_eq!(meta["target"], "/login?cpf=1");
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_failed_insert_rolls_back_the_ledger_event(pool: PgPool) -> TestResult {
    let kek = Arc::new(LocalKekProvider::generate("local:audit")?);
    let recorder = PostgresRecorder::postgres(Db::from_pool(edge_pool(&pool).await?), kek);
    let info = info();
    let session = recorder.open_session(&info).await?;
    session.record_request(&request(&info, 0)).await?;
    // Same sequence: the object key is taken, so the whole record fails.
    assert!(session.record_request(&request(&info, 0)).await.is_err());
    assert_eq!(count(&pool, "ledger_entries").await?, 2);
    assert_eq!(count(&pool, "content_staging").await?, 1);
    Ok(())
}
