//! The Postgres recorder against a real database, connected as the
//! `sinete_edge` role.
//!
//! Compiled only when `DATABASE_URL` is set at build time (see `build.rs`).
//! Each `#[sqlx::test]` gets a fresh database with the `sinete-db`
//! migrations applied; the `DATABASE_URL` user must be a superuser so that
//! the pool can `SET ROLE sinete_edge`.
#![cfg(sinete_portal_db_tests)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use sinete_core::ledger::Head;
use sinete_db::Db;
use sinete_db::ledger::LedgerStore;
use sinete_packs::apps::{AppId, CertificateId};
use sinete_portal::identity::DeviceIdentity;
use sinete_portal::ledger::PostgresRecorder;
use sinete_portal::recorder::{
    ExchangeRecord, RequestRecord, RequestRecorder, SessionId, SessionInfo, SessionSummary,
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
        passthrough_for: None,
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
        path: "/login".into(),
        certificate: Some(CertificateId::new("cert-1")),
        started_unix_ms: 1_700_000_000_000,
    }
}

fn exchange(info: &SessionInfo, sequence: u64) -> ExchangeRecord {
    ExchangeRecord {
        session: info.session,
        sequence,
        status: 200,
        request_bytes: 13,
        response_bytes: 2,
        started_unix_ms: 1_700_000_000_000,
        duration_ms: 5,
        complete: true,
    }
}

async fn count(pool: &PgPool, table: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(pool)
        .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn records_into_the_ledger_as_the_edge_role(pool: PgPool) -> TestResult {
    let recorder = PostgresRecorder::postgres(Db::from_pool(edge_pool(&pool).await?));
    let info = info();
    let session = recorder.open_session(&info).await?;
    session.record_request(&request(&info, 0)).await?;
    session.record_exchange(exchange(&info, 0)).await?;
    session.close(SessionSummary { requests: 1 }).await?;

    assert_eq!(count(&pool, "ledger_entries").await?, 4);
    assert_eq!(count(&pool, "export_outbox").await?, 4);
    let mut conn = pool.acquire().await?;
    LedgerStore::main()
        .verify_range(&mut conn, Head::EMPTY, 4)
        .await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn recording_stages_no_content(pool: PgPool) -> TestResult {
    // The Edge no longer writes to the staging table for bodies. The table
    // itself is dropped in the next contract release (plan 0003), because the
    // previous release's tests still run against these migrations.
    let edge = edge_pool(&pool).await?;
    let recorder = PostgresRecorder::postgres(Db::from_pool(edge));
    let info = info();
    let session = recorder.open_session(&info).await?;
    session.record_request(&request(&info, 0)).await?;
    session.record_exchange(exchange(&info, 0)).await?;
    assert_eq!(count(&pool, "ledger_entries").await?, 3);
    assert_eq!(count(&pool, "content_staging").await?, 0);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_failed_commit_leaves_no_record_and_is_an_error(pool: PgPool) -> TestResult {
    let edge = edge_pool(&pool).await?;
    let recorder = PostgresRecorder::postgres(Db::from_pool(edge.clone()));
    let info = info();
    let session = recorder.open_session(&info).await?;
    session.record_request(&request(&info, 0)).await?;
    assert_eq!(count(&pool, "ledger_entries").await?, 2);
    // The database goes away: the record fails, so the proxy would not forward.
    edge.close().await;
    assert!(session.record_request(&request(&info, 1)).await.is_err());
    assert_eq!(count(&pool, "ledger_entries").await?, 2);
    Ok(())
}
