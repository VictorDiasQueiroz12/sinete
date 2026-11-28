//! Console storage against a real Postgres, as the `sinete_console` role.
//!
//! Compiled only when `DATABASE_URL` is set at build time (see `build.rs`).

#![cfg(sinete_db_tests)]

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sinete_db::Db;
use sinete_db::console_store::{
    ApproveOutcome, ConsoleStore, NewApproval, NewProposal, NewUser, SessionRow,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn event(stage: &str) -> AuditEvent {
    AuditEvent::new(EventKind::RuleChanged, ActorId::new("process:test"))
        .with("stage", stage.to_owned())
}

/// A pool whose connections all run as `sinete_console`.
async fn as_console(pool: &PgPool) -> Result<ConsoleStore, sqlx::Error> {
    let options = pool.connect_options().as_ref().clone();
    let console = PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE sinete_console").execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await?;
    Ok(ConsoleStore::new(Db::from_pool(console)))
}

async fn ledger_count(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM ledger_entries")
        .fetch_one(pool)
        .await
}

async fn seed(store: &ConsoleStore) -> TestResult {
    store.ensure_organization("acme", "ACME").await?;
    store.ensure_group("admins", "acme", "Admins", true).await?;
    for (id, email) in [
        ("user:ana", "ana@acme.test"),
        ("user:bia", "bia@acme.test"),
        ("user:caio", "caio@acme.test"),
    ] {
        let handle = Uuid::now_v7();
        store
            .create_local_user(
                &NewUser {
                    id,
                    org_id: "acme",
                    email,
                    display_name: id,
                    password_hash: Some("$argon2id$v=19$m=64,t=1,p=1$AAAA$BBBB"),
                    webauthn_user_handle: handle.as_bytes(),
                },
                &event("user-created"),
            )
            .await?;
        store
            .add_local_member("admins", id, &event("admin-granted"))
            .await?;
    }
    Ok(())
}

fn session(key: u8, state: &str, user: Option<&str>) -> SessionRow {
    let now = OffsetDateTime::now_utc();
    SessionRow {
        key: vec![key; 32],
        csrf: "ab".repeat(32),
        state: state.to_owned(),
        user_id: user.map(str::to_owned),
        first_factor: None,
        pending_started_at: None,
        failed_attempts: 0,
        method: user.map(|_| "passkey".to_owned()),
        challenge: None,
        challenge_purpose: None,
        challenge_at: None,
        created_at: now,
        last_seen_at: now,
    }
}

#[sqlx::test]
async fn users_sessions_and_the_ledger(pool: PgPool) -> TestResult {
    let store = as_console(&pool).await?;
    seed(&store).await?;
    let ana = store.user_by_email("ana@acme.test").await?.expect("ana");
    assert!(ana.admin);
    assert_eq!(ana.groups, ["Admins"]);

    let before = ledger_count(&pool).await?;
    store.insert_session(&session(1, "anonymous", None)).await?;
    let login = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("user:ana"))
        .with("outcome", "success");
    store
        .rotate_session(
            Some(&[1; 32]),
            &session(2, "authenticated", Some("user:ana")),
            Some(&login),
        )
        .await?;
    assert_eq!(
        ledger_count(&pool).await?,
        before + 1,
        "the login is in the ledger"
    );
    assert!(
        store.session(&[1; 32], 900, 28_800).await?.is_none(),
        "old session gone"
    );
    assert!(store.session(&[2; 32], 900, 28_800).await?.is_some());
    assert_eq!(store.delete_sessions_for_user("user:ana").await?, 1);
    Ok(())
}

#[sqlx::test]
async fn failed_logins_count_and_are_recorded(pool: PgPool) -> TestResult {
    let store = as_console(&pool).await?;
    let key = [7u8; 32];
    let before = ledger_count(&pool).await?;
    for _ in 0..3 {
        let e = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("anonymous"))
            .with("outcome", "failure");
        store.record_login_failure(&key, 900, &e).await?;
    }
    assert_eq!(store.login_failures(&key, 900).await?, 3);
    assert_eq!(ledger_count(&pool).await?, before + 3);
    store.clear_login_failures(&key).await?;
    assert_eq!(store.login_failures(&key, 900).await?, 0);
    Ok(())
}

#[sqlx::test]
async fn totp_steps_are_consumed_once(pool: PgPool) -> TestResult {
    let store = as_console(&pool).await?;
    seed(&store).await?;
    assert!(store.set_pending_totp("user:ana", b"{}").await?);
    assert!(
        !store.consume_totp_step("user:ana", 10).await?,
        "unconfirmed"
    );
    assert!(
        store
            .confirm_totp("user:ana", 10, &event("totp-enrolled"))
            .await?
    );
    assert!(
        !store.set_pending_totp("user:ana", b"{}").await?,
        "confirmed is kept"
    );
    assert!(!store.consume_totp_step("user:ana", 10).await?, "replay");
    assert!(store.consume_totp_step("user:ana", 11).await?);
    Ok(())
}

#[sqlx::test]
async fn quorum_of_approvals(pool: PgPool) -> TestResult {
    let store = as_console(&pool).await?;
    seed(&store).await?;
    let id = Uuid::now_v7();
    let hash = [5u8; 32];
    store
        .insert_proposal(
            &NewProposal {
                id,
                kind: "rule-change",
                applies_in: "vault",
                title: "t",
                target: None,
                subject: None,
                diff: "+a\n",
                impact: "[]",
                proposed_by: "user:ana",
                required: 2,
                change_plain: Some(b"change"),
                change_sealed: None,
                change_sha256: &hash,
                grant_user: None,
                grant_target: None,
            },
            &event("proposed"),
        )
        .await?;
    let approval = |who| NewApproval {
        approver: who,
        credential_id: &[1; 16],
        authenticator_data: &[2; 37],
        client_data_json: b"{}",
        signature: &[3; 70],
    };
    assert_eq!(
        store
            .approve(id, &approval("user:ana"), &event("approved"))
            .await?,
        ApproveOutcome::NotAllowed
    );
    assert_eq!(
        store
            .approve(id, &approval("user:bia"), &event("approved"))
            .await?,
        ApproveOutcome::Recorded { count: 1 }
    );
    assert_eq!(
        store
            .approve(id, &approval("user:bia"), &event("approved"))
            .await?,
        ApproveOutcome::NotAllowed
    );
    assert_eq!(
        store
            .approve(id, &approval("user:caio"), &event("approved"))
            .await?,
        ApproveOutcome::QuorumMet
    );
    assert_eq!(store.approvals(&[id]).await?.len(), 2);
    assert!(
        store
            .mark_applied(id, Some(7), Some(42), None, Some(&event("applied")))
            .await?
    );
    assert!(store.open_proposals().await?.is_empty());

    // Approvals are append-only, even for the owner.
    let deleted = sqlx::query("DELETE FROM console_proposal_approvals")
        .execute(&pool)
        .await;
    assert!(deleted.is_err());
    Ok(())
}
