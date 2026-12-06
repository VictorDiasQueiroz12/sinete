//! Router-level tests of the Vault's disable route and of its pruning
//! (plan 0003, slice L7), on the harness of the login tests.
//!
//! What this proves: the Vault's own checks (peer, origin, fetch site, session,
//! lease, administrator, organization) and one transaction for the disablement,
//! the deleted sessions and the ledger event. What it does not prove: that a
//! gateway forwards the route, which is not routed yet.
#![allow(
    clippy::unwrap_used,
    clippy::manual_assert_eq,
    clippy::too_many_lines,
    reason = "test code; the assertions never print cookies, tokens or page bodies"
)]

use std::time::Duration;

use super::*;
use crate::login::prune::{self, PRUNE_LOCK, Round};

/// A session of an administrator within a current lease.
async fn admin(harness: &Harness) -> Seeded {
    harness
        .seed(&Seed {
            session_role: Held::Admin,
            link_role: Held::Admin,
            lease: "5 minutes",
            ..Seed::new()
        })
        .await
}

async fn user_of(harness: &Harness, session: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT user_id FROM custody.console_sessions WHERE id = $1")
        .bind(session)
        .fetch_one(&harness.pool)
        .await
        .unwrap()
}

async fn is_disabled(harness: &Harness, user: Uuid) -> bool {
    sqlx::query_scalar("SELECT disabled_at IS NOT NULL FROM custody.console_users WHERE id = $1")
        .bind(user)
        .fetch_one(&harness.pool)
        .await
        .unwrap()
}

async fn sessions_of(harness: &Harness, user: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM custody.console_sessions WHERE user_id = $1")
        .bind(user)
        .fetch_one(&harness.pool)
        .await
        .unwrap()
}

/// Adds a second live session to `user`, as a user signed in twice has.
async fn add_session(harness: &Harness, user: Uuid) {
    let registration = harness.registration().await;
    sqlx::query(
        "INSERT INTO custody.console_sessions
         (proof_hash, id, user_id, expires_at, oidc_registration)
         VALUES ($1, $2, $3, clock_timestamp() + interval '1 hour', $4)",
    )
    .bind(digest(&SHA256, random_token().as_bytes()).as_ref())
    .bind(Uuid::now_v7())
    .bind(user)
    .bind(registration)
    .execute(&harness.pool)
    .await
    .unwrap();
}

/// The user ids the ledger records as disabled.
async fn disabled_in_ledger(harness: &Harness) -> Vec<String> {
    harness
        .events()
        .await
        .iter()
        .filter(|event| event.get("action") == Some("console.user.disabled"))
        .filter_map(|event| event.get("user_id").map(str::to_owned))
        .collect()
}

fn headers_of(cookie: &str) -> Vec<(&str, &str)> {
    vec![
        ("origin", ORIGIN),
        ("sec-fetch-site", "same-origin"),
        ("cookie", cookie),
    ]
}

async fn disable(harness: &Harness, app: &Replica, cookie_value: &str, target: Uuid) -> Reply {
    let cookie = format!("{SESSION_COOKIE}={cookie_value}");
    app.send(call(
        "POST",
        &format!("/admin/users/{target}/disable"),
        Some(&harness.gateway),
        &headers_of(&cookie),
        "",
    ))
    .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn disabling_a_user_deletes_their_sessions_and_writes_the_ledger_event(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let acting = admin(&harness).await;
    let target = harness.seed(&Seed::new()).await;
    let target_user = user_of(&harness, target.id).await;
    add_session(&harness, target_user).await;
    assert_eq!(sessions_of(&harness, target_user).await, 2);

    let reply = disable(&harness, &app, &acting.cookie, target_user).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.title());
    assert_eq!(reply.headers[header::LOCATION], "/admin/users");
    assert!(reply.headers.get(header::SET_COOKIE).is_none());
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");

    assert!(is_disabled(&harness, target_user).await);
    assert_eq!(sessions_of(&harness, target_user).await, 0);
    assert!(harness.session_row(&target.cookie).await.is_none());
    assert_eq!(
        harness.lookup(&app, &target.cookie, ORIGIN).await.json()["status"],
        "none"
    );
    // The administrator keeps their own session.
    assert!(harness.session_row(&acting.cookie).await.is_some());
    assert_eq!(
        disabled_in_ledger(&harness).await,
        vec![target_user.to_string()]
    );

    // The user is already disabled: a second request conflicts and adds nothing.
    let again = disable(&harness, &app, &acting.cookie, target_user).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(disabled_in_ledger(&harness).await.len(), 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_failing_ledger_append_leaves_the_user_enabled_with_their_sessions(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let acting = admin(&harness).await;
    let target = harness.seed(&Seed::new()).await;
    let target_user = user_of(&harness, target.id).await;
    add_session(&harness, target_user).await;
    sqlx::query(
        "ALTER TABLE public.ledger_entries ADD CONSTRAINT fixture_reject_rule_change
         CHECK (kind <> 'sinete.rule.changed') NOT VALID",
    )
    .execute(&harness.pool)
    .await
    .unwrap();

    let reply = disable(&harness, &app, &acting.cookie, target_user).await;

    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!is_disabled(&harness, target_user).await);
    assert_eq!(sessions_of(&harness, target_user).await, 2);
    assert!(harness.session_row(&target.cookie).await.is_some());
    assert!(disabled_in_ledger(&harness).await.is_empty());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_administrator_cannot_disable_their_own_account(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let acting = admin(&harness).await;
    let own = user_of(&harness, acting.id).await;

    let reply = disable(&harness, &app, &acting.cookie, own).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(!is_disabled(&harness, own).await);
    assert!(harness.session_row(&acting.cookie).await.is_some());
    assert!(disabled_in_ledger(&harness).await.is_empty());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_user_of_another_organization_is_not_disabled(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let acting = admin(&harness).await;
    let other_organization = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, 'Other', $2)",
    )
    .bind(other_organization)
    .bind("https://other.example.test")
    .execute(&harness.pool)
    .await
    .unwrap();
    let outsider = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'outsider', 'Outsider', FALSE)",
    )
    .bind(outsider)
    .bind(other_organization)
    .execute(&harness.pool)
    .await
    .unwrap();
    add_session(&harness, outsider).await;

    let reply = disable(&harness, &app, &acting.cookie, outsider).await;

    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert!(!is_disabled(&harness, outsider).await);
    assert_eq!(sessions_of(&harness, outsider).await, 1);
    // A user that does not exist at all answers the same.
    let missing = disable(&harness, &app, &acting.cookie, Uuid::now_v7()).await;
    assert_eq!(missing.status, StatusCode::CONFLICT);
    assert!(disabled_in_ledger(&harness).await.is_empty());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn only_a_session_with_a_current_administrator_lease_may_disable(pool: PgPool) {
    // Privileged access needs MFA here, so a lapsed lease can be renewed.
    let harness = Harness::new_with(pool, true, "verified_mfa").await;
    let app = harness.replica().await;
    let target = harness.seed(&Seed::new()).await;
    let target_user = user_of(&harness, target.id).await;

    let sessions = [
        // A member.
        (
            harness.seed(&Seed::new()).await,
            StatusCode::FORBIDDEN,
            false,
        ),
        // An auditor within a current lease.
        (
            harness
                .seed(&Seed {
                    session_role: Held::Auditor,
                    link_role: Held::Auditor,
                    lease: "5 minutes",
                    ..Seed::new()
                })
                .await,
            StatusCode::FORBIDDEN,
            false,
        ),
        // An administrator whose lease has ended: a confirmation would renew it.
        (
            harness
                .seed(&Seed {
                    session_role: Held::Admin,
                    link_role: Held::Admin,
                    lease: "-1 minute",
                    ..Seed::new()
                })
                .await,
            StatusCode::FORBIDDEN,
            true,
        ),
        // An administrator who never confirmed in this session.
        (
            harness
                .seed(&Seed {
                    link_role: Held::Admin,
                    ..Seed::new()
                })
                .await,
            StatusCode::FORBIDDEN,
            true,
        ),
        // Sessions that are not live.
        (
            harness
                .seed(&Seed {
                    expires: "-1 minute",
                    session_role: Held::Admin,
                    link_role: Held::Admin,
                    lease: "5 minutes",
                    ..Seed::new()
                })
                .await,
            StatusCode::UNAUTHORIZED,
            false,
        ),
        (
            harness
                .seed(&Seed {
                    registration: Registration::Other,
                    session_role: Held::Admin,
                    link_role: Held::Admin,
                    lease: "5 minutes",
                    ..Seed::new()
                })
                .await,
            StatusCode::UNAUTHORIZED,
            false,
        ),
    ];
    for (session, status, needs_confirmation) in sessions {
        let reply = disable(&harness, &app, &session.cookie, target_user).await;
        assert_eq!(reply.status, status, "{}", reply.title());
        assert_eq!(
            reply.headers.contains_key("x-sinete-auth-result"),
            needs_confirmation
        );
    }
    // No cookie, and a cookie that is not a token.
    let anonymous = app
        .send(call(
            "POST",
            &format!("/admin/users/{target_user}/disable"),
            Some(&harness.gateway),
            &[("origin", ORIGIN), ("sec-fetch-site", "same-origin")],
            "",
        ))
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let malformed = disable(&harness, &app, "not-a-token", target_user).await;
    assert_eq!(malformed.status, StatusCode::UNAUTHORIZED);

    assert!(!is_disabled(&harness, target_user).await);
    assert_eq!(sessions_of(&harness, target_user).await, 1);
    assert!(disabled_in_ledger(&harness).await.is_empty());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_route_answers_only_the_gateway_peer_and_a_same_origin_post(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let acting = admin(&harness).await;
    let target = harness.seed(&Seed::new()).await;
    let target_user = user_of(&harness, target.id).await;
    let path = format!("/admin/users/{target_user}/disable");
    let cookie = format!("{SESSION_COOKIE}={}", acting.cookie);
    let good = headers_of(&cookie);

    let send = |method: &str, peer: Option<&Arc<TlsInfo>>, headers: &[(&str, &str)]| {
        app.send(call(method, &path, peer, headers, ""))
    };
    // The console peer, no peer at all, and an unknown peer.
    assert_eq!(
        send("POST", Some(&harness.console), &good).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send("POST", None, &good).await.status,
        StatusCode::FORBIDDEN
    );
    let stranger = peer("sinete-custody-stranger");
    assert_eq!(
        send("POST", Some(&stranger), &good).await.status,
        StatusCode::FORBIDDEN
    );
    // The browser guards: exact origin, same-origin fetch site.
    for bad in [
        vec![
            ("sec-fetch-site", "same-origin"),
            ("cookie", cookie.as_str()),
        ],
        vec![
            ("origin", "https://evil.example.test"),
            ("sec-fetch-site", "same-origin"),
            ("cookie", cookie.as_str()),
        ],
        vec![
            ("origin", ORIGIN),
            ("sec-fetch-site", "cross-site"),
            ("cookie", cookie.as_str()),
        ],
        vec![
            ("origin", ORIGIN),
            ("origin", ORIGIN),
            ("sec-fetch-site", "same-origin"),
            ("cookie", cookie.as_str()),
        ],
    ] {
        assert_eq!(
            send("POST", Some(&harness.gateway), &bad).await.status,
            StatusCode::FORBIDDEN
        );
    }
    // Only a POST disables.
    for method in ["GET", "PUT", "DELETE"] {
        assert_eq!(
            send(method, Some(&harness.gateway), &good).await.status,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
    let malformed = app
        .send(call(
            "POST",
            "/admin/users/not-a-user/disable",
            Some(&harness.gateway),
            &good,
            "",
        ))
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert!(!is_disabled(&harness, target_user).await);

    // The same request from the gateway peer does disable.
    let allowed = send("POST", Some(&harness.gateway), &good).await;
    assert_eq!(allowed.status, StatusCode::SEE_OTHER);
    assert!(is_disabled(&harness, target_user).await);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn without_a_policy_file_there_is_no_disable_route_and_a_stale_replica_refuses(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let acting = admin(&harness).await;
    let target = harness.seed(&Seed::new()).await;
    let target_user = user_of(&harness, target.id).await;

    let unconfigured = harness.replica_without_login();
    let reply = disable(&harness, &unconfigured, &acting.cookie, target_user).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    // A replica built for a registration that is no longer the active one.
    let stale = harness.replica().await;
    Harness::activate(&harness.pool, &harness.fingerprint, 1).await;
    let reply = disable(&harness, &stale, &acting.cookie, target_user).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!is_disabled(&harness, target_user).await);
}

// ---------------------------------------------------------------------------
// Pruning.
// ---------------------------------------------------------------------------

/// A pending login that expires after `lifetime` (an SQL interval from now).
async fn seed_pending(harness: &Harness, lifetime: &str) {
    sqlx::query(
        "INSERT INTO custody.console_oidc_pending (state_hash, browser_hash, pending, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + $4::text::interval)",
    )
    .bind(digest(&SHA256, random_token().as_bytes()).as_ref())
    .bind(digest(&SHA256, random_token().as_bytes()).as_ref())
    .bind(vec![7_u8; 64])
    .bind(lifetime)
    .execute(&harness.pool)
    .await
    .unwrap();
}

async fn seed_expired_and_live(harness: &Harness) -> Seeded {
    harness
        .seed(&Seed {
            expires: "-1 minute",
            ..Seed::new()
        })
        .await;
    let live = harness.seed(&Seed::new()).await;
    seed_pending(harness, "-1 minute").await;
    seed_pending(harness, "4 minutes").await;
    live
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn pruning_deletes_expired_sessions_and_pending_logins_and_keeps_live_ones(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let live = seed_expired_and_live(&harness).await;
    assert_eq!(harness.count("custody.console_sessions").await, 2);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 2);

    // Under the Vault's own database role.
    let round = prune::prune_once(&harness.vault).await.unwrap();

    assert_eq!(
        round,
        Round::Pruned {
            sessions: 1,
            pending: 1
        }
    );
    assert_eq!(harness.count("custody.console_sessions").await, 1);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 1);
    assert!(harness.session_row(&live.cookie).await.is_some());
    // Nothing is left to delete.
    assert_eq!(
        prune::prune_once(&harness.vault).await.unwrap(),
        Round::Pruned {
            sessions: 0,
            pending: 0
        }
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_replica_skips_the_round_another_one_is_running(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    seed_expired_and_live(&harness).await;

    // Another replica holds the lock in an open transaction.
    let mut holder = harness.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(PRUNE_LOCK)
        .execute(&mut *holder)
        .await
        .unwrap();
    assert_eq!(
        prune::prune_once(&harness.vault).await.unwrap(),
        Round::Skipped
    );
    assert_eq!(harness.count("custody.console_sessions").await, 2);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 2);

    holder.rollback().await.unwrap();
    assert!(matches!(
        prune::prune_once(&harness.vault).await.unwrap(),
        Round::Pruned { .. }
    ));
    assert_eq!(harness.count("custody.console_sessions").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn two_replicas_pruning_together_both_finish_and_delete_only_what_expired(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let live = seed_expired_and_live(&harness).await;

    let (first, second) = tokio::join!(
        prune::prune_once(&harness.vault),
        prune::prune_once(&harness.vault)
    );
    let deleted: u64 = [first.unwrap(), second.unwrap()]
        .into_iter()
        .map(|round| match round {
            Round::Skipped => 0,
            Round::Pruned { sessions, pending } => sessions + pending,
        })
        .sum();

    assert_eq!(deleted, 2);
    assert_eq!(harness.count("custody.console_sessions").await, 1);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 1);
    assert!(harness.session_row(&live.cookie).await.is_some());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_loop_prunes_on_its_period(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let live = seed_expired_and_live(&harness).await;

    let task = tokio::spawn(prune::run(harness.vault.clone(), Duration::from_millis(50)));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while harness.count("custody.console_sessions").await != 1
        || harness.count("custody.console_oidc_pending").await != 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the loop did not prune in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    task.abort();

    assert!(harness.session_row(&live.cookie).await.is_some());
}
