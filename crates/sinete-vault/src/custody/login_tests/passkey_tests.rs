//! Tests of the passkey routes and the internal approval endpoint through the
//! real handlers, on the harness of the login tests (plan 0003, slice L8): a
//! built OIDC client, real session rows, the Vault's own database role.
//!
//! What this proves: the Vault's own checks of the session, the lease, the
//! organization and the origin in front of the approval, one refusal for every
//! reason, and the registration steps in order. What it does not prove: that a
//! gateway forwards the routes (they are not routed yet) or that a browser's
//! authenticator agrees with the software one.
#![allow(
    clippy::unwrap_used,
    clippy::manual_assert_eq,
    clippy::too_many_lines,
    reason = "test code; the assertions never print cookies, tokens or page bodies"
)]

use sinete_core::webauthn::Assertion;
use sinete_db::custody_quorum;

use super::*;
use crate::login::{
    webauthn::{Challenge, b64},
    webauthn_test_support::SoftAuthenticator,
};

const APPROVAL: &str = "/internal/login/v1/approval";
const START: &str = "/account/passkeys/start";
const FINISH: &str = "/account/passkeys";
const RP_ID: &str = "console.example.test";
const REFUSED: (StatusCode, &str) = (StatusCode::FORBIDDEN, r#"{"error":"refused"}"#);

/// A session of an administrator within a current lease.
fn admin_seed() -> Seed {
    Seed {
        session_role: Held::Admin,
        link_role: Held::Admin,
        lease: "5 minutes",
        ..Seed::new()
    }
}

/// A signed-in administrator who is a local quorum member and has one enrolled
/// passkey (counter 1).
struct Approver {
    seeded: Seeded,
    user: Uuid,
    primary_id: String,
    auth: SoftAuthenticator,
}

async fn enroll(harness: &Harness, seed: &Seed) -> Approver {
    let seeded = harness.seed(seed).await;
    let user: Uuid =
        sqlx::query_scalar("SELECT user_id FROM custody.console_sessions WHERE id = $1")
            .bind(seeded.id)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    let subject: String =
        sqlx::query_scalar("SELECT subject FROM custody.console_oidc_links WHERE user_id = $1")
            .bind(user)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    custody_quorum::set_membership(
        &harness.pool,
        &harness.idp.issuer(),
        &subject,
        true,
        &ActorId::new("operator:fixture"),
    )
    .await
    .unwrap();
    let primary_id: String =
        sqlx::query_scalar("SELECT primary_id FROM custody.primary_users WHERE custody_id = $1")
            .bind(user)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    let auth = SoftAuthenticator::new();
    sqlx::query(
        "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label, counts)
         VALUES ($1, $2, $3, $4, 1, decode(repeat('00', 16), 'hex'), 'Test passkey', TRUE)",
    )
    .bind(&auth.credential_id)
    .bind(&primary_id)
    .bind(auth.cose_key())
    .bind(auth.public_key())
    .execute(&harness.pool)
    .await
    .unwrap();
    Approver {
        seeded,
        user,
        primary_id,
        auth,
    }
}

async fn stored(harness: &Harness, credential: &[u8]) -> i64 {
    sqlx::query_scalar(
        "SELECT sign_count FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(credential)
    .fetch_one(&harness.pool)
    .await
    .unwrap()
}

fn challenge() -> [u8; 32] {
    Challenge::random().unwrap().0
}

fn approval_body(
    cookie: &str,
    origin: &str,
    challenge: &[u8; 32],
    assertion: &Assertion,
    handle: Option<&[u8]>,
) -> String {
    json!({
        "proof": URL_SAFE_NO_PAD.encode(digest(&SHA256, cookie.as_bytes()).as_ref()),
        "origin": origin,
        "challenge": b64(challenge),
        "assertion": {
            "credential_id": b64(&assertion.credential_id),
            "authenticator_data": b64(&assertion.authenticator_data),
            "client_data_json": b64(&assertion.client_data_json),
            "signature": b64(&assertion.signature),
            "user_handle": handle.map(b64),
        },
    })
    .to_string()
}

async fn approve(harness: &Harness, app: &Replica, body: &str) -> Reply {
    app.send(call(
        "POST",
        APPROVAL,
        Some(&harness.console),
        &[("content-type", "application/json")],
        body,
    ))
    .await
}

fn outcome(reply: &Reply) -> (StatusCode, &str) {
    (reply.status, reply.body.as_str())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_through_the_real_handler_is_accepted_and_advances_the_counter(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut who = enroll(&harness, &admin_seed()).await;
    let challenge = challenge();
    let assertion = who.auth.assert(RP_ID, ORIGIN, &b64(&challenge));
    let body = approval_body(&who.seeded.cookie, ORIGIN, &challenge, &assertion, None);
    let reply = approve(&harness, &app, &body).await;
    assert_eq!(reply.status, StatusCode::OK);
    let json = reply.json();
    assert_eq!(json["credential_id"], b64(&who.auth.credential_id));
    assert_eq!(json["user_id"], who.primary_id.as_str());
    assert_eq!(json["sign_count"], 2);
    assert_eq!(stored(&harness, &who.auth.credential_id).await, 2);
    assert_eq!(
        reply.headers[header::CACHE_CONTROL],
        HeaderValue::from_static("no-store")
    );
    let events = harness.events().await;
    let verified = events
        .iter()
        .filter(|event| event.get("action") == Some("console.approval.assertion_verified"))
        .count();
    assert_eq!(verified, 1);
}

/// One approval that must be refused with the one refusal and leave the counter.
async fn refused_for(pool: PgPool, seed: Seed, mutation: Mutation, origin: &'static str) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut who = enroll(&harness, &seed).await;
    match mutation {
        Mutation::None => {}
        Mutation::DisableUser => {
            sqlx::query(
                "UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = $1",
            )
            .bind(who.user)
            .execute(&harness.pool)
            .await
            .unwrap();
        }
        Mutation::MoveOrganization => {
            sqlx::query(
                "UPDATE custody.console_organizations SET origin = 'https://other.example.test'",
            )
            .execute(&harness.pool)
            .await
            .unwrap();
        }
    }
    let challenge = challenge();
    let assertion = who.auth.assert(RP_ID, ORIGIN, &b64(&challenge));
    let body = approval_body(&who.seeded.cookie, origin, &challenge, &assertion, None);
    let reply = approve(&harness, &app, &body).await;
    assert_eq!(outcome(&reply), REFUSED);
    assert_eq!(stored(&harness, &who.auth.credential_id).await, 1);
}

#[derive(Clone, Copy)]
enum Mutation {
    None,
    DisableUser,
    MoveOrganization,
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_of_a_disabled_user_is_refused(pool: PgPool) {
    refused_for(pool, admin_seed(), Mutation::DisableUser, ORIGIN).await;
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_on_a_session_of_another_registration_is_refused(pool: PgPool) {
    let seed = Seed {
        registration: Registration::Other,
        ..admin_seed()
    };
    refused_for(pool, seed, Mutation::None, ORIGIN).await;
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_on_an_expired_session_is_refused(pool: PgPool) {
    // An expired session cannot hold a lease: the table refuses one.
    let seed = Seed {
        expires: "-1 minute",
        session_role: Held::Nobody,
        lease: "",
        ..admin_seed()
    };
    refused_for(pool, seed, Mutation::None, ORIGIN).await;
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_on_a_session_that_is_not_an_administrator_session_is_refused(pool: PgPool) {
    let seed = Seed {
        session_role: Held::Nobody,
        lease: "",
        ..admin_seed()
    };
    refused_for(pool, seed, Mutation::None, ORIGIN).await;
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_on_a_session_of_another_organization_is_refused(pool: PgPool) {
    refused_for(pool, admin_seed(), Mutation::MoveOrganization, ORIGIN).await;
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_for_an_origin_that_is_not_the_console_origin_is_refused(pool: PgPool) {
    refused_for(
        pool,
        admin_seed(),
        Mutation::None,
        "https://other.example.test",
    )
    .await;
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approval_on_a_session_that_does_not_exist_is_refused(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut who = enroll(&harness, &admin_seed()).await;
    let challenge = challenge();
    let assertion = who.auth.assert(RP_ID, ORIGIN, &b64(&challenge));
    let unknown = new_proof().unwrap();
    let body = approval_body(
        unknown.expose_secret(),
        ORIGIN,
        &challenge,
        &assertion,
        None,
    );
    assert_eq!(outcome(&approve(&harness, &app, &body).await), REFUSED);
    assert_eq!(stored(&harness, &who.auth.credential_id).await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn another_users_credential_with_this_session_is_refused_and_no_counter_moves(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let first = enroll(&harness, &admin_seed()).await;
    let mut second = enroll(&harness, &admin_seed()).await;
    let challenge = challenge();
    // The second user's own passkey, with the first user's session.
    let assertion = second.auth.assert(RP_ID, ORIGIN, &b64(&challenge));
    let body = approval_body(&first.seeded.cookie, ORIGIN, &challenge, &assertion, None);
    assert_eq!(outcome(&approve(&harness, &app, &body).await), REFUSED);
    assert_eq!(stored(&harness, &first.auth.credential_id).await, 1);
    assert_eq!(stored(&harness, &second.auth.credential_id).await, 1);
    // With its own session the same assertion is accepted: the fixture is sound.
    let body = approval_body(&second.seeded.cookie, ORIGIN, &challenge, &assertion, None);
    assert_eq!(approve(&harness, &app, &body).await.status, StatusCode::OK);
    assert_eq!(stored(&harness, &second.auth.credential_id).await, 2);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn every_approval_refusal_has_the_same_status_and_body(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut who = enroll(&harness, &admin_seed()).await;
    let cookie = who.seeded.cookie.clone();
    let challenge = challenge();
    let good = who.auth.assert(RP_ID, ORIGIN, &b64(&challenge));
    let mut bodies = Vec::new();
    let mut add = |name: &'static str, body: String| bodies.push((name, body));

    let mut tampered = good.clone();
    let last = tampered.signature.len() - 1;
    tampered.signature[last] ^= 1;
    add(
        "bad signature",
        approval_body(&cookie, ORIGIN, &challenge, &tampered, None),
    );
    add(
        "another challenge",
        approval_body(&cookie, ORIGIN, &self::challenge(), &good, None),
    );
    add(
        "another user handle",
        approval_body(&cookie, ORIGIN, &challenge, &good, Some(&[7; 16])),
    );
    let mut unknown = good.clone();
    unknown.credential_id = vec![3; 32];
    add(
        "unknown credential",
        approval_body(&cookie, ORIGIN, &challenge, &unknown, None),
    );
    let mut truncated = good.clone();
    truncated.authenticator_data.truncate(36);
    add(
        "truncated data",
        approval_body(&cookie, ORIGIN, &challenge, &truncated, None),
    );
    add(
        "another origin",
        approval_body(
            &cookie,
            "https://other.example.test",
            &challenge,
            &good,
            None,
        ),
    );
    let stranger = SoftAuthenticator::new().sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
    add(
        "never enrolled",
        approval_body(&cookie, ORIGIN, &challenge, &stranger, None),
    );
    for (name, body) in bodies {
        let reply = approve(&harness, &app, &body).await;
        assert_eq!(outcome(&reply), REFUSED, "{name}");
        assert_eq!(stored(&harness, &who.auth.credential_id).await, 1, "{name}");
    }

    // A replayed assertion and one whose counter does not advance end the same way.
    let body = approval_body(&cookie, ORIGIN, &challenge, &good, None);
    assert_eq!(approve(&harness, &app, &body).await.status, StatusCode::OK);
    assert_eq!(
        outcome(&approve(&harness, &app, &body).await),
        REFUSED,
        "replay"
    );
    who.auth.counter = 2;
    let stale = who.auth.sign_assertion(RP_ID, ORIGIN, &b64(&challenge));
    let body = approval_body(&cookie, ORIGIN, &challenge, &stale, None);
    assert_eq!(
        outcome(&approve(&harness, &app, &body).await),
        REFUSED,
        "stale counter"
    );
    assert_eq!(stored(&harness, &who.auth.credential_id).await, 2);
}

// ---------------------------------------------------------------------------
// Registration, for the browser.
// ---------------------------------------------------------------------------

async fn browser(harness: &Harness, app: &Replica, path: &str, cookie: &str, body: &str) -> Reply {
    let header = format!("__Host-sinete-session={cookie}");
    app.send(call(
        "POST",
        path,
        Some(&harness.gateway),
        &[
            ("origin", ORIGIN),
            ("sec-fetch-site", "same-origin"),
            ("cookie", header.as_str()),
            ("content-type", "application/json"),
        ],
        body,
    ))
    .await
}

fn registration_body(auth: &SoftAuthenticator, challenge: &str) -> String {
    let response = auth.register(RP_ID, ORIGIN, challenge);
    json!({
        "client_data_json": b64(&response.client_data_json),
        "attestation_object": b64(&response.attestation_object),
    })
    .to_string()
}

async fn credentials_of(harness: &Harness, primary_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM public.console_webauthn_credentials WHERE user_id = $1",
    )
    .bind(primary_id)
    .fetch_one(&harness.pool)
    .await
    .unwrap()
}

/// A signed-in administrator who is a quorum member and has no passkey yet.
async fn member_without_passkey(harness: &Harness) -> Approver {
    let who = enroll(harness, &admin_seed()).await;
    sqlx::query("DELETE FROM public.console_webauthn_credentials WHERE user_id = $1")
        .bind(&who.primary_id)
        .execute(&harness.pool)
        .await
        .unwrap();
    who
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_passkey_registers_through_start_and_finish_and_the_ledger_records_it(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let who = member_without_passkey(&harness).await;
    let started = browser(&harness, &app, START, &who.seeded.cookie, "{}").await;
    assert_eq!(started.status, StatusCode::OK);
    let options = started.json();
    assert_eq!(options["rp_id"], RP_ID);
    assert_eq!(options["exclude"].as_array().unwrap().len(), 0);
    let auth = SoftAuthenticator::new();
    let body = registration_body(&auth, options["challenge"].as_str().unwrap());
    let finished = browser(&harness, &app, FINISH, &who.seeded.cookie, &body).await;
    assert_eq!(finished.status, StatusCode::NO_CONTENT);
    assert_eq!(credentials_of(&harness, &who.primary_id).await, 1);
    let label: String = sqlx::query_scalar(
        "SELECT label FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(&auth.credential_id)
    .fetch_one(&harness.pool)
    .await
    .unwrap();
    assert_eq!(label, "Passkey de aprovação");
    let registered = harness
        .events()
        .await
        .iter()
        .filter(|event| event.get("action") == Some("console.approval_passkey.registered"))
        .count();
    assert_eq!(registered, 1);
    // The challenge is gone: the same answer again is refused.
    let again = browser(&harness, &app, FINISH, &who.seeded.cookie, &body).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    assert_eq!(credentials_of(&harness, &who.primary_id).await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_challenge_is_consumed_even_when_the_verification_fails(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let who = member_without_passkey(&harness).await;
    let started = browser(&harness, &app, START, &who.seeded.cookie, "{}").await;
    let challenge = started.json()["challenge"].as_str().unwrap().to_owned();
    let auth = SoftAuthenticator::new();
    // An answer to another challenge fails verification...
    let wrong = registration_body(&auth, &b64(&self::challenge()));
    let failed = browser(&harness, &app, FINISH, &who.seeded.cookie, &wrong).await;
    assert_eq!(failed.status, StatusCode::BAD_REQUEST);
    // ...and the right answer is then too late: the challenge was taken.
    let right = registration_body(&auth, &challenge);
    let late = browser(&harness, &app, FINISH, &who.seeded.cookie, &right).await;
    assert_eq!(late.status, StatusCode::UNAUTHORIZED);
    assert_eq!(credentials_of(&harness, &who.primary_id).await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_registration_started_by_one_session_cannot_be_finished_by_another(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let first = member_without_passkey(&harness).await;
    let second = member_without_passkey(&harness).await;
    let started = browser(&harness, &app, START, &first.seeded.cookie, "{}").await;
    let challenge = started.json()["challenge"].as_str().unwrap().to_owned();
    let auth = SoftAuthenticator::new();
    let body = registration_body(&auth, &challenge);
    // Another administrator's session has no challenge of its own.
    let stolen = browser(&harness, &app, FINISH, &second.seeded.cookie, &body).await;
    assert_eq!(stolen.status, StatusCode::UNAUTHORIZED);
    assert_eq!(credentials_of(&harness, &second.primary_id).await, 0);
    // The first session's challenge was not touched.
    let finished = browser(&harness, &app, FINISH, &first.seeded.cookie, &body).await;
    assert_eq!(finished.status, StatusCode::NO_CONTENT);
    assert_eq!(credentials_of(&harness, &first.primary_id).await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_registration_is_refused_when_the_session_or_the_membership_is_gone(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;

    // The user loses the local quorum membership between start and finish.
    let member = member_without_passkey(&harness).await;
    let started = browser(&harness, &app, START, &member.seeded.cookie, "{}").await;
    let challenge = started.json()["challenge"].as_str().unwrap().to_owned();
    sqlx::query("DELETE FROM public.console_group_members WHERE user_id = $1")
        .bind(&member.primary_id)
        .execute(&harness.pool)
        .await
        .unwrap();
    let body = registration_body(&SoftAuthenticator::new(), &challenge);
    let refused = browser(&harness, &app, FINISH, &member.seeded.cookie, &body).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(credentials_of(&harness, &member.primary_id).await, 0);

    // The session ends (a logout) between start and finish.
    let leaver = member_without_passkey(&harness).await;
    let started = browser(&harness, &app, START, &leaver.seeded.cookie, "{}").await;
    let challenge = started.json()["challenge"].as_str().unwrap().to_owned();
    sqlx::query("DELETE FROM custody.console_sessions WHERE id = $1")
        .bind(leaver.seeded.id)
        .execute(&harness.pool)
        .await
        .unwrap();
    let body = registration_body(&SoftAuthenticator::new(), &challenge);
    let gone = browser(&harness, &app, FINISH, &leaver.seeded.cookie, &body).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    assert_eq!(credentials_of(&harness, &leaver.primary_id).await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn start_refuses_a_user_who_holds_40_passkeys(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let who = member_without_passkey(&harness).await;
    for n in 0..39_u8 {
        let other = SoftAuthenticator::new();
        sqlx::query(
            "INSERT INTO public.console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, aaguid, label)
             VALUES ($1, $2, $3, $4, decode(repeat('00', 16), 'hex'), $5)",
        )
        .bind(&other.credential_id)
        .bind(&who.primary_id)
        .bind(other.cose_key())
        .bind(other.public_key())
        .bind(format!("Filler {n}"))
        .execute(&harness.pool)
        .await
        .unwrap();
    }
    // 39 is under the limit; the exclude list names them all.
    let started = browser(&harness, &app, START, &who.seeded.cookie, "{}").await;
    assert_eq!(started.status, StatusCode::OK);
    assert_eq!(started.json()["exclude"].as_array().unwrap().len(), 39);
    // The 40th fills it.
    let last = SoftAuthenticator::new();
    let body = registration_body(&last, started.json()["challenge"].as_str().unwrap());
    let finished = browser(&harness, &app, FINISH, &who.seeded.cookie, &body).await;
    assert_eq!(finished.status, StatusCode::NO_CONTENT);
    assert_eq!(credentials_of(&harness, &who.primary_id).await, 40);
    let full = browser(&harness, &app, START, &who.seeded.cookie, "{}").await;
    assert_eq!(full.status, StatusCode::CONFLICT);
}
