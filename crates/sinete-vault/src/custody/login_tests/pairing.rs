//! Tests of the Vault's device pairing and agent session token (plan 0003,
//! slice L9), at router level against the database.
//!
//! The first test is the console's device test (`device_pair.rs`, "identity,
//! MFA and browser replacement"), ported with its assertions unchanged: the
//! agent session is read and moved by the Vault's role instead of the owner's.
//! The others drive the machine endpoints and the page's form through the
//! custody router as the gateway would, and the console's devices endpoint as
//! the console would.
//!
//! What this proves: the Vault's own checks, transactions and ledger events.
//! What it does not prove: that the gateway forwards or strips the right
//! headers for these paths (the routes are not in the gateway yet), or that
//! the real agent speaks this wire; the smoke path is run by hand.

use super::*;

const FIXTURE_ISSUER: &str = "https://idp.example.test";
const DEVICES: &str = "/devices";
const START: &str = "/agent/pair/start";
const TOKEN: &str = "/agent/pair/token";
const DEVICES_INTERNAL: &str = "/internal/login/v1/devices";
const FORM: &str = "application/x-www-form-urlencoded";

fn random32() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes).unwrap();
    bytes
}

// ---------------------------------------------------------------------------
// The console's device test, as the Vault runs it.
// ---------------------------------------------------------------------------

async fn installation(pool: &PgPool, registration: &[u8; 32]) -> (Uuid, Uuid) {
    let organization = Uuid::now_v7();
    let user = Uuid::now_v7();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO custody.console_organizations (id, name, origin)
         VALUES ($1, 'Example', 'https://console.example.test')",
    )
    .bind(organization)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE custody.console_installation SET organization_id = $1 WHERE singleton")
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'fixture', 'Fixture', FALSE)",
    )
    .bind(user)
    .bind(organization)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custody.console_oidc_links (issuer, subject, user_id, last_oidc_issued_at)
         VALUES ($1, 'fixture', $2, 1)",
    )
    .bind(FIXTURE_ISSUER)
    .bind(user)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $1 WHERE singleton",
    )
    .bind(&registration[..])
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    (organization, user)
}

async fn browser_session(
    pool: &PgPool,
    user: Uuid,
    proof: &[u8; 32],
    registration: &[u8; 32],
) -> Uuid {
    let session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at, oidc_registration)
         VALUES ($1, $2, $3, clock_timestamp() + interval '1 hour', $4)",
    )
    .bind(&proof[..])
    .bind(session)
    .bind(user)
    .bind(&registration[..])
    .execute(pool)
    .await
    .unwrap();
    session
}

/// `custody.agent_session` as the Vault's role calls it.
async fn agent(
    vault: &PgPool,
    token_hash: &[u8; 32],
    device: &str,
) -> Option<(Uuid, Uuid, Uuid, bool)> {
    sqlx::query_as(
        "SELECT session_id, user_id, organization_id, use_confirmed_until IS NOT NULL
         FROM custody.agent_session($1, $2)",
    )
    .bind(&token_hash[..])
    .bind(device)
    .fetch_optional(vault)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn device_identity_mfa_and_browser_replacement_are_checked_in_the_vault(pool: PgPool) {
    let registration = random32();
    let token_hash = random32();
    let (organization, user) = installation(&pool, &registration).await;
    let vault = vault_pool(&pool).await;
    let previous = browser_session(&pool, user, &random32(), &registration).await;
    let next = browser_session(&pool, user, &random32(), &registration).await;
    sqlx::query(
        "INSERT INTO custody.agent_sessions
            (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
         VALUES ($1, 'PC-1', $2, $3, 'fixture', $4, clock_timestamp() + interval '40 minutes')",
    )
    .bind(&token_hash[..])
    .bind(previous)
    .bind(FIXTURE_ISSUER)
    .bind(&registration[..])
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        agent(&vault, &token_hash, "PC-1").await,
        Some((previous, user, organization, false))
    );
    assert!(agent(&vault, &token_hash, "pc-1").await.is_none());
    let mut tx = vault.begin().await.unwrap();
    store::transfer_pairings(&mut tx, previous, next)
        .await
        .unwrap();
    sqlx::query("DELETE FROM custody.console_sessions WHERE id = $1")
        .bind(previous)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        agent(&vault, &token_hash, "PC-1").await,
        Some((next, user, organization, false))
    );
    sqlx::query(
        "UPDATE custody.console_sessions
         SET oidc_use_confirmed_until = clock_timestamp() + interval '2 minutes' WHERE id = $1",
    )
    .bind(next)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        agent(&vault, &token_hash, "PC-1").await,
        Some((next, user, organization, true))
    );
    sqlx::query(
        "UPDATE custody.console_oidc_links SET last_oidc_admitted = FALSE WHERE user_id = $1",
    )
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    assert!(agent(&vault, &token_hash, "PC-1").await.is_none());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_agent_session_the_console_wrote_before_the_migration_validates_as_the_vault(
    pool: PgPool,
) {
    let h = Harness::new(pool, true).await;
    let person = h.seed(&Seed::new()).await;
    let (user, organization) = user_of(&h, person.id).await;
    let registration = h.registration().await;
    let subject: String =
        sqlx::query_scalar("SELECT subject FROM custody.console_oidc_links WHERE user_id = $1")
            .bind(user)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    // The row as the console role wrote it, with a token of the same shape.
    let token = format!("sat1.{}", URL_SAFE_NO_PAD.encode(random32()));
    let hash: [u8; 32] = digest(&SHA256, token.as_bytes())
        .as_ref()
        .try_into()
        .unwrap();
    let mut tx = h.pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE sinete_console")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO custody.agent_sessions
            (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
         VALUES ($1, 'PC-OLD', $2, $3, $4, $5, clock_timestamp() + interval '1 hour')",
    )
    .bind(&hash[..])
    .bind(person.id)
    .bind(h.idp.issuer())
    .bind(&subject)
    .bind(&registration)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        agent(&h.vault, &hash, "PC-OLD").await,
        Some((person.id, user, organization, false))
    );
    assert!(agent(&h.vault, &hash, "PC-OTHER").await.is_none());
    sqlx::query("UPDATE custody.agent_sessions SET revoked_at = clock_timestamp()")
        .execute(&h.vault)
        .await
        .unwrap();
    assert!(agent(&h.vault, &hash, "PC-OLD").await.is_none());
}

// ---------------------------------------------------------------------------
// The routes.
// ---------------------------------------------------------------------------

async fn user_of(h: &Harness, session: Uuid) -> (Uuid, Uuid) {
    sqlx::query_as(
        "SELECT s.user_id, u.organization_id FROM custody.console_sessions s
         JOIN custody.console_users u ON u.id = s.user_id WHERE s.id = $1",
    )
    .bind(session)
    .fetch_one(&h.pool)
    .await
    .unwrap()
}

/// A verifier and the challenge an agent sends for it.
fn pair_values() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(random32());
    let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
    (verifier, challenge)
}

/// What the agent sends, as the gateway peer, with no browser headers.
async fn machine(h: &Harness, app: &Replica, path: &str, body: &Value) -> Reply {
    app.send(call(
        "POST",
        path,
        Some(&h.gateway),
        &[("content-type", "application/json")],
        &body.to_string(),
    ))
    .await
}

async fn start(h: &Harness, app: &Replica, device: &str, challenge: &str) -> Reply {
    let body = json!({"device_id": device, "challenge": challenge});
    machine(h, app, START, &body).await
}

async fn redeem(h: &Harness, app: &Replica, pair_id: &str, verifier: &str) -> Reply {
    let body = json!({"pair_id": pair_id, "verifier": verifier});
    machine(h, app, TOKEN, &body).await
}

/// What the page's form posts, as the browser through the gateway.
async fn form(h: &Harness, app: &Replica, cookie: &str, fields: &str) -> Reply {
    let cookie = format!("{SESSION_COOKIE}={cookie}");
    app.send(call(
        "POST",
        DEVICES,
        Some(&h.gateway),
        &[
            ("origin", ORIGIN),
            ("sec-fetch-site", "same-origin"),
            ("cookie", cookie.as_str()),
            ("content-type", FORM),
        ],
        fields,
    ))
    .await
}

fn location(reply: &Reply) -> String {
    reply.headers[header::LOCATION].to_str().unwrap().to_owned()
}

/// A pairing a machine started: its id, its code and its verifier.
struct Pairing {
    id: String,
    code: String,
    verifier: String,
}

async fn begin_pairing(h: &Harness, app: &Replica, device: &str) -> Pairing {
    let (verifier, challenge) = pair_values();
    let reply = start(h, app, device, &challenge).await;
    assert_eq!(reply.status, StatusCode::OK);
    let body = reply.json();
    Pairing {
        id: body["pair_id"].as_str().unwrap().to_owned(),
        code: body["user_code"].as_str().unwrap().to_owned(),
        verifier,
    }
}

async fn approve(h: &Harness, app: &Replica, person: &Seeded, pairing: &Pairing) -> Reply {
    let fields = format!(
        "action=approve&session_id={}&pair_id={}&code={}",
        person.id, pairing.id, pairing.code
    );
    form(h, app, &person.cookie, &fields).await
}

/// Pairs `device` for `person` and returns the token the machine got.
async fn pair(h: &Harness, app: &Replica, person: &Seeded, device: &str) -> String {
    let pairing = begin_pairing(h, app, device).await;
    assert_eq!(
        approve(h, app, person, &pairing).await.status,
        StatusCode::SEE_OTHER
    );
    let reply = redeem(h, app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::OK);
    reply.json()["token"].as_str().unwrap().to_owned()
}

async fn devices_reply(
    h: &Harness,
    app: &Replica,
    cookie: &str,
    review_code: Option<&str>,
) -> Reply {
    let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, cookie.as_bytes()).as_ref());
    let mut body = json!({"proof": proof, "origin": ORIGIN});
    if let Some(code) = review_code {
        body["review_code"] = json!(code);
    }
    app.send(call(
        "POST",
        DEVICES_INTERNAL,
        Some(&h.console),
        &[("content-type", "application/json")],
        &body.to_string(),
    ))
    .await
}

async fn device_events(h: &Harness, action: &str) -> usize {
    h.events()
        .await
        .iter()
        .filter(|event| {
            event.kind == Some(EventKind::RuleChanged) && event.get("action") == Some(action)
        })
        .count()
}

fn token_hash(token: &str) -> [u8; 32] {
    digest(&SHA256, token.as_bytes())
        .as_ref()
        .try_into()
        .unwrap()
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_logs() -> (Capture, tracing::subscriber::DefaultGuard) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (capture, tracing::subscriber::set_default(subscriber))
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_machine_pairs_a_person_approves_and_the_token_is_stored_only_as_its_hash(pool: PgPool) {
    let (capture, _guard) = capture_logs();
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let (user, organization) = user_of(&h, person.id).await;

    let (verifier, challenge) = pair_values();
    let started = start(&h, &app, "PC-1", &challenge).await;
    assert_eq!(started.status, StatusCode::OK);
    assert_eq!(started.headers[header::CACHE_CONTROL], "no-store");
    let body = started.json();
    let pair_id = body["pair_id"].as_str().unwrap().to_owned();
    let code = body["user_code"].as_str().unwrap().to_owned();
    assert_eq!(body["verification_uri"], format!("{ORIGIN}{DEVICES}"));
    assert_eq!(code.len(), 11);

    // Nobody approved it yet; a wrong verifier is not told apart from no pairing.
    assert_eq!(
        redeem(&h, &app, &pair_id, &verifier).await.status,
        StatusCode::ACCEPTED
    );
    let (wrong, _) = pair_values();
    assert_eq!(
        redeem(&h, &app, &pair_id, &wrong).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        redeem(&h, &app, &Uuid::now_v7().to_string(), &verifier)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // The person types the code: the form answers with a redirect to the page.
    let review = form(
        &h,
        &app,
        &person.cookie,
        &format!(
            "action=review&session_id={}&code={}",
            person.id,
            code.to_ascii_lowercase()
        ),
    )
    .await;
    assert_eq!(review.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&review), format!("{DEVICES}?review={code}"));
    let confirm = format!(
        "action=approve&session_id={}&pair_id={pair_id}&code={code}",
        person.id
    );
    let approved = form(&h, &app, &person.cookie, &confirm).await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&approved), format!("{DEVICES}?notice=approved"));
    // The code is spent: approving again finds no unapproved pairing.
    let again = form(&h, &app, &person.cookie, &confirm).await;
    assert_eq!(location(&again), format!("{DEVICES}?notice=invalid"));
    assert_eq!(device_events(&h, "console.device.approved").await, 1);

    // Only the verifier redeems it, once.
    assert_eq!(
        redeem(&h, &app, &pair_id, &wrong).await.status,
        StatusCode::NOT_FOUND
    );
    let redeemed = redeem(&h, &app, &pair_id, &verifier).await;
    assert_eq!(redeemed.status, StatusCode::OK);
    assert_eq!(redeemed.headers[header::CACHE_CONTROL], "no-store");
    let issued = redeemed.json();
    let token = issued["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("sat1."));
    assert_eq!(token.len(), "sat1.".len() + 43);
    let now = i64::try_from(now()).unwrap();
    let expires = issued["expires_at"].as_i64().unwrap();
    assert!(expires > now && expires <= now + 8 * 60 * 60 + 5);
    assert_eq!(
        redeem(&h, &app, &pair_id, &verifier).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(h.count("custody.agent_pairings").await, 0);
    assert_eq!(device_events(&h, "console.device.paired").await, 1);

    // The database holds the token's hash and nothing that is the token.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT proof_hash FROM custody.agent_sessions")
        .fetch_all(&h.pool)
        .await
        .unwrap();
    let hash = token_hash(&token);
    assert_eq!(stored, vec![hash.to_vec()]);
    assert!(stored[0] != token.as_bytes());
    let in_ledger: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.ledger_entries
         WHERE position(convert_to($1, 'UTF8') in payload) > 0
            OR position(convert_to($2, 'UTF8') in payload) > 0",
    )
    .bind(&token)
    .bind(&verifier)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(in_ledger, 0);

    // The Vault's own check accepts it, for its device only.
    assert_eq!(
        agent(&h.vault, &hash, "PC-1").await,
        Some((person.id, user, organization, false))
    );
    assert!(agent(&h.vault, &hash, "PC-2").await.is_none());

    // The page's data comes from the console's endpoint.
    let listed = devices_reply(&h, &app, &person.cookie, None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json()["devices"], json!(["PC-1"]));

    // Revocation ends the token, once, with one ledger event.
    let revoke = format!("action=revoke&session_id={}&device_id=PC-1", person.id);
    let revoked = form(&h, &app, &person.cookie, &revoke).await;
    assert_eq!(revoked.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&revoked), format!("{DEVICES}?notice=revoked"));
    assert!(agent(&h.vault, &hash, "PC-1").await.is_none());
    form(&h, &app, &person.cookie, &revoke).await;
    assert_eq!(device_events(&h, "console.device.revoked").await, 1);
    assert_eq!(
        devices_reply(&h, &app, &person.cookie, None).await.json()["devices"],
        json!([])
    );

    // No value of the exchange reached a log line. The probe shows that the
    // capture is listening on this thread.
    tracing::warn!("capture probe");
    let logs = capture.text();
    assert!(logs.contains("capture probe"));
    for secret in [&token, &verifier, &wrong, &code, &pair_id] {
        assert!(!logs.contains(secret.as_str()), "a value reached a log");
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_machine_endpoints_refuse_origin_cookie_and_cross_site_and_answer_only_the_gateway(
    pool: PgPool,
) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let (_, challenge) = pair_values();
    let (verifier, _) = pair_values();
    let start_body = json!({"device_id": "PC-1", "challenge": challenge});
    let token_body = json!({"pair_id": Uuid::now_v7(), "verifier": verifier});
    let cookie = format!("{SESSION_COOKIE}={}", new_proof().unwrap().expose_secret());

    for (path, body, accepted) in [
        (START, &start_body, StatusCode::OK),
        (TOKEN, &token_body, StatusCode::NOT_FOUND),
    ] {
        // The agent's shape passes the guards.
        assert_eq!(machine(&h, &app, path, body).await.status, accepted);
        let text = body.to_string();
        let refused: [&[(&str, &str)]; 5] = [
            &[("origin", ORIGIN)],
            &[("origin", "null")],
            &[("cookie", cookie.as_str())],
            &[("sec-fetch-site", "cross-site")],
            &[("origin", ORIGIN), ("cookie", cookie.as_str())],
        ];
        for (case, extra) in refused.into_iter().enumerate() {
            let mut headers = vec![("content-type", "application/json")];
            headers.extend_from_slice(extra);
            let reply = app
                .send(call("POST", path, Some(&h.gateway), &headers, &text))
                .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} case {case}");
        }
        // Each route answers only the peer it is for.
        for peer in [Some(&h.console), None] {
            let reply = app
                .send(call(
                    "POST",
                    path,
                    peer,
                    &[("content-type", "application/json")],
                    &text,
                ))
                .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} wrong peer");
        }
        // A body that is not JSON of the contract is a bad request.
        let reply = app
            .send(call("POST", path, Some(&h.gateway), &[], &text))
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{path} no media type"
        );
        let extra_field = json!({"device_id": "PC-1", "challenge": challenge, "more": 1});
        let reply = machine(&h, &app, path, &extra_field).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{path} unknown field"
        );
    }
    // Only the one accepted start left a pairing behind.
    assert_eq!(h.count("custody.agent_pairings").await, 1);

    // A start with a malformed challenge or device id writes nothing.
    for body in [
        json!({"device_id": "PC-1", "challenge": "short"}),
        json!({"device_id": ".hidden", "challenge": challenge}),
        json!({"device_id": "PC/1", "challenge": challenge}),
    ] {
        assert_eq!(
            machine(&h, &app, START, &body).await.status,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(h.count("custody.agent_pairings").await, 1);

    // Without login configured, the routes do not exist on this listener.
    let bare = h.replica_without_login();
    assert_eq!(
        machine(&h, &bare, START, &start_body).await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_form_needs_the_exact_origin_a_live_session_and_its_own_session_id(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    let fields = format!(
        "action=approve&session_id={}&pair_id={}&code={}",
        person.id, pairing.id, pairing.code
    );
    let cookie = format!("{SESSION_COOKIE}={}", person.cookie);
    let post = |peer: Option<&Arc<TlsInfo>>, headers: &[(&str, &str)], body: &str| {
        let mut all = vec![("content-type", FORM)];
        all.extend_from_slice(headers);
        app.send(call("POST", DEVICES, peer, &all, body))
    };
    let same = ("sec-fetch-site", "same-origin");
    let unknown = format!("{SESSION_COOKIE}={}", new_proof().unwrap().expose_secret());

    for (case, (headers, status)) in [
        // No origin, a cross-site or another origin: refused before any work.
        (
            vec![("cookie", cookie.as_str()), same],
            StatusCode::FORBIDDEN,
        ),
        (
            vec![
                ("origin", ORIGIN),
                ("cookie", cookie.as_str()),
                ("sec-fetch-site", "cross-site"),
            ],
            StatusCode::FORBIDDEN,
        ),
        (
            vec![
                ("origin", "https://other.example.test"),
                ("cookie", cookie.as_str()),
                same,
            ],
            StatusCode::FORBIDDEN,
        ),
        // No cookie, or one the Vault does not know.
        (vec![("origin", ORIGIN), same], StatusCode::UNAUTHORIZED),
        (
            vec![("origin", ORIGIN), same, ("cookie", unknown.as_str())],
            StatusCode::UNAUTHORIZED,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let reply = post(Some(&h.gateway), &headers, &fields).await;
        assert_eq!(reply.status, status, "case {case}");
    }
    // The console peer is not served this route.
    let reply = post(
        Some(&h.console),
        &[("origin", ORIGIN), same, ("cookie", cookie.as_str())],
        &fields,
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // A form written for another session is a conflict, and writes nothing.
    let other = fields.replace(&person.id.to_string(), &Uuid::now_v7().to_string());
    let reply = post(
        Some(&h.gateway),
        &[("origin", ORIGIN), same, ("cookie", cookie.as_str())],
        &other,
    )
    .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    // A malformed form is a bad request.
    for bad in [
        "action=approve",
        "action=nothing&session_id=00000000-0000-0000-0000-000000000000",
    ] {
        let reply = post(
            Some(&h.gateway),
            &[("origin", ORIGIN), same, ("cookie", cookie.as_str())],
            bad,
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let unapproved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.agent_pairings WHERE session_id IS NOT NULL",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(unapproved, 0, "a refused form approved a pairing");
    assert_eq!(device_events(&h, "console.device.approved").await, 0);

    // The same form with everything right works.
    let reply = post(
        Some(&h.gateway),
        &[("origin", ORIGIN), same, ("cookie", cookie.as_str())],
        &fields,
    )
    .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&reply), format!("{DEVICES}?notice=approved"));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_disabled_account_or_another_registration_cannot_approve(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    for seed in [
        Seed {
            disabled: true,
            ..Seed::new()
        },
        Seed {
            registration: Registration::Other,
            ..Seed::new()
        },
        Seed {
            registration: Registration::Missing,
            ..Seed::new()
        },
        Seed {
            expires: "-1 minute",
            ..Seed::new()
        },
    ] {
        let person = h.seed(&seed).await;
        let reply = approve(&h, &app, &person, &pairing).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        redeem(&h, &app, &pairing.id, &pairing.verifier)
            .await
            .status,
        StatusCode::ACCEPTED
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn revoking_touches_only_the_signed_in_persons_devices(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let first = h.seed(&Seed::new()).await;
    let second = h.seed(&Seed::new()).await;
    let token = pair(&h, &app, &first, "PC-1").await;
    let hash = token_hash(&token);

    let revoke = format!("action=revoke&session_id={}&device_id=PC-1", second.id);
    let reply = form(&h, &app, &second.cookie, &revoke).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(agent(&h.vault, &hash, "PC-1").await.is_some());
    assert_eq!(device_events(&h, "console.device.revoked").await, 0);

    // A pairing approved but not redeemed is cancelled by the same form.
    let waiting = begin_pairing(&h, &app, "PC-2").await;
    assert_eq!(
        approve(&h, &app, &first, &waiting).await.status,
        StatusCode::SEE_OTHER
    );
    let cancel = format!("action=revoke&session_id={}&device_id=PC-2", first.id);
    form(&h, &app, &first.cookie, &cancel).await;
    assert_eq!(
        redeem(&h, &app, &waiting.id, &waiting.verifier)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(device_events(&h, "console.device.revoked").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_console_reads_devices_pending_pairings_and_a_review_for_its_own_person(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let first = h.seed(&Seed::new()).await;
    let second = h.seed(&Seed::new()).await;
    pair(&h, &app, &first, "PC-1").await;
    // Approved and not redeemed: pending.
    let waiting = begin_pairing(&h, &app, "PC-2").await;
    approve(&h, &app, &first, &waiting).await;
    // Not approved: only a review.
    let unapproved = begin_pairing(&h, &app, "PC-3").await;

    let reply = devices_reply(&h, &app, &first.cookie, Some(&unapproved.code)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    let body = reply.json();
    assert_eq!(body["status"], "active");
    assert_eq!(body["devices"], json!(["PC-1"]));
    assert_eq!(body["pending"], json!(["PC-2"]));
    assert_eq!(body["review"]["pair_id"], unapproved.id);
    assert_eq!(body["review"]["device_id"], "PC-3");

    // The code is accepted in lower case; one that is approved, unknown or
    // malformed names nothing.
    let lower = unapproved.code.to_ascii_lowercase();
    for (code, found) in [
        (lower.as_str(), true),
        (waiting.code.as_str(), false),
        ("ZZZZZ-ZZZZZ", false),
        ("not a code", false),
    ] {
        let body = devices_reply(&h, &app, &first.cookie, Some(code))
            .await
            .json();
        assert_eq!(body["review"].is_object(), found, "{code}");
    }
    assert!(devices_reply(&h, &app, &first.cookie, None).await.json()["review"].is_null());

    // Another person sees none of it.
    let body = devices_reply(&h, &app, &second.cookie, None).await.json();
    assert_eq!(body["devices"], json!([]));
    assert_eq!(body["pending"], json!([]));

    // An unknown cookie, another origin, or an ended session is `none`.
    let unknown = new_proof().unwrap();
    let reply = devices_reply(&h, &app, unknown.expose_secret(), None).await;
    assert_eq!(reply.json(), json!({"status": "none"}));
    let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, first.cookie.as_bytes()).as_ref());
    let wrong_origin = json!({"proof": proof, "origin": "https://other.example.test"});
    let reply = app
        .send(call(
            "POST",
            DEVICES_INTERNAL,
            Some(&h.console),
            &[("content-type", "application/json")],
            &wrong_origin.to_string(),
        ))
        .await;
    assert_eq!(reply.json(), json!({"status": "none"}));
    sqlx::query("DELETE FROM custody.console_sessions WHERE id = $1")
        .bind(first.id)
        .execute(&h.pool)
        .await
        .unwrap();
    let reply = devices_reply(&h, &app, &first.cookie, None).await;
    assert_eq!(reply.json(), json!({"status": "none"}));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_devices_endpoint_serves_only_the_console_and_refuses_what_is_malformed(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, person.cookie.as_bytes()).as_ref());
    let good = json!({"proof": proof, "origin": ORIGIN}).to_string();
    let send = |peer: Option<&Arc<TlsInfo>>, content_type: &[(&str, &str)], body: &str| {
        app.send(call("POST", DEVICES_INTERNAL, peer, content_type, body))
    };
    let json_type: &[(&str, &str)] = &[("content-type", "application/json")];

    assert_eq!(
        send(Some(&h.console), json_type, &good).await.status,
        StatusCode::OK
    );
    // The gateway peer and a client with no certificate are refused.
    for peer in [Some(&h.gateway), None] {
        assert_eq!(
            send(peer, json_type, &good).await.status,
            StatusCode::FORBIDDEN
        );
    }
    // Malformed: no media type, not JSON, an unknown field, a proof that is not
    // a SHA-256, an empty origin.
    let short = URL_SAFE_NO_PAD.encode([1_u8; 16]);
    for (headers, body) in [
        (&[][..], good.clone()),
        (json_type, "{".to_owned()),
        (
            json_type,
            json!({"proof": proof, "origin": ORIGIN, "extra": 1}).to_string(),
        ),
        (
            json_type,
            json!({"proof": short, "origin": ORIGIN}).to_string(),
        ),
        (json_type, json!({"proof": proof, "origin": ""}).to_string()),
    ] {
        let reply = send(Some(&h.console), headers, &body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(reply.json(), json!({"error": "invalid_request"}));
    }
    // With no login built on this Vault, the answer is "unavailable", never
    // "signed out".
    let bare = h.replica_without_login();
    let reply = bare
        .send(call(
            "POST",
            DEVICES_INTERNAL,
            Some(&h.console),
            json_type,
            &good,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.json(), json!({"error": "unavailable"}));
}
