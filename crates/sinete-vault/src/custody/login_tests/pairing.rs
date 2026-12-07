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

use base64::engine::general_purpose::STANDARD;

use super::*;

const FIXTURE_ISSUER: &str = "https://idp.example.test";
const DEVICES: &str = "/devices";
const START: &str = "/agent/pair/start";
const TOKEN: &str = "/agent/pair/token";
const DEVICES_INTERNAL: &str = "/internal/login/devices";
const FORM: &str = "application/x-www-form-urlencoded";

/// The computer the tests call `label`: its public key as an agent sends it,
/// the DER, and the device id the Vault derives from it. The key is generated
/// on first use and kept for the run, so every test that names `PC-1` means
/// the same key; each test has its own database, so they do not meet.
fn computer(label: &str) -> (String, Vec<u8>, String) {
    static KEYS: std::sync::OnceLock<Mutex<HashMap<String, (String, Vec<u8>, String)>>> =
        std::sync::OnceLock::new();
    let mut keys = KEYS.get_or_init(Mutex::default).lock().unwrap();
    keys.entry(label.to_owned())
        .or_insert_with(|| {
            let (encoded, key) = crate::login::device_key::testing::fresh_key();
            (encoded, key.spki().to_vec(), key.id().to_owned())
        })
        .clone()
}

/// The device id the Vault gives the computer `label`.
pub(super) fn dev(label: &str) -> String {
    computer(label).2
}

/// The body of a pairing start for the computer `label`.
fn start_body(label: &str, challenge: &str) -> Value {
    json!({
        "public_key": computer(label).0,
        "device_name": format!("Computer {label}"),
        "os": "TestOS 1.0",
        "challenge": challenge,
    })
}

/// Releases the device of `label` straight in the table, as the owner role.
/// The release route has its own tests.
async fn release(h: &Harness, label: &str) {
    let released = sqlx::query(
        "UPDATE custody.devices SET released_at = clock_timestamp(), released_by = first_paired_by
         WHERE device_id = $1 AND released_at IS NULL",
    )
    .bind(dev(label))
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(released.rows_affected(), 1, "{label} was not waiting");
}

/// A released device record for a raw `custody.agent_sessions` fixture.
async fn released_device(pool: &PgPool, organization: Uuid, user: Uuid, device: &str) {
    sqlx::query(
        "INSERT INTO custody.devices
            (organization_id, device_id, public_key_sha256, name, os, first_paired_by,
             released_at, released_by)
         VALUES ($1, $2, $3, 'Fixture', 'Fixture OS', $4, clock_timestamp(), $4)",
    )
    .bind(organization)
    .bind(device)
    .bind(&random32()[..])
    .bind(user)
    .execute(pool)
    .await
    .unwrap();
}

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
    released_device(&pool, organization, user, "PC-1").await;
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
    let token = format!("sat.{}", URL_SAFE_NO_PAD.encode(random32()));
    let hash: [u8; 32] = digest(&SHA256, token.as_bytes())
        .as_ref()
        .try_into()
        .unwrap();
    released_device(&h.pool, organization, user, "PC-OLD").await;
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
pub(super) async fn machine(h: &Harness, app: &Replica, path: &str, body: &Value) -> Reply {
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
    machine(h, app, START, &start_body(device, challenge)).await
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

/// Pairs `device` for `person`, has an administrator release it (straight in
/// the table) and returns the token the machine got.
pub(super) async fn pair(h: &Harness, app: &Replica, person: &Seeded, device: &str) -> String {
    let pairing = begin_pairing(h, app, device).await;
    assert_eq!(
        approve(h, app, person, &pairing).await.status,
        StatusCode::SEE_OTHER
    );
    let reply = redeem(h, app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::OK);
    release(h, device).await;
    reply.json()["token"].as_str().unwrap().to_owned()
}

async fn devices_reply(h: &Harness, app: &Replica, cookie: &str) -> Reply {
    let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, cookie.as_bytes()).as_ref());
    let body = json!({"proof": proof, "origin": ORIGIN});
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

    // The person types the code: the form answers with the confirmation page,
    // rendered by the Vault, and nothing about the pairing is in an address.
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
    assert_eq!(review.status, StatusCode::OK);
    assert!(!review.headers.contains_key(header::LOCATION));
    assert!(review.body.contains("Confirmar dispositivo"));
    assert!(
        review
            .body
            .contains(&format!("<code>{}</code>", dev("PC-1")))
    );
    assert!(review.body.contains(&code));
    // The computer's name, system and time, from the pairing's own row.
    assert!(review.body.contains("<dd>Computer PC-1</dd>"));
    assert!(review.body.contains("<dd>TestOS 1.0</dd>"));
    assert!(review.body.contains(" UTC</dd>"));
    assert!(review.body.contains(&format!("value=\"{pair_id}\"")));
    assert!(review.body.contains(&format!("value=\"{}\"", person.id)));
    assert_eq!(review.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(review.headers[header::REFERRER_POLICY], "same-origin");
    let policy = review.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(policy.contains("form-action 'self'"));
    assert!(policy.contains("frame-ancestors 'none'"));
    assert!(!policy.contains("unsafe-inline"));
    assert_eq!(review.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    // A code that names nothing is a constant notice, with no code in it.
    let unknown = form(
        &h,
        &app,
        &person.cookie,
        &format!("action=review&session_id={}&code=ZZZZZ-ZZZZZ", person.id),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&unknown), format!("{DEVICES}?notice=invalid"));
    let confirm = format!(
        "action=approve&session_id={}&pair_id={pair_id}&code={code}",
        person.id
    );
    let approved = form(&h, &app, &person.cookie, &confirm).await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&approved), format!("{DEVICES}?notice=approved"));
    assert!(!location(&approved).contains(&code));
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
    assert!(token.starts_with("sat."));
    assert_eq!(token.len(), "sat.".len() + 43);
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
    // The ledger payload is the canonical encoding of the event
    // (`sinete_core::audit`): its attributes decode to strings. No attribute of
    // any event is the token, the verifier or the code, and the paired event
    // carries exactly the action, the device and the organization.
    let events = h.events().await;
    for event in &events {
        for (_, value) in &event.attributes {
            for secret in [&token, &verifier, &code] {
                assert!(value != secret, "a secret is an attribute of an event");
            }
        }
        assert!(!event.actor.as_str().contains(&token));
    }
    let paired: Vec<_> = events
        .iter()
        .filter(|event| event.get("action") == Some("console.device.paired"))
        .collect();
    assert_eq!(paired.len(), 1);
    // The paired event carries the action, the device and the organization,
    // and now the serial and end of validity of the certificate it issued.
    let certificate: Vec<&str> = ["certificate_not_after", "certificate_serial"]
        .iter()
        .filter_map(|name| paired[0].get(name))
        .collect();
    assert_eq!(certificate.len(), 2);
    let others: Vec<_> = paired[0]
        .attributes
        .iter()
        .filter(|(name, _)| !name.starts_with("certificate_"))
        .cloned()
        .collect();
    assert_eq!(
        others,
        vec![
            ("action".to_owned(), "console.device.paired".to_owned()),
            ("device_id".to_owned(), dev("PC-1")),
            ("organization_id".to_owned(), organization.to_string()),
        ]
    );

    // The token alone is not enough: the Vault's own check refuses the device
    // until an administrator releases it, then accepts it, for its device only.
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());
    release(&h, "PC-1").await;
    assert_eq!(
        agent(&h.vault, &hash, &dev("PC-1")).await,
        Some((person.id, user, organization, false))
    );
    assert!(agent(&h.vault, &hash, &dev("PC-2")).await.is_none());

    // The page's data comes from the console's endpoint.
    let listed = devices_reply(&h, &app, &person.cookie).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json()["devices"], json!([dev("PC-1")]));
    assert!(listed.json().get("review").is_none());

    // Revocation ends the token, once, with one ledger event.
    let revoke = format!(
        "action=revoke&session_id={}&device_id={}",
        person.id,
        dev("PC-1")
    );
    let revoked = form(&h, &app, &person.cookie, &revoke).await;
    assert_eq!(revoked.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&revoked), format!("{DEVICES}?notice=revoked_own"));
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());
    form(&h, &app, &person.cookie, &revoke).await;
    assert_eq!(device_events(&h, "console.device.revoked").await, 1);
    assert_eq!(
        devices_reply(&h, &app, &person.cookie).await.json()["devices"],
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
    let first_start = start_body("PC-1", &challenge);
    let token_body = json!({"pair_id": Uuid::now_v7(), "verifier": verifier});
    let cookie = format!("{SESSION_COOKIE}={}", new_proof().unwrap().expose_secret());

    for (path, body, accepted) in [
        (START, &first_start, StatusCode::OK),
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
        let mut extra_field = first_start.clone();
        extra_field["more"] = json!(1);
        let reply = machine(&h, &app, path, &extra_field).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{path} unknown field"
        );
    }
    // Only the one accepted start left a pairing behind.
    assert_eq!(h.count("custody.agent_pairings").await, 1);

    // A start with a malformed challenge, key, name or system writes nothing.
    let with = |field: &str, value: Value| {
        let mut body = start_body("PC-1", &challenge);
        body[field] = value;
        body
    };
    let mut other_curve = computer("PC-1").1;
    other_curve[20] ^= 1;
    let mut without_key = start_body("PC-1", &challenge);
    without_key.as_object_mut().unwrap().remove("public_key");
    let mut with_device_id = start_body("PC-1", &challenge);
    with_device_id["device_id"] = json!("PC-1");
    for body in [
        with("challenge", json!("short")),
        with("public_key", json!("AAAA")),
        // The URL-safe alphabet and a missing pad are not the standard form.
        with(
            "public_key",
            json!(computer("PC-1").0.trim_end_matches('=')),
        ),
        with("public_key", json!(STANDARD.encode(&other_curve))),
        with(
            "public_key",
            json!(STANDARD.encode(&computer("PC-1").1[..90])),
        ),
        without_key,
        // The agent no longer names the device: the Vault does.
        with_device_id,
        with("device_name", json!("")),
        with("device_name", json!("two\nlines")),
        with("device_name", json!("x".repeat(129))),
        with("os", json!("\u{7}")),
        with("os", json!(7)),
    ] {
        assert_eq!(
            machine(&h, &app, START, &body).await.status,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(h.count("custody.agent_pairings").await, 1);

    // Without login configured, the routes do not exist on this listener.
    let bare = h.replica_without_login();
    assert_eq!(
        machine(&h, &bare, START, &first_start).await.status,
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

    let revoke = format!(
        "action=revoke&session_id={}&device_id={}",
        second.id,
        dev("PC-1")
    );
    let reply = form(&h, &app, &second.cookie, &revoke).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());
    assert_eq!(device_events(&h, "console.device.revoked").await, 0);

    // A pairing approved but not redeemed is cancelled by the same form.
    let waiting = begin_pairing(&h, &app, "PC-2").await;
    assert_eq!(
        approve(&h, &app, &first, &waiting).await.status,
        StatusCode::SEE_OTHER
    );
    let cancel = format!(
        "action=revoke&session_id={}&device_id={}",
        first.id,
        dev("PC-2")
    );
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
async fn the_console_reads_devices_and_pending_pairings_for_its_own_person(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let first = h.seed(&Seed::new()).await;
    let second = h.seed(&Seed::new()).await;
    pair(&h, &app, &first, "PC-1").await;
    // Approved and not redeemed: pending.
    let waiting = begin_pairing(&h, &app, "PC-2").await;
    approve(&h, &app, &first, &waiting).await;
    // Not approved: listed nowhere, and no code or pairing id is ever returned.
    let unapproved = begin_pairing(&h, &app, "PC-3").await;

    let reply = devices_reply(&h, &app, &first.cookie).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    let body = reply.json();
    assert_eq!(body["status"], "active");
    assert_eq!(body["devices"], json!([dev("PC-1")]));
    assert_eq!(body["pending"], json!([dev("PC-2")]));
    // The contract's three fields and the administrator's three: the last are
    // empty for a person who is not an administrator.
    assert_eq!(body.as_object().unwrap().len(), 6);
    assert_eq!(body["administrator"], json!(false));
    assert_eq!(body["waiting"], json!([]));
    assert_eq!(body["released"], json!([]));
    for value in [&unapproved.code, &unapproved.id, &waiting.code, &waiting.id] {
        assert!(!reply.body.contains(value.as_str()));
    }

    // Another person sees none of it.
    let body = devices_reply(&h, &app, &second.cookie).await.json();
    assert_eq!(body["devices"], json!([]));
    assert_eq!(body["pending"], json!([]));

    // An unknown cookie, another origin, or an ended session is `none`.
    let unknown = new_proof().unwrap();
    let reply = devices_reply(&h, &app, unknown.expose_secret()).await;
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
    let reply = devices_reply(&h, &app, &first.cookie).await;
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
        // The endpoint takes no code: a user code is never sent through it.
        (
            json_type,
            json!({"proof": proof, "origin": ORIGIN, "review_code": "ABCDE-FGHJK"}).to_string(),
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

// ---------------------------------------------------------------------------
// Lifetimes, rotation, ending sessions and races.
// ---------------------------------------------------------------------------

const CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A pairing row as `start` would write it, with the given expiry (a SQL
/// interval from now) and, with `by`, already approved by that person.
async fn seed_pairing(h: &Harness, device: &str, expires: &str, by: Option<&Seeded>) -> Pairing {
    let (verifier, challenge) = pair_values();
    let challenge = URL_SAFE_NO_PAD.decode(&challenge).unwrap();
    let mut random = [0_u8; 10];
    rand::fill(&mut random).unwrap();
    let mut code = String::new();
    for (index, byte) in random.into_iter().enumerate() {
        if index == 5 {
            code.push('-');
        }
        code.push(char::from(CODE_ALPHABET[usize::from(byte & 31)]));
    }
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.agent_pairings
            (id, device_id, challenge, user_code_hash, expires_at, public_key, device_name, os)
         VALUES ($1, $2, $3, $4, clock_timestamp() + $5::text::interval, $6, $7, 'TestOS 1.0')",
    )
    .bind(id)
    .bind(dev(device))
    .bind(challenge)
    .bind(digest(&SHA256, code.as_bytes()).as_ref())
    .bind(expires)
    .bind(computer(device).1)
    .bind(format!("Computer {device}"))
    .execute(&h.pool)
    .await
    .unwrap();
    if let Some(person) = by {
        let subject: String = sqlx::query_scalar(
            "SELECT l.subject FROM custody.console_oidc_links l
             JOIN custody.console_sessions s ON s.user_id = l.user_id WHERE s.id = $1",
        )
        .bind(person.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE custody.agent_pairings
             SET session_id = $2, issuer = $3, subject = $4, registration = $5 WHERE id = $1",
        )
        .bind(id)
        .bind(person.id)
        .bind(h.idp.issuer())
        .bind(subject)
        .bind(h.registration().await)
        .execute(&h.pool)
        .await
        .unwrap();
    }
    Pairing {
        id: id.to_string(),
        code,
        verifier,
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_pairing_older_than_its_five_minutes_cannot_be_approved_or_redeemed(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;

    // Not approved yet and expired: the code approves nothing.
    let stale = seed_pairing(&h, "PC-1", "-1 minute", None).await;
    let reply = approve(&h, &app, &person, &stale).await;
    assert_eq!(location(&reply), format!("{DEVICES}?notice=invalid"));
    let review = form(
        &h,
        &app,
        &person.cookie,
        &format!("action=review&session_id={}&code={}", person.id, stale.code),
    )
    .await;
    assert_eq!(location(&review), format!("{DEVICES}?notice=invalid"));
    let approved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.agent_pairings WHERE session_id IS NOT NULL",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(approved, 0);

    // Approved and then expired: the verifier redeems nothing.
    let lapsed = seed_pairing(&h, "PC-2", "-1 minute", Some(&person)).await;
    assert_eq!(
        redeem(&h, &app, &lapsed.id, &lapsed.verifier).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(h.count("custody.agent_sessions").await, 0);

    // The same row, live, does redeem: the expiry was the only difference.
    let live = seed_pairing(&h, "PC-3", "4 minutes", Some(&person)).await;
    assert_eq!(
        redeem(&h, &app, &live.id, &live.verifier).await.status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_token_lasts_to_the_end_of_the_session_or_eight_hours_whichever_is_less(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let short = h
        .seed(&Seed {
            expires: "1 hour",
            ..Seed::new()
        })
        .await;
    let long = h
        .seed(&Seed {
            expires: "20 hours",
            ..Seed::new()
        })
        .await;

    let pairing = begin_pairing(&h, &app, "PC-1").await;
    approve(&h, &app, &short, &pairing).await;
    let issued = redeem(&h, &app, &pairing.id, &pairing.verifier)
        .await
        .json();
    let ends = h.session_row(&short.cookie).await.unwrap().expires_at;
    let expires = issued["expires_at"].as_i64().unwrap();
    assert!((expires - ends).abs() <= 1, "limited by the session");

    let pairing = begin_pairing(&h, &app, "PC-2").await;
    approve(&h, &app, &long, &pairing).await;
    let issued = redeem(&h, &app, &pairing.id, &pairing.verifier)
        .await
        .json();
    let expires = issued["expires_at"].as_i64().unwrap();
    let now = i64::try_from(now()).unwrap();
    assert!(
        (now + 8 * 60 * 60 - 10..=now + 8 * 60 * 60 + 10).contains(&expires),
        "limited to eight hours"
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_approved_pairing_survives_a_reauthentication_and_redeems(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let mut jar = Jar::default();
    h.sign_in(&app, &mut jar).await;
    let before = jar.value(SESSION_COOKIE).unwrap();
    let previous = Seeded {
        id: h.session_row(&before).await.unwrap().id,
        cookie: before.clone(),
    };
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    assert_eq!(
        approve(&h, &app, &previous, &pairing).await.status,
        StatusCode::SEE_OTHER
    );

    // The real rotation: the session is replaced and its pairings move.
    let (target, _) = h.begin(&app, &mut jar, REAUTH).await;
    let reply = h.callback(&app, &mut jar, &target).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
    let after = jar.value(SESSION_COOKIE).unwrap();
    assert!(after != before);
    let next = h.session_row(&after).await.unwrap().id;
    assert!(next != previous.id);

    let redeemed = redeem(&h, &app, &pairing.id, &pairing.verifier).await;
    assert_eq!(redeemed.status, StatusCode::OK);
    let token = redeemed.json()["token"].as_str().unwrap().to_owned();
    let (user, organization) = user_of(&h, next).await;
    release(&h, "PC-1").await;
    // The confirmation itself confirms use, so the flag is not the point here.
    let found = agent(&h.vault, &token_hash(&token), &dev("PC-1")).await;
    assert_eq!(
        found.map(|(session, user, organization, _)| (session, user, organization)),
        Some((next, user, organization))
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_token_stops_validating_after_logout_and_after_the_user_is_disabled(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;

    // Logout ends the session and the tokens bound to it.
    let mut jar = Jar::default();
    h.sign_in(&app, &mut jar).await;
    let cookie = jar.value(SESSION_COOKIE).unwrap();
    let person = Seeded {
        id: h.session_row(&cookie).await.unwrap().id,
        cookie,
    };
    let token = pair(&h, &app, &person, "PC-1").await;
    let hash = token_hash(&token);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());
    let reply = h.post(&app, LOGOUT, &jar).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());

    // Disabling the user ends the token while the session row still exists.
    let other = h.seed(&Seed::new()).await;
    let token = pair(&h, &app, &other, "PC-2").await;
    let hash = token_hash(&token);
    assert!(agent(&h.vault, &hash, &dev("PC-2")).await.is_some());
    let (user, _) = user_of(&h, other.id).await;
    sqlx::query("UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = $1")
        .bind(user)
        .execute(&h.vault)
        .await
        .unwrap();
    assert!(agent(&h.vault, &hash, &dev("PC-2")).await.is_none());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn two_concurrent_redemptions_with_the_right_verifier_yield_one_token(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    approve(&h, &app, &person, &pairing).await;

    let (first, second) = tokio::join!(
        redeem(&h, &app, &pairing.id, &pairing.verifier),
        redeem(&h, &app, &pairing.id, &pairing.verifier)
    );
    let mut statuses = [first.status, second.status];
    statuses.sort_by_key(|status| status.as_u16());
    assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
    assert_eq!(h.count("custody.agent_sessions").await, 1);
    assert_eq!(h.count("custody.agent_pairings").await, 0);
    assert_eq!(device_events(&h, "console.device.paired").await, 1);
}

/// Makes every later ledger entry of a rule change fail, as the L3 test does
/// for logins. Entries already written stay.
async fn reject_rule_changes(h: &Harness) {
    sqlx::query(
        "ALTER TABLE public.ledger_entries ADD CONSTRAINT fixture_reject_rule
         CHECK (kind <> 'sinete.rule.changed') NOT VALID",
    )
    .execute(&h.pool)
    .await
    .unwrap();
}

async fn accept_rule_changes(h: &Harness) {
    sqlx::query("ALTER TABLE public.ledger_entries DROP CONSTRAINT fixture_reject_rule")
        .execute(&h.pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_failing_ledger_append_rolls_back_approval_issue_and_revoke(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;

    // Approval.
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    reject_rule_changes(&h).await;
    let reply = approve(&h, &app, &person, &pairing).await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    let approved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.agent_pairings WHERE session_id IS NOT NULL",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(approved, 0, "the approval rolled back");
    accept_rule_changes(&h).await;
    assert_eq!(
        approve(&h, &app, &person, &pairing).await.status,
        StatusCode::SEE_OTHER
    );

    // Issue: no token, and the pairing is still there to redeem.
    reject_rule_changes(&h).await;
    let reply = redeem(&h, &app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(h.count("custody.agent_sessions").await, 0);
    assert_eq!(h.count("custody.agent_pairings").await, 1);
    accept_rule_changes(&h).await;
    let reply = redeem(&h, &app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::OK);
    let hash = token_hash(reply.json()["token"].as_str().unwrap());
    release(&h, "PC-1").await;

    // Revoke: the token still works.
    reject_rule_changes(&h).await;
    let revoke = format!(
        "action=revoke&session_id={}&device_id={}",
        person.id,
        dev("PC-1")
    );
    let reply = form(&h, &app, &person.cookie, &revoke).await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());
    accept_rule_changes(&h).await;
    form(&h, &app, &person.cookie, &revoke).await;
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn each_route_has_its_own_budget_and_a_body_limit(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let cookie = format!("{SESSION_COOKIE}={}", person.cookie);

    // An oversize body is refused by size, before it is parsed. A second
    // replica keeps these requests out of the budgets counted below.
    let sizes = h.replica().await;
    let big = "x".repeat(4096);
    for path in [START, TOKEN] {
        let reply = sizes
            .send(call(
                "POST",
                path,
                Some(&h.gateway),
                &[("content-type", "application/json")],
                &big,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }
    assert_eq!(
        form(&h, &sizes, &person.cookie, &big).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // Each machine route spends its own budget: 120 requests, then 429 with
    // Retry-After. A request with no media type costs nothing but the budget.
    for path in [START, TOKEN] {
        for _ in 0..120 {
            let reply = app
                .send(call("POST", path, Some(&h.gateway), &[], "{}"))
                .await;
            assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        }
        let reply = app
            .send(call("POST", path, Some(&h.gateway), &[], "{}"))
            .await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(reply.headers[header::RETRY_AFTER], "60");
    }
    // The form's budget is separate from the machine routes'.
    let post = || {
        app.send(call(
            "POST",
            DEVICES,
            Some(&h.gateway),
            &[
                ("origin", ORIGIN),
                ("sec-fetch-site", "same-origin"),
                ("cookie", cookie.as_str()),
            ],
            "",
        ))
    };
    for _ in 0..120 {
        assert_ne!(post().await.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let reply = post().await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.headers[header::RETRY_AFTER], "60");
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn with_no_free_permit_the_machine_routes_answer_429_not_503(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica_with_permits(0).await;
    let (verifier, challenge) = pair_values();
    for (path, body) in [
        (START, start_body("PC-1", &challenge)),
        (
            TOKEN,
            json!({"pair_id": Uuid::now_v7(), "verifier": verifier}),
        ),
    ] {
        let reply = machine(&h, &app, path, &body).await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(reply.headers[header::RETRY_AFTER], "1");
    }
    assert_eq!(h.count("custody.agent_pairings").await, 0);
}

// ---------------------------------------------------------------------------
// Plan 0005, slice S1: the device key, the certificate, the release and the
// portal list.
// ---------------------------------------------------------------------------

const PORTALS: &str = "/agent/portals";
const DISCOVERY: &str = "/.well-known/sinete";

/// A session of an administrator within a current lease.
async fn administrator(h: &Harness) -> Seeded {
    h.seed(&Seed {
        session_role: Held::Admin,
        link_role: Held::Admin,
        lease: "5 minutes",
        ..Seed::new()
    })
    .await
}

/// Pairs `device` for `person`: start, confirm, redeem. Nobody releases it.
pub(super) async fn pair_unreleased(
    h: &Harness,
    app: &Replica,
    person: &Seeded,
    device: &str,
) -> String {
    let pairing = begin_pairing(h, app, device).await;
    assert_eq!(
        approve(h, app, person, &pairing).await.status,
        StatusCode::SEE_OTHER
    );
    let reply = redeem(h, app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::OK);
    reply.json()["token"].as_str().unwrap().to_owned()
}

async fn device_form(
    h: &Harness,
    app: &Replica,
    who: &Seeded,
    action: &str,
    device: &str,
) -> Reply {
    let fields = format!(
        "action={action}&session_id={}&device_id={}",
        who.id,
        dev(device)
    );
    form(h, app, &who.cookie, &fields).await
}

/// What the agent asks `POST /agent/portals`, for the computer `device`.
async fn portals(h: &Harness, app: &Replica, device: &str, token: &str) -> Reply {
    let body = json!({"device_id": dev(device), "token": token});
    machine(h, app, PORTALS, &body).await
}

async fn device_row(h: &Harness, device: &str) -> (bool, bool) {
    sqlx::query_as(
        "SELECT released_at IS NOT NULL, revoked_at IS NOT NULL FROM custody.devices
         WHERE device_id = $1",
    )
    .bind(dev(device))
    .fetch_one(&h.pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn pairing_start_stores_key_name_and_system(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let (_, challenge) = pair_values();
    let body = start_body("PC-1", &challenge).to_string();
    let reply = app
        .send(call(
            "POST",
            START,
            Some(&h.gateway),
            &[
                ("content-type", "application/json"),
                ("x-sinete-client-address", "203.0.113.9"),
            ],
            &body,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let answer = reply.json();
    assert_eq!(answer["verification_uri"], format!("{ORIGIN}{DEVICES}"));
    assert_eq!(answer.as_object().unwrap().len(), 3);
    let stored: (String, Vec<u8>, String, String, Option<String>) = sqlx::query_as(
        "SELECT device_id, public_key, device_name, os, remote_addr FROM custody.agent_pairings",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(stored.0, dev("PC-1"));
    assert_eq!(stored.1, computer("PC-1").1);
    assert_eq!(stored.2, "Computer PC-1");
    assert_eq!(stored.3, "TestOS 1.0");
    assert_eq!(stored.4.as_deref(), Some("203.0.113.9"));

    // An address header that is not exactly one address is not stored.
    let (_, challenge) = pair_values();
    let body = start_body("PC-2", &challenge).to_string();
    app.send(call(
        "POST",
        START,
        Some(&h.gateway),
        &[
            ("content-type", "application/json"),
            ("x-sinete-client-address", "<script>"),
        ],
        &body,
    ))
    .await;
    let spoofed: Option<String> =
        sqlx::query_scalar("SELECT remote_addr FROM custody.agent_pairings WHERE device_id = $1")
            .bind(dev("PC-2"))
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(spoofed, None);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn device_id_is_derived_from_the_key_by_the_vault(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let first = begin_pairing(&h, &app, "PC-1").await;
    let again = begin_pairing(&h, &app, "PC-1").await;
    let other = begin_pairing(&h, &app, "PC-2").await;
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT device_id FROM custody.agent_pairings ORDER BY created_at")
            .fetch_all(&h.pool)
            .await
            .unwrap();
    assert_eq!(ids, [dev("PC-1"), dev("PC-1"), dev("PC-2")]);
    assert_ne!(dev("PC-1"), dev("PC-2"));
    // The id is the one the page shows the person.
    let review = form(
        &h,
        &app,
        &person.cookie,
        &format!("action=review&session_id={}&code={}", person.id, other.code),
    )
    .await;
    assert!(review.body.contains(&dev("PC-2")));
    let _ = (first, again);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn no_certificate_before_approval(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    let pending = redeem(&h, &app, &pairing.id, &pairing.verifier).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED);
    assert!(pending.body.is_empty());
    let wrong = redeem(&h, &app, &pairing.id, &pair_values().0).await;
    assert_eq!(wrong.status, StatusCode::NOT_FOUND);
    assert!(!wrong.body.contains("CERTIFICATE"));
    assert_eq!(h.count("custody.agent_sessions").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_redeemed_certificate_is_for_the_agents_key_with_one_device_name(pool: PgPool) {
    use x509_cert::{
        Certificate,
        der::{Decode, Encode},
        ext::pkix::{SubjectAltName, name::GeneralName},
    };
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    approve(&h, &app, &person, &pairing).await;
    let reply = redeem(&h, &app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.len() < 16 * 1024);
    let issued = reply.json();
    assert_eq!(issued.as_object().unwrap().len(), 3);
    let pem = issued["device_certificate"].as_str().unwrap();
    assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 1);
    use rustls_pki_types::pem::PemObject as _;
    let der = rustls_pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let certificate = Certificate::from_der(der.as_ref()).unwrap();
    let tbs = certificate.tbs_certificate();
    assert_eq!(
        tbs.subject_public_key_info().to_der().unwrap(),
        computer("PC-1").1
    );
    let (_, san) = tbs.get_extension::<SubjectAltName>().unwrap().unwrap();
    let names: Vec<String> = san
        .0
        .iter()
        .map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => uri.as_str().to_owned(),
            _ => String::new(),
        })
        .collect();
    assert_eq!(names, [format!("urn:sinete:device:{}", dev("PC-1"))]);
    let until = i64::try_from(tbs.validity().not_after.to_unix_duration().as_secs()).unwrap();
    let now = i64::try_from(now()).unwrap();
    assert!((now + 24 * 60 * 60 - 10..=now + 24 * 60 * 60 + 10).contains(&until));
    // The ledger records which certificate was issued, never the certificate.
    assert_eq!(device_events(&h, "console.device.paired").await, 1);
    assert!(!h.events().await.iter().any(|event| {
        event
            .attributes
            .iter()
            .any(|(_, value)| value.contains("BEGIN"))
    }));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn one_administrator_can_release(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    let hash = token_hash(&token);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());
    assert_eq!(device_row(&h, "PC-1").await, (false, false));

    let reply = device_form(&h, &app, &admin, "release", "PC-1").await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&reply), format!("{DEVICES}?notice=released"));
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());
    assert_eq!(device_row(&h, "PC-1").await, (true, false));
    let (user, _) = user_of(&h, person.id).await;
    let (admin_user, _) = user_of(&h, admin.id).await;
    let released: Vec<_> = h
        .events()
        .await
        .into_iter()
        .filter(|event| event.get("action") == Some("console.device.released"))
        .collect();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].get("device_id"), Some(dev("PC-1").as_str()));
    assert_eq!(
        released[0].get("confirmed_by"),
        Some(user.to_string().as_str())
    );
    let recorded: Uuid =
        sqlx::query_scalar("SELECT released_by FROM custody.devices WHERE device_id = $1")
            .bind(dev("PC-1"))
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(recorded, admin_user);

    // Releasing again changes and records nothing.
    let again = device_form(&h, &app, &admin, "release", "PC-1").await;
    assert_eq!(location(&again), format!("{DEVICES}?notice=invalid"));
    assert_eq!(device_events(&h, "console.device.released").await, 1);

    // An administrator may release the computer they confirmed themselves: on
    // an installation with one administrator the first run needs it.
    pair_unreleased(&h, &app, &admin, "PC-2").await;
    let own = device_form(&h, &app, &admin, "release", "PC-2").await;
    assert_eq!(location(&own), format!("{DEVICES}?notice=released"));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_non_administrator_cannot_release(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    // Not even for their own computer.
    let reply = device_form(&h, &app, &person, "release", "PC-1").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // An auditor is not an administrator.
    let auditor = h
        .seed(&Seed {
            session_role: Held::Auditor,
            link_role: Held::Auditor,
            lease: "5 minutes",
            ..Seed::new()
        })
        .await;
    let reply = device_form(&h, &app, &auditor, "release", "PC-1").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // No session at all.
    let fields = format!(
        "action=release&session_id={}&device_id={}",
        person.id,
        dev("PC-1")
    );
    let reply = app
        .send(call(
            "POST",
            DEVICES,
            Some(&h.gateway),
            &[
                ("origin", ORIGIN),
                ("sec-fetch-site", "same-origin"),
                ("content-type", FORM),
            ],
            &fields,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(device_row(&h, "PC-1").await, (false, false));
    assert!(
        agent(&h.vault, &token_hash(&token), &dev("PC-1"))
            .await
            .is_none()
    );
    assert_eq!(device_events(&h, "console.device.released").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn release_and_revoke_write_the_ledger_in_the_same_transaction(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    let hash = token_hash(&token);

    reject_rule_changes(&h).await;
    let reply = device_form(&h, &app, &admin, "release", "PC-1").await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(device_row(&h, "PC-1").await, (false, false), "rolled back");
    accept_rule_changes(&h).await;
    assert_eq!(
        device_form(&h, &app, &admin, "release", "PC-1")
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(device_events(&h, "console.device.released").await, 1);

    reject_rule_changes(&h).await;
    let reply = device_form(&h, &app, &admin, "revoke", "PC-1").await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(device_row(&h, "PC-1").await, (true, false), "rolled back");
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());
    accept_rule_changes(&h).await;
    let reply = device_form(&h, &app, &admin, "revoke", "PC-1").await;
    assert_eq!(location(&reply), format!("{DEVICES}?notice=revoked"));
    assert_eq!(device_events(&h, "console.device.revoked").await, 1);
    let scope: Vec<_> = h
        .events()
        .await
        .into_iter()
        .filter(|event| event.get("action") == Some("console.device.revoked"))
        .map(|event| event.get("scope").map(str::to_owned))
        .collect();
    assert_eq!(scope, [Some("administrator".to_owned())]);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn revoked_device_is_refused_on_the_next_connect_and_the_next_sign(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    let hash = token_hash(&token);
    device_form(&h, &app, &admin, "release", "PC-1").await;
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());

    // The person's own revoke does not end the device for the administrator's
    // other computers, and an administrator's revoke ends this one for good.
    let reply = device_form(&h, &app, &admin, "revoke", "PC-1").await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());
    assert_eq!(device_row(&h, "PC-1").await, (true, true));
    // The portal list answers the revoked device as it answers a bad token.
    assert_eq!(
        portals(&h, &app, "PC-1", &token).await.status,
        StatusCode::UNAUTHORIZED
    );

    // The same key cannot be confirmed again, so it never gets a new token.
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    let reply = approve(&h, &app, &person, &pairing).await;
    assert_eq!(location(&reply), format!("{DEVICES}?notice=invalid"));
    assert_eq!(
        redeem(&h, &app, &pairing.id, &pairing.verifier)
            .await
            .status,
        StatusCode::ACCEPTED
    );
    assert_eq!(h.count("custody.agent_sessions").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn release_survives_a_new_pairing_with_the_same_key(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    let first = pair_unreleased(&h, &app, &person, "PC-1").await;
    device_form(&h, &app, &admin, "release", "PC-1").await;

    // The session ends; the computer pairs again with the same key.
    let second = pair_unreleased(&h, &app, &person, "PC-1").await;
    assert_ne!(first, second);
    assert!(
        agent(&h.vault, &token_hash(&second), &dev("PC-1"))
            .await
            .is_some(),
        "no second release was needed"
    );
    assert_eq!(h.count("custody.devices").await, 1);
    assert_eq!(device_events(&h, "console.device.released").await, 1);
    assert_eq!(device_row(&h, "PC-1").await, (true, false));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_console_lists_waiting_and_released_computers_for_an_administrator(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    pair_unreleased(&h, &app, &person, "PC-1").await;
    pair_unreleased(&h, &app, &person, "PC-2").await;
    device_form(&h, &app, &admin, "release", "PC-2").await;

    let body = devices_reply(&h, &app, &admin.cookie).await.json();
    assert_eq!(body["administrator"], json!(true));
    assert_eq!(body["waiting"].as_array().unwrap().len(), 1);
    assert_eq!(body["waiting"][0]["device_id"], json!(dev("PC-1")));
    assert_eq!(body["waiting"][0]["name"], json!("Computer PC-1"));
    assert_eq!(body["waiting"][0]["os"], json!("TestOS 1.0"));
    assert_eq!(body["released"][0]["device_id"], json!(dev("PC-2")));
    assert!(body["waiting"][0]["at"].as_i64().unwrap() > 0);
    // Someone who is not an administrator is shown none of the organization's.
    let body = devices_reply(&h, &app, &person.cookie).await.json();
    assert_eq!(body["administrator"], json!(false));
    assert_eq!(body["waiting"], json!([]));
    assert_eq!(body["released"], json!([]));
}

/// Gives `user` an active usage rule for `application`, over a certificate
/// that exists in the inventory.
async fn publish_rule(h: &Harness, user: Uuid, application: &str) {
    publish_rule_for(h, Some(user), user, application).await;
}

/// Gives the whole organization of `of` an active usage rule for `application`
/// (`user_id` NULL, decision G10), over a certificate in the inventory.
async fn publish_organization_rule(h: &Harness, of: Uuid, application: &str) {
    publish_rule_for(h, None, of, application).await;
}

/// The rule's `user` is `None` for the organization's own rule; `of` names
/// the organization through one of its users.
async fn publish_rule_for(h: &Harness, user: Option<Uuid>, of: Uuid, application: &str) {
    let organization: Uuid =
        sqlx::query_scalar("SELECT organization_id FROM custody.console_users WHERE id = $1")
            .bind(of)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let (certificate, version) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO custody.vault_a1_inventory
            (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
         VALUES ($1, $2, 'Fixture A1', $3, decode('00', 'hex'), decode('00', 'hex'), repeat('a', 64))",
    )
    .bind(certificate)
    .bind(organization)
    .bind(version)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custody.a1_usage_grants
            (organization_id, user_id, certificate_id, application_id, confirmation,
             active, revision)
         VALUES ($1, $2, $3, $4, 'provider_session', TRUE, 1)",
    )
    .bind(organization)
    .bind(user)
    .bind(certificate)
    .bind(application)
    .execute(&h.pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn portals_lists_only_applications_with_a_published_rule(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let other = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    device_form(&h, &app, &admin, "release", "PC-1").await;
    let (user, _) = user_of(&h, person.id).await;
    let (other_user, _) = user_of(&h, other.id).await;

    // Released, and no rule names the person: an empty list.
    let reply = portals(&h, &app, "PC-1", &token).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(reply.json(), json!({"released": true, "portals": []}));

    // A rule for one application, and another person's rule for the other.
    publish_rule(&h, user, "br/sefaz").await;
    publish_rule(&h, other_user, "br/ecac").await;
    let answer = portals(&h, &app, "PC-1", &token).await.json();
    assert_eq!(
        answer,
        json!({"released": true, "portals": [
            {"id": "br.sefaz", "name": "SEFAZ", "url": "https://www.sefaz.example.test/",
             "authorities": [
                "www.sefaz.example.test:443",
                "login.sefaz.example.test:443",
                "captcha.third.example.test:443"
             ]}
        ]})
    );
    // A rule no longer active takes the portal away.
    sqlx::query("UPDATE custody.a1_usage_grants SET active = FALSE WHERE user_id = $1")
        .bind(user)
        .execute(&h.pool)
        .await
        .unwrap();
    assert_eq!(
        portals(&h, &app, "PC-1", &token).await.json(),
        json!({"released": true, "portals": []})
    );
    // Reading the list writes nothing.
    assert_eq!(device_events(&h, "console.device.released").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_organization_rule_makes_the_portal_appear_in_the_list(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    device_form(&h, &app, &admin, "release", "PC-1").await;
    let (user, _) = user_of(&h, person.id).await;
    assert_eq!(
        portals(&h, &app, "PC-1", &token).await.json(),
        json!({"released": true, "portals": []})
    );

    // No rule names this person, only the organization's, and the portal
    // appears; a certificate renewal keeps it there.
    publish_organization_rule(&h, user, "br/sefaz").await;
    let listed = portals(&h, &app, "PC-1", &token).await.json();
    assert_eq!(listed["portals"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["portals"][0]["id"], "br.sefaz");
    sqlx::query("UPDATE custody.vault_a1_inventory SET version_id = gen_random_uuid()")
        .execute(&h.pool)
        .await
        .unwrap();
    assert_eq!(portals(&h, &app, "PC-1", &token).await.json(), listed);

    // Withdrawn, the portal goes.
    sqlx::query("UPDATE custody.a1_usage_grants SET active = FALSE WHERE user_id IS NULL")
        .execute(&h.pool)
        .await
        .unwrap();
    assert_eq!(
        portals(&h, &app, "PC-1", &token).await.json(),
        json!({"released": true, "portals": []})
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn portals_of_an_unreleased_device_is_empty_and_says_so(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let token = pair_unreleased(&h, &app, &person, "PC-1").await;
    let (user, _) = user_of(&h, person.id).await;
    publish_rule(&h, user, "br/ecac").await;
    let reply = portals(&h, &app, "PC-1", &token).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json(), json!({"released": false, "portals": []}));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn portals_refuses_a_bad_token_or_another_users_device(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let other = h.seed(&Seed::new()).await;
    let token = pair(&h, &app, &person, "PC-1").await;
    let other_token = pair(&h, &app, &other, "PC-2").await;
    assert_eq!(
        portals(&h, &app, "PC-1", &token).await.status,
        StatusCode::OK
    );
    let unknown = format!("sat.{}", URL_SAFE_NO_PAD.encode(random32()));
    for (device, token) in [
        ("PC-1", other_token.as_str()),
        ("PC-2", token.as_str()),
        ("PC-1", unknown.as_str()),
        ("PC-1", "sat.short"),
        ("PC-1", ""),
    ] {
        let reply = portals(&h, &app, device, token).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{device} {token}");
        assert!(!reply.body.contains("portals"));
    }
    // A device id that is not an id, a body with another field and no media
    // type are bad requests; a browser's headers are refused.
    let bad = json!({"device_id": "../x", "token": token});
    assert_eq!(
        machine(&h, &app, PORTALS, &bad).await.status,
        StatusCode::UNAUTHORIZED
    );
    let extra = json!({"device_id": dev("PC-1"), "token": token, "more": 1});
    assert_eq!(
        machine(&h, &app, PORTALS, &extra).await.status,
        StatusCode::BAD_REQUEST
    );
    let cookie = format!("{SESSION_COOKIE}={}", person.cookie);
    let reply = app
        .send(call(
            "POST",
            PORTALS,
            Some(&h.gateway),
            &[
                ("content-type", "application/json"),
                ("cookie", cookie.as_str()),
            ],
            &json!({"device_id": dev("PC-1"), "token": token}).to_string(),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // Only the gateway is served.
    let reply = app
        .send(call(
            "POST",
            PORTALS,
            Some(&h.console),
            &[("content-type", "application/json")],
            &json!({"device_id": dev("PC-1"), "token": token}).to_string(),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn discovery_is_public_static_and_cached(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let get = |peer: Option<&Arc<TlsInfo>>| app.send(call("GET", DISCOVERY, peer, &[], ""));
    let reply = get(Some(&h.gateway)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(reply.headers[header::CACHE_CONTROL], "max-age=300");
    assert!(!reply.headers.contains_key(header::LOCATION));
    assert!(reply.body.len() < 32 * 1024);
    let document = reply.json();
    let mut names: Vec<_> = document.as_object().unwrap().keys().cloned().collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "edge_address",
            "edge_ca",
            "pairing_start",
            "pairing_token",
            "portal_ca",
            "portal_url"
        ]
    );
    assert_eq!(document["pairing_start"], START);
    assert_eq!(document["pairing_token"], TOKEN);
    assert!(
        document["edge_ca"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(!reply.body.contains("PRIVATE"));
    // The same for every caller: no cookie or session changes a byte.
    let cookie = format!("{SESSION_COOKIE}=anything");
    let other = app
        .send(call(
            "GET",
            DISCOVERY,
            Some(&h.gateway),
            &[("cookie", cookie.as_str())],
            "",
        ))
        .await;
    assert_eq!(other.body, reply.body);
    // Only the gateway is served, and a Vault with no `[vault.agent]` has none.
    for peer in [Some(&h.console), None] {
        assert_eq!(get(peer).await.status, StatusCode::FORBIDDEN);
    }
    let mut state = h.custody(Some(Arc::clone(app.state.login.as_ref().unwrap())), 5);
    Arc::get_mut(&mut state).unwrap().agent = None;
    let bare = Replica {
        app: super::super::http::router(Arc::clone(&state)),
        state,
    };
    assert_eq!(
        bare.send(call("GET", DISCOVERY, Some(&h.gateway), &[], ""))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_administrator_with_a_lapsed_lease_cannot_revoke_and_is_told_to_confirm_again(
    pool: PgPool,
) {
    // Privileged access needs MFA here, so a lapsed lease can be renewed.
    let h = Harness::new_with(pool, true, "verified_mfa").await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let lapsed = h
        .seed(&Seed {
            session_role: Held::Admin,
            link_role: Held::Admin,
            lease: "-1 minute",
            ..Seed::new()
        })
        .await;
    let token = pair(&h, &app, &person, "PC-1").await;

    for action in ["revoke", "release"] {
        let reply = device_form(&h, &app, &lapsed, action, "PC-1").await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{action}");
        assert!(
            reply.body.contains("Confirm your identity again"),
            "{action}"
        );
        assert!(reply.headers.get(header::LOCATION).is_none(), "{action}");
    }
    // Nothing was revoked, not even as the lapsed administrator's own access.
    assert_eq!(device_row(&h, "PC-1").await, (true, false));
    assert!(
        agent(&h.vault, &token_hash(&token), &dev("PC-1"))
            .await
            .is_some()
    );
    assert_eq!(device_events(&h, "console.device.revoked").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_non_administrator_revokes_only_their_own_device_and_the_notice_says_so(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let owner = h.seed(&Seed::new()).await;
    let other = h.seed(&Seed::new()).await;
    let token = pair(&h, &app, &owner, "PC-1").await;
    let hash = token_hash(&token);

    // Someone else's device: refused, nothing changes, nothing is recorded.
    let reply = device_form(&h, &app, &other, "revoke", "PC-1").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_some());
    assert_eq!(device_events(&h, "console.device.revoked").await, 0);

    // Their own: it ends their access, says "own", and leaves the device
    // record alone, because only an administrator ends it for everyone.
    let reply = device_form(&h, &app, &owner, "revoke", "PC-1").await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&reply), format!("{DEVICES}?notice=revoked_own"));
    assert!(agent(&h.vault, &hash, &dev("PC-1")).await.is_none());
    assert_eq!(device_row(&h, "PC-1").await, (true, false));
    assert_eq!(device_events(&h, "console.device.revoked").await, 1);
}

/// A machine request through the gateway that names the address it saw.
async fn machine_from(h: &Harness, app: &Replica, path: &str, address: &str) -> Reply {
    app.send(call(
        "POST",
        path,
        Some(&h.gateway),
        &[("x-sinete-client-address", address)],
        "{}",
    ))
    .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn one_address_spending_a_machine_budget_does_not_block_another(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    for path in [START, TOKEN, PORTALS] {
        for _ in 0..120 {
            let reply = machine_from(&h, &app, path, "203.0.113.1").await;
            assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        }
        let reply = machine_from(&h, &app, path, "203.0.113.1").await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        // Another client, and one that names no address, are not affected.
        let other = machine_from(&h, &app, path, "203.0.113.2").await;
        assert_ne!(other.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        let unnamed = app
            .send(call("POST", path, Some(&h.gateway), &[], "{}"))
            .await;
        assert_ne!(unnamed.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn anonymous_form_traffic_cannot_exhaust_a_sessions_budget(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let other = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    pair(&h, &app, &person, "PC-1").await;

    // Anyone can send the public origin and no cookie, or a cookie nobody
    // holds: that spends the budget of their address, not of any session.
    let unknown = format!("{SESSION_COOKIE}={}", new_proof().unwrap().expose_secret());
    let flood = |cookie: Option<&str>| {
        let mut headers = vec![
            ("origin", ORIGIN),
            ("sec-fetch-site", "same-origin"),
            ("content-type", FORM),
        ];
        headers.extend(cookie.map(|cookie| ("cookie", cookie)));
        app.send(call(
            "POST",
            DEVICES,
            Some(&h.gateway),
            &headers,
            "action=review",
        ))
    };
    for _ in 0..120 {
        assert_ne!(flood(None).await.status, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(flood(None).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        flood(Some(&unknown)).await.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a cookie nobody holds gets no key of its own"
    );

    // The administrator's revoke still goes through, and so does another
    // person's form.
    let reply = device_form(&h, &app, &admin, "revoke", "PC-1").await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&reply), format!("{DEVICES}?notice=revoked"));
    assert_eq!(device_row(&h, "PC-1").await, (true, true));
    let reply = form(
        &h,
        &app,
        &other.cookie,
        &format!("action=review&session_id={}", other.id),
    )
    .await;
    assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS);

    // One session spending its own budget does not block another's.
    let spender = h.seed(&Seed::new()).await;
    let cookie = format!("{SESSION_COOKIE}={}", spender.cookie);
    for _ in 0..120 {
        let reply = app
            .send(call(
                "POST",
                DEVICES,
                Some(&h.gateway),
                &[
                    ("origin", ORIGIN),
                    ("sec-fetch-site", "same-origin"),
                    ("cookie", cookie.as_str()),
                ],
                "",
            ))
            .await;
        assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let reply = form(&h, &app, &spender.cookie, "").await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    let reply = form(
        &h,
        &app,
        &admin.cookie,
        &format!("action=review&session_id={}", admin.id),
    )
    .await;
    assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_portal_list_has_a_budget_per_device(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let first = pair(&h, &app, &person, "PC-1").await;
    let second = pair(&h, &app, &person, "PC-2").await;

    // Each request names a different address, so only the device's budget runs
    // out; a wrong token never reaches it.
    let ask = |device: &str, token: &str, address: String| {
        let body = json!({"device_id": dev(device), "token": token});
        app.send(call(
            "POST",
            PORTALS,
            Some(&h.gateway),
            &[
                ("content-type", "application/json"),
                ("x-sinete-client-address", address.as_str()),
            ],
            &body.to_string(),
        ))
    };
    for index in 0..120 {
        let reply = ask("PC-1", &first, format!("198.51.100.{index}")).await;
        assert_eq!(reply.status, StatusCode::OK, "{index}");
    }
    let reply = ask("PC-1", &first, "198.51.100.200".to_owned()).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.headers[header::RETRY_AFTER], "60");
    // Another device is not affected, and a wrong token still answers 401.
    let reply = ask("PC-2", &second, "198.51.100.201".to_owned()).await;
    assert_eq!(reply.status, StatusCode::OK);
    let reply = ask("PC-2", &first, "198.51.100.202".to_owned()).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn one_person_cannot_leave_more_than_five_computers_waiting(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let other = h.seed(&Seed::new()).await;
    for index in 1..=5 {
        pair_unreleased(&h, &app, &person, &format!("PC-{index}")).await;
    }

    // The sixth is refused with a reason, and nothing of it is kept: not the
    // device, not the event, and the pairing stays unconfirmed.
    let sixth = begin_pairing(&h, &app, "PC-6").await;
    let reply = approve(&h, &app, &person, &sixth).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert!(reply.body.contains("Too many of your computers"));
    assert_eq!(h.count("custody.devices").await, 5);
    assert_eq!(device_events(&h, "console.device.approved").await, 5);
    assert_eq!(
        redeem(&h, &app, &sixth.id, &sixth.verifier).await.status,
        StatusCode::ACCEPTED,
        "the pairing was not bound to the session"
    );

    // A computer already waiting can be confirmed again at the limit.
    let again = begin_pairing(&h, &app, "PC-1").await;
    assert_eq!(
        approve(&h, &app, &person, &again).await.status,
        StatusCode::SEE_OTHER
    );
    // Another person has their own allowance.
    pair_unreleased(&h, &app, &other, "PC-7").await;
    // Releasing one makes room.
    release(&h, "PC-2").await;
    let reply = approve(&h, &app, &person, &sixth).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(h.count("custody.devices").await, 7);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn confirming_an_old_computer_again_does_not_reorder_the_waiting_list(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let admin = administrator(&h).await;
    for label in ["PC-1", "PC-2", "PC-3"] {
        pair_unreleased(&h, &app, &person, label).await;
    }
    let waiting = || async {
        let body = devices_reply(&h, &app, &admin.cookie).await.json();
        body["waiting"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["device_id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let expected = vec![dev("PC-3"), dev("PC-2"), dev("PC-1")];
    assert_eq!(waiting().await, expected, "newest first");

    // The oldest computer is confirmed again: its confirmation time moves, its
    // place does not.
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    assert_eq!(
        approve(&h, &app, &person, &pairing).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(waiting().await, expected);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_record_of_the_same_device_id_with_another_key_is_not_refreshed(pool: PgPool) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    pair_unreleased(&h, &app, &person, "PC-1").await;
    // Make the stored record belong to another key.
    sqlx::query("UPDATE custody.devices SET public_key_sha256 = $1, name = 'Original'")
        .bind(&random32()[..])
        .execute(&h.pool)
        .await
        .unwrap();

    let again = begin_pairing(&h, &app, "PC-1").await;
    let reply = approve(&h, &app, &person, &again).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let name: String = sqlx::query_scalar("SELECT name FROM custody.devices")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(name, "Original", "the record was not refreshed");
    assert_eq!(
        redeem(&h, &app, &again.id, &again.verifier).await.status,
        StatusCode::ACCEPTED,
        "the pairing was not bound"
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn another_organizations_revocation_of_the_same_key_does_not_revoke_this_pairing(
    pool: PgPool,
) {
    let h = Harness::new(pool, true).await;
    let app = h.replica().await;
    let person = h.seed(&Seed::new()).await;
    let sha256 = digest(&SHA256, &computer("PC-1").1).as_ref().to_vec();

    // Another organization holds a revoked record of the same key.
    let organization = Uuid::now_v7();
    let user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_organizations (id, name, origin)
         VALUES ($1, 'Other', 'https://other.example.test')",
    )
    .bind(organization)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, 'other', 'Other', FALSE)",
    )
    .bind(user)
    .bind(organization)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custody.devices
            (organization_id, device_id, public_key_sha256, name, os, first_paired_by,
             revoked_at, revoked_by)
         VALUES ($1, $2, $3, 'Elsewhere', 'OS', $4, clock_timestamp(), $4)",
    )
    .bind(organization)
    .bind(dev("PC-1"))
    .bind(&sha256)
    .bind(user)
    .execute(&h.pool)
    .await
    .unwrap();

    // The person confirms the code, then stops qualifying, so the token is not
    // issued. The answer is "unknown", not "revoked": nothing here was revoked.
    let pairing = begin_pairing(&h, &app, "PC-1").await;
    assert_eq!(
        approve(&h, &app, &person, &pairing).await.status,
        StatusCode::SEE_OTHER
    );
    sqlx::query("UPDATE custody.console_oidc_links SET last_oidc_admitted = FALSE")
        .execute(&h.pool)
        .await
        .unwrap();
    let reply = redeem(&h, &app, &pairing.id, &pairing.verifier).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}
