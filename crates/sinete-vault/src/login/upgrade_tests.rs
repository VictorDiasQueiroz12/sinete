//! The seeded-database upgrade test of plan 0003, section 5.2 item 3.
//!
//! A database is brought to the schema of the previous release (the migrations
//! of `main`, pinned below by version and checksum), seeded through the
//! statements the previous release's console and owner commands ran, as the
//! roles that ran them, and then migrated by this release's migrations through
//! the production entry point (`Db::migrate`). What the Vault's login code reads
//! from it afterwards is asserted: sessions by cookie hash, the active policy,
//! the agent token, pairings, the quorum's passkeys and the passkey counter.
//!
//! The seed statements are copies of the previous release's, not calls into
//! this release's code, because this release's code already knows the columns
//! the migrations add. Each helper names the file and function it copies at
//! `origin/main` (commit 114b490). Everything one-time (cookies, tokens,
//! verifiers, hashes, keys, device ids) is generated per run.
//!
//! Not seeded: the previous release's login ledger events and the legacy
//! `custody.console_passkeys` table.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::panic,
    clippy::similar_names,
    reason = "fixture setup must fail the test on error; the scenarios follow one seeded world"
)]

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::{id::ActorId, webauthn::RelyingParty as CoreRelyingParty};
use sinete_db::{Db, MIGRATOR, changes::AdminStore, custody_sso};
use sqlx::{AssertSqlSafe, PgPool, postgres::PgPoolOptions};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    LoginError,
    approval::{self, ApprovalError, assertion_fingerprint},
    new_proof,
    pairing::{self, Binding, Redeemed},
    passkeys, proof_hash,
    store::{self, Session},
    webauthn::{Challenge, b64},
    webauthn_test_support::SoftAuthenticator,
};

const ORIGIN: &str = "https://console.example.test";
const RP_ID: &str = "console.example.test";
const ORGANIZATION: &str = "Upgrade Org";
const ISSUER: &str = "https://idp.example.test";
const INSUFFICIENT_PRIVILEGE: &str = "42501";

/// The migrations the previous release (`main` at 114b490) shipped: version and
/// SHA-384 of the file, as sqlx records it. The previous release's schema is
/// exactly these, applied in this order. Editing one of them, inserting a
/// migration among them or removing one fails
/// [`the_previous_release_is_the_pinned_prefix_of_the_migrations`].
const PREVIOUS_RELEASE: [(i64, &str); 24] = [
    (
        20_261_127_000_001,
        "983663885568ad2fa0546056eb8d3711087acc299f88c241d1feba79db75fbfac90b05dd87d7d38e44e2e401ff0a2aa9",
    ),
    (
        20_261_127_000_002,
        "642ea170f999f89d38f80b001a6007b5c585b909659419b7a2506f0970b43dcfa25e87ec0c051fcd8f8b2cc92ed2b2f5",
    ),
    (
        20_261_127_000_003,
        "752df704ada0c741ac087126f7c2d7c1c2b1fc679fb081d6a7279bcc68c563034d9ddea4dc442aabc2522290a908a81a",
    ),
    (
        20_261_127_000_004,
        "e8be60ee710eb3fe8a303b8146fd589e2d21c227576478ac76dbb154f267df32dca905e6a4ac03f87293488f2c93b53d",
    ),
    (
        20_261_128_000_001,
        "19b14b4e6310d88ba7c998205da629d121811757b253ffa757ff92280cde5b77749529049c16798902df34c2cdb05b0a",
    ),
    (
        20_261_128_000_002,
        "679aac26c5be63cff62b1d8b70d328635b9487ddfe4ce5e117dd9b9c951da012414dee3026d975db351d40a3a70289f4",
    ),
    (
        20_261_128_000_003,
        "fb1f346ea91bcb29eb8bd27a2a257a5fac60c4fb9308d7a82f867d481d451f715bf789f587ae3066ea1cc6ba328db37f",
    ),
    (
        20_261_128_000_004,
        "05821aad1e81a15b4a83948f6ab176767dfb31ec81c1ffd751f72653bc15969d9e5c4cea305492c2d42e8ea220282451",
    ),
    (
        20_261_128_000_020,
        "a72133c7bd719ca0bd7f912b81070d73e7a5798d3981c2ff78ae6cc9e8c851fc142e0ff220b8382a3b011a7b78fa2f18",
    ),
    (
        20_261_128_000_021,
        "2f231e7bbb80f4cdf32535d12beb6876c4e21145ad5b60c55eb2f9d4c72b41a5d716adfae345a100ac3ecf4fd1c28cdb",
    ),
    (
        20_261_128_000_022,
        "df7229b5785b12ad21d2f4f6ee793f246344798fd6f7c7fc145c572919e8ed666e90d4017ce4ca3124605c722e0554fb",
    ),
    (
        20_261_128_000_030,
        "b9bd3aabc160f8bbb6b49eb007768dc9fcc2fae6cf64eb461d1a0fb051da302b1545925d0fdff2f4061eeb5f47411d94",
    ),
    (
        20_261_128_010_000,
        "094bcb6b8a54e264094a6e632a19c0d1a0e9a2a5c9becc5a2879e694c509cf1557a3be39f8b7a05cece82ac17e345526",
    ),
    (
        20_261_128_010_001,
        "1dfbf1172c40ce8c7890aaf1491986d9230dc3f752f6248b2b3d65d78bc19cf11bac0e98a27481672016a43e1182bbc2",
    ),
    (
        20_261_128_010_002,
        "17ea18457a5812131fdb6ea34220e9c88259608ca0f945105dd861763eaa585d68b14577e7abb81a1d88fd82c3cf94ad",
    ),
    (
        20_261_128_010_003,
        "a9fa154a0c994469b8531c8621225cb1147910f8b039cb7a356df6b799de1b912354a9238ab26a6f31c2995e72c41294",
    ),
    (
        20_261_128_010_004,
        "9211dad6f4617ec869ad33623f2a6946a71ab373f4ccf080f24cc5364355bf7ca892f7a38f065b1ced5c7067e6e61b7c",
    ),
    (
        20_261_128_010_005,
        "028aa35deead96176f8a5fdc3f0c8c6425ac4143420111c7ea060b35b5c302247fe9a3cacc1b8f9a108993689f0237c1",
    ),
    (
        20_261_128_010_006,
        "c7b7c93940d37a62c75c41eeeb571fc4aaa358f0282e84883f1d2d7b703beacb5067303217ee42e02db1ee209fb676e3",
    ),
    (
        20_261_128_010_007,
        "c9190b66975098993febd5aeadef35e71b2b70a2cc4a05e34f28a7c4b114c2ee1cf1b8bf01b5e062d8cdeffae4575658",
    ),
    (
        20_261_128_010_008,
        "a641c224deb3ba260826a552fd465b25267f4a966c8a36243d951c088d9c5ffc234cad4734756c46e857471960508b44",
    ),
    (
        20_261_128_010_009,
        "130297462bf92a827533b761b954249db47d0210579febd148098117c91f397772aaec4927de862c55572eb03cad4c01",
    ),
    (
        20_261_128_010_010,
        "e62446f5c592e43bea7add8c66ab0172958ccf590f0b9ff0650546aeba9a34f8ad28d36edfac06d632470d294475af39",
    ),
    (
        20_261_128_010_011,
        "b6bc0ad17776f963e1386d5cf1c4a3c479f7b991c30edc061b25ec4d3bc3bce8504a246c145539b6e04c35459242203a",
    ),
];

/// This release's migrations, in the order they must apply, all after the
/// previous release's last one.
const THIS_RELEASE: [i64; 14] = [
    20_261_206_000_001,
    20_261_206_000_008,
    20_261_206_000_010,
    20_261_207_000_001,
    20_261_207_000_002,
    20_261_207_200_001,
    20_261_207_200_002,
    20_261_207_200_003,
    20_261_207_300_001,
    20_261_207_300_002,
    20_261_207_300_003,
    20_261_207_300_004,
    20_261_207_300_005,
    20_261_212_000_001,
];

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn random32() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes).unwrap();
    bytes
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes).as_ref().try_into().unwrap()
}

/// The last migration of the previous release. Fails loudly if the migrator no
/// longer holds exactly the pinned previous release, or holds this release's
/// migrations out of place.
fn previous_release_cut() -> i64 {
    let cut = PREVIOUS_RELEASE[PREVIOUS_RELEASE.len() - 1].0;
    assert!(
        MIGRATOR.version_exists(cut),
        "the previous release's last migration {cut} is missing from the migrator"
    );
    let prefix: Vec<(i64, String)> = MIGRATOR
        .iter()
        .filter(|migration| migration.version <= cut)
        .map(|migration| (migration.version, hex(&migration.checksum)))
        .collect();
    let pinned: Vec<(i64, String)> = PREVIOUS_RELEASE
        .iter()
        .map(|(version, checksum)| (*version, (*checksum).to_owned()))
        .collect();
    assert_eq!(
        prefix, pinned,
        "a migration of the previous release was edited, removed or joined by another at or \
         before its last version"
    );
    let later: Vec<i64> = MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .filter(|version| *version > cut)
        .collect();
    let known: Vec<i64> = later
        .iter()
        .copied()
        .filter(|version| THIS_RELEASE.contains(version))
        .collect();
    assert_eq!(
        known,
        THIS_RELEASE.to_vec(),
        "this release's migrations are missing or out of order: {later:?}"
    );
    cut
}

#[test]
fn the_previous_release_is_the_pinned_prefix_of_the_migrations() {
    assert_eq!(previous_release_cut(), 20_261_128_010_011);
}

/// A pool whose connections all act as `role`, so no `SET ROLE` leaks onto the
/// owner's pool.
async fn pool_as(owner: &PgPool, role: &'static str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |connection, _| {
            Box::pin(async move {
                sqlx::query(AssertSqlSafe(format!("SET ROLE {role}")))
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(owner.connect_options().as_ref().clone())
        .await
        .unwrap()
}

/// The SQLSTATE of `sql` run in its own transaction on `pool`, if it failed.
async fn sqlstate(pool: &PgPool, sql: &'static str) -> Option<String> {
    let mut tx = pool.begin().await.unwrap();
    let result = sqlx::query(sql).execute(&mut *tx).await;
    drop(tx);
    result.err().and_then(|error| {
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned)
    })
}

/// One signed-in person of the seeded database.
struct Person {
    user: Uuid,
    subject: String,
    /// The Workspace user id the identity projection made.
    primary: String,
    issued_at: i64,
    cookie: Option<SecretString>,
    session: Option<Uuid>,
    /// The person's approval passkey: registered with the previous release's
    /// statement, keyed with a software authenticator.
    passkey: SoftAuthenticator,
}

/// A pairing as a machine started it: the id and the verifier it keeps.
struct Pairing {
    id: Uuid,
    verifier: SecretString,
}

struct World {
    owner: PgPool,
    console: PgPool,
    vault: PgPool,
    registration: [u8; 32],
    fingerprint: [u8; 32],
    organization: Uuid,
    workspace_org: String,
    /// A local quorum member and administrator, with a live lease.
    admin: Person,
    /// An enabled user who is not a quorum member.
    member: Person,
    /// Was a quorum member with a counting passkey, then lost the membership.
    former: Person,
    agent_hash: [u8; 32],
    agent_device: &'static str,
    approved: Pairing,
    pending: Pairing,
    expired: Pairing,
    lease_until: i64,
    confirmed_until: i64,
    /// The seeded rows as they were before this release's migrations.
    before: Vec<String>,
}

/// The seeded tables as text, in a stable order, without `counts`.
const SNAPSHOTS: [&str; 8] = [
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM custody.sso_policy t",
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM custody.console_organizations t",
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM custody.console_users t",
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM custody.console_oidc_links t",
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM custody.console_sessions t",
    // The columns plan 0005 added to a pairing are left out, as `counts` is.
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts' - 'public_key' - 'device_name' - 'os' - 'remote_addr')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts' - 'public_key' - 'device_name' - 'os' - 'remote_addr')::text), '') FROM custody.agent_pairings t",
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM custody.agent_sessions t",
    "SELECT coalesce(string_agg((to_jsonb(t) - 'counts')::text, E'\\n' ORDER BY (to_jsonb(t) - 'counts')::text), '') FROM public.console_webauthn_credentials t",
];

async fn snapshot(owner: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for sql in SNAPSHOTS {
        rows.push(
            sqlx::query_scalar::<_, String>(sql)
                .fetch_one(owner)
                .await
                .unwrap(),
        );
    }
    rows
}

/// `sinete-site/src/oidc_routes.rs` (origin/main) `observe_role`, line 838: the
/// console's role observation on a link, with the session maintenance.
async fn observe_role(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: Uuid,
    subject: &str,
    issued_at: i64,
    admin: bool,
) {
    let updated: bool = sqlx::query_scalar(
        "WITH previous_role AS (
             SELECT last_oidc_issued_at FROM custody.console_oidc_links
             WHERE issuer = $1 AND subject = $2 AND user_id = $6
               AND last_oidc_admitted AND last_oidc_admin = $4 AND last_oidc_auditor = $5
               AND last_oidc_issued_at < $3 AND $7
         ), observation AS (
             UPDATE custody.console_oidc_links
             SET last_oidc_issued_at = $3, last_oidc_admin = $4, last_oidc_auditor = $5,
                 last_oidc_admitted = TRUE
             WHERE issuer = $1 AND subject = $2 AND user_id = $6
               AND (last_oidc_issued_at IS NULL OR last_oidc_issued_at < $3
                    OR (last_oidc_issued_at = $3 AND last_oidc_admitted
                        AND CASE WHEN $4 THEN 2 WHEN $5 THEN 1 ELSE 0 END
                            <= CASE WHEN last_oidc_admin THEN 2 WHEN last_oidc_auditor THEN 1 ELSE 0 END))
             RETURNING user_id
         ), maintained_sessions AS (
             UPDATE custody.console_sessions AS s
             SET oidc_admin_issued_at = CASE WHEN $4 THEN $3 ELSE NULL END,
                 oidc_auditor_issued_at = CASE WHEN $5 THEN $3 ELSE NULL END
             FROM previous_role, observation, custody.sso_policy AS policy
             WHERE s.user_id = observation.user_id
               AND policy.revision > 0 AND s.oidc_registration = policy.registration
               AND s.oidc_privileged_until = s.expires_at AND s.expires_at > clock_timestamp()
               AND (($4 AND s.oidc_admin_issued_at = previous_role.last_oidc_issued_at)
                 OR ($5 AND s.oidc_auditor_issued_at = previous_role.last_oidc_issued_at))
         )
         SELECT EXISTS (SELECT 1 FROM observation)",
    )
    .bind(ISSUER)
    .bind(subject)
    .bind(issued_at)
    .bind(admin)
    .bind(false)
    .bind(user)
    .bind(false)
    .fetch_one(&mut **tx)
    .await
    .unwrap();
    assert!(updated, "the observation of {subject} was not recorded");
}

/// `oidc_routes.rs` (origin/main) `set_federated_session`, line 898.
async fn bind_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    session: Uuid,
    registration: &[u8],
    issued_at: i64,
    admin: bool,
    verified_until: Option<i64>,
    confirmed_until: Option<i64>,
) {
    sqlx::query(
        "UPDATE custody.console_sessions
         SET oidc_registration = $1, oidc_admin_issued_at = $4, oidc_auditor_issued_at = $5,
             oidc_privileged_until = CASE
                 WHEN $7 THEN expires_at
                 WHEN $3::bigint IS NOT NULL
                     THEN LEAST(expires_at, to_timestamp($3::bigint::double precision))
                 ELSE NULL END,
             oidc_use_confirmed_until = CASE WHEN $6::bigint IS NOT NULL
                 THEN LEAST(expires_at, to_timestamp($6::bigint::double precision))
                 ELSE NULL END
         WHERE id = $2",
    )
    .bind(registration)
    .bind(session)
    .bind(verified_until)
    .bind(admin.then_some(issued_at))
    .bind(None::<i64>)
    .bind(confirmed_until)
    .bind(false)
    .execute(&mut **tx)
    .await
    .unwrap();
}

impl World {
    /// The previous release's schema, seeded, then migrated by this release.
    async fn new(owner: PgPool) -> Self {
        let cut = previous_release_cut();

        // 1. The previous release's schema, by the real migrator, to its last
        //    migration only.
        MIGRATOR.run_to(cut, &owner).await.unwrap();
        let applied: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
            "SELECT version, success, checksum FROM public._sqlx_migrations ORDER BY version",
        )
        .fetch_all(&owner)
        .await
        .unwrap();
        assert_eq!(applied.len(), PREVIOUS_RELEASE.len());
        for ((version, success, checksum), (pinned, pinned_checksum)) in
            applied.iter().zip(PREVIOUS_RELEASE)
        {
            assert!(*success, "migration {version} did not finish");
            assert_eq!(*version, pinned);
            assert_eq!(hex(checksum), pinned_checksum);
        }
        // It really is the previous schema: nothing of this release exists yet.
        let column: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                            WHERE table_schema = 'public'
                              AND table_name = 'console_webauthn_credentials'
                              AND column_name = 'counts')",
        )
        .fetch_one(&owner)
        .await
        .unwrap();
        let objects: (bool, bool, bool) = sqlx::query_as(
            "SELECT to_regprocedure('custody.vault_approver(uuid, uuid, uuid, text)') IS NOT NULL,
                    to_regclass('custody.passkey_assertions_seen') IS NOT NULL,
                    has_table_privilege('sinete_vault', 'custody.sso_policy', 'SELECT')",
        )
        .fetch_one(&owner)
        .await
        .unwrap();
        assert!(!column && objects == (false, false, false));

        let console = pool_as(&owner, "sinete_console").await;

        // 2. Seed exactly what the previous release's policy activation wrote.
        // The current command requires this release's bootstrap columns.
        let fingerprint = random32();
        let mut hash = aws_lc_rs::digest::Context::new(&SHA256);
        hash.update(b"sinete.custody.sso-registration.v1\0");
        hash.update(&1_i64.to_be_bytes());
        hash.update(&fingerprint);
        let registration: [u8; 32] = hash.finish().as_ref().try_into().unwrap();
        let mut tx = owner.begin().await.unwrap();
        sqlx::query(
            "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $2
             WHERE singleton",
        )
        .bind(&fingerprint[..])
        .bind(&registration[..])
        .execute(&mut *tx)
        .await
        .unwrap();
        sinete_db::custody_ledger::append(
            &mut tx,
            &AuditEvent::new(
                EventKind::RuleChanged,
                ActorId::new("operator:upgrade-test"),
            )
            .with("action", "console.sso_policy.activated")
            .with("revision", "1")
            .with("previous_revision", "0"),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // 3. Three people sign in through the previous console (console role),
        //    one transaction per login:
        //    `oidc_routes.rs` provisioning (746..790), `observe_role` (838),
        //    `store::create_session` (281) and `set_federated_session` (898).
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let lease_until = now + 30 * 60;
        let confirmed_until = now + 10 * 60;
        let mut organization = None;
        let mut people = Vec::new();
        for (name, admin, with_session) in [
            ("admin", true, true),
            ("member", false, true),
            ("former", true, false),
        ] {
            let subject = format!("{name}-{}", Uuid::now_v7());
            let issued_at = now - 60;
            let user = Uuid::now_v7();
            let mut tx = console.begin().await.unwrap();
            let locked: bool = sqlx::query_scalar("SELECT custody.sso_policy_lock($1)")
                .bind(&registration[..])
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert!(locked);
            let installed: Option<Uuid> = sqlx::query_scalar(
                "SELECT organization_id FROM custody.console_installation WHERE singleton FOR UPDATE",
            )
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let org = if let Some(id) = installed {
                id
            } else {
                let id = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, $2, $3)",
                )
                .bind(id)
                .bind(ORGANIZATION)
                .bind(ORIGIN)
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "UPDATE custody.console_installation SET organization_id = $1 WHERE singleton",
                )
                .bind(id)
                .execute(&mut *tx)
                .await
                .unwrap();
                id
            };
            organization = Some(org);
            let username = format!("oidc-{}", user.simple());
            sqlx::query(
                "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
                 VALUES ($1, $2, $3, $4, FALSE)",
            )
            .bind(user)
            .bind(org)
            .bind(&username)
            .bind(name)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO custody.console_oidc_links (issuer, subject, user_id) VALUES ($1, $2, $3)",
            )
            .bind(ISSUER)
            .bind(&subject)
            .bind(user)
            .execute(&mut *tx)
            .await
            .unwrap();
            observe_role(&mut tx, user, &subject, issued_at, admin).await;
            let (cookie, session) = if with_session {
                let cookie = new_proof().unwrap();
                let session = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
                     VALUES ($1, $2, $3, clock_timestamp() + $4::bigint * interval '1 second')",
                )
                .bind(sha256(cookie.expose_secret().as_bytes()).as_slice())
                .bind(session)
                .bind(user)
                .bind(8_i64 * 60 * 60)
                .execute(&mut *tx)
                .await
                .unwrap();
                bind_session(
                    &mut tx,
                    session,
                    &registration,
                    issued_at,
                    admin,
                    (name == "admin").then_some(lease_until),
                    (name == "admin").then_some(confirmed_until),
                )
                .await;
                (Some(cookie), Some(session))
            } else {
                (None, None)
            };
            tx.commit().await.unwrap();
            let primary: String = sqlx::query_scalar(
                "SELECT primary_id FROM custody.primary_users WHERE custody_id = $1",
            )
            .bind(user)
            .fetch_one(&owner)
            .await
            .unwrap();
            people.push(Person {
                user,
                subject,
                primary,
                issued_at,
                cookie,
                session,
                passkey: SoftAuthenticator::new(),
            });
        }
        let organization = organization.unwrap();
        let workspace_org: String = sqlx::query_scalar(
            "SELECT primary_id FROM custody.primary_organizations WHERE custody_id = $1",
        )
        .bind(organization)
        .fetch_one(&owner)
        .await
        .unwrap();
        let former = people.pop().unwrap();
        let member = people.pop().unwrap();
        let admin = people.pop().unwrap();

        // 4. The owner makes the administrator and the former administrator
        //    local quorum members (`sinete quorum-member`):
        //    `custody_quorum.rs` (origin/main) `set_membership`, lines 100..135.
        for person in [&admin, &former] {
            set_membership(&owner, &workspace_org, &person.primary, true).await;
        }

        // 5. Each person registers an approval passkey with the console's
        //    statement (`approval_keys.rs` (origin/main), line 228). Nothing
        //    names `counts`: the previous release counted the credential of
        //    every quorum member.
        for person in [&admin, &member, &former] {
            sqlx::query(
                "INSERT INTO public.console_webauthn_credentials
                 (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
                 VALUES ($1, $2, $3, $4, $5, $6, 'Passkey de aprovação')",
            )
            .bind(&person.passkey.credential_id)
            .bind(&person.primary)
            .bind(person.passkey.cose_key())
            .bind(person.passkey.public_key())
            .bind(i64::from(person.passkey.counter))
            .bind(&[0_u8; 16][..])
            .execute(&console)
            .await
            .unwrap();
        }
        // The former administrator loses the membership afterwards.
        set_membership(&owner, &workspace_org, &former.primary, false).await;

        // 6. Pairings, through `device_pair.rs` (origin/main): `start` (89),
        //    `approve` (379) and, for the agent session, `issue` (230).
        let admin_session = admin.session.unwrap();
        let redeemed = start_pairing(&console, "pc-redeemed", false).await;
        approve_pairing(&console, &redeemed, admin_session, &registration).await;
        let agent_token = format!("sat.{}", URL_SAFE_NO_PAD.encode(random32()));
        let agent_hash = sha256(agent_token.as_bytes());
        let agent_device = "pc-redeemed";
        let issued: Option<(String, Uuid, Uuid, i64)> = sqlx::query_as(
            "WITH issued AS (
                 INSERT INTO custody.agent_sessions
                     (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
                 SELECT $1, p.device_id, s.id, l.issuer, l.subject, s.oidc_registration,
                        LEAST(s.expires_at, statement_timestamp() + interval '8 hours')
                 FROM custody.agent_pairings AS p
                 JOIN custody.console_sessions AS s ON s.id = p.session_id
                 JOIN custody.console_users AS u ON u.id = s.user_id
                 JOIN custody.console_oidc_links AS l ON l.user_id = u.id
                   AND l.issuer = p.issuer AND l.subject = p.subject
                 WHERE p.id = $2 AND s.id = $3 AND p.expires_at > clock_timestamp()
                   AND p.registration = $4 AND s.oidc_registration = $4 AND l.issuer = $5
                   AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL AND l.last_oidc_admitted
                 RETURNING device_id, session_id, expires_at
             )
             SELECT i.device_id, u.id, u.organization_id, trunc(extract(epoch FROM i.expires_at))::bigint
             FROM issued AS i JOIN custody.console_sessions AS s ON s.id = i.session_id
             JOIN custody.console_users AS u ON u.id = s.user_id",
        )
        .bind(&agent_hash[..])
        .bind(redeemed.id)
        .bind(admin_session)
        .bind(&registration[..])
        .bind(ISSUER)
        .fetch_optional(&console)
        .await
        .unwrap();
        assert_eq!(issued.unwrap().0, agent_device);
        sqlx::query("DELETE FROM custody.agent_pairings WHERE id = $1")
            .bind(redeemed.id)
            .execute(&console)
            .await
            .unwrap();

        // An approved pairing nobody redeemed yet, a pending one and an expired
        // one (the previous release deletes expired rows only on the next start).
        let approved = start_pairing(&console, "pc-approved", false).await;
        approve_pairing(&console, &approved, admin_session, &registration).await;
        let pending = start_pairing(&console, "pc-pending", false).await;
        let expired = start_pairing(&console, "pc-expired", true).await;

        // 7. This release's migrations, through the production entry point.
        let before = snapshot(&owner).await;
        Db::from_pool(owner.clone()).migrate().await.unwrap();
        let vault = pool_as(&owner, "sinete_vault").await;

        Self {
            owner,
            console,
            vault,
            registration,
            fingerprint,
            organization,
            workspace_org,
            admin,
            member,
            former,
            agent_hash,
            agent_device,
            approved,
            pending,
            expired,
            lease_until,
            confirmed_until,
            before,
        }
    }
}

/// The owner command `sinete quorum-member` as the previous release ran it:
/// `custody_quorum.rs` (origin/main) `set_membership`, lines 100..135, with the
/// ledger event left out. The previous release did not touch passkeys.
async fn set_membership(owner: &PgPool, workspace_org: &str, workspace_user: &str, enabled: bool) {
    let group = format!("custody-quorum-{workspace_org}");
    if enabled {
        sqlx::query(
            "INSERT INTO public.console_groups (id, org_id, name, admin)
             VALUES ($1, $2, 'Custody approval administrators', TRUE) ON CONFLICT DO NOTHING",
        )
        .bind(&group)
        .bind(workspace_org)
        .execute(owner)
        .await
        .unwrap();
        let changed = sqlx::query(
            "INSERT INTO public.console_group_members (group_id, user_id, source)
             VALUES ($1, $2, 'local') ON CONFLICT DO NOTHING",
        )
        .bind(&group)
        .bind(workspace_user)
        .execute(owner)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);
    } else {
        let changed = sqlx::query(
            "DELETE FROM public.console_group_members AS m
             USING public.console_groups AS g
             WHERE m.group_id = $1 AND m.user_id = $2 AND m.source = 'local'
               AND g.id = m.group_id AND g.org_id = $3 AND g.admin",
        )
        .bind(&group)
        .bind(workspace_user)
        .bind(workspace_org)
        .execute(owner)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);
    }
}

/// `device_pair.rs` (origin/main) `start`, line 89: a pairing a machine asked
/// for. `expired` writes the row with a deadline already past.
async fn start_pairing(console: &PgPool, device: &str, expired: bool) -> Pairing {
    let verifier = SecretString::from(URL_SAFE_NO_PAD.encode(random32()));
    let challenge = sha256(verifier.expose_secret().as_bytes());
    let id = Uuid::now_v7();
    let sql = if expired {
        "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at)
         VALUES ($1, $2, $3, $4, statement_timestamp() - interval '1 minute')"
    } else {
        "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at)
         VALUES ($1, $2, $3, $4, statement_timestamp() + interval '5 minutes')"
    };
    sqlx::query(sql)
        .bind(id)
        .bind(device)
        .bind(&challenge[..])
        .bind(&random32()[..])
        .execute(console)
        .await
        .unwrap();
    Pairing { id, verifier }
}

/// `device_pair.rs` (origin/main) `approve`, line 379. The code's hash is read
/// back from the row, standing in for the one the person typed.
async fn approve_pairing(console: &PgPool, pairing: &Pairing, session: Uuid, registration: &[u8]) {
    let hash: Vec<u8> =
        sqlx::query_scalar("SELECT user_code_hash FROM custody.agent_pairings WHERE id = $1")
            .bind(pairing.id)
            .fetch_one(console)
            .await
            .unwrap();
    let device: Option<String> = sqlx::query_scalar(
        "UPDATE custody.agent_pairings AS p
         SET session_id = s.id, issuer = l.issuer, subject = l.subject, registration = s.oidc_registration
         FROM custody.console_sessions AS s
         JOIN custody.console_users AS u ON u.id = s.user_id
         JOIN custody.console_oidc_links AS l ON l.user_id = u.id
         WHERE p.id = $1 AND p.user_code_hash = $2 AND p.session_id IS NULL
           AND p.expires_at > clock_timestamp() AND s.id = $3
           AND s.oidc_registration = $4 AND s.expires_at > clock_timestamp()
           AND l.issuer = $5 AND l.last_oidc_admitted AND u.disabled_at IS NULL
         RETURNING p.device_id",
    )
    .bind(pairing.id)
    .bind(&hash)
    .bind(session)
    .bind(registration)
    .bind(ISSUER)
    .fetch_optional(console)
    .await
    .unwrap();
    assert!(device.is_some(), "the pairing was not approved");
}

async fn lookup(world: &World, person: &Person, origin: &str, lock: bool) -> Option<Session> {
    let cookie = person.cookie.as_ref().unwrap();
    if lock {
        let mut tx = world.vault.begin().await.unwrap();
        let found = store::session(&mut *tx, origin, cookie, true)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        found
    } else {
        store::session(&world.vault, origin, cookie, false)
            .await
            .unwrap()
    }
}

async fn agent(vault: &PgPool, hash: &[u8], device: &str) -> Option<(Uuid, Uuid, Uuid, bool)> {
    sqlx::query_as(
        "SELECT session_id, user_id, organization_id, use_confirmed_until IS NOT NULL
         FROM custody.agent_session($1, $2)",
    )
    .bind(hash)
    .bind(device)
    .fetch_optional(vault)
    .await
    .unwrap()
}

/// The migrator accepts the seeded state and the rows are what the previous
/// release wrote.
#[sqlx::test(migrations = false)]
async fn this_releases_migrations_apply_to_the_seeded_database_and_leave_its_rows_alone(
    pool: PgPool,
) {
    let world = World::new(pool).await;
    // The real migrator accepts the state: nothing left to apply, and the
    // journal is the pinned prefix followed by this release's migrations.
    MIGRATOR.run(&world.owner).await.unwrap();
    Db::from_pool(world.owner.clone()).migrate().await.unwrap();
    let applied: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM public._sqlx_migrations ORDER BY version")
            .fetch_all(&world.owner)
            .await
            .unwrap();
    let expected: Vec<(i64, bool)> = MIGRATOR
        .iter()
        .map(|migration| (migration.version, true))
        .collect();
    assert_eq!(applied, expected);
    assert_eq!(
        applied.len(),
        PREVIOUS_RELEASE.len() + THIS_RELEASE.len(),
        "a migration was added to this release: list it in THIS_RELEASE"
    );
    // No seeded row changed (the new `counts` column is left out of the
    // snapshot and checked on its own).
    assert_eq!(snapshot(&world.owner).await, world.before);
}

/// Sessions by cookie hash, the active policy and its fingerprint.
#[sqlx::test(migrations = false)]
async fn sessions_and_the_active_policy_survive_the_upgrade(pool: PgPool) {
    let world = World::new(pool).await;
    for person in [&world.admin, &world.member] {
        // The stored hash is the SHA-256 of the cookie, as the previous release
        // stored it.
        let cookie = person.cookie.as_ref().unwrap();
        assert_eq!(
            proof_hash(cookie).unwrap(),
            sha256(cookie.expose_secret().as_bytes())
        );
    }
    for lock in [false, true] {
        let found = lookup(&world, &world.admin, ORIGIN, lock).await.unwrap();
        assert_eq!(found.id, world.admin.session.unwrap());
        assert_eq!(found.user_id, world.admin.user);
        assert_eq!(found.organization_id, world.organization);
        assert!(!found.is_admin && !found.is_auditor);
        assert_eq!(found.organization_name, ORGANIZATION);
        assert_eq!(found.display_name, "admin");
        assert_eq!(
            found.oidc_registration.as_deref(),
            Some(&world.registration[..])
        );
        assert_eq!(found.oidc_admin_issued_at, Some(world.admin.issued_at));
        assert_eq!(found.oidc_auditor_issued_at, None);
        assert_eq!(found.oidc_privileged_until, Some(world.lease_until));

        let found = lookup(&world, &world.member, ORIGIN, lock).await.unwrap();
        assert_eq!(found.id, world.member.session.unwrap());
        assert_eq!(found.user_id, world.member.user);
        assert_eq!(found.organization_id, world.organization);
        assert_eq!(found.display_name, "member");
        assert_eq!(
            found.oidc_registration.as_deref(),
            Some(&world.registration[..])
        );
        assert_eq!(found.oidc_admin_issued_at, None);
        assert_eq!(found.oidc_privileged_until, None);
    }
    // A session of another origin, or a cookie nobody holds, is not found.
    assert!(
        lookup(&world, &world.admin, "https://other.example.test", false)
            .await
            .is_none()
    );
    let stranger = new_proof().unwrap();
    assert!(
        store::session(&world.vault, ORIGIN, &stranger, false)
            .await
            .unwrap()
            .is_none()
    );

    // The registration is still the active one, with the fingerprint the
    // operator activated.
    assert_eq!(custody_sso::active_revision(&world.vault).await.unwrap(), 1);
    assert_eq!(
        custody_sso::binding(&world.vault, &world.fingerprint)
            .await
            .unwrap(),
        world.registration
    );
    assert!(
        custody_sso::binding(&world.vault, &random32())
            .await
            .is_err()
    );
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT fingerprint FROM custody.sso_policy WHERE singleton")
            .fetch_one(&world.vault)
            .await
            .unwrap();
    assert_eq!(stored, world.fingerprint);
    let mut tx = world.vault.begin().await.unwrap();
    store::require_current(&mut tx, &world.registration)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let mut tx = world.vault.begin().await.unwrap();
    assert!(matches!(
        store::require_current(&mut tx, &random32()).await,
        Err(LoginError::InactivePolicy)
    ));
    tx.rollback().await.unwrap();
}

/// Records `device` of the administrator's organization as released.
async fn released_device(world: &World, device: &str) {
    sqlx::query(
        "INSERT INTO custody.devices
            (organization_id, device_id, public_key_sha256, name, os, first_paired_by,
             released_at, released_by)
         VALUES ($1, $2, $3, 'Fixture', 'Fixture OS', $4, clock_timestamp(), $4)",
    )
    .bind(world.organization)
    .bind(device)
    .bind(&random32()[..])
    .bind(world.admin.user)
    .execute(&world.owner)
    .await
    .unwrap();
}

/// The agent token and the pairings.
#[sqlx::test(migrations = false)]
async fn the_agent_token_and_the_pairings_survive_the_upgrade(pool: PgPool) {
    let world = World::new(pool).await;
    let admin_session = world.admin.session.unwrap();

    // The token the previous release issued has no device record, so it does
    // not validate until an administrator releases its device (plan 0005).
    assert!(
        agent(&world.vault, &world.agent_hash, world.agent_device)
            .await
            .is_none()
    );
    released_device(&world, world.agent_device).await;
    // Released, it validates through the function as before.
    assert_eq!(
        agent(&world.vault, &world.agent_hash, world.agent_device).await,
        Some((admin_session, world.admin.user, world.organization, true))
    );
    assert!(
        agent(&world.vault, &world.agent_hash, "pc-other")
            .await
            .is_none()
    );
    assert!(
        agent(&world.vault, &random32(), world.agent_device)
            .await
            .is_none()
    );
    // The lease that confirmed the use carries over unchanged.
    let confirmed: i64 = sqlx::query_scalar(
        "SELECT trunc(extract(epoch FROM oidc_use_confirmed_until))::bigint
         FROM custody.console_sessions WHERE id = $1",
    )
    .bind(admin_session)
    .fetch_one(&world.owner)
    .await
    .unwrap();
    assert_eq!(confirmed, world.confirmed_until);

    let binding = Binding {
        registration: &world.registration,
        issuer: ISSUER,
    };
    let (_, _, ca) = super::device_ca::testing::fresh_ca();
    // The pending pairing is still pending: right verifier, nobody approved.
    assert!(matches!(
        pairing::redeem(
            &world.vault,
            binding,
            &ca,
            world.pending.id,
            &world.pending.verifier
        )
        .await
        .unwrap(),
        Redeemed::Pending
    ));
    // The expired one is unknown to the Vault, as it would be to the console.
    assert!(matches!(
        pairing::redeem(
            &world.vault,
            binding,
            &ca,
            world.expired.id,
            &world.expired.verifier
        )
        .await
        .unwrap(),
        Redeemed::Unknown
    ));
    // A wrong verifier is unknown, whatever the state.
    let wrong = SecretString::from(URL_SAFE_NO_PAD.encode(random32()));
    assert!(matches!(
        pairing::redeem(&world.vault, binding, &ca, world.approved.id, &wrong)
            .await
            .unwrap(),
        Redeemed::Unknown
    ));
    // The approved pairing carries no device key, because the previous release
    // did not ask for one: it cannot get a certificate and is unknown.
    assert!(matches!(
        pairing::redeem(
            &world.vault,
            binding,
            &ca,
            world.approved.id,
            &world.approved.verifier
        )
        .await
        .unwrap(),
        Redeemed::Unknown
    ));
    // Given a key, the same approved pairing is redeemed and the token it
    // issues validates once its device is released.
    let (_, key) = super::device_key::testing::fresh_key();
    sqlx::query(
        "UPDATE custody.agent_pairings
         SET device_id = $2, public_key = $3, device_name = 'Fixture', os = 'Fixture OS'
         WHERE id = $1",
    )
    .bind(world.approved.id)
    .bind(key.id())
    .bind(key.spki())
    .execute(&world.owner)
    .await
    .unwrap();
    let Redeemed::Issued {
        token, expires_at, ..
    } = pairing::redeem(
        &world.vault,
        binding,
        &ca,
        world.approved.id,
        &world.approved.verifier,
    )
    .await
    .unwrap()
    else {
        panic!("the approved pairing was not redeemed");
    };
    assert!(token.starts_with("sat."));
    assert!(expires_at > OffsetDateTime::now_utc().unix_timestamp());
    let issued = sha256(token.as_bytes());
    assert!(agent(&world.vault, &issued, key.id()).await.is_none());
    released_device(&world, key.id()).await;
    assert_eq!(
        agent(&world.vault, &issued, key.id()).await,
        Some((admin_session, world.admin.user, world.organization, true))
    );
    // Redeemed once: the pairing is gone.
    assert!(matches!(
        pairing::redeem(
            &world.vault,
            binding,
            &ca,
            world.approved.id,
            &world.approved.verifier
        )
        .await
        .unwrap(),
        Redeemed::Unknown
    ));
    // The Vault starts a new pairing on the seeded policy.
    let (_, new_key) = super::device_key::testing::fresh_key();
    let started = pairing::start(
        &world.vault,
        &world.registration,
        pairing::NewPairing {
            key: &new_key,
            name: "Fixture",
            os: "Fixture OS",
            remote_addr: None,
            challenge: &URL_SAFE_NO_PAD.encode(random32()),
        },
    )
    .await
    .unwrap();
    assert_eq!(started.user_code.len(), 11);
}

async fn counts(owner: &PgPool, credential: &[u8]) -> bool {
    sqlx::query_scalar(
        "SELECT counts FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(credential)
    .fetch_one(owner)
    .await
    .unwrap()
}

/// The passkeys: `counts`, the quorum, the approver and the counter.
#[sqlx::test(migrations = false)]
async fn the_quorum_passkeys_are_backfilled_and_the_counter_moves_once(pool: PgPool) {
    let mut world = World::new(pool).await;
    // The administrator's passkey counted before and counts now (E15). The
    // passkeys of a user who was never a quorum member, and of one who lost
    // the membership, did not count before and do not count now.
    assert!(counts(&world.owner, &world.admin.passkey.credential_id).await);
    assert!(!counts(&world.owner, &world.member.passkey.credential_id).await);
    assert!(!counts(&world.owner, &world.former.passkey.credential_id).await);

    // The Vault reads the quorum through `AdminStore`: only the administrator's.
    let mut connection = world.vault.acquire().await.unwrap();
    let quorum = AdminStore
        .credentials(&mut connection, &world.workspace_org)
        .await
        .unwrap();
    drop(connection);
    assert_eq!(quorum.len(), 1);
    assert_eq!(quorum[0].credential_id, world.admin.passkey.credential_id);
    assert_eq!(quorum[0].admin_id, world.admin.primary);
    assert_eq!(quorum[0].public_key, world.admin.passkey.public_key());

    // `custody.vault_approver` returns the administrator for the live session
    // and nobody for the member's.
    let admin_session = lookup(&world, &world.admin, ORIGIN, false).await.unwrap();
    let member_session = lookup(&world, &world.member, ORIGIN, false).await.unwrap();
    let mut tx = world.vault.begin().await.unwrap();
    let approver = passkeys::approver(&mut tx, &admin_session, ISSUER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approver.primary_id, world.admin.primary);
    assert!(
        passkeys::approver(&mut tx, &member_session, ISSUER)
            .await
            .unwrap()
            .is_none()
    );
    tx.rollback().await.unwrap();

    // An approval by the counting passkey advances the counter once.
    let rp = CoreRelyingParty {
        id: RP_ID.to_owned(),
        origins: vec![ORIGIN.to_owned()],
    };
    let challenge = Challenge::random().unwrap().0;
    // The authenticator's counter is 1, as at registration: this is its next
    // assertion.
    let assertion = world.admin.passkey.assert(RP_ID, ORIGIN, &b64(&challenge));
    let mut tx = world.vault.begin().await.unwrap();
    let approved = approval::verify(
        &mut tx,
        &admin_session,
        ISSUER,
        &rp,
        &challenge,
        &assertion,
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(approved.sign_count, 2);
    let stored: i64 = sqlx::query_scalar(
        "SELECT sign_count FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(&assertion.credential_id)
    .fetch_one(&world.owner)
    .await
    .unwrap();
    assert_eq!(stored, 2);
    // The same assertion again is refused and moves nothing.
    let mut tx = world.vault.begin().await.unwrap();
    assert_eq!(
        approval::verify(
            &mut tx,
            &admin_session,
            ISSUER,
            &rp,
            &challenge,
            &assertion,
            None
        )
        .await
        .err(),
        Some(ApprovalError::Refused)
    );
    tx.rollback().await.unwrap();
    // Nor does the function itself accept the recorded assertion with a
    // counter that would advance.
    let fingerprint = assertion_fingerprint(&assertion);
    let replay: bool =
        sqlx::query_scalar("SELECT custody.vault_advance_passkey_counter($1, $2, 2, 3, $3)")
            .bind(&assertion.credential_id)
            .bind(&world.admin.primary)
            .bind(&fingerprint)
            .fetch_one(&world.vault)
            .await
            .unwrap();
    assert!(!replay);
    let stored: i64 = sqlx::query_scalar(
        "SELECT sign_count FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(&assertion.credential_id)
    .fetch_one(&world.owner)
    .await
    .unwrap();
    assert_eq!(stored, 2);

    // The former administrator's passkey cannot approve for the administrator:
    // it does not count and does not belong to the approver.
    let forged = world.former.passkey.assert(RP_ID, ORIGIN, &b64(&challenge));
    let mut tx = world.vault.begin().await.unwrap();
    assert_eq!(
        approval::verify(
            &mut tx,
            &admin_session,
            ISSUER,
            &rp,
            &challenge,
            &forged,
            None
        )
        .await
        .err(),
        Some(ApprovalError::Refused)
    );
    tx.rollback().await.unwrap();
}

/// The previous console's statements still run on the upgraded schema (expand
/// phase: no grant was revoked), and what it never could do is still refused.
#[sqlx::test(migrations = false)]
async fn the_previous_consoles_statements_still_run_and_its_limits_hold(pool: PgPool) {
    let world = World::new(pool).await;
    let admin_session = world.admin.session.unwrap();
    let console = &world.console;

    // Every check runs in a transaction that is rolled back.
    let mut tx = console.begin().await.unwrap();
    // `store::session_by_hash` (origin/main, line 264): the session lookup.
    let hash = sha256(
        world
            .admin
            .cookie
            .as_ref()
            .unwrap()
            .expose_secret()
            .as_bytes(),
    );
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT s.id FROM custody.console_sessions s JOIN custody.console_users u ON u.id = s.user_id
         JOIN custody.console_organizations o ON o.id = u.organization_id
         WHERE s.proof_hash = $1 AND o.origin = $2
           AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL",
    )
    .bind(&hash[..])
    .bind(ORIGIN)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    assert_eq!(found, Some(admin_session));
    // `store::create_session` (281) and `set_federated_session` (898).
    let session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + $4::bigint * interval '1 second')",
    )
    .bind(&random32()[..])
    .bind(session)
    .bind(world.member.user)
    .bind(8_i64 * 60 * 60)
    .execute(&mut *tx)
    .await
    .unwrap();
    bind_session(
        &mut tx,
        session,
        &world.registration,
        world.member.issued_at,
        false,
        None,
        None,
    )
    .await;
    // `observe_role` (838) on a newer observation.
    observe_role(
        &mut tx,
        world.member.user,
        &world.member.subject,
        world.member.issued_at + 1,
        false,
    )
    .await;
    // Pairing `start` and the revocation of a device (device_pair.rs, 89 and 431).
    sqlx::query(
        "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at)
         VALUES ($1, 'pc-console', $2, $3, statement_timestamp() + interval '5 minutes')",
    )
    .bind(Uuid::now_v7())
    .bind(&random32()[..])
    .bind(&random32()[..])
    .execute(&mut *tx)
    .await
    .unwrap();
    let revoked = sqlx::query(
        "UPDATE custody.agent_sessions AS a SET revoked_at = clock_timestamp()
         FROM custody.console_sessions AS s
         WHERE a.session_id = s.id AND s.user_id = $1 AND a.device_id = $2 AND a.revoked_at IS NULL",
    )
    .bind(world.admin.user)
    .bind(world.agent_device)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(revoked.rows_affected(), 1);
    let locked: bool = sqlx::query_scalar("SELECT custody.sso_policy_lock($1)")
        .bind(&world.registration[..])
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(locked);
    // `review/actions.rs` (121..): the sign counter and the last use.
    let moved = sqlx::query(
        "UPDATE public.console_webauthn_credentials
         SET sign_count = $3, last_used_at = clock_timestamp()
         WHERE credential_id = $1 AND user_id = $2",
    )
    .bind(&world.admin.passkey.credential_id)
    .bind(&world.admin.primary)
    .bind(5_i64)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(moved.rows_affected(), 1);
    // `approval_keys.rs` (228): the registration statement still inserts, and
    // the new column's default keeps the credential out of the quorum.
    let fresh = SoftAuthenticator::new();
    sqlx::query(
        "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
         VALUES ($1, $2, $3, $4, 1, $5, 'Passkey de aprovação')",
    )
    .bind(&fresh.credential_id)
    .bind(&world.admin.primary)
    .bind(fresh.cose_key())
    .bind(fresh.public_key())
    .bind(&[0_u8; 16][..])
    .execute(&mut *tx)
    .await
    .unwrap();
    let counted: bool = sqlx::query_scalar(
        "SELECT counts FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(&fresh.credential_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(
        !counted,
        "a credential registered by the previous console counts"
    );
    tx.rollback().await.unwrap();

    // What it never could do is still refused.
    for sql in [
        "UPDATE custody.sso_policy SET revision = revision",
        "INSERT INTO public.console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label, counts)
         VALUES (decode(repeat('0a', 32), 'hex'), 'x', decode('01', 'hex'), decode('02', 'hex'), 0,
                 decode(repeat('00', 16), 'hex'), 'x', TRUE)",
        "UPDATE public.console_webauthn_credentials SET counts = TRUE",
        "SELECT * FROM custody.vault_approver(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'x')",
        "SELECT custody.vault_advance_passkey_counter(decode('00', 'hex'), 'x', 0, 1, sha256('c'::bytea))",
        "SELECT * FROM custody.agent_session(decode(repeat('00', 32), 'hex'), 'pc-1')",
        "SELECT 1 FROM custody.passkey_assertions_seen",
    ] {
        assert_eq!(
            sqlstate(console, sql).await.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{sql}"
        );
    }
    // Nor can the Vault change a credential directly: its definer functions
    // are the only way.
    for sql in [
        "UPDATE public.console_webauthn_credentials SET sign_count = 99",
        "UPDATE public.console_webauthn_credentials SET counts = TRUE",
    ] {
        assert_eq!(
            sqlstate(&world.vault, sql).await.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{sql}"
        );
    }
}
