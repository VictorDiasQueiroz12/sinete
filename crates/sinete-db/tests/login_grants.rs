//! Database grants for login inside the Vault (plan 0003, slice L1).
//!
//! The Vault role gains the login writes the console role has; the console and
//! edge roles are unchanged. Every role switch uses `SET LOCAL ROLE` inside a
//! transaction that is rolled back, or a dedicated pool, so no role leaks onto
//! a pooled connection.
#![cfg(sinete_db_tests)]

use sinete_db::custody_sso::{self, Error};
use sqlx::{AssertSqlSafe, PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const FIRST: [u8; 32] = [1; 32];
const ORIGIN: &str = "https://sinete.example.invalid";
const ORGANIZATION: &str = "Login grants test";
const ISSUER: &str = "https://idp.example.invalid";

/// Table-level privileges (S for select, I insert, U update, D delete) of the Vault
/// and the console after all migrations. Column-level grants do not appear.
/// The passkey registry's `INSERT` is column-level since plan 0003, L10 (it
/// leaves out `counts`), so it is not listed here; `passkey_quorum.rs` pins it.
const TABLES: [(&str, &str, &str); 11] = [
    ("custody.sso_policy", "S", "S"),
    ("custody.console_organizations", "SI", "SI"),
    ("custody.console_installation", "S", "S"),
    ("custody.console_users", "SI", "SI"),
    ("custody.console_oidc_links", "SI", "SI"),
    ("custody.console_sessions", "SID", "SID"),
    ("custody.console_oidc_pending", "SID", "SID"),
    ("custody.agent_pairings", "SID", "SID"),
    ("custody.agent_sessions", "SI", "SI"),
    ("custody.approval_registrations", "SID", "SID"),
    ("public.console_webauthn_credentials", "D", "SD"),
];

/// Tables the Vault must not reach through this step.
const OFF_LIMITS: [&str; 7] = [
    "custody.console_passkeys",
    "custody.console_enrollment_grants",
    "custody.console_webauthn_ceremonies",
    "custody.console_a1_usage_drafts",
    "custody.console_a3_inventory",
    "public.console_users",
    "public.console_sso_identities",
];

fn sqlstate<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    result.err().and_then(|error| {
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned)
    })
}

/// A pool whose connections all act as `role`.
async fn pool_as(pool: &PgPool, role: &'static str) -> Result<PgPool, sqlx::Error> {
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
        .connect_with(pool.connect_options().as_ref().clone())
        .await
}

async fn has_table_privilege(
    pool: &PgPool,
    role: &str,
    table: &str,
    privilege: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT has_table_privilege($1::name, $2, $3)")
        .bind(role)
        .bind(table)
        .bind(privilege)
        .fetch_one(pool)
        .await
}

async fn can_update_column(
    pool: &PgPool,
    role: &str,
    table: &str,
    column: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT has_column_privilege($1::name, $2, $3, 'UPDATE')")
        .bind(role)
        .bind(table)
        .bind(column)
        .fetch_one(pool)
        .await
}

async fn can_execute_lock(pool: &PgPool, role: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT has_function_privilege($1::name, 'custody.sso_policy_lock(bytea)', 'EXECUTE')",
    )
    .bind(role)
    .fetch_one(pool)
    .await
}

/// Runs `sql`, naming the statement when it fails.
async fn run(
    connection: &mut sqlx::PgConnection,
    role: &str,
    sql: String,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    sqlx::query(AssertSqlSafe(sql.clone()))
        .execute(connection)
        .await
        .map_err(|error| format!("{role} failed on `{sql}`: {error}"))?;
    Ok(())
}

/// Performs every login write of the Vault on the login tables, as `role`, in
/// a transaction that is rolled back. The console can do all of it today, so
/// the same sequence proves the console is unchanged.
#[allow(
    clippy::too_many_lines,
    reason = "one linear script of statements, clearer unsplit"
)]
async fn login_writes(pool: &PgPool, role: &str) -> TestResult {
    let organization = Uuid::now_v7();
    let user = Uuid::now_v7();
    let session = Uuid::now_v7();
    let registration = "decode(repeat('07', 32), 'hex')";
    let mut tx = pool.begin().await?;
    run(&mut tx, role, format!("SET LOCAL ROLE {role}")).await?;
    let mut step = async |sql: String| run(&mut tx, role, sql).await;

    // Policy reads and the lock.
    step("SELECT revision FROM custody.sso_policy WHERE singleton".into()).await?;
    step(format!("SELECT custody.sso_policy_lock({registration})")).await?;

    // Installation, organization, user, link: the bootstrap and provisioning.
    step(
        "SELECT organization_id FROM custody.console_installation WHERE singleton FOR UPDATE"
            .into(),
    )
    .await?;
    step(format!(
        "INSERT INTO custody.console_organizations (id, name, origin)
         VALUES ('{organization}', '{ORGANIZATION}', '{ORIGIN}')"
    ))
    .await?;
    step(format!(
        "UPDATE custody.console_installation SET organization_id = '{organization}' WHERE singleton"
    ))
    .await?;
    step(format!(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ('{user}', '{organization}', 'oidc-{}', 'Grant test', FALSE)",
        user.simple()
    ))
    .await?;
    step(format!(
        "SELECT id FROM custody.console_users WHERE id = '{user}' FOR UPDATE"
    ))
    .await?;
    step(format!(
        "INSERT INTO custody.console_oidc_links (issuer, subject, user_id)
         VALUES ('{ISSUER}', 'grant-subject', '{user}')"
    ))
    .await?;
    step(format!(
        "UPDATE custody.console_oidc_links
         SET last_oidc_issued_at = 100, last_oidc_admin = TRUE, last_oidc_auditor = FALSE,
             last_oidc_admitted = TRUE
         WHERE issuer = '{ISSUER}' AND subject = 'grant-subject'"
    ))
    .await?;

    // The session and its lease columns.
    step(format!(
        "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
         VALUES (sha256(uuid_send('{session}')), '{session}', '{user}',
                 clock_timestamp() + interval '1 hour')"
    ))
    .await?;
    step(format!(
        "SELECT id FROM custody.console_sessions WHERE id = '{session}' FOR UPDATE"
    ))
    .await?;
    step(format!(
        "UPDATE custody.console_sessions
         SET oidc_registration = {registration}, oidc_admin_issued_at = 100,
             oidc_privileged_until = expires_at, oidc_use_confirmed_until = expires_at
         WHERE id = '{session}'"
    ))
    .await?;
    step(format!(
        "UPDATE custody.console_sessions
         SET oidc_admin_issued_at = NULL, oidc_auditor_issued_at = 100
         WHERE id = '{session}'"
    ))
    .await?;
    step(format!(
        "UPDATE custody.console_sessions SET expires_at = expires_at + interval '1 minute'
         WHERE id = '{session}'"
    ))
    .await?;

    // A pending login: insert, then the one-time take.
    step(format!(
        "INSERT INTO custody.console_oidc_pending
             (state_hash, browser_hash, link_session_id, pending, expires_at)
         VALUES (sha256('state'::bytea), sha256('browser'::bytea), '{session}',
                 sha256('pending'::bytea), clock_timestamp() + interval '5 minutes')"
    ))
    .await?;
    step(
        "DELETE FROM custody.console_oidc_pending
         WHERE state_hash = sha256('state'::bytea) RETURNING pending"
            .into(),
    )
    .await?;

    // Device pairing and the agent session token.
    step(
        "INSERT INTO custody.agent_pairings (id, device_id, challenge, user_code_hash, expires_at)
         VALUES (gen_random_uuid(), 'device-1', sha256('challenge'::bytea),
                 sha256('code'::bytea), clock_timestamp() + interval '1 minute')"
            .into(),
    )
    .await?;
    step(format!(
        "UPDATE custody.agent_pairings
         SET session_id = '{session}', issuer = '{ISSUER}', subject = 'grant-subject',
             registration = {registration}
         WHERE device_id = 'device-1'"
    ))
    .await?;
    step("DELETE FROM custody.agent_pairings WHERE device_id = 'device-1'".into()).await?;
    step(format!(
        "INSERT INTO custody.agent_sessions
             (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
         VALUES (sha256('agent'::bytea), 'device-1', '{session}', '{ISSUER}', 'grant-subject',
                 {registration}, clock_timestamp() + interval '1 hour')"
    ))
    .await?;
    step(format!(
        "UPDATE custody.agent_sessions SET session_id = '{session}', revoked_at = clock_timestamp()
         WHERE proof_hash = sha256('agent'::bytea)"
    ))
    .await?;

    // Approval registration and the passkey registry. The browser user has a
    // primary account of the same name by the identity projection.
    step(format!(
        "INSERT INTO custody.approval_registrations
             (session_id, primary_user_id, challenge, expires_at)
         VALUES ('{session}', 'user:{user}', sha256('approval'::bytea),
                 clock_timestamp() + interval '1 minute')"
    ))
    .await?;
    step(format!(
        "DELETE FROM custody.approval_registrations WHERE session_id = '{session}'"
    ))
    .await?;
    step(format!(
        "INSERT INTO public.console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, aaguid, label)
         VALUES (decode(repeat('0a', 16), 'hex'), 'user:{user}', decode(repeat('01', 64), 'hex'),
                 decode(repeat('02', 65), 'hex'), decode(repeat('00', 16), 'hex'), 'Key')"
    ))
    .await?;
    step("DELETE FROM public.console_webauthn_credentials WHERE credential_id = decode(repeat('0a', 16), 'hex')".into()).await?;

    // Revocation: sessions go, then the user is disabled.
    step(format!(
        "DELETE FROM custody.console_sessions WHERE user_id = '{user}'"
    ))
    .await?;
    step(format!(
        "UPDATE custody.console_users SET disabled_at = clock_timestamp() WHERE id = '{user}'"
    ))
    .await?;
    tx.rollback().await?;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn vault_performs_every_login_write(pool: PgPool) -> TestResult {
    login_writes(&pool, "sinete_vault").await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn console_keeps_every_login_write_it_had(pool: PgPool) -> TestResult {
    login_writes(&pool, "sinete_console").await?;

    // The console alone updates the passkey counters (tests/vault_stores.rs).
    for (role, expected) in [
        ("sinete_console", true),
        ("sinete_vault", false),
        ("sinete_edge", false),
    ] {
        for column in ["sign_count", "last_used_at"] {
            assert_eq!(
                can_update_column(&pool, role, "public.console_webauthn_credentials", column)
                    .await?,
                expected,
                "{role} {column}"
            );
        }
    }
    assert!(can_execute_lock(&pool, "sinete_console").await?);
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn table_privileges_of_the_vault_and_the_console_are_exactly_these(
    pool: PgPool,
) -> TestResult {
    for (table, vault, console) in TABLES {
        for (role, granted) in [("sinete_vault", vault), ("sinete_console", console)] {
            for (letter, privilege) in [
                ('S', "SELECT"),
                ('I', "INSERT"),
                ('U', "UPDATE"),
                ('D', "DELETE"),
            ] {
                assert_eq!(
                    has_table_privilege(&pool, role, table, privilege).await?,
                    granted.contains(letter),
                    "{role} {privilege} on {table}"
                );
            }
        }
    }
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn vault_gets_no_more_than_the_console_and_no_key_or_enrolment_table(
    pool: PgPool,
) -> TestResult {
    // Identity columns of the login tables stay immutable for the Vault.
    for (table, column) in [
        ("custody.console_sessions", "proof_hash"),
        ("custody.console_sessions", "id"),
        ("custody.console_sessions", "user_id"),
        ("custody.console_users", "is_admin"),
        ("custody.console_users", "organization_id"),
        ("custody.console_users", "username"),
        ("custody.console_oidc_links", "user_id"),
        ("custody.console_oidc_links", "subject"),
        ("public.console_webauthn_credentials", "public_key_cose"),
        ("public.console_webauthn_credentials", "label"),
    ] {
        assert!(
            !can_update_column(&pool, "sinete_vault", table, column).await?,
            "vault updates {table}.{column}"
        );
    }
    for table in OFF_LIMITS {
        for privilege in ["SELECT", "INSERT", "DELETE"] {
            assert!(
                !has_table_privilege(&pool, "sinete_vault", table, privilege).await?,
                "vault {privilege} on {table}"
            );
        }
    }
    // The only public-schema write the Vault gains is the passkey registry.
    assert_eq!(
        sqlstate_as(
            &pool,
            "sinete_vault",
            "UPDATE public.console_users SET enabled = TRUE"
        )
        .await?
        .as_deref(),
        Some(INSUFFICIENT_PRIVILEGE)
    );
    Ok(())
}

async fn sqlstate_as(pool: &PgPool, role: &str, sql: &str) -> Result<Option<String>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .execute(&mut *tx)
        .await?;
    let state = sqlstate(
        sqlx::query(AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await,
    );
    tx.rollback().await?;
    Ok(state)
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn edge_gets_none_of_the_new_grants(pool: PgPool) -> TestResult {
    for (table, _, _) in TABLES {
        let any: bool = sqlx::query_scalar(
            "SELECT has_any_column_privilege('sinete_edge', $1, 'SELECT, INSERT, UPDATE, REFERENCES')
                 OR has_table_privilege('sinete_edge', $1, 'DELETE')",
        )
        .bind(table)
        .fetch_one(&pool)
        .await?;
        assert!(!any, "edge holds a privilege on {table}");
        for sql in [
            format!("SELECT 1 FROM {table} LIMIT 1"),
            format!("DELETE FROM {table}"),
        ] {
            assert_eq!(
                sqlstate_as(&pool, "sinete_edge", &sql).await?.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{sql}"
            );
        }
    }
    assert!(!can_execute_lock(&pool, "sinete_edge").await?);
    assert_eq!(
        sqlstate_as(
            &pool,
            "sinete_edge",
            "SELECT custody.sso_policy_lock(decode(repeat('07', 32), 'hex'))"
        )
        .await?
        .as_deref(),
        Some(INSUFFICIENT_PRIVILEGE)
    );
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn sso_binding_works_under_the_vault_role(pool: PgPool) -> TestResult {
    let vault = pool_as(&pool, "sinete_vault").await?;

    // Revision zero: a legacy configuration binds to its own fingerprint.
    assert_eq!(custody_sso::active_revision(&vault).await?, 0);
    assert_eq!(custody_sso::binding(&vault, &FIRST, false).await?, FIRST);
    assert!(matches!(
        custody_sso::binding(&vault, &FIRST, true).await,
        Err(Error::Inactive)
    ));

    // After an activation the Vault resolves the active registration.
    let organization = Uuid::now_v7();
    sqlx::query("INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, $2, $3)")
        .bind(organization)
        .bind(ORGANIZATION)
        .bind(ORIGIN)
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE custody.console_installation SET organization_id = $1")
        .bind(organization)
        .execute(&pool)
        .await?;
    let revision = custody_sso::activate(
        &pool,
        &FIRST,
        ORIGIN,
        ORGANIZATION,
        0,
        &sinete_core::id::ActorId::new("operator:test"),
    )
    .await?;
    assert_eq!(revision, 1);
    assert_eq!(custody_sso::active_revision(&vault).await?, 1);
    let owner_view = custody_sso::binding(&pool, &FIRST, true).await?;
    let vault_view = custody_sso::binding(&vault, &FIRST, true).await?;
    assert_eq!(vault_view, owner_view);
    assert_ne!(vault_view, FIRST);
    vault.close().await;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn sso_policy_lock_runs_under_the_vault_role(pool: PgPool) -> TestResult {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE sinete_vault")
        .execute(&mut *tx)
        .await?;
    // Revision zero accepts any well-formed registration.
    custody_sso::require_current(&mut tx, &FIRST).await?;
    // A malformed one is refused by the function, not by a missing privilege.
    assert!(matches!(
        custody_sso::require_current(&mut tx, &[1, 2, 3]).await,
        Err(Error::Inactive)
    ));
    tx.rollback().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Plan 0003, L8: the Vault registers passkeys and moves their counters through
// two definer functions. No table grant changed: the matrix above and
// `vault_stores.rs` still hold, and the Vault still cannot update the credential
// table or read the user table directly.
// ---------------------------------------------------------------------------

const APPROVER: &str = "custody.vault_approver(uuid, uuid, uuid, text)";
const ADVANCE: &str = "custody.vault_advance_passkey_counter(bytea, text, bigint, bigint, bytea)";

async fn can_execute(pool: &PgPool, role: &str, function: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT has_function_privilege($1::name, $2::regprocedure, 'EXECUTE')")
        .bind(role)
        .bind(function)
        .fetch_one(pool)
        .await
}

/// A Workspace user with one passkey whose counter is `count`.
async fn passkey(pool: &PgPool, id: &str, count: i64) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO public.console_organizations (id, name) VALUES ('org-passkey', 'Passkeys')
         ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await?;
    let email = format!("{}@example.invalid", id.replace(':', "-"));
    sqlx::query(
        "INSERT INTO public.console_users
             (id, org_id, email, display_name, origin, webauthn_user_handle)
         VALUES ($1, 'org-passkey', $2, 'Passkey user', 'sso', sha256(convert_to($1::text, 'UTF8')))",
    )
    .bind(id)
    .bind(email)
    .execute(pool)
    .await?;
    let credential = sqlx::query_scalar(
        "INSERT INTO public.console_webauthn_credentials
             (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
         VALUES (sha256(convert_to('c' || $1::text, 'UTF8')), $1, decode(repeat('01', 64), 'hex'),
                 decode(repeat('02', 65), 'hex'), $2, decode(repeat('00', 16), 'hex'), 'Key')
         RETURNING credential_id",
    )
    .bind(id)
    .bind(count)
    .fetch_one(pool)
    .await?;
    Ok(credential)
}

/// Calls the counter function with the assertion named by the move, so two
/// different moves present two different assertions.
async fn advance(
    pool: &PgPool,
    credential: &[u8],
    user: &str,
    expected: i64,
    new: i64,
) -> Result<bool, sqlx::Error> {
    advance_with(
        pool,
        credential,
        user,
        expected,
        new,
        &format!("{expected}->{new}"),
    )
    .await
}

/// As [`advance`], for the assertion named `assertion`.
async fn advance_with(
    pool: &PgPool,
    credential: &[u8],
    user: &str,
    expected: i64,
    new: i64,
    assertion: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT custody.vault_advance_passkey_counter($1, $2, $3, $4, sha256(convert_to($5, 'UTF8')))",
    )
    .bind(credential)
    .bind(user)
    .bind(expected)
    .bind(new)
    .bind(assertion)
    .fetch_one(pool)
    .await
}

async fn seen(pool: &PgPool, credential: &[u8]) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM custody.passkey_assertions_seen WHERE credential_id = $1",
    )
    .bind(credential)
    .fetch_one(pool)
    .await
}

async fn counter(pool: &PgPool, credential: &[u8]) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT sign_count FROM public.console_webauthn_credentials WHERE credential_id = $1",
    )
    .bind(credential)
    .fetch_one(pool)
    .await
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn only_the_vault_executes_the_passkey_functions(pool: PgPool) -> TestResult {
    for function in [APPROVER, ADVANCE] {
        assert!(
            can_execute(&pool, "sinete_vault", function).await?,
            "{function}"
        );
        for role in ["sinete_console", "sinete_edge"] {
            assert!(
                !can_execute(&pool, role, function).await?,
                "{role} {function}"
            );
        }
        // No grant to PUBLIC either.
        let public: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_proc AS p, aclexplode(p.proacl) AS acl
                            WHERE p.oid = $1::regprocedure AND acl.grantee = 0)",
        )
        .bind(function)
        .fetch_one(&pool)
        .await?;
        assert!(!public, "{function} is granted to PUBLIC");
    }
    for role in ["sinete_console", "sinete_edge"] {
        for sql in [
            "SELECT * FROM custody.vault_approver(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'x')",
            "SELECT custody.vault_advance_passkey_counter(decode('00', 'hex'), 'user:x', 0, 1, sha256('c'::bytea))",
        ] {
            assert_eq!(
                sqlstate_as(&pool, role, sql).await?.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{role} {sql}"
            );
        }
    }
    // The functions replace a grant: the Vault still cannot do these directly.
    for sql in [
        "UPDATE public.console_webauthn_credentials SET sign_count = 99",
        "SELECT webauthn_user_handle FROM public.console_users",
        "SELECT 1 FROM custody.primary_users",
        "SELECT custody.a1_usage_proposer(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'x')",
    ] {
        assert_eq!(
            sqlstate_as(&pool, "sinete_vault", sql).await?.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{sql}"
        );
    }
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_approver_function_finds_nobody_for_a_session_that_does_not_exist(
    pool: PgPool,
) -> TestResult {
    let vault = pool_as(&pool, "sinete_vault").await?;
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.vault_approver(
             gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'https://idp.example.invalid')",
    )
    .fetch_one(&vault)
    .await?;
    assert_eq!(rows, 0);
    vault.close().await;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_counter_function_moves_only_the_counter_and_only_forward(pool: PgPool) -> TestResult {
    let credential = passkey(&pool, "user:advance", 5).await?;
    let vault = pool_as(&pool, "sinete_vault").await?;
    let row = || {
        sqlx::query_scalar::<_, String>(
            "SELECT (to_jsonb(c) - 'sign_count' - 'last_used_at')::text
             FROM public.console_webauthn_credentials AS c WHERE credential_id = $1",
        )
        .bind(credential.clone())
        .fetch_one(&pool)
    };
    let others = row().await?;

    // A stale `expected` changes nothing.
    assert!(!advance(&vault, &credential, "user:advance", 4, 6).await?);
    assert!(!advance(&vault, &credential, "user:advance", 6, 7).await?);
    // A counter that does not advance changes nothing.
    for new in [5, 4, 0] {
        assert!(
            !advance(&vault, &credential, "user:advance", 5, new).await?,
            "{new}"
        );
    }
    // Neither does a value the column cannot hold, or another owner, or another id.
    for new in [-1, 4_294_967_296] {
        assert!(
            !advance(&vault, &credential, "user:advance", 5, new).await?,
            "{new}"
        );
    }
    assert!(!advance(&vault, &credential, "user:other", 5, 6).await?);
    assert!(!advance(&vault, b"unknown-credential", "user:advance", 5, 6).await?);
    assert_eq!(counter(&pool, &credential).await?, 5);
    let touched: bool = sqlx::query_scalar(
        "SELECT last_used_at IS NOT NULL FROM public.console_webauthn_credentials
         WHERE credential_id = $1",
    )
    .bind(&credential)
    .fetch_one(&pool)
    .await?;
    assert!(!touched);

    // A valid call changes exactly `sign_count` and `last_used_at`.
    assert!(advance(&vault, &credential, "user:advance", 5, 9).await?);
    assert_eq!(counter(&pool, &credential).await?, 9);
    let touched: bool = sqlx::query_scalar(
        "SELECT last_used_at IS NOT NULL FROM public.console_webauthn_credentials
         WHERE credential_id = $1",
    )
    .bind(&credential)
    .fetch_one(&pool)
    .await?;
    assert!(touched);
    assert_eq!(row().await?, others, "another column changed");
    // The same call again is stale.
    assert!(!advance(&vault, &credential, "user:advance", 5, 9).await?);

    // An authenticator with no counter: zero to zero is accepted, as WebAuthn allows.
    let synced = passkey(&pool, "user:synced", 0).await?;
    assert!(advance(&vault, &synced, "user:synced", 0, 0).await?);
    assert!(advance(&vault, &synced, "user:synced", 0, 1).await?);
    assert!(!advance(&vault, &synced, "user:synced", 1, 0).await?);
    vault.close().await;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn two_calls_with_the_same_expected_counter_let_exactly_one_succeed(
    pool: PgPool,
) -> TestResult {
    let credential = passkey(&pool, "user:race", 1).await?;
    let vault = pool_as(&pool, "sinete_vault").await?;
    let (first, second) = tokio::join!(
        advance(&vault, &credential, "user:race", 1, 2),
        advance(&vault, &credential, "user:race", 1, 3),
    );
    let outcomes = [first?, second?];
    assert_eq!(
        outcomes.iter().filter(|won| **won).count(),
        1,
        "{outcomes:?}"
    );
    let stored = counter(&pool, &credential).await?;
    assert_eq!(stored, if outcomes[0] { 2 } else { 3 });

    // A call that waits on the row lock of an open transaction re-reads the
    // row once it commits, and finds the counter moved.
    let mut open = vault.begin().await?;
    let won: bool = sqlx::query_scalar(
        "SELECT custody.vault_advance_passkey_counter($1, $2, $3, $4, sha256('open'::bytea))",
    )
    .bind(&credential)
    .bind("user:race")
    .bind(stored)
    .bind(stored + 1)
    .fetch_one(&mut *open)
    .await?;
    assert!(won);
    let waiter = {
        let (vault, credential) = (vault.clone(), credential.clone());
        tokio::spawn(
            async move { advance(&vault, &credential, "user:race", stored, stored + 2).await },
        )
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    open.commit().await?;
    assert!(!waiter.await??);
    assert_eq!(counter(&pool, &credential).await?, stored + 1);
    vault.close().await;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_same_assertion_is_accepted_once_even_when_the_counter_stays_zero(
    pool: PgPool,
) -> TestResult {
    let synced = passkey(&pool, "user:synced-once", 0).await?;
    let vault = pool_as(&pool, "sinete_vault").await?;
    assert!(advance_with(&vault, &synced, "user:synced-once", 0, 0, "first").await?);
    // The same pair again: the counter matches (0 to 0), the pair was seen.
    assert!(!advance_with(&vault, &synced, "user:synced-once", 0, 0, "first").await?);
    assert_eq!(seen(&pool, &synced).await?, 1);
    // Another assertion by the same credential is accepted.
    assert!(advance_with(&vault, &synced, "user:synced-once", 0, 0, "second").await?);
    assert_eq!(seen(&pool, &synced).await?, 2);
    // A refusal for another reason leaves no trace in the table.
    assert!(!advance_with(&vault, &synced, "user:synced-once", 7, 8, "third").await?);
    assert!(!advance_with(&vault, &synced, "user:other", 0, 0, "third").await?);
    assert_eq!(seen(&pool, &synced).await?, 2);
    // An assertion hash must be 32 bytes.
    let short: bool = sqlx::query_scalar(
        "SELECT custody.vault_advance_passkey_counter($1, 'user:synced-once', 0, 1, decode('00', 'hex'))",
    )
    .bind(&synced)
    .fetch_one(&vault)
    .await?;
    assert!(!short);
    assert_eq!(counter(&pool, &synced).await?, 0);
    vault.close().await;
    Ok(())
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_seen_table_is_closed_to_every_application_role_and_trimmed_after_30_days(
    pool: PgPool,
) -> TestResult {
    for role in ["sinete_vault", "sinete_console", "sinete_edge"] {
        let any: bool = sqlx::query_scalar(
            "SELECT has_any_column_privilege($1::name, 'custody.passkey_assertions_seen',
                                             'SELECT, INSERT, UPDATE, REFERENCES')
                    OR has_table_privilege($1::name, 'custody.passkey_assertions_seen', 'DELETE')",
        )
        .bind(role)
        .fetch_one(&pool)
        .await?;
        assert!(!any, "{role} holds a privilege on the seen table");
        for sql in [
            "SELECT * FROM custody.passkey_assertions_seen",
            "INSERT INTO custody.passkey_assertions_seen (credential_id, assertion_sha256)
             VALUES (decode('00', 'hex'), sha256('x'::bytea))",
            "DELETE FROM custody.passkey_assertions_seen",
            "UPDATE custody.passkey_assertions_seen SET seen_at = clock_timestamp()",
        ] {
            assert_eq!(
                sqlstate_as(&pool, role, sql).await?.as_deref(),
                Some(INSUFFICIENT_PRIVILEGE),
                "{role} {sql}"
            );
        }
    }

    let old = passkey(&pool, "user:trim", 1).await?;
    let other = passkey(&pool, "user:trim-other", 1).await?;
    for credential in [&old, &other] {
        sqlx::query(
            "INSERT INTO custody.passkey_assertions_seen (credential_id, assertion_sha256, seen_at)
             VALUES ($1, sha256('ancient'::bytea), clock_timestamp() - interval '31 days'),
                    ($1, sha256('recent'::bytea), clock_timestamp() - interval '29 days')",
        )
        .bind(credential)
        .execute(&pool)
        .await?;
    }
    let vault = pool_as(&pool, "sinete_vault").await?;
    assert!(advance_with(&vault, &old, "user:trim", 1, 2, "fresh").await?);
    // The credential's rows older than 30 days are gone; the recent one and the
    // new one stay, and another credential's rows are not touched.
    assert_eq!(seen(&pool, &old).await?, 2);
    assert_eq!(seen(&pool, &other).await?, 2);
    // A trimmed challenge can be presented again (the counter rule still guards it).
    assert!(advance_with(&vault, &old, "user:trim", 2, 3, "ancient").await?);
    vault.close().await;
    Ok(())
}
