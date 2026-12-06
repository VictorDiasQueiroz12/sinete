//! The login SQL, ported from the console (`sinete-site`'s `store.rs` and
//! `oidc_routes.rs`) to run as the Vault's database role.
//!
//! Every function takes the caller's transaction, so the caller commits the
//! change together with its audit event. The statements are the console's,
//! kept textually close so the two can be compared; the console's copy stays
//! in place until the console stops writing these tables.

use secrecy::SecretString;
use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sinete_db::custody_sso;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{Identity, Lease, LoginError, Role, SESSION_SECONDS, proof_hash};

/// A live browser session with its user and organization.
#[derive(sqlx::FromRow)]
pub(crate) struct Session {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) organization_id: Uuid,
    pub(crate) is_admin: bool,
    pub(crate) is_auditor: bool,
    pub(crate) oidc_registration: Option<Vec<u8>>,
    pub(crate) oidc_admin_issued_at: Option<i64>,
    pub(crate) oidc_auditor_issued_at: Option<i64>,
    pub(crate) expires_at: i64,
    pub(crate) oidc_privileged_until: Option<i64>,
    pub(crate) display_name: String,
    pub(crate) organization_name: String,
}

/// A pending login taken once from the database.
#[derive(sqlx::FromRow)]
pub(crate) struct TakenLogin {
    pub(crate) pending: Vec<u8>,
    pub(crate) link_session_id: Option<Uuid>,
    pub(crate) reauth_session_id: Option<Uuid>,
    pub(crate) reauth_user_id: Option<Uuid>,
}

/// Builds an audit event whose actor is a console user.
pub(crate) fn user_event(kind: EventKind, user: Uuid, organization: Uuid) -> AuditEvent {
    AuditEvent::new(kind, ActorId::new(format!("user:{user}")))
        .with("organization_id", organization.to_string())
}

/// Links `event` into the ledger in `tx`.
///
/// # Errors
/// Fails with [`LoginError::Audit`]; the caller must roll back.
pub(crate) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    event: &AuditEvent,
) -> Result<(), LoginError> {
    sinete_db::custody_ledger::append(tx, event)
        .await
        .map_err(|_| LoginError::Audit)?;
    Ok(())
}

/// Checks that `registration` is the active SSO registration and keeps the
/// policy row locked until the transaction ends.
///
/// Call it first in a login write transaction, before locking the
/// installation, a user or a session.
///
/// # Errors
/// [`LoginError::InactivePolicy`] when the registration is not active.
pub(crate) async fn require_current(
    tx: &mut Transaction<'_, Postgres>,
    registration: &[u8],
) -> Result<(), LoginError> {
    custody_sso::require_current(tx, registration)
        .await
        .map_err(|error| match error {
            custody_sso::Error::Inactive => LoginError::InactivePolicy,
            _ => LoginError::Storage,
        })
}

/// Locks the installation row and returns the installed organization, if any.
///
/// # Errors
/// Fails if the database does.
pub(crate) async fn lock_installation(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<Uuid>, LoginError> {
    Ok(sqlx::query_scalar(
        "SELECT organization_id FROM custody.console_installation WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut **tx)
    .await?)
}

/// Looks up the live session behind a cookie token, for the given origin.
///
/// With `lock`, the user and then the session rows are locked, the order the
/// role observations use.
///
/// # Errors
/// [`LoginError::Unauthorized`] for a malformed token; storage errors.
pub(crate) async fn session<'e>(
    db: impl sqlx::PgExecutor<'e>,
    origin: &str,
    proof: &SecretString,
    lock: bool,
) -> Result<Option<Session>, LoginError> {
    let sql = if lock {
        // OIDC role observations lock the user before updating its sessions.
        "WITH locked_user AS MATERIALIZED (
             SELECT u.id, u.organization_id, u.is_admin, u.display_name
             FROM custody.console_sessions s JOIN custody.console_users u ON u.id = s.user_id
             JOIN custody.console_organizations o ON o.id = u.organization_id
             WHERE s.proof_hash = $1 AND o.origin = $2
               AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL
             FOR UPDATE OF u
         )
          SELECT s.id, u.id AS user_id, u.organization_id, u.is_admin,
                 FALSE AS is_auditor, u.display_name, s.oidc_registration,
                 s.oidc_admin_issued_at, s.oidc_auditor_issued_at, o.name AS organization_name,
                 trunc(extract(epoch FROM s.expires_at))::bigint AS expires_at,
                 trunc(extract(epoch FROM s.oidc_privileged_until))::bigint AS oidc_privileged_until
          FROM custody.console_sessions s JOIN locked_user u ON u.id = s.user_id
          JOIN custody.console_organizations o ON o.id = u.organization_id
          WHERE s.proof_hash = $1 AND s.expires_at > clock_timestamp()
          FOR UPDATE OF s"
    } else {
        "SELECT s.id, u.id AS user_id, u.organization_id, u.is_admin,
                      FALSE AS is_auditor, u.display_name, s.oidc_registration,
                      s.oidc_admin_issued_at, s.oidc_auditor_issued_at, o.name AS organization_name,
                      trunc(extract(epoch FROM s.expires_at))::bigint AS expires_at,
                      trunc(extract(epoch FROM s.oidc_privileged_until))::bigint AS oidc_privileged_until
               FROM custody.console_sessions s JOIN custody.console_users u ON u.id = s.user_id
               JOIN custody.console_organizations o ON o.id = u.organization_id
               WHERE s.proof_hash = $1 AND o.origin = $2
                 AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL"
    };
    Ok(sqlx::query_as(sql)
        .bind(proof_hash(proof)?)
        .bind(origin)
        .fetch_optional(db)
        .await?)
}

/// Inserts a session for `user_id` that expires after [`SESSION_SECONDS`].
///
/// # Errors
/// [`LoginError::Unauthorized`] for a malformed token; storage errors.
pub(crate) async fn create_session(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    proof: &SecretString,
) -> Result<Uuid, LoginError> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + $4::bigint * interval '1 second')",
    )
    .bind(proof_hash(proof)?)
    .bind(id)
    .bind(user_id)
    .bind(SESSION_SECONDS)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

/// Creates a session and binds it to the SSO registration and the roles of
/// `identity`.
///
/// # Errors
/// As [`create_session`], and storage errors from the binding.
pub(crate) async fn issue_session(
    tx: &mut Transaction<'_, Postgres>,
    registration: &[u8],
    identity: &Identity,
    user: Uuid,
    proof: &SecretString,
) -> Result<Uuid, LoginError> {
    let id = create_session(tx, user, proof).await?;
    set_federated_session(tx, id, registration, identity).await?;
    Ok(id)
}

async fn set_federated_session(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    registration: &[u8],
    identity: &Identity,
) -> Result<(), LoginError> {
    let verified_until = match identity.privilege {
        Some(Lease::VerifiedUntil(deadline)) => Some(deadline),
        _ => None,
    };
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
    .bind(id)
    .bind(verified_until)
    .bind((identity.role == Role::Administrator).then_some(identity.issued_at))
    .bind((identity.role == Role::Auditor).then_some(identity.issued_at))
    .bind(identity.use_confirmed_until)
    .bind(identity.privilege == Some(Lease::ProviderSession))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Records the role observed in a verified token on the link and on the
/// user's sessions.
///
/// OIDC timestamps have second precision. An admission denial wins a tie;
/// within admitted observations, only an equal or more restricted role wins.
/// Provider-session leases survive only across observations of the same role
/// and are never extended.
///
/// # Errors
/// [`LoginError::Unauthorized`] when the observation is older than the
/// recorded one; storage errors.
pub(crate) async fn observe_role(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    identity: &Identity,
) -> Result<(), LoginError> {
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
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(identity.issued_at)
    .bind(identity.role == Role::Administrator)
    .bind(identity.role == Role::Auditor)
    .bind(user)
    .bind(identity.privilege == Some(Lease::ProviderSession))
    .fetch_one(&mut **tx)
    .await?;
    if !updated {
        return Err(LoginError::Unauthorized);
    }
    Ok(())
}

async fn require_bootstrap_admin(
    tx: &mut Transaction<'_, Postgres>,
    identity: &Identity,
) -> Result<(), LoginError> {
    if identity.role != Role::Administrator {
        return Err(LoginError::BootstrapRoleRequired);
    }
    let can_bootstrap = match identity.privilege {
        Some(Lease::ProviderSession) => true,
        Some(Lease::VerifiedUntil(deadline)) => {
            sqlx::query_scalar(
                "SELECT to_timestamp($1::bigint::double precision) > clock_timestamp()",
            )
            .bind(deadline)
            .fetch_one(&mut **tx)
            .await?
        }
        None => false,
    };
    can_bootstrap
        .then_some(())
        .ok_or(LoginError::LoginAssuranceRequired)
}

/// Finds or creates the account behind `identity` and records its role.
///
/// The first login of an installation creates the organization and must come
/// from an administrator with fresh assurance. Later logins must belong to
/// the installed organization. Returns the user and organization ids.
///
/// # Errors
/// [`LoginError::AdmissionDenied`] for a disabled or foreign account,
/// [`LoginError::Conflict`] when the installed organization differs, the
/// bootstrap errors, and storage or audit errors.
pub(crate) async fn provision_sso_account(
    tx: &mut Transaction<'_, Postgres>,
    origin: &str,
    organization_name: &str,
    identity: &Identity,
) -> Result<(Uuid, Uuid), LoginError> {
    // Serialize the first login and concurrent session replacement. An earlier
    // token response must not reintroduce a privilege removed by a newer one.
    let installed = lock_installation(tx).await?;
    let organization = if let Some(id) = installed {
        sqlx::query_scalar(
            "SELECT id FROM custody.console_organizations WHERE id = $1 AND origin = $2 AND name = $3",
        )
        .bind(id)
        .bind(origin)
        .bind(organization_name)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(LoginError::Conflict)?
    } else {
        require_bootstrap_admin(tx, identity).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(organization_name)
        .bind(origin)
        .execute(&mut **tx)
        .await?;
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1 WHERE singleton")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        id
    };

    let linked = sqlx::query_as::<_, (Uuid, Uuid, bool)>(
        "SELECT u.id, u.organization_id, u.disabled_at IS NOT NULL
         FROM custody.console_oidc_links l JOIN custody.console_users u ON u.id = l.user_id
         WHERE l.issuer = $1 AND l.subject = $2 FOR UPDATE OF u",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .fetch_optional(&mut **tx)
    .await?;
    let user = match linked {
        Some((user, scoped, false)) if scoped == organization => user,
        Some(_) => return Err(LoginError::AdmissionDenied),
        None => {
            let user = Uuid::now_v7();
            let username = format!("oidc-{}", user.simple());
            sqlx::query(
                "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
                 VALUES ($1, $2, $3, $4, FALSE)",
            )
            .bind(user)
            .bind(organization)
            .bind(&username)
            .bind(identity.display_name.as_deref().unwrap_or(&username))
            .execute(&mut **tx)
            .await?;
            sqlx::query(
                "INSERT INTO custody.console_oidc_links (issuer, subject, user_id) VALUES ($1, $2, $3)",
            )
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .bind(user)
            .execute(&mut **tx)
            .await?;
            // The identity projection can disable this account when it
            // matches a previously disabled account in the primary schema.
            let enabled = sqlx::query_scalar::<_, bool>(
                "SELECT disabled_at IS NULL FROM custody.console_users WHERE id = $1",
            )
            .bind(user)
            .fetch_one(&mut **tx)
            .await?;
            if !enabled {
                return Err(LoginError::AdmissionDenied);
            }
            let action = if installed.is_none() {
                "console.oidc.bootstrap"
            } else {
                "console.oidc.provisioned"
            };
            audit(
                tx,
                &user_event(EventKind::RuleChanged, user, organization).with("action", action),
            )
            .await?;
            user
        }
    };

    observe_role(tx, user, identity).await?;
    Ok((user, organization))
}

/// Stores a sealed pending login for the callback to take once.
///
/// `state_hash` is the SHA-256 of the OAuth `state`; `browser` is the token
/// of the browser-binding cookie. Expired pending logins are removed first.
///
/// # Errors
/// [`LoginError::Unauthorized`] for a malformed browser token; storage errors.
pub(crate) async fn save_pending(
    tx: &mut Transaction<'_, Postgres>,
    state_hash: &[u8],
    browser: &SecretString,
    link_session: Option<Uuid>,
    reauth_session: Option<Uuid>,
    sealed: &[u8],
    expires_at: i64,
) -> Result<(), LoginError> {
    sqlx::query("DELETE FROM custody.console_oidc_pending WHERE expires_at <= clock_timestamp()")
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO custody.console_oidc_pending
         (state_hash, browser_hash, link_session_id, pending, expires_at, reauth_session_id)
         VALUES ($1, $2, $3, $4, to_timestamp($5::bigint::double precision), $6)",
    )
    .bind(state_hash)
    .bind(proof_hash(browser)?)
    .bind(link_session)
    .bind(sealed)
    .bind(expires_at)
    .bind(reauth_session)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Takes a pending login: deletes it and returns it, once.
///
/// The reauthentication user is returned only while the initiating session
/// is live and bound to `registration`.
///
/// # Errors
/// [`LoginError::Unauthorized`] when nothing live matches; storage errors.
pub(crate) async fn take_pending(
    tx: &mut Transaction<'_, Postgres>,
    state_hash: &[u8],
    browser: &SecretString,
    registration: &[u8],
) -> Result<TakenLogin, LoginError> {
    sqlx::query_as(
        "WITH taken AS (
             DELETE FROM custody.console_oidc_pending
             WHERE state_hash = $1 AND browser_hash = $2 AND expires_at > clock_timestamp()
             RETURNING pending, link_session_id, reauth_session_id
         )
         SELECT taken.*, s.user_id AS reauth_user_id
         FROM taken LEFT JOIN custody.console_sessions s ON s.id = taken.reauth_session_id
           AND s.oidc_registration = $3 AND s.expires_at > clock_timestamp()",
    )
    .bind(state_hash)
    .bind(proof_hash(browser)?)
    .bind(registration)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(LoginError::Unauthorized)
}

/// Revokes the admission of a linked identity and every federated session of
/// its user, after a verified denial. Returns whether anything changed.
///
/// A denial wins at equal issuance time; a newer observation of the same
/// identity is needed to restore admission.
///
/// # Errors
/// Storage and audit errors.
pub(crate) async fn revoke_admission(
    tx: &mut Transaction<'_, Postgres>,
    identity: &Identity,
    user: Uuid,
    organization: Uuid,
) -> Result<bool, LoginError> {
    let observed = sqlx::query(
        "UPDATE custody.console_oidc_links
         SET last_oidc_issued_at = $3, last_oidc_admitted = FALSE,
             last_oidc_admin = FALSE, last_oidc_auditor = FALSE
         WHERE issuer = $1 AND subject = $2 AND user_id = $4
           AND (last_oidc_issued_at IS NULL OR last_oidc_issued_at < $3
                OR (last_oidc_issued_at = $3 AND last_oidc_admitted))",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(identity.issued_at)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    if observed.rows_affected() == 0 {
        return Ok(false);
    }

    // The session foreign keys cascade to pending reauthentication and to
    // any outstanding Vault authorizations associated with those sessions.
    let revoked = sqlx::query(
        "DELETE FROM custody.console_sessions WHERE user_id = $1 AND oidc_registration IS NOT NULL",
    )
    .bind(user)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.oidc.admission_revoked")
            .with("revoked_sessions", revoked.rows_affected().to_string()),
    )
    .await?;
    Ok(true)
}

#[cfg(all(test, sinete_db_tests))]
mod tests {
    use secrecy::SecretString;
    use sqlx::{PgPool, postgres::PgPoolOptions};

    use super::*;
    use crate::login::new_proof;

    const ORIGIN: &str = "https://sinete.example.invalid";
    const ORGANIZATION: &str = "Login store test";
    const REGISTRATION: [u8; 32] = [7; 32];

    /// A pool whose connections all act as `sinete_vault`, so no `SET ROLE`
    /// can leak onto the pool the test fixture owns.
    async fn vault_pool(pool: &PgPool) -> PgPool {
        PgPoolOptions::new()
            .max_connections(2)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE sinete_vault")
                        .execute(&mut *connection)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap()
    }

    fn administrator(issued_at: i64) -> Identity {
        Identity {
            issuer: "https://idp.example.invalid".to_owned(),
            subject: "subject-1".to_owned(),
            display_name: Some("Ana".to_owned()),
            issued_at,
            role: Role::Administrator,
            privilege: Some(Lease::ProviderSession),
            use_confirmed_until: None,
        }
    }

    async fn log_in(vault: &PgPool, identity: &Identity) -> (SecretString, Uuid, Uuid) {
        let mut tx = vault.begin().await.unwrap();
        require_current(&mut tx, &REGISTRATION).await.unwrap();
        let (user, organization) = provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, identity)
            .await
            .unwrap();
        let proof = new_proof().unwrap();
        issue_session(&mut tx, &REGISTRATION, identity, user, &proof)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (proof, user, organization)
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn bootstrap_login_creates_the_account_and_a_session_with_one_audit_entry(pool: PgPool) {
        let vault = vault_pool(&pool).await;
        let identity = administrator(100);
        let (proof, user, organization) = log_in(&vault, &identity).await;

        let found = session(&vault, ORIGIN, &proof, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.user_id, user);
        assert_eq!(found.organization_id, organization);
        assert_eq!(found.organization_name, ORGANIZATION);
        assert_eq!(found.display_name, "Ana");
        assert_eq!(found.oidc_registration.as_deref(), Some(&REGISTRATION[..]));
        assert_eq!(found.oidc_admin_issued_at, Some(100));
        assert_eq!(found.oidc_auditor_issued_at, None);
        assert_eq!(found.oidc_privileged_until, Some(found.expires_at));

        let mut tx = vault.begin().await.unwrap();
        let locked = session(&mut *tx, ORIGIN, &proof, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(locked.id, found.id);
        tx.rollback().await.unwrap();

        assert!(
            session(&vault, "https://other.example.invalid", &proof, false)
                .await
                .unwrap()
                .is_none()
        );
        let unknown = new_proof().unwrap();
        assert!(
            session(&vault, ORIGIN, &unknown, false)
                .await
                .unwrap()
                .is_none()
        );
        let malformed = SecretString::from("not a token");
        assert!(matches!(
            session(&vault, ORIGIN, &malformed, false).await,
            Err(LoginError::Unauthorized)
        ));

        // The ledger entry was linked in the same transaction as the account.
        assert_eq!(
            sinete_db::custody_ledger::verify(&pool).await.unwrap().seq,
            1
        );

        // A second login of the same identity reuses the account.
        let again = log_in(&vault, &administrator(150)).await;
        assert_eq!((again.1, again.2), (user, organization));
        assert_eq!(
            sinete_db::custody_ledger::verify(&pool).await.unwrap().seq,
            1
        );
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn bootstrap_needs_an_administrator_and_a_foreign_organization_conflicts(pool: PgPool) {
        let vault = vault_pool(&pool).await;
        let mut member = administrator(100);
        member.role = Role::Member;
        member.privilege = None;
        let mut tx = vault.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &member).await,
            Err(LoginError::BootstrapRoleRequired)
        ));
        tx.rollback().await.unwrap();

        let mut unassured = administrator(100);
        unassured.privilege = None;
        let mut tx = vault.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, ORIGIN, ORGANIZATION, &unassured).await,
            Err(LoginError::LoginAssuranceRequired)
        ));
        tx.rollback().await.unwrap();

        log_in(&vault, &administrator(100)).await;
        let mut tx = vault.begin().await.unwrap();
        assert!(matches!(
            provision_sso_account(&mut tx, ORIGIN, "Another organization", &administrator(200))
                .await,
            Err(LoginError::Conflict)
        ));
        tx.rollback().await.unwrap();
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn observe_role_rejects_an_older_observation(pool: PgPool) {
        let vault = vault_pool(&pool).await;
        let (_, user, _) = log_in(&vault, &administrator(100)).await;

        let mut tx = vault.begin().await.unwrap();
        observe_role(&mut tx, user, &administrator(200))
            .await
            .unwrap();
        assert!(matches!(
            observe_role(&mut tx, user, &administrator(50)).await,
            Err(LoginError::Unauthorized)
        ));
        tx.rollback().await.unwrap();
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_pending_login_is_taken_once_and_only_by_its_browser(pool: PgPool) {
        let vault = vault_pool(&pool).await;
        let state = [9u8; 32];
        let browser = new_proof().unwrap();
        let expires = time::OffsetDateTime::now_utc().unix_timestamp() + 300;

        let mut tx = vault.begin().await.unwrap();
        save_pending(&mut tx, &state, &browser, None, None, &[5; 40], expires)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let mut tx = vault.begin().await.unwrap();
        let other = new_proof().unwrap();
        assert!(matches!(
            take_pending(&mut tx, &state, &other, &REGISTRATION).await,
            Err(LoginError::Unauthorized)
        ));
        let taken = take_pending(&mut tx, &state, &browser, &REGISTRATION)
            .await
            .unwrap();
        assert_eq!(taken.pending, vec![5; 40]);
        assert!(taken.link_session_id.is_none() && taken.reauth_user_id.is_none());
        assert!(matches!(
            take_pending(&mut tx, &state, &browser, &REGISTRATION).await,
            Err(LoginError::Unauthorized)
        ));
        tx.commit().await.unwrap();
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn revoking_admission_ends_the_users_federated_sessions(pool: PgPool) {
        let vault = vault_pool(&pool).await;
        let (proof, user, organization) = log_in(&vault, &administrator(100)).await;

        let mut tx = vault.begin().await.unwrap();
        assert!(
            revoke_admission(&mut tx, &administrator(300), user, organization)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
        assert!(
            session(&vault, ORIGIN, &proof, false)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            sinete_db::custody_ledger::verify(&pool).await.unwrap().seq,
            2
        );

        // The denial wins the tie: repeating it changes nothing.
        let mut tx = vault.begin().await.unwrap();
        assert!(
            !revoke_admission(&mut tx, &administrator(300), user, organization)
                .await
                .unwrap()
        );
        tx.rollback().await.unwrap();
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn require_current_rejects_a_registration_that_is_not_active(pool: PgPool) {
        let vault = vault_pool(&pool).await;
        let mut tx = vault.begin().await.unwrap();
        assert!(matches!(
            require_current(&mut tx, &[1, 2, 3]).await,
            Err(LoginError::InactivePolicy)
        ));
        tx.rollback().await.unwrap();
    }
}
