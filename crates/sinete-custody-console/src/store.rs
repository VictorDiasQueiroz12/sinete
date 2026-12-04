use secrecy::{ExposeSecret, SecretString};
use serde::{Serialize, de::DeserializeOwned};
use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::{
    AccountName, AuthError, CEREMONY_SECONDS, INVITE_SECONDS, Origin, SESSION_SECONDS, new_proof,
    proof_hash,
};

fn claim_url(origin: &Origin, proof: &SecretString) -> SecretString {
    format!("{}/claim#{}", origin.value, proof.expose_secret()).into()
}

pub(crate) async fn lock_installation(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<Uuid>, AuthError> {
    Ok(sqlx::query_scalar(
        "SELECT organization_id FROM custody.console_installation WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut **tx)
    .await?)
}

pub(crate) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    event: &AuditEvent,
) -> Result<(), AuthError> {
    sinete_db::custody_ledger::append(tx, event)
        .await
        .map_err(|_| AuthError::Audit)?;
    Ok(())
}

#[derive(sqlx::FromRow)]
pub(crate) struct PendingGrant {
    pub(crate) id: Uuid,
    pub(crate) provisioned_user_id: Uuid,
    pub(crate) username: String,
    pub(crate) display_name: String,
}

pub(crate) async fn find_grant(
    pool: &PgPool,
    origin: &Origin,
    proof: &SecretString,
) -> Result<PendingGrant, AuthError> {
    sqlx::query_as(
        "SELECT id, provisioned_user_id, username, display_name
         FROM custody.console_enrollment_grants
         WHERE proof_hash = $1 AND origin = $2 AND expires_at > clock_timestamp()
           AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(proof_hash(proof.expose_secret())?)
    .bind(&origin.value)
    .fetch_optional(pool)
    .await?
    .ok_or(AuthError::Unauthorized)
}

pub(crate) async fn save_ceremony<T: Serialize>(
    pool: &PgPool,
    origin: &Origin,
    grant_id: Option<Uuid>,
    state: &T,
) -> Result<SecretString, AuthError> {
    let proof = new_proof()?;
    sqlx::query(
        "INSERT INTO custody.console_webauthn_ceremonies (proof_hash, origin, grant_id, state, expires_at)
         VALUES ($1, $2, $3, $4, clock_timestamp() + $5::bigint * interval '1 second')",
    )
    .bind(proof_hash(proof.expose_secret())?)
    .bind(&origin.value)
    .bind(grant_id)
    .bind(sqlx::types::Json(state))
    .bind(CEREMONY_SECONDS)
    .execute(pool)
    .await?;
    Ok(proof)
}

pub(crate) async fn take_ceremony<T>(
    pool: &PgPool,
    origin: &Origin,
    proof: Vec<u8>,
    registration: bool,
) -> Result<(Option<Uuid>, T), AuthError>
where
    T: DeserializeOwned + Send + Unpin + 'static,
{
    // Consume the challenge before verification. The enrollment grant stays live.
    let (grant_id, state): (_, sqlx::types::Json<T>) = sqlx::query_as(
        "DELETE FROM custody.console_webauthn_ceremonies
         WHERE proof_hash = $1 AND origin = $2 AND expires_at > clock_timestamp()
           AND (grant_id IS NOT NULL) = $3
         RETURNING grant_id, state",
    )
    .bind(proof)
    .bind(&origin.value)
    .bind(registration)
    .fetch_optional(pool)
    .await?
    .ok_or(AuthError::Unauthorized)?;
    Ok((grant_id, state.0))
}

#[derive(sqlx::FromRow)]
struct ClaimedGrant {
    provisioned_user_id: Uuid,
    username: String,
    display_name: String,
    is_admin: bool,
    organization_name: Option<String>,
    organization_id: Option<Uuid>,
}

pub(crate) async fn claim_grant(
    pool: &PgPool,
    origin: &Origin,
    grant_id: Uuid,
    credential_id: &[u8],
    credential: &impl Serialize,
) -> Result<(), AuthError> {
    let mut tx = pool.begin().await?;
    let installed_org = lock_installation(&mut tx).await?;
    let grant: ClaimedGrant = sqlx::query_as(
        "UPDATE custody.console_enrollment_grants SET consumed_at = clock_timestamp()
         WHERE id = $1 AND origin = $2 AND expires_at > clock_timestamp()
           AND consumed_at IS NULL AND revoked_at IS NULL
         RETURNING provisioned_user_id, username, display_name, is_admin,
                   organization_name, organization_id",
    )
    .bind(grant_id)
    .bind(&origin.value)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::Unauthorized)?;

    let (organization_id, action) = match (
        installed_org,
        grant.organization_id,
        grant.organization_name,
    ) {
        (None, None, Some(name)) => {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(name)
            .bind(&origin.value)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE custody.console_installation SET organization_id = $1 WHERE singleton",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            (id, "console.bootstrap.claimed")
        }
        (Some(installed), Some(id), None) if installed == id => (id, "console.invite.claimed"),
        _ => return Err(AuthError::Unauthorized),
    };

    sqlx::query(
        "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(grant.provisioned_user_id)
    .bind(organization_id)
    .bind(grant.username)
    .bind(grant.display_name)
    .bind(grant.is_admin)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO custody.console_passkeys (credential_id, user_id, credential) VALUES ($1, $2, $3)",
    )
    .bind(credential_id)
    .bind(grant.provisioned_user_id)
    .bind(sqlx::types::Json(credential))
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &user_event(
            EventKind::RuleChanged,
            grant.provisioned_user_id,
            organization_id,
        )
        .with("action", action)
        .with("grant_id", grant_id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) fn user_event(kind: EventKind, user: Uuid, organization: Uuid) -> AuditEvent {
    AuditEvent::new(kind, ActorId::new(format!("user:{user}")))
        .with("organization_id", organization.to_string())
}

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

impl Session {
    pub(crate) fn can_read_history(&self) -> bool {
        self.is_admin || self.is_auditor
    }
}

pub(crate) async fn session<'e>(
    db: impl sqlx::PgExecutor<'e>,
    origin: &Origin,
    proof: Vec<u8>,
    lock: bool,
) -> Result<Option<Session>, AuthError> {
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
        .bind(proof)
        .bind(&origin.value)
        .fetch_optional(db)
        .await?)
}

pub(crate) async fn create_session(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    proof: &SecretString,
) -> Result<Uuid, AuthError> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
         VALUES ($1, $2, $3, clock_timestamp() + $4::bigint * interval '1 second')",
    )
    .bind(proof_hash(proof.expose_secret())?)
    .bind(id)
    .bind(user_id)
    .bind(SESSION_SECONDS)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

pub(crate) async fn oidc_role_is_current<'e>(
    db: impl sqlx::PgExecutor<'e>,
    session: &Session,
    issuer: &str,
    issued_at: i64,
    is_admin: bool,
) -> Result<bool, AuthError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM custody.console_oidc_links l JOIN custody.console_sessions s ON l.user_id = s.user_id
            WHERE s.id = $1 AND l.issuer = $2 AND l.last_oidc_issued_at = $3
              AND CASE WHEN $4 THEN l.last_oidc_admin AND s.oidc_admin_issued_at = $3
                       ELSE l.last_oidc_auditor AND s.oidc_auditor_issued_at = $3 END
              AND s.expires_at > clock_timestamp()
              AND l.last_oidc_admitted AND s.oidc_privileged_until > clock_timestamp()
        )",
    )
    .bind(session.id)
    .bind(issuer)
    .bind(issued_at)
    .bind(is_admin)
    .fetch_one(db)
    .await?)
}

pub(crate) async fn issue_invite(
    tx: &mut Transaction<'_, Postgres>,
    origin: &Origin,
    actor: &Session,
    account: &AccountName,
    is_admin: bool,
) -> Result<(Uuid, SecretString), AuthError> {
    // Keep invitation issuance and claims for a username in the same lock order.
    if lock_installation(tx).await? != Some(actor.organization_id) {
        return Err(AuthError::Forbidden);
    }
    let id = Uuid::now_v7();
    let proof = new_proof()?;
    let inserted = sqlx::query(
        "INSERT INTO custody.console_enrollment_grants
         (id, proof_hash, origin, provisioned_user_id, username, display_name, is_admin,
          organization_id, invited_by, expires_at)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9,
                clock_timestamp() + $10::bigint * interval '1 second'
         WHERE NOT EXISTS (
            SELECT 1 FROM custody.console_users WHERE organization_id = $8 AND username = $5
         ) AND NOT EXISTS (
            SELECT 1 FROM custody.console_enrollment_grants
            WHERE organization_id = $8 AND username = $5 AND expires_at > clock_timestamp()
              AND consumed_at IS NULL AND revoked_at IS NULL
         )",
    )
    .bind(id)
    .bind(proof_hash(proof.expose_secret())?)
    .bind(&origin.value)
    .bind(Uuid::now_v7())
    .bind(&account.username)
    .bind(&account.display_name)
    .bind(is_admin)
    .bind(actor.organization_id)
    .bind(actor.user_id)
    .bind(INVITE_SECONDS)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }
    audit(
        tx,
        &user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", "console.invite.issued")
            .with("grant_id", id.to_string())
            .with("is_admin", is_admin.to_string()),
    )
    .await?;
    Ok((id, claim_url(origin, &proof)))
}

pub(crate) async fn revoke_invite(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    id: Uuid,
) -> Result<(), AuthError> {
    let revoked = sqlx::query(
        "UPDATE custody.console_enrollment_grants SET revoked_at = clock_timestamp()
         WHERE id = $1 AND organization_id = $2 AND consumed_at IS NULL AND revoked_at IS NULL
           AND expires_at > clock_timestamp()",
    )
    .bind(id)
    .bind(actor.organization_id)
    .execute(&mut **tx)
    .await?;
    if revoked.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }
    audit(
        tx,
        &user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", "console.invite.revoked")
            .with("grant_id", id.to_string()),
    )
    .await
}

pub(crate) async fn disable_user(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Session,
    id: Uuid,
) -> Result<(), AuthError> {
    if id == actor.user_id {
        return Err(AuthError::Forbidden);
    }
    let disabled = sqlx::query(
        "UPDATE custody.console_users SET disabled_at = clock_timestamp()
         WHERE id = $1 AND organization_id = $2 AND disabled_at IS NULL",
    )
    .bind(id)
    .bind(actor.organization_id)
    .execute(&mut **tx)
    .await?;
    if disabled.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }
    sqlx::query("DELETE FROM custody.console_sessions WHERE user_id = $1")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE custody.console_enrollment_grants SET revoked_at = clock_timestamp()
         WHERE organization_id = $1 AND invited_by = $2
           AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(actor.organization_id)
    .bind(id)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", "console.user.disabled")
            .with("user_id", id.to_string()),
    )
    .await
}

pub(crate) async fn prune_expired(pool: &PgPool) -> Result<(), AuthError> {
    sqlx::query(
        "DELETE FROM custody.console_webauthn_ceremonies WHERE expires_at <= clock_timestamp()",
    )
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM custody.console_sessions WHERE expires_at <= clock_timestamp()")
        .execute(pool)
        .await?;
    Ok(())
}
