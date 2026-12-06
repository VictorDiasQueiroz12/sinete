//! Explicit operating-system-controlled membership for Custody rule approval.

use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::custody_ledger;

/// An error provisioning the local approval role.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The operator did not provide a valid OIDC identity or label.
    #[error("provide an exact issuer, subject and operator name")]
    Input,
    /// The identity has not signed into the installation, or is ineligible.
    #[error("the linked identity is not eligible for this membership change")]
    Ineligible,
    /// The operator's expected local approval group is inconsistent.
    #[error("the existing local approval group belongs to another policy")]
    Group,
    /// The owner connection could not read or modify the approved identity.
    #[error("the custody approval member database operation failed")]
    Storage,
    /// The ledger refused the membership change.
    #[error("the custody approval member audit write failed")]
    Audit,
}

impl From<sqlx::Error> for Error {
    fn from(_error: sqlx::Error) -> Self {
        Self::Storage
    }
}

/// Enables or removes a Custody identity's local approval group membership.
///
/// The operator authenticates with the same owner credentials as migration.
/// Callers must use the exact registered OIDC issuer and subject. The account
/// must already have signed in to Custody. Adding membership also requires the
/// identity to currently be observed as an admitted, enabled SSO administrator.
/// The account enrolls its own passkey through Workspace `/account`; a passkey
/// registered through a session does not count toward a quorum
/// (`console_webauthn_credentials.counts`). This command is the owner path that
/// makes it count: granting membership marks every passkey the account holds
/// in the same transaction, and running it again for a current member marks
/// the passkeys registered since (first member, recovery). Revoking membership
/// clears the mark. Passkeys of members who are already in the quorum are
/// enrolled by an approved `custody.passkey.enrol` change instead.
/// Returns true for an applied change (membership or passkeys) and false when
/// already in the desired state.
///
/// # Errors
///
/// Invalid identity, ineligible account, database or audit failure.
#[allow(
    clippy::too_many_lines,
    reason = "one linear sequence of checks and writes, clearer unsplit"
)]
pub async fn set_membership(
    pool: &PgPool,
    issuer: &str,
    subject: &str,
    enabled: bool,
    operator: &ActorId,
) -> Result<bool, Error> {
    if !issuer.starts_with("https://")
        || issuer.len() > 1024
        || subject.is_empty()
        || subject.len() > 255
        || subject.chars().any(char::is_control)
        || !operator.as_str().starts_with("operator:")
        || operator.as_str().len() > 512
        || operator.as_str().chars().any(char::is_control)
    {
        return Err(Error::Input);
    }
    let mut tx = pool.begin().await?;
    // Require the migration owner, rather than the Console's existing table
    // grants. Keep the role test on the database so wrappers cannot bypass it.
    let is_owner: bool = sqlx::query_scalar(
        "SELECT current_user::regrole = nspowner FROM pg_catalog.pg_namespace WHERE nspname = 'custody'",
    )
    .fetch_one(&mut *tx)
    .await?;
    if !is_owner {
        return Err(Error::Storage);
    }
    let (browser_org, browser_user, workspace_org, workspace_user): (Uuid, Uuid, String, String) =
        sqlx::query_as(
            "SELECT u.organization_id, u.id, org_map.primary_id, user_map.primary_id
             FROM custody.console_installation AS installation
             JOIN custody.console_users AS u ON u.organization_id = installation.organization_id
             JOIN custody.console_oidc_links AS l ON l.user_id = u.id
             JOIN custody.primary_organizations AS org_map ON org_map.custody_id = u.organization_id
             JOIN custody.primary_users AS user_map ON user_map.custody_id = u.id
             JOIN public.console_users AS p ON p.id = user_map.primary_id AND p.org_id = org_map.primary_id
             WHERE l.issuer = $1 AND l.subject = $2 AND p.origin = 'sso'
               AND (NOT $3 OR (p.enabled AND u.disabled_at IS NULL AND l.last_oidc_admitted AND l.last_oidc_admin))
             FOR SHARE OF u, l, p",
        )
        .bind(issuer)
        .bind(subject)
        .bind(enabled)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Ineligible)?;
    let group = format!("custody-quorum-{browser_org}");
    let membership = if enabled {
        sqlx::query(
            "INSERT INTO public.console_groups (id, org_id, name, admin)
             VALUES ($1, $2, 'Custody approval administrators', TRUE) ON CONFLICT DO NOTHING",
        )
        .bind(&group)
        .bind(&workspace_org)
        .execute(&mut *tx)
        .await?;
        let validated: bool = sqlx::query_scalar(
            "SELECT admin AND org_id = $2 FROM public.console_groups WHERE id = $1 FOR SHARE",
        )
        .bind(&group)
        .bind(&workspace_org)
        .fetch_one(&mut *tx)
        .await?;
        if !validated {
            return Err(Error::Group);
        }
        sqlx::query(
            "INSERT INTO public.console_group_members (group_id, user_id, source)
             VALUES ($1, $2, 'local') ON CONFLICT DO NOTHING",
        )
        .bind(&group)
        .bind(&workspace_user)
        .execute(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "DELETE FROM public.console_group_members AS m
             USING public.console_groups AS g
             WHERE m.group_id = $1 AND m.user_id = $2 AND m.source = 'local'
               AND g.id = m.group_id AND g.org_id = $3 AND g.admin",
        )
        .bind(&group)
        .bind(&workspace_user)
        .bind(&workspace_org)
        .execute(&mut *tx)
        .await?
    };
    // Same transaction as the membership: this is the owner's decision that
    // the account's passkeys count (or, on revoke, no longer count).
    let marked = sqlx::query(
        "UPDATE public.console_webauthn_credentials SET counts = $2
         WHERE user_id = $1 AND counts <> $2",
    )
    .bind(&workspace_user)
    .bind(enabled)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if membership.rows_affected() == 0 && marked == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    let action = if enabled {
        "console.custody_quorum.granted"
    } else {
        "console.custody_quorum.revoked"
    };
    let event = AuditEvent::new(EventKind::RuleChanged, operator.clone())
        .with("action", action)
        .with("organization_id", browser_org.to_string())
        .with("user_id", browser_user.to_string())
        .with("passkeys_marked", marked.to_string());
    custody_ledger::append(&mut tx, &event)
        .await
        .map_err(|_| Error::Audit)?;
    tx.commit().await?;
    Ok(true)
}
