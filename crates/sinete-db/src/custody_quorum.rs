//! Explicit operating-system-controlled membership for Custody rule approval.

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::change;
use sinete_core::id::ActorId;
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
    /// A passkey named for marking is not held by this account.
    #[error("a named passkey is not held by this account")]
    Passkey,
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

/// Which of the account's passkeys a membership run marks as counting toward
/// a quorum. Marking is the operator's explicit decision: a passkey registered
/// through a session does not count by itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Passkeys {
    /// Change the membership only; mark nothing.
    #[default]
    None,
    /// Mark exactly these credential ids (each must be held by the account).
    Only(Vec<Vec<u8>>),
    /// Mark every passkey the account holds.
    All,
}

/// One passkey of the account, as shown to the operator. Nothing secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyInfo {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// SHA-256 of the public key (uncompressed SEC1 point): the fingerprint an
    /// enrolment change carries.
    pub key_sha256: Vec<u8>,
    /// Registration time, as the database prints it.
    pub created_at: String,
    /// Authenticator model id.
    pub aaguid: Vec<u8>,
    /// Whether it counts toward a quorum after this run.
    pub counts: bool,
    /// This run marked it as counting.
    pub marked: bool,
    /// This run cleared its mark.
    pub unmarked: bool,
}

/// A passkey row: id, key hash, creation time, AAGUID, whether it counts.
type PasskeyRow = (Vec<u8>, Vec<u8>, String, Vec<u8>, bool);

/// What a membership run did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipReport {
    /// True when the membership or a passkey mark changed (and a ledger event
    /// was written); false when everything was already as requested.
    pub changed: bool,
    /// Every passkey the account holds, oldest first.
    pub passkeys: Vec<PasskeyInfo>,
}

/// Enables or removes a Custody identity's local approval group membership
/// and marks no passkey. See [`set_membership_with_passkeys`].
///
/// Returns true for an applied change and false when already in the desired
/// state.
///
/// # Errors
///
/// Invalid identity, ineligible account, database or audit failure.
pub async fn set_membership(
    pool: &PgPool,
    issuer: &str,
    subject: &str,
    enabled: bool,
    operator: &ActorId,
) -> Result<bool, Error> {
    Ok(
        set_membership_with_passkeys(pool, issuer, subject, enabled, operator, &Passkeys::None)
            .await?
            .changed,
    )
}

/// Enables or removes a Custody identity's local approval group membership.
///
/// The operator authenticates with the same owner credentials as migration.
/// Callers must use the exact registered OIDC issuer and subject. The account
/// must already have signed in to Custody. Adding membership also requires the
/// identity to currently be observed as an admitted, enabled SSO administrator.
///
/// The account enrolls its own passkey through Workspace `/account`; a passkey
/// registered through a session does not count toward a quorum
/// (`console_webauthn_credentials.counts`). `passkeys` is the owner path that
/// makes chosen ones count, in the same transaction as the membership:
/// [`Passkeys::Only`] names credential ids the operator read from an earlier
/// report, [`Passkeys::All`] marks everything the account holds. Revoking
/// membership clears the mark on all of the account's passkeys. The ledger
/// event lists the ids and key hashes marked or cleared. The report lists every
/// passkey of the account, so the operator can see what exists.
///
/// # Errors
///
/// Invalid identity, ineligible account, a named passkey the account does not
/// hold, database or audit failure.
#[expect(
    clippy::too_many_lines,
    reason = "one linear transaction, clearer unsplit"
)]
pub async fn set_membership_with_passkeys(
    pool: &PgPool,
    issuer: &str,
    subject: &str,
    enabled: bool,
    operator: &ActorId,
    passkeys: &Passkeys,
) -> Result<MembershipReport, Error> {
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
    // Same transaction as the membership: the owner's explicit decision about
    // which passkeys count (or, on revoke, that none of them does).
    let mut changed_ids: Vec<Vec<u8>> = Vec::new();
    if enabled {
        match passkeys {
            Passkeys::None => {}
            Passkeys::All => {
                changed_ids = sqlx::query_scalar(
                    "UPDATE public.console_webauthn_credentials SET counts = TRUE
                     WHERE user_id = $1 AND NOT counts RETURNING credential_id",
                )
                .bind(&workspace_user)
                .fetch_all(&mut *tx)
                .await?;
            }
            Passkeys::Only(ids) => {
                for id in ids {
                    let held: Option<bool> = sqlx::query_scalar(
                        "SELECT counts FROM public.console_webauthn_credentials
                         WHERE credential_id = $1 AND user_id = $2 FOR UPDATE",
                    )
                    .bind(id)
                    .bind(&workspace_user)
                    .fetch_optional(&mut *tx)
                    .await?;
                    match held {
                        None => return Err(Error::Passkey),
                        Some(true) => {}
                        Some(false) => {
                            sqlx::query(
                                "UPDATE public.console_webauthn_credentials SET counts = TRUE
                                 WHERE credential_id = $1",
                            )
                            .bind(id)
                            .execute(&mut *tx)
                            .await?;
                            changed_ids.push(id.clone());
                        }
                    }
                }
            }
        }
    } else {
        changed_ids = sqlx::query_scalar(
            "UPDATE public.console_webauthn_credentials SET counts = FALSE
             WHERE user_id = $1 AND counts RETURNING credential_id",
        )
        .bind(&workspace_user)
        .fetch_all(&mut *tx)
        .await?;
    }
    let rows: Vec<PasskeyRow> = sqlx::query_as(
        "SELECT credential_id, sha256(public_key_sec1), created_at::text, aaguid, counts
         FROM public.console_webauthn_credentials WHERE user_id = $1
         ORDER BY created_at, credential_id",
    )
    .bind(&workspace_user)
    .fetch_all(&mut *tx)
    .await?;
    let listed: Vec<PasskeyInfo> = rows
        .into_iter()
        .map(|(credential_id, key_sha256, created_at, aaguid, counts)| {
            let touched = changed_ids.contains(&credential_id);
            PasskeyInfo {
                credential_id,
                key_sha256,
                created_at,
                aaguid,
                counts,
                marked: touched && enabled,
                unmarked: touched && !enabled,
            }
        })
        .collect();
    if membership.rows_affected() == 0 && changed_ids.is_empty() {
        tx.rollback().await?;
        return Ok(MembershipReport {
            changed: false,
            passkeys: listed,
        });
    }
    let describe = |marked: bool| {
        listed
            .iter()
            .filter(|p| if marked { p.marked } else { p.unmarked })
            .map(|p| {
                format!(
                    "{}:{}",
                    change::hex_lower(&p.credential_id),
                    change::hex_lower(&p.key_sha256)
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let action = if enabled {
        "console.custody_quorum.granted"
    } else {
        "console.custody_quorum.revoked"
    };
    let event = AuditEvent::new(EventKind::RuleChanged, operator.clone())
        .with("action", action)
        .with("organization_id", browser_org.to_string())
        .with("user_id", browser_user.to_string())
        .with("passkeys_marked", describe(true))
        .with("passkeys_unmarked", describe(false));
    custody_ledger::append(&mut tx, &event)
        .await
        .map_err(|_| Error::Audit)?;
    tx.commit().await?;
    Ok(MembershipReport {
        changed: true,
        passkeys: listed,
    })
}
