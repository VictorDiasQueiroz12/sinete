//! Passkey registration in the Vault (plan 0003, slice L8).
//!
//! The Vault writes `public.console_webauthn_credentials` and
//! `custody.approval_registrations` under its own database role. The console's
//! `approval_keys.rs` runs the same steps until it stops serving them; the
//! statements here keep its fixed label and its limits so a credential
//! registered by either is the same row.
//!
//! The Workspace user of a browser session (and its `WebAuthn` user handle) comes
//! from `custody.vault_approver`: the Vault role cannot read the user table or the
//! identity projection itself. Every name is schema-qualified.

use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};

use super::LoginError;
use super::store::{self, Session};
use super::webauthn::{self, Challenge, NewCredential};

/// Passkeys one user may hold.
pub(crate) const MAX_CREDENTIALS: usize = 40;

/// The label every approval passkey gets, as the console sets it ("approval
/// passkey" in Portuguese).
const LABEL: &str = "Passkey de aprovação";

/// The Workspace account behind a browser session that may hold approval
/// passkeys.
#[derive(sqlx::FromRow)]
pub(crate) struct Approver {
    /// The Workspace user id, the registry's `user_id`.
    pub(crate) primary_id: String,
    /// The opaque `WebAuthn` user handle.
    pub(crate) user_handle: Vec<u8>,
}

/// What the browser needs to start a registration.
pub(crate) struct Options {
    /// The challenge, base64url.
    pub(crate) challenge: String,
    /// The user handle, base64url.
    pub(crate) user_handle: String,
    /// Credential ids the authenticator must not re-register, base64url.
    pub(crate) exclude: Vec<String>,
}

/// The approver of `session`: an administrator session with a live lease whose
/// enabled SSO user is a local member of an administrator group. `None` when
/// the session does not qualify; the caller must not say why.
///
/// # Errors
/// Storage errors.
pub(crate) async fn approver(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    issuer: &str,
) -> Result<Option<Approver>, LoginError> {
    Ok(sqlx::query_as(
        "SELECT primary_id, user_handle
         FROM custody.vault_approver($1, $2, $3, $4)",
    )
    .bind(session.user_id)
    .bind(session.organization_id)
    .bind(session.id)
    .bind(issuer)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Starts a registration: replaces the session's challenge with a fresh one
/// (valid two minutes) and lists the user's existing credentials.
///
/// # Errors
/// [`LoginError::Conflict`] when the user already holds [`MAX_CREDENTIALS`],
/// [`LoginError::Random`], storage errors.
pub(crate) async fn start(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    approver: &Approver,
) -> Result<Options, LoginError> {
    let credentials: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT credential_id FROM public.console_webauthn_credentials
         WHERE user_id = $1 ORDER BY credential_id LIMIT 40",
    )
    .bind(&approver.primary_id)
    .fetch_all(&mut **tx)
    .await?;
    if credentials.len() >= MAX_CREDENTIALS {
        return Err(LoginError::Conflict);
    }
    sqlx::query("DELETE FROM custody.approval_registrations WHERE session_id = $1")
        .bind(session.id)
        .execute(&mut **tx)
        .await?;
    let challenge = Challenge::random().map_err(|_| LoginError::Random)?;
    sqlx::query(
        "INSERT INTO custody.approval_registrations
         (session_id, primary_user_id, challenge, expires_at)
         VALUES ($1, $2, $3, statement_timestamp() + interval '2 minutes')",
    )
    .bind(session.id)
    .bind(&approver.primary_id)
    .bind(&challenge.0[..])
    .execute(&mut **tx)
    .await?;
    Ok(Options {
        challenge: challenge.to_b64(),
        user_handle: webauthn::b64(&approver.user_handle),
        exclude: credentials.iter().map(|id| webauthn::b64(id)).collect(),
    })
}

/// Takes the session's registration challenge, once. `None` when there is none,
/// it expired, or it was issued to another user.
///
/// # Errors
/// Storage errors.
pub(crate) async fn take_challenge(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    approver: &Approver,
) -> Result<Option<Challenge>, LoginError> {
    let pending: Option<Vec<u8>> = sqlx::query_scalar(
        "DELETE FROM custody.approval_registrations
         WHERE session_id = $1 AND primary_user_id = $2 AND expires_at > clock_timestamp()
         RETURNING challenge",
    )
    .bind(session.id)
    .bind(&approver.primary_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(pending
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Challenge))
}

/// Stores a verified credential for the approver and links the
/// `console.approval_passkey.registered` event into the ledger in the same
/// transaction. The caller commits.
///
/// The statement does not name `counts`: the column defaults to false, and the
/// Vault role holds `INSERT` on the other columns only, so a session can
/// register a passkey but never one that counts toward a quorum. It counts
/// after an applied `custody.passkey.enrol` change or `sinete quorum-member`.
///
/// # Errors
/// [`LoginError::Conflict`] when the credential id exists already (or the
/// database refuses the row), [`LoginError::Audit`], storage errors.
pub(crate) async fn register(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    approver: &Approver,
    credential: &NewCredential,
) -> Result<(), LoginError> {
    sqlx::query(
        "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&credential.id)
    .bind(&approver.primary_id)
    .bind(&credential.cose_key)
    .bind(&credential.public_key[..])
    .bind(i64::from(credential.sign_count))
    .bind(&credential.aaguid[..])
    .bind(LABEL)
    .execute(&mut **tx)
    .await?;
    store::audit(
        tx,
        &store::user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approval_passkey.registered"),
    )
    .await
}
