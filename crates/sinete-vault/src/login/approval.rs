//! Verification of an approval assertion and the advance of the passkey's
//! signature counter, in one Vault transaction (plan 0003, slice L8, decision
//! D14).
//!
//! The console sends the assertion a signed-in administrator made over the
//! proposal's challenge. The Vault checks that the session still qualifies,
//! finds the credential of that user, verifies the assertion with
//! `sinete_core::webauthn::verify_assertion` against the stored key and the
//! stored counter, advances the counter with a compare-and-set
//! (`custody.vault_advance_passkey_counter`) and links an event into the ledger.
//! The caller commits all of it or none of it.
//!
//! The apply-time check stays as it is: the registry hands `verify_quorum` a
//! counter of 0 (`sinete_db::changes::AdminStore`), because other approvals move
//! the stored counter between this approval and the apply.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use sinete_core::{
    audit::EventKind,
    webauthn::{Assertion, RelyingParty, WebAuthnError, verify_assertion},
};
use sqlx::{Postgres, Transaction};

use super::{
    passkeys,
    store::{self, Session},
    webauthn::b64,
};

/// Why no approval was recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApprovalError {
    /// The session, the credential or the assertion was not acceptable. One
    /// variant for every such reason: the caller learns nothing about which.
    Refused,
    /// The database or the ledger failed; nothing was recorded.
    Unavailable,
}

impl From<sqlx::Error> for ApprovalError {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}

/// An accepted approval.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Approved {
    /// The credential that signed.
    pub(crate) credential_id: Vec<u8>,
    /// The Workspace user that owns it.
    pub(crate) user_id: String,
    /// The counter now stored.
    pub(crate) sign_count: u32,
}

/// Verifies `assertion` over `challenge` for the user of `session` and advances
/// the stored counter. Any refusal leaves the counter alone; on `Ok` the counter
/// and the ledger event are written in `tx` and the caller must commit.
///
/// `session` must be a live administrator session already checked against the
/// active registration. `user_handle` is the handle the authenticator returned,
/// when it did.
///
/// # Errors
/// [`ApprovalError::Refused`] for anything about the person or the assertion,
/// [`ApprovalError::Unavailable`] for storage or ledger failures.
pub(crate) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    issuer: &str,
    rp: &RelyingParty,
    challenge: &[u8; 32],
    assertion: &Assertion,
    user_handle: Option<&[u8]>,
) -> Result<Approved, ApprovalError> {
    let approver = passkeys::approver(tx, session, issuer)
        .await
        .map_err(|_| ApprovalError::Unavailable)?
        .ok_or(ApprovalError::Refused)?;
    if user_handle
        .is_some_and(|handle| verify_slices_are_equal(handle, &approver.user_handle).is_err())
    {
        return Err(ApprovalError::Refused);
    }
    let (public_key, stored): (Vec<u8>, i64) = sqlx::query_as(
        "SELECT public_key_sec1, sign_count FROM public.console_webauthn_credentials
         WHERE credential_id = $1 AND user_id = $2",
    )
    .bind(&assertion.credential_id)
    .bind(&approver.primary_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApprovalError::Refused)?;
    let counter = u32::try_from(stored).map_err(|_| ApprovalError::Refused)?;
    let credential = sinete_core::webauthn::AdminCredential {
        credential_id: assertion.credential_id.clone(),
        admin_id: approver.primary_id.clone(),
        public_key,
        sign_count: counter,
    };
    let verified = verify_assertion(rp, &credential, assertion, challenge)
        .map_err(|_: WebAuthnError| ApprovalError::Refused)?;
    let advanced: bool =
        sqlx::query_scalar("SELECT custody.vault_advance_passkey_counter($1, $2, $3, $4)")
            .bind(&assertion.credential_id)
            .bind(&approver.primary_id)
            .bind(stored)
            .bind(i64::from(verified.sign_count))
            .fetch_one(&mut **tx)
            .await?;
    if !advanced {
        return Err(ApprovalError::Refused);
    }
    store::audit(
        tx,
        &store::user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approval.assertion_verified")
        .with("credential_id", b64(&assertion.credential_id))
        .with("challenge", b64(challenge))
        .with("sign_count", verified.sign_count.to_string()),
    )
    .await
    .map_err(|_| ApprovalError::Unavailable)?;
    Ok(Approved {
        credential_id: assertion.credential_id.clone(),
        user_id: approver.primary_id,
        sign_count: verified.sign_count,
    })
}
