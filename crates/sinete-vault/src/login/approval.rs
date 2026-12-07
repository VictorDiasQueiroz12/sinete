//! Verification of an approval assertion and the advance of the passkey's
//! signature counter, in one Vault transaction (plan 0003, slice L8, decision
//! D14).
//!
//! The console sends the assertion a signed-in administrator made over the
//! proposal's challenge. The Vault checks that the session still qualifies,
//! finds the credential of that user, verifies the assertion with
//! `sinete_core::webauthn::verify_assertion` against the stored key and the
//! stored counter, advances the counter with a compare-and-set
//! (`custody.vault_advance_passkey_counter`), which also records a fingerprint of
//! the assertion so the same assertion is accepted once, even
//! for an authenticator whose counter stays 0, and links an event into the
//! ledger. The caller commits all of it or none of it.
//!
//! The apply-time check stays as it is: the registry hands `verify_quorum` a
//! counter of 0 (`sinete_db::changes::AdminStore`), because other approvals move
//! the stored counter between this approval and the apply.

use aws_lc_rs::constant_time;
use aws_lc_rs::digest::{self, Context, SHA256};
use sinete_core::audit::EventKind;
use sinete_core::webauthn::{AdminCredential, Assertion, RelyingParty, WebAuthnError};
use sqlx::{Postgres, Transaction};

use super::store::{self, Session};
use super::{passkeys, webauthn};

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
        // The error can echo key values: log that it happened, not what it said.
        tracing::error!("vault approval storage failed");
        Self::Unavailable
    }
}

/// Logs why an approval was refused, as a fixed category and nothing of the
/// assertion, the session or the credential.
fn refuse(reason: &'static str) -> ApprovalError {
    tracing::debug!(reason, "vault approval refused");
    ApprovalError::Refused
}

/// A SHA-256 of the assertion as the authenticator made it: the authenticator
/// data, the hash of the client data and the signature, each length-prefixed.
/// The same assertion presented twice has the same fingerprint; a fresh one over
/// the same challenge (another signature, usually another counter) does not.
pub(crate) fn assertion_fingerprint(assertion: &Assertion) -> Vec<u8> {
    let mut context = Context::new(&SHA256);
    let client_data = digest::digest(&SHA256, &assertion.client_data_json);
    for part in [
        assertion.authenticator_data.as_slice(),
        client_data.as_ref(),
        assertion.signature.as_slice(),
    ] {
        context.update(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        context.update(part);
    }
    context.finish().as_ref().to_vec()
}

/// A storage or ledger failure of the login code. Its message is fixed and
/// carries no data.
fn unavailable(error: &super::LoginError) -> ApprovalError {
    tracing::error!(error = %error, "vault approval storage failed");
    ApprovalError::Unavailable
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
/// If the counter function reports no change and the stored counter has moved
/// since it was read (another approval of the same credential committed in
/// between), the counter is read again and the assertion verified and applied
/// once more: two valid assertions made in a row both succeed, while a replayed
/// one still ends refused.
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
        .map_err(|error| unavailable(&error))?
        .ok_or_else(|| refuse("approver"))?;
    if user_handle.is_some_and(|handle| {
        constant_time::verify_slices_are_equal(handle, &approver.user_handle).is_err()
    }) {
        return Err(refuse("user handle"));
    }
    let fingerprint = assertion_fingerprint(assertion);
    let mut verified = None;
    for attempt in 0..2 {
        let (public_key, stored): (Vec<u8>, i64) = sqlx::query_as(
            "SELECT public_key_sec1, sign_count FROM public.console_webauthn_credentials
             WHERE credential_id = $1 AND user_id = $2 AND counts",
        )
        .bind(&assertion.credential_id)
        .bind(&approver.primary_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| refuse("credential"))?;
        let counter = u32::try_from(stored).map_err(|_| refuse("counter"))?;
        let credential = AdminCredential {
            credential_id: assertion.credential_id.clone(),
            admin_id: approver.primary_id.clone(),
            public_key,
            sign_count: counter,
        };
        let approval =
            sinete_core::webauthn::verify_assertion(rp, &credential, assertion, challenge)
                .map_err(|error: WebAuthnError| {
                    // The message is a fixed category of the verifier.
                    tracing::debug!(reason = %error, "vault approval refused");
                    ApprovalError::Refused
                })?;
        let advanced: bool =
            sqlx::query_scalar("SELECT custody.vault_advance_passkey_counter($1, $2, $3, $4, $5)")
                .bind(&assertion.credential_id)
                .bind(&approver.primary_id)
                .bind(stored)
                .bind(i64::from(approval.sign_count))
                .bind(&fingerprint)
                .fetch_one(&mut **tx)
                .await?;
        if advanced {
            verified = Some(approval.sign_count);
            break;
        }
        // No change. A counter that moved since it was read is a lost race with
        // another valid assertion: read it again, once. Anything else is a
        // replay or a refusal.
        let now: Option<i64> = sqlx::query_scalar(
            "SELECT sign_count FROM public.console_webauthn_credentials
             WHERE credential_id = $1 AND user_id = $2",
        )
        .bind(&assertion.credential_id)
        .bind(&approver.primary_id)
        .fetch_optional(&mut **tx)
        .await?;
        if attempt == 1 || now.is_none_or(|now| now == stored) {
            return Err(refuse("counter"));
        }
    }
    let sign_count = verified.ok_or_else(|| refuse("counter"))?;
    store::audit(
        tx,
        &store::user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approval.assertion_verified")
        .with("credential_id", webauthn::b64(&assertion.credential_id))
        .with("challenge", webauthn::b64(challenge))
        .with("sign_count", sign_count.to_string()),
    )
    .await
    .map_err(|error| unavailable(&error))?;
    Ok(Approved {
        credential_id: assertion.credential_id.clone(),
        user_id: approver.primary_id,
        sign_count,
    })
}
