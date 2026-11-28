//! The audit events the console records. Built here, handed to a store
//! method that appends them in the transaction of the action, never logged.
//!
//! Attribute vocabulary (all values are short ASCII words unless noted):
//!
//! - `ConsoleLogin`: `outcome` (`success`, `failure`, `pending`), `method`
//!   (`password+totp`, `password+passkey`, `passkey`, `sso+mfa`,
//!   `sso+totp`, `sso+passkey`, or the first factor for `pending`),
//!   `reason` on failure, `account` (SHA-256 of the typed e-mail when it
//!   matches no user), `provisioned` (`true` for a JIT-created SSO user).
//! - `HistorySearched`: `query` (the free text, truncated), `action`,
//!   `outcome`, `period`, or `event` (an event id) for a detail view.
//! - `RuleChanged`: `stage` (`proposed`, `approved`, `refused`, `applied`,
//!   `passkey-registered`, `totp-enrolled`), `proposal`, `kind`, `change`
//!   (hex SHA-256 of the change).
//! - `ContentRead`: `target`, `stage` (`requested`, `opened`), `proposal`.

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;

use crate::auth::UserId;
use crate::store::{hex, sha256};

/// Actor of events with no known user.
pub(crate) const ANONYMOUS: &str = "anonymous";

pub(crate) fn actor(user: Option<&UserId>) -> ActorId {
    user.map_or_else(|| ActorId::new(ANONYMOUS), UserId::to_actor)
}

/// A successful sign-in.
pub(crate) fn login_success(user: &UserId, method: &str) -> AuditEvent {
    AuditEvent::new(EventKind::ConsoleLogin, user.to_actor())
        .with("outcome", "success")
        .with("method", method)
}

/// A first factor accepted, second factor pending.
pub(crate) fn login_pending(user: &UserId, first: &str) -> AuditEvent {
    AuditEvent::new(EventKind::ConsoleLogin, user.to_actor())
        .with("outcome", "pending")
        .with("method", first)
}

/// A failed sign-in. `email` is recorded only as a hash, and only when no
/// user matched (so the ledger never stores a password typed in the e-mail
/// field).
pub(crate) fn login_failure(
    user: Option<&UserId>,
    method: &str,
    reason: &str,
    email: Option<&str>,
) -> AuditEvent {
    let mut e = AuditEvent::new(EventKind::ConsoleLogin, actor(user))
        .with("outcome", "failure")
        .with("method", method)
        .with("reason", reason);
    if user.is_none()
        && let Some(email) = email
    {
        e = e.with("account", hex(&sha256(email.as_bytes())));
    }
    e
}

/// A change to the console's own security state (passkey registered, TOTP
/// enrolled) or a proposal's life cycle.
pub(crate) fn change(user: &UserId, stage: &str) -> AuditEvent {
    AuditEvent::new(EventKind::RuleChanged, user.to_actor()).with("stage", stage)
}

/// A proposal event.
pub(crate) fn proposal(
    user: &UserId,
    stage: &str,
    id: &str,
    kind: &str,
    change_sha256: &[u8; 32],
) -> AuditEvent {
    change(user, stage)
        .with("proposal", id)
        .with("kind", kind)
        .with("change", hex(change_sha256))
}

/// A history search or detail view.
pub(crate) fn history(user: &UserId) -> AuditEvent {
    AuditEvent::new(EventKind::HistorySearched, user.to_actor())
}

/// Access to recorded content.
pub(crate) fn content(user: &UserId, stage: &str, target: &str, proposal: &str) -> AuditEvent {
    AuditEvent::new(EventKind::ContentRead, user.to_actor())
        .with("stage", stage)
        .with("target", target)
        .with("proposal", proposal)
}
