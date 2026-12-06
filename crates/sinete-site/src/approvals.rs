//! A signed approval of a change, as sent to the vault.

use crate::user_id::UserId;
use crate::webauthn::Assertion;

/// An approver's signature over a change.
#[derive(Clone)]
pub struct SignedApproval {
    /// Approver.
    pub approver: UserId,
    /// The verified assertion.
    pub assertion: Assertion,
}
