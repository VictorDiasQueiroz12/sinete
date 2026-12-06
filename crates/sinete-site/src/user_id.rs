//! The id of a console user.

use std::fmt;

use sinete_core::id::ActorId;

/// Stable id of a console user, such as `user:maria.souza`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    /// Wraps a user id.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The ledger actor for this user.
    #[must_use]
    pub fn to_actor(&self) -> ActorId {
        ActorId::new(self.0.clone())
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UserId").field(&self.0).finish()
    }
}
