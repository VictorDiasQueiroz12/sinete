//! Console users, as seen by the login flow.

use std::fmt;
use std::sync::RwLock;

use sinete_core::id::ActorId;

use crate::auth::password::PasswordHash;
use crate::store::{BoxFuture, StoreError};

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

/// A console user.
#[derive(Clone, Debug)]
pub struct UserRecord {
    /// Stable id.
    pub id: UserId,
    /// Login e-mail, normalized with [`normalize_email`].
    pub email: String,
    /// Name shown in the UI.
    pub display_name: String,
    /// Argon2id hash, if the user may sign in with a password.
    pub password: Option<PasswordHash>,
    /// Disabled users cannot sign in.
    pub enabled: bool,
}

/// Normalizes an e-mail for lookup: trimmed, ASCII lower-case.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Read access to console users. Implemented on Postgres by `sinete-db`.
pub trait UserDirectory: Send + Sync {
    /// Finds a user by normalized e-mail.
    fn find_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>>;

    /// Finds a user by id.
    fn find_by_id<'a>(
        &'a self,
        id: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>>;
}

/// In-memory [`UserDirectory`] for tests and development.
#[derive(Default)]
pub struct InMemoryUserDirectory {
    users: RwLock<Vec<UserRecord>>,
}

impl InMemoryUserDirectory {
    /// Creates an empty directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a user (matched by id).
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn insert(&self, mut user: UserRecord) -> Result<(), StoreError> {
        user.email = normalize_email(&user.email);
        let mut users = self.users.write().map_err(|_| StoreError::poisoned())?;
        users.retain(|u| u.id != user.id);
        users.push(user);
        Ok(())
    }

    fn find(&self, pred: impl Fn(&UserRecord) -> bool) -> Result<Option<UserRecord>, StoreError> {
        let users = self.users.read().map_err(|_| StoreError::poisoned())?;
        Ok(users.iter().find(|u| pred(u)).cloned())
    }
}

impl UserDirectory for InMemoryUserDirectory {
    fn find_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        let result = self.find(|u| u.email == email);
        Box::pin(async move { result })
    }

    fn find_by_id<'a>(
        &'a self,
        id: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>> {
        let result = self.find(|u| &u.id == id);
        Box::pin(async move { result })
    }
}
