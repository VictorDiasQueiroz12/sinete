//! Storage of registered passkeys (public keys only).

use std::sync::Mutex;

use sinete_core::audit::{AuditEvent, EventKind};
use time::OffsetDateTime;

use crate::auth::UserId;
use crate::store::{BoxFuture, StoreError};

/// A registered passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPasskey {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// Owner.
    pub user: UserId,
    /// `COSE_Key` as registered (what the vault verifies approvals with).
    pub cose_key: Vec<u8>,
    /// Uncompressed SEC1 P-256 point.
    pub public_key: Vec<u8>,
    /// Last signature counter seen.
    pub sign_count: u32,
    /// Authenticator model.
    pub aaguid: [u8; 16],
    /// Name given by the user.
    pub label: String,
    /// Registration time.
    pub created_at: OffsetDateTime,
    /// Last use.
    pub last_used_at: Option<OffsetDateTime>,
}

/// Passkeys of console users. Implemented on Postgres by
/// [`crate::postgres`].
pub trait PasskeyStore: Send + Sync {
    /// Passkeys of `user`, oldest first.
    fn for_user<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<Vec<StoredPasskey>, StoreError>>;

    /// The passkey with this credential id.
    fn get<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>>;

    /// Stores a new passkey and records `event` in the same transaction.
    fn register(
        &self,
        passkey: StoredPasskey,
        event: AuditEvent,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Moves the counter from `seen` to `new` if it is still `seen`
    /// (compare and set). `false` means a concurrent use won: refuse.
    fn advance_counter<'a>(
        &'a self,
        credential_id: &'a [u8],
        seen: u32,
        new: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;
}

/// In-memory [`PasskeyStore`] for tests and development.
#[derive(Default)]
pub struct InMemoryPasskeys {
    items: Mutex<Vec<StoredPasskey>>,
    recorded: Mutex<Vec<EventKind>>,
}

impl InMemoryPasskeys {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a passkey without recording anything (seeding tests and the
    /// demo).
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn insert(&self, passkey: StoredPasskey) -> Result<(), StoreError> {
        self.with(|v| v.push(passkey))
    }

    /// Kinds of the events recorded so far.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn recorded(&self) -> Result<Vec<EventKind>, StoreError> {
        Ok(self
            .recorded
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .clone())
    }

    fn with<T>(&self, f: impl FnOnce(&mut Vec<StoredPasskey>) -> T) -> Result<T, StoreError> {
        let mut items = self.items.lock().map_err(|_| StoreError::poisoned())?;
        Ok(f(&mut items))
    }
}

impl PasskeyStore for InMemoryPasskeys {
    fn for_user<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<Vec<StoredPasskey>, StoreError>> {
        let r = self.with(|v| v.iter().filter(|p| &p.user == user).cloned().collect());
        Box::pin(async move { r })
    }

    fn get<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>> {
        let r = self.with(|v| v.iter().find(|p| p.credential_id == credential_id).cloned());
        Box::pin(async move { r })
    }

    fn register(
        &self,
        passkey: StoredPasskey,
        event: AuditEvent,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = self
            .with(|v| {
                if v.iter().any(|p| p.credential_id == passkey.credential_id) {
                    false
                } else {
                    v.push(passkey);
                    true
                }
            })
            .and_then(|added| {
                if added {
                    self.recorded
                        .lock()
                        .map_err(|_| StoreError::poisoned())?
                        .push(event.kind());
                    Ok(())
                } else {
                    Err(StoreError::new("credential already registered"))
                }
            });
        Box::pin(async move { r })
    }

    fn advance_counter<'a>(
        &'a self,
        credential_id: &'a [u8],
        seen: u32,
        new: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let r = self.with(|v| {
            match v
                .iter_mut()
                .find(|p| p.credential_id == credential_id && p.sign_count == seen)
            {
                Some(p) => {
                    p.sign_count = new;
                    p.last_used_at = Some(OffsetDateTime::now_utc());
                    true
                }
                None => false,
            }
        });
        Box::pin(async move { r })
    }
}
