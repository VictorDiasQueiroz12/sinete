//! Second factor after a password (ADR 0006: never a password alone).
//!
//! Stub: real TOTP (RFC 6238, with replay protection per time step) and
//! `WebAuthn` assertions land with `sinete-db`, which stores the secrets and
//! credentials. Until then [`NoSecondFactor`] rejects everything, so the
//! production binary cannot complete a password login at all.

use std::collections::HashMap;
use std::sync::Mutex;

use secrecy::{ExposeSecret, SecretString};

use crate::auth::UserId;
use crate::store::{BoxFuture, StoreError, constant_time_eq};

/// Verifies the second factor of a user who already passed the password.
pub trait SecondFactor: Send + Sync {
    /// Checks a one-time code (TOTP) for `user`. Implementations must compare
    /// in constant time and refuse a code already used in its time step.
    fn verify_code<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;
}

/// Rejects every code. The default until TOTP and passkeys are implemented.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSecondFactor;

impl SecondFactor for NoSecondFactor {
    fn verify_code<'a>(
        &'a self,
        _user: &'a UserId,
        _code: &'a SecretString,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }
}

/// Test double: one fixed code per user. Not a TOTP implementation; never
/// use it outside tests and local development.
#[derive(Default)]
pub struct StaticCodes {
    codes: Mutex<HashMap<UserId, SecretString>>,
}

impl StaticCodes {
    /// Creates an empty set of codes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the code accepted for `user`.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn set(&self, user: UserId, code: SecretString) -> Result<(), StoreError> {
        self.codes
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .insert(user, code);
        Ok(())
    }
}

impl SecondFactor for StaticCodes {
    fn verify_code<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let result = self
            .codes
            .lock()
            .map_err(|_| StoreError::poisoned())
            .map(|codes| {
                codes.get(user).is_some_and(|expected| {
                    constant_time_eq(
                        expected.expose_secret().as_bytes(),
                        code.expose_secret().as_bytes(),
                    )
                })
            });
        Box::pin(async move { result })
    }
}
