//! One-time codes as the second factor after a password or a single-factor
//! SSO login (ADR 0006: never a password alone). Passkeys, the other second
//! factor, are in [`crate::auth::passkeys`] and [`crate::auth::webauthn`].
//!
//! Production uses TOTP ([`crate::auth::totp`]) with secrets sealed by the
//! KEK in Postgres ([`crate::postgres`]); [`InMemoryTotp`] is the same logic
//! in memory. [`NoSecondFactor`] rejects everything and [`StaticCodes`] is a
//! fixed-code double for tests and the demo.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use sinete_core::audit::{AuditEvent, EventKind};
use zeroize::Zeroizing;

use crate::auth::UserId;
use crate::auth::totp::{self, TotpSecret};
use crate::store::{BoxFuture, StoreError, constant_time_eq};

/// Whether a user has TOTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpStatus {
    /// No secret.
    None,
    /// A secret was issued but not confirmed with a code yet.
    Pending,
    /// Confirmed and in use.
    Active,
}

/// The current RFC 6238 time step.
#[must_use]
pub fn current_step() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    totp::step_at(now)
}

/// Verifies one-time codes, and enrolls TOTP secrets.
pub trait SecondFactor: Send + Sync {
    /// Checks a one-time code for `user`. Implementations compare in
    /// constant time and refuse a code whose time step is not later than the
    /// last one accepted (each code works once).
    fn verify_code<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Whether `user` has TOTP.
    fn totp_status<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<TotpStatus, StoreError>> {
        let _ = user;
        Box::pin(async { Ok(TotpStatus::None) })
    }

    /// Issues a new, unconfirmed secret for `user` and returns it, once, to
    /// show to the user. `None` if enrollment is not supported or a
    /// confirmed secret exists.
    fn start_totp<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<TotpSecret>, StoreError>> {
        let _ = user;
        Box::pin(async { Ok(None) })
    }

    /// Confirms the pending secret with a valid code and records `event` in
    /// the same transaction.
    fn confirm_totp<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let _ = (user, code, event);
        Box::pin(async { Ok(false) })
    }
}

/// Rejects every code.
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

struct TotpEntry {
    secret: Zeroizing<Vec<u8>>,
    confirmed: bool,
    last_step: u64,
}

/// TOTP in memory: real RFC 6238 codes with replay protection, secrets lost
/// on restart. For tests and development.
#[derive(Default)]
pub struct InMemoryTotp {
    entries: Mutex<HashMap<UserId, TotpEntry>>,
    recorded: Mutex<Vec<EventKind>>,
}

impl InMemoryTotp {
    /// No secrets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a confirmed secret for `user`.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn set(&self, user: UserId, secret: &[u8]) -> Result<(), StoreError> {
        self.entries
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .insert(
                user,
                TotpEntry {
                    secret: Zeroizing::new(secret.to_vec()),
                    confirmed: true,
                    last_step: 0,
                },
            );
        Ok(())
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

    fn check(&self, user: &UserId, code: &SecretString, confirm: bool) -> Result<bool, StoreError> {
        let mut entries = self.entries.lock().map_err(|_| StoreError::poisoned())?;
        let Some(entry) = entries.get_mut(user) else {
            return Ok(false);
        };
        if entry.confirmed == confirm {
            return Ok(false);
        }
        let secret = TotpSecret::from_bytes(entry.secret.clone());
        match totp::verify(&secret, code, current_step()) {
            Some(step) if step > entry.last_step => {
                entry.last_step = step;
                entry.confirmed = true;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

impl SecondFactor for InMemoryTotp {
    fn verify_code<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let r = self.check(user, code, false);
        Box::pin(async move { r })
    }

    fn totp_status<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<TotpStatus, StoreError>> {
        let r = self
            .entries
            .lock()
            .map_err(|_| StoreError::poisoned())
            .map(|e| match e.get(user) {
                None => TotpStatus::None,
                Some(e) if e.confirmed => TotpStatus::Active,
                Some(_) => TotpStatus::Pending,
            });
        Box::pin(async move { r })
    }

    fn start_totp<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<Option<TotpSecret>, StoreError>> {
        let r = (|| {
            let mut entries = self.entries.lock().map_err(|_| StoreError::poisoned())?;
            if entries.get(user).is_some_and(|e| e.confirmed) {
                return Ok(None);
            }
            let secret = TotpSecret::generate()
                .map_err(|_| StoreError::new("random number generator failed"))?;
            entries.insert(
                user.clone(),
                TotpEntry {
                    secret: Zeroizing::new(secret.expose().to_vec()),
                    confirmed: false,
                    last_step: 0,
                },
            );
            Ok(Some(secret))
        })();
        Box::pin(async move { r })
    }

    fn confirm_totp<'a>(
        &'a self,
        user: &'a UserId,
        code: &'a SecretString,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let r = self.check(user, code, true).and_then(|ok| {
            if ok {
                self.recorded
                    .lock()
                    .map_err(|_| StoreError::poisoned())?
                    .push(event.kind());
            }
            Ok(ok)
        });
        Box::pin(async move { r })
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

    fn totp_status<'a>(
        &'a self,
        user: &'a UserId,
    ) -> BoxFuture<'a, Result<TotpStatus, StoreError>> {
        let r = self
            .codes
            .lock()
            .map_err(|_| StoreError::poisoned())
            .map(|c| {
                if c.contains_key(user) {
                    TotpStatus::Active
                } else {
                    TotpStatus::None
                }
            });
        Box::pin(async move { r })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sinete_core::id::ActorId;

    fn event() -> AuditEvent {
        AuditEvent::new(EventKind::RuleChanged, ActorId::new("user:a"))
    }

    #[tokio::test]
    async fn in_memory_totp_enrolls_and_refuses_replays() {
        let f = InMemoryTotp::new();
        let u = UserId::new("user:a");
        assert_eq!(f.totp_status(&u).await.unwrap(), TotpStatus::None);
        let secret = f.start_totp(&u).await.unwrap().unwrap();
        assert_eq!(f.totp_status(&u).await.unwrap(), TotpStatus::Pending);
        let code = |s: u64| {
            SecretString::from(
                totp::code_at(secret.expose(), s, 6, totp::Algorithm::Sha1).to_string(),
            )
        };
        let now = current_step();
        // Not usable for login before confirmation.
        assert!(!f.verify_code(&u, &code(now)).await.unwrap());
        assert!(f.confirm_totp(&u, &code(now), event()).await.unwrap());
        assert_eq!(f.totp_status(&u).await.unwrap(), TotpStatus::Active);
        assert!(
            f.start_totp(&u).await.unwrap().is_none(),
            "no silent re-enrollment"
        );
        // The confirming step cannot be replayed; the next one works once.
        assert!(!f.verify_code(&u, &code(now)).await.unwrap());
        assert!(f.verify_code(&u, &code(now + 1)).await.unwrap());
        assert!(!f.verify_code(&u, &code(now + 1)).await.unwrap());
        assert_eq!(f.recorded().unwrap(), vec![EventKind::RuleChanged]);
    }
}
