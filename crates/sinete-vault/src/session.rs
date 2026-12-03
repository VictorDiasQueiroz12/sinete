//! Who is asking: the vault verifies every Sinete session token itself and
//! never trusts the edge's word for the user.

use std::collections::HashMap;
use std::future::Future;
use std::sync::RwLock;

use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;

/// A verified session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// User id.
    pub user: String,
    /// The user's groups.
    pub groups: Vec<String>,
    /// Login method, such as `passkey` or `oidc`.
    pub auth_method: String,
    /// Whether the login proved a second factor.
    pub mfa: bool,
    /// When the user last authenticated.
    pub authenticated_at: OffsetDateTime,
}

/// Why a session could not be verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The token is missing, unknown, expired or revoked. Answered with
    /// `UNAUTHENTICATED`.
    #[error("invalid session")]
    Invalid,
    /// The session backend failed or is unreachable. Answered with
    /// `UNAVAILABLE`, so callers do not log the user out over an outage.
    #[error("session backend unavailable")]
    Unavailable,
}

/// Verifies session tokens.
pub trait SessionVerifier: Send + Sync + 'static {
    /// The session for `token`. Implementations must not log the token.
    fn verify(
        &self,
        token: &SecretString,
    ) -> impl Future<Output = Result<Session, SessionError>> + Send;
}

/// CLI guard until the edge issues user sessions verifiable by the vault.
pub(crate) struct UnavailableSessions;

impl SessionVerifier for UnavailableSessions {
    fn verify(
        &self,
        _token: &SecretString,
    ) -> impl Future<Output = Result<Session, SessionError>> + Send {
        std::future::ready(Err(SessionError::Unavailable))
    }
}

/// **Tests and development only.** Sessions in process memory, by token.
#[derive(Default)]
pub struct InMemorySessions {
    sessions: RwLock<HashMap<String, Session>>,
}

impl std::fmt::Debug for InMemorySessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InMemorySessions")
    }
}

impl InMemorySessions {
    /// No sessions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a session for `token`.
    ///
    /// # Errors
    ///
    /// Fails only if the lock was poisoned.
    pub fn insert(&self, token: &SecretString, session: Session) -> Result<(), SessionError> {
        self.sessions
            .write()
            .map_err(|_| SessionError::Unavailable)?
            .insert(token.expose_secret().to_owned(), session);
        Ok(())
    }
}

impl SessionVerifier for InMemorySessions {
    fn verify(
        &self,
        token: &SecretString,
    ) -> impl Future<Output = Result<Session, SessionError>> + Send {
        let token = token.expose_secret();
        let result = if token.is_empty() {
            Err(SessionError::Invalid)
        } else {
            self.sessions
                .read()
                .map_err(|_| SessionError::Unavailable)
                .and_then(|s| s.get(token).cloned().ok_or(SessionError::Invalid))
        };
        std::future::ready(result)
    }
}
