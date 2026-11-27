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

/// The token is missing, unknown, expired or revoked.
#[derive(Debug, thiserror::Error)]
#[error("invalid session")]
pub struct SessionError;

/// Verifies session tokens.
pub trait SessionVerifier: Send + Sync + 'static {
    /// The session for `token`. Implementations must not log the token.
    fn verify(
        &self,
        token: &SecretString,
    ) -> impl Future<Output = Result<Session, SessionError>> + Send;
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
            .map_err(|_| SessionError)?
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
            Err(SessionError)
        } else {
            self.sessions
                .read()
                .map_err(|_| SessionError)
                .and_then(|s| s.get(token).cloned().ok_or(SessionError))
        };
        std::future::ready(result)
    }
}
