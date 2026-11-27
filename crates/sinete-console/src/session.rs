//! Server-side sessions.
//!
//! The browser holds only an opaque random id in the `__Host-sinete_session`
//! cookie (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`).
//! Stores key sessions by the SHA-256 of that id, so a leaked sessions table
//! cannot be replayed as cookies. Each session carries its own CSRF token
//! (synchronizer token pattern) and an [`AuthState`]: a password alone never
//! yields an [`AuthState::Authenticated`] session.
//!
//! Ids are rotated on every privilege change (password accepted, second
//! factor accepted): the old session is removed and a new one is created.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use axum::http::{HeaderMap, HeaderValue, header};
use zeroize::Zeroizing;

use crate::auth::UserId;
use crate::store::{
    BoxFuture, RandomError, StoreError, constant_time_eq, fill_random, hex, sha256,
};

/// Name of the session cookie. The `__Host-` prefix makes browsers refuse it
/// unless it is `Secure`, has `Path=/` and no `Domain`, so a sibling
/// subdomain cannot plant or overwrite it.
pub const SESSION_COOKIE: &str = "__Host-sinete_session";

/// Random bytes in a session id and in a CSRF token.
const TOKEN_BYTES: usize = 32;

/// Generates a fresh hex-encoded random token.
fn random_token() -> Result<Zeroizing<String>, RandomError> {
    let mut buf = Zeroizing::new([0u8; TOKEN_BYTES]);
    fill_random(buf.as_mut())?;
    Ok(Zeroizing::new(hex(buf.as_ref())))
}

/// Whether `s` has the exact shape of a token produced by [`random_token`].
fn is_token_shape(s: &str) -> bool {
    s.len() == TOKEN_BYTES * 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The opaque session id sent to the browser. Never logged; `Debug` is
/// redacted.
pub struct SessionId(Zeroizing<String>);

impl SessionId {
    /// Generates a new random id.
    ///
    /// # Errors
    ///
    /// Fails if the system random number generator fails.
    pub fn generate() -> Result<Self, RandomError> {
        random_token().map(Self)
    }

    /// Parses an id received in a cookie. Anything that is not exactly the
    /// shape of a generated id is rejected before it reaches the store.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        is_token_shape(value).then(|| Self(Zeroizing::new(value.to_owned())))
    }

    /// The key under which stores keep this session.
    #[must_use]
    pub fn key(&self) -> SessionKey {
        SessionKey(sha256(self.0.as_bytes()))
    }

    /// The `Set-Cookie` value that hands this id to the browser. The header
    /// value is marked sensitive so HTTP/2 encoders never index it.
    pub(crate) fn set_cookie(&self) -> HeaderValue {
        let mut value = HeaderValue::from_str(&format!(
            "{SESSION_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Strict",
            self.0.as_str()
        ))
        .unwrap_or_else(|_| clear_cookie());
        value.set_sensitive(true);
        value
    }

    /// Reads the session id from the request's `Cookie` headers.
    ///
    /// Returns `None` if the cookie is missing, malformed, or present more
    /// than once (an attempt at cookie tossing).
    pub(crate) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut found = None;
        for value in headers.get_all(header::COOKIE) {
            let Ok(value) = value.to_str() else { continue };
            for pair in value.split(';') {
                let Some((name, v)) = pair.trim().split_once('=') else {
                    continue;
                };
                if name == SESSION_COOKIE {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(v);
                }
            }
        }
        found.and_then(Self::parse)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(<redacted>)")
    }
}

/// The `Set-Cookie` value that deletes the session cookie.
pub(crate) fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-sinete_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// SHA-256 of a [`SessionId`]: the primary key in session stores.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    /// The raw digest, for storage.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey(<redacted>)")
    }
}

/// Per-session CSRF token (synchronizer token pattern). Sent by htmx in the
/// `X-CSRF-Token` header (`hx-headers` on `<body>`) and by plain forms in the
/// `_csrf` field.
#[derive(Clone)]
pub struct CsrfToken(Zeroizing<String>);

impl CsrfToken {
    /// Generates a new random token.
    ///
    /// # Errors
    ///
    /// Fails if the system random number generator fails.
    pub fn generate() -> Result<Self, RandomError> {
        random_token().map(Self)
    }

    /// Rebuilds a token loaded from a store.
    #[must_use]
    pub fn from_stored(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The token text, to embed in the page served to the session's owner
    /// and to persist in the store.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Constant-time check of a token received with a request.
    #[must_use]
    pub fn verify(&self, candidate: &str) -> bool {
        constant_time_eq(self.0.as_bytes(), candidate.as_bytes())
    }
}

impl fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CsrfToken(<redacted>)")
    }
}

/// What a session is allowed to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthState {
    /// Not signed in. Exists so the login form has a CSRF token.
    Anonymous,
    /// The password was accepted; a second factor is still required. Grants
    /// access to nothing but the second-factor form.
    PendingSecondFactor {
        /// The user who passed the first factor.
        user: UserId,
        /// When the password was accepted.
        started_at: SystemTime,
        /// Wrong second-factor codes entered so far.
        failed_attempts: u32,
    },
    /// Fully signed in with two factors.
    Authenticated {
        /// The signed-in user.
        user: UserId,
    },
}

/// A server-side session.
#[derive(Clone, Debug)]
pub struct Session {
    /// Store key (SHA-256 of the cookie id).
    pub key: SessionKey,
    /// CSRF token bound to this session.
    pub csrf: CsrfToken,
    /// Authentication state.
    pub state: AuthState,
    /// Creation time; the absolute timeout counts from here.
    pub created_at: SystemTime,
    /// Last request; the idle timeout counts from here.
    pub last_seen_at: SystemTime,
}

impl Session {
    /// Creates a new session with a fresh id and CSRF token. Returns the id
    /// (for the cookie) and the session (for the store).
    ///
    /// # Errors
    ///
    /// Fails if the system random number generator fails.
    pub fn create(state: AuthState, now: SystemTime) -> Result<(SessionId, Self), RandomError> {
        let id = SessionId::generate()?;
        let session = Self {
            key: id.key(),
            csrf: CsrfToken::generate()?,
            state,
            created_at: now,
            last_seen_at: now,
        };
        Ok((id, session))
    }
}

/// Session lifetimes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    /// A session unused for this long expires.
    pub idle_timeout: Duration,
    /// A session expires this long after creation, however active.
    pub absolute_timeout: Duration,
    /// Time allowed between the password and the second factor.
    pub second_factor_timeout: Duration,
    /// Wrong second-factor codes allowed before the pending session is
    /// destroyed.
    pub max_second_factor_attempts: u32,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_mins(15),
            absolute_timeout: Duration::from_hours(8),
            second_factor_timeout: Duration::from_mins(5),
            max_second_factor_attempts: 5,
        }
    }
}

impl SessionPolicy {
    /// Whether `session` has expired at `now`. A clock that moved backwards
    /// counts as no time elapsed.
    #[must_use]
    pub fn is_expired(&self, session: &Session, now: SystemTime) -> bool {
        let elapsed = |t: SystemTime| now.duration_since(t).unwrap_or(Duration::ZERO);
        if elapsed(session.last_seen_at) > self.idle_timeout
            || elapsed(session.created_at) > self.absolute_timeout
        {
            return true;
        }
        match &session.state {
            AuthState::PendingSecondFactor { started_at, .. } => {
                elapsed(*started_at) > self.second_factor_timeout
            }
            AuthState::Anonymous | AuthState::Authenticated { .. } => false,
        }
    }
}

/// Persistent storage of sessions. Implemented on Postgres by `sinete-db`.
pub trait SessionStore: Send + Sync {
    /// Inserts a new session.
    fn insert(&self, session: Session) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Loads a session by key.
    fn get(&self, key: SessionKey) -> BoxFuture<'_, Result<Option<Session>, StoreError>>;

    /// Replaces a stored session (state, last use). Does nothing if it no
    /// longer exists.
    fn update(&self, session: Session) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Removes a session. Removing a missing session is not an error.
    fn remove(&self, key: SessionKey) -> BoxFuture<'_, Result<(), StoreError>>;
}

/// In-memory [`SessionStore`] for tests and development. Not shared between
/// processes and lost on restart.
#[derive(Default)]
pub struct InMemorySessionStore {
    sessions: Mutex<HashMap<SessionKey, Session>>,
}

impl InMemorySessionStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored sessions.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn len(&self) -> Result<usize, StoreError> {
        Ok(self
            .sessions
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .len())
    }

    /// Whether the store is empty.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn is_empty(&self) -> Result<bool, StoreError> {
        self.len().map(|n| n == 0)
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut HashMap<SessionKey, Session>) -> T,
    ) -> Result<T, StoreError> {
        let mut map = self.sessions.lock().map_err(|_| StoreError::poisoned())?;
        Ok(f(&mut map))
    }
}

impl SessionStore for InMemorySessionStore {
    fn insert(&self, session: Session) -> BoxFuture<'_, Result<(), StoreError>> {
        let result = self.with(|m| {
            m.insert(session.key, session);
        });
        Box::pin(async move { result })
    }

    fn get(&self, key: SessionKey) -> BoxFuture<'_, Result<Option<Session>, StoreError>> {
        let result = self.with(|m| m.get(&key).cloned());
        Box::pin(async move { result })
    }

    fn update(&self, session: Session) -> BoxFuture<'_, Result<(), StoreError>> {
        let result = self.with(|m| {
            if let Some(slot) = m.get_mut(&session.key) {
                *slot = session;
            }
        });
        Box::pin(async move { result })
    }

    fn remove(&self, key: SessionKey) -> BoxFuture<'_, Result<(), StoreError>> {
        let result = self.with(|m| {
            m.remove(&key);
        });
        Box::pin(async move { result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_at(state: AuthState, t: SystemTime) -> Session {
        Session::create(state, t).unwrap().1
    }

    #[test]
    fn ids_are_random_and_well_formed() {
        let a = SessionId::generate().unwrap();
        let b = SessionId::generate().unwrap();
        assert_ne!(a.key(), b.key());
        assert!(SessionId::parse(&a.0).is_some());
        assert!(SessionId::parse("short").is_none());
        assert!(SessionId::parse(&"G".repeat(64)).is_none());
        assert_eq!(format!("{a:?}"), "SessionId(<redacted>)");
    }

    #[test]
    fn duplicate_cookie_is_rejected() {
        let id = SessionId::generate().unwrap();
        let mut headers = HeaderMap::new();
        let cookie = format!("{SESSION_COOKIE}={}", id.0.as_str());
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        assert!(SessionId::from_headers(&headers).is_some());
        headers.append(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        assert!(SessionId::from_headers(&headers).is_none());
    }

    #[test]
    fn idle_and_absolute_timeouts_apply() {
        let policy = SessionPolicy::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut s = session_at(AuthState::Anonymous, t0);
        assert!(!policy.is_expired(&s, t0 + Duration::from_secs(60)));
        assert!(policy.is_expired(&s, t0 + policy.idle_timeout + Duration::from_secs(1)));

        // Active all the time, but past the absolute limit.
        s.last_seen_at = t0 + policy.absolute_timeout;
        assert!(policy.is_expired(&s, t0 + policy.absolute_timeout + Duration::from_secs(1)));
    }

    #[test]
    fn pending_second_factor_expires_quickly() {
        let policy = SessionPolicy::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let s = session_at(
            AuthState::PendingSecondFactor {
                user: UserId::new("user:a"),
                started_at: t0,
                failed_attempts: 0,
            },
            t0,
        );
        let later = t0 + policy.second_factor_timeout + Duration::from_secs(1);
        assert!(policy.is_expired(&s, later));
    }

    #[test]
    fn csrf_token_verifies_only_itself() {
        let t = CsrfToken::generate().unwrap();
        assert!(t.verify(t.expose()));
        assert!(!t.verify(CsrfToken::generate().unwrap().expose()));
        assert!(!t.verify(""));
    }
}
