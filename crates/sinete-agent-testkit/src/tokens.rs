//! The device session tokens the fake Console issues and the fake Edge
//! accepts.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

struct Entry {
    token: String,
    /// The Edge knows this token.
    registered: bool,
    expired: bool,
}

/// What the Console issued and what the Edge accepts. Clones share one book.
#[derive(Clone, Default)]
pub struct Tokens {
    entries: Arc<Mutex<Vec<Entry>>>,
}

impl Tokens {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issues `prefix` followed by 32 random bytes in base64url. When
    /// `registered` is false the Edge does not know the token: it is a
    /// wrong token as far as the Edge can tell.
    pub fn issue(&self, prefix: &str, registered: bool) -> String {
        let mut bytes = [0_u8; 32];
        rand::fill(&mut bytes).unwrap();
        let token = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes));
        self.lock().push(Entry {
            token: token.clone(),
            registered,
            expired: false,
        });
        token
    }

    /// Every token issued so far.
    pub fn issued(&self) -> Vec<String> {
        self.lock()
            .iter()
            .map(|entry| entry.token.clone())
            .collect()
    }

    /// Whether the Edge accepts `token` now.
    pub fn is_valid(&self, token: &str) -> bool {
        self.lock()
            .iter()
            .any(|entry| entry.token == token && entry.registered && !entry.expired)
    }

    /// Makes every issued token expired for the Edge (the agent's own clock
    /// is not touched).
    pub fn expire_all(&self) {
        for entry in &mut *self.lock() {
            entry.expired = true;
        }
    }

    /// Makes the Edge forget every issued token, as when the device is
    /// revoked.
    pub fn revoke_all(&self) {
        for entry in &mut *self.lock() {
            entry.registered = false;
        }
    }
}

/// How long tokens live by default, as the Console reports it.
pub const DEFAULT_TTL: Duration = Duration::from_secs(600);
