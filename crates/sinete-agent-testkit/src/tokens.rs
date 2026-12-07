//! The device session tokens the fake Console issues.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// What the Console issued. Clones share one book.
#[derive(Clone, Default)]
pub struct Tokens {
    entries: Arc<Mutex<Vec<String>>>,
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
    fn lock(&self) -> MutexGuard<'_, Vec<String>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issues `prefix` followed by 32 random bytes in base64url.
    pub fn issue(&self, prefix: &str) -> String {
        let mut bytes = [0_u8; 32];
        rand::fill(&mut bytes).unwrap();
        let token = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes));
        self.lock().push(token.clone());
        token
    }

    /// Every token issued so far.
    pub fn issued(&self) -> Vec<String> {
        self.lock().clone()
    }
}

/// How long tokens live by default, as the Console reports it.
pub const DEFAULT_TTL: Duration = Duration::from_secs(600);
