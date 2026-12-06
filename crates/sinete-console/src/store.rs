//! Shared plumbing for the storage traits.
//!
//! The console reaches Postgres only through traits (`SessionStore`,
//! `UserDirectory`, `HistoryLog`, ...). `sinete-db` implements them with sqlx;
//! this crate ships in-memory implementations for tests and development.

pub use sinete_custody_console::primitives::BoxFuture;

/// A storage backend failed.
///
/// The message describes the failure for operators. Implementations must
/// never put secrets or request data (passwords, tokens, e-mail addresses)
/// in it: it is logged.
#[derive(Debug, thiserror::Error)]
#[error("storage backend failed: {message}")]
pub struct StoreError {
    message: String,
}

impl StoreError {
    /// Creates an error with an operator-facing message free of secrets.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Error used when an in-memory store's lock was poisoned by a panic.
    pub(crate) fn poisoned() -> Self {
        Self::new("in-memory store lock poisoned")
    }
}

pub use sinete_custody_console::primitives::RandomError;
pub(crate) use sinete_custody_console::primitives::fill_random;

/// Lower-case hexadecimal encoding.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

pub(crate) use sinete_custody_console::primitives::{constant_time_eq, sha256};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn constant_time_eq_compares() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
