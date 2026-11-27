//! Shared plumbing for the storage traits.
//!
//! The console reaches Postgres only through traits (`SessionStore`,
//! `UserDirectory`, `HistoryLog`, ...). `sinete-db` implements them with sqlx;
//! this crate ships in-memory implementations for tests and development.

use std::future::Future;
use std::pin::Pin;

/// A boxed, sendable future. Storage traits return it so they stay
/// object safe and can be shared as `Arc<dyn Trait>`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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

/// Failure of the system random number generator.
#[derive(Debug, thiserror::Error)]
#[error("system random number generator failed")]
pub struct RandomError;

/// Fills `buf` with cryptographically secure random bytes.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), RandomError> {
    aws_lc_rs::rand::fill(buf).map_err(|_| RandomError)
}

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

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Constant-time equality of two byte strings.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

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
