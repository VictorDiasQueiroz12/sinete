//! Time-based one-time passwords (RFC 6238, on HOTP from RFC 4226).
//!
//! Sinete issues SHA-1, 6-digit, 30-second codes: what every authenticator
//! app supports. Verification accepts the current step and one step on
//! either side (clock skew) and returns the step that matched, so the store
//! can refuse any step not later than the last one accepted: each code works
//! once, even within its own 30 seconds.
//!
//! Secrets are 20 random bytes (160 bits, RFC 4226 §4), kept in
//! [`Zeroizing`] buffers and stored only sealed with the console's KEK.

use std::fmt::Write as _;

use aws_lc_rs::hmac;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::store::{RandomError, constant_time_eq, fill_random};

/// Seconds per time step.
pub const STEP_SECS: u64 = 30;
/// Digits per code.
pub const DIGITS: u32 = 6;
/// Steps accepted on either side of the current one.
pub const SKEW_STEPS: u64 = 1;
/// Length of generated secrets, in bytes.
pub const SECRET_LEN: usize = 20;

/// The HMAC of the HOTP construction. Only [`Algorithm::Sha1`] is issued;
/// the others exist for the RFC 6238 test vectors and imported secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1 (the default of every authenticator app).
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }
}

/// A TOTP shared secret. Never printed.
pub struct TotpSecret(Zeroizing<Vec<u8>>);

impl TotpSecret {
    /// Generates a fresh random secret.
    ///
    /// # Errors
    ///
    /// Fails if the system random number generator fails.
    pub fn generate() -> Result<Self, RandomError> {
        let mut bytes = Zeroizing::new(vec![0u8; SECRET_LEN]);
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wraps secret bytes (for example after unsealing them).
    #[must_use]
    pub fn from_bytes(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// The raw secret, to seal it for storage.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The secret in RFC 4648 base32 without padding, as authenticator apps
    /// expect it.
    #[must_use]
    pub fn to_base32(&self) -> SecretString {
        SecretString::from(base32(&self.0))
    }

    /// The `otpauth://` URI to enroll this secret in an authenticator app.
    #[must_use]
    pub fn otpauth_uri(&self, issuer: &str, account: &str) -> SecretString {
        let label = format!("{}:{}", percent(issuer), percent(account));
        SecretString::from(format!(
            "otpauth://totp/{label}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
            self.to_base32().expose_secret(),
            percent(issuer)
        ))
    }
}

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret(<redacted>)")
    }
}

/// The time step containing `unix_secs`.
#[must_use]
pub fn step_at(unix_secs: u64) -> u64 {
    unix_secs / STEP_SECS
}

/// HOTP value (RFC 4226 §5.3) of `counter` with `digits` digits.
#[must_use]
pub fn hotp(secret: &[u8], counter: u64, digits: u32, algorithm: Algorithm) -> u32 {
    let key = hmac::Key::new(algorithm.hmac(), secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let mac = tag.as_ref();
    // Dynamic truncation: the low nibble of the last byte picks 4 bytes.
    let offset = usize::from(mac.last().copied().unwrap_or(0) & 0x0f);
    let word = mac
        .get(offset..offset + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_be_bytes);
    let modulus = 10u32.saturating_pow(digits.min(9));
    (word & 0x7fff_ffff) % modulus
}

/// The code for step `step`, zero-padded to `digits`.
#[must_use]
pub fn code_at(secret: &[u8], step: u64, digits: u32, algorithm: Algorithm) -> Zeroizing<String> {
    let value = hotp(secret, step, digits, algorithm);
    let width = usize::try_from(digits).unwrap_or(6);
    Zeroizing::new(format!("{value:0width$}"))
}

/// Checks `code` against the steps around `now_step` (±[`SKEW_STEPS`]) and
/// returns the matching step, comparing in constant time. Codes that are not
/// exactly [`DIGITS`] ASCII digits are refused without computing anything.
/// The caller must still refuse a step that is not later than the last one
/// accepted.
#[must_use]
pub fn verify(secret: &TotpSecret, code: &SecretString, now_step: u64) -> Option<u64> {
    let code = code.expose_secret().trim();
    let digits = usize::try_from(DIGITS).unwrap_or(6);
    if code.len() != digits || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let first = now_step.saturating_sub(SKEW_STEPS);
    let last = now_step.saturating_add(SKEW_STEPS);
    let mut matched = None;
    // Check every candidate so timing does not depend on which one matched.
    for step in first..=last {
        let expected = code_at(secret.expose(), step, DIGITS, Algorithm::Sha1);
        if constant_time_eq(expected.as_bytes(), code.as_bytes()) && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

/// RFC 4648 base32, upper case, no padding.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
pub(crate) fn percent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B: the seeds are ASCII "1234567890" repeated to the
    // HMAC's key length, codes are 8 digits.
    const SHA1_SEED: &[u8] = b"12345678901234567890";
    const SHA256_SEED: &[u8] = b"12345678901234567890123456789012";
    const SHA512_SEED: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc6238_test_vectors() {
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (t, sha1, sha256, sha512) in vectors {
            let step = step_at(t);
            assert_eq!(*code_at(SHA1_SEED, step, 8, Algorithm::Sha1), sha1, "{t}");
            assert_eq!(
                *code_at(SHA256_SEED, step, 8, Algorithm::Sha256),
                sha256,
                "{t}"
            );
            assert_eq!(
                *code_at(SHA512_SEED, step, 8, Algorithm::Sha512),
                sha512,
                "{t}"
            );
        }
    }

    #[test]
    fn rfc4226_hotp_vectors() {
        let expected = [
            755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871,
            520_489,
        ];
        for (counter, want) in expected.into_iter().enumerate() {
            assert_eq!(hotp(SHA1_SEED, counter as u64, 6, Algorithm::Sha1), want);
        }
    }

    #[test]
    fn verify_accepts_one_step_of_skew_only() {
        let secret = TotpSecret::from_bytes(Zeroizing::new(SHA1_SEED.to_vec()));
        let now = 1_000_000;
        let code =
            |step| SecretString::from(code_at(SHA1_SEED, step, 6, Algorithm::Sha1).to_string());
        assert_eq!(verify(&secret, &code(now), now), Some(now));
        assert_eq!(verify(&secret, &code(now - 1), now), Some(now - 1));
        assert_eq!(verify(&secret, &code(now + 1), now), Some(now + 1));
        assert_eq!(verify(&secret, &code(now - 2), now), None);
        assert_eq!(verify(&secret, &code(now + 2), now), None);
        assert_eq!(verify(&secret, &SecretString::from("12345"), now), None);
        assert_eq!(verify(&secret, &SecretString::from("12345a"), now), None);
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        let secret = TotpSecret::from_bytes(Zeroizing::new(SHA1_SEED.to_vec()));
        assert_eq!(
            secret.to_base32().expose_secret(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let uri = secret.otpauth_uri("Sinete", "ana@example.com");
        assert!(
            uri.expose_secret()
                .starts_with("otpauth://totp/Sinete:ana%40example.com?secret=GEZD")
        );
        assert_eq!(format!("{secret:?}"), "TotpSecret(<redacted>)");
    }
}
