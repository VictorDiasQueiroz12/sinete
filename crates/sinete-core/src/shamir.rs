//! Shamir secret sharing over GF(2^8), for the unseal secret of a
//! [`crate::sealed_kek`] file.
//!
//! # Why our own implementation
//!
//! The Rust crates for this (`sharks`, `blahaj`, `vsss-rs`) are not audited,
//! `sharks` is unmaintained, and `vsss-rs` brings a large generic dependency
//! tree. The scheme itself is small and textbook, so it lives here, in one
//! file, with its tests:
//!
//! - The field is GF(2^8) with the AES polynomial `x^8 + x^4 + x^3 + x + 1`.
//!   Multiplication is a fixed eight-round shift-and-add with masks, and
//!   inversion is `a^254`: no lookup tables and no secret-dependent branches
//!   or memory accesses.
//! - Each secret byte gets its own random polynomial of degree `threshold -
//!   1` whose constant term is the byte. Coefficients come from the system
//!   CSPRNG. A share is the evaluation of every polynomial at a distinct,
//!   non-zero `x`.
//! - Reconstruction is Lagrange interpolation at `x = 0`.
//!
//! Shamir sharing gives secrecy (fewer than `threshold` shares say nothing
//! about the secret) but not integrity: a wrong share silently yields a wrong
//! secret. Integrity comes from the caller, which uses the result as a key
//! for authenticated encryption ([`crate::sealed_kek`] fails to open). Each
//! encoded share also carries the id of the split it belongs to and a
//! checksum, so a typo or a share from another split is rejected before
//! interpolation.
//!
//! Every buffer holding secret bytes or polynomial coefficients is zeroized.

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// Length of a share set id, in bytes.
pub const SET_ID_LEN: usize = 16;

const SHARE_FORMAT: u8 = 1;
const SHARE_PREFIX: &str = "sinete-share-1-";
const CHECKSUM_LEN: usize = 4;
// Fixed hash and AAD inputs of stored data, not versions: renaming them would stop existing data from verifying or opening.
const CHECKSUM_DOMAIN: &[u8] = b"sinete.share.v1";

/// Why splitting or combining failed. No variant carries secret data.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ShamirError {
    /// `threshold` must be at least 2 and at most `shares`, which is at most
    /// 255.
    #[error("invalid threshold {threshold} of {shares}")]
    InvalidParameters {
        /// Shares needed.
        threshold: u8,
        /// Shares created.
        shares: u8,
    },
    /// The secret is empty.
    #[error("empty secret")]
    EmptySecret,
    /// The random number generator failed.
    #[error("random number generator failure")]
    Random,
    /// The text is not a share: wrong prefix, bad hex, bad length or a
    /// checksum mismatch (typo).
    #[error("malformed share")]
    Malformed,
    /// Fewer shares than the threshold.
    #[error("{have} shares, {need} needed")]
    NotEnoughShares {
        /// Distinct shares given.
        have: usize,
        /// The threshold.
        need: u8,
    },
    /// Shares from different splits, with different thresholds or lengths.
    #[error("shares do not belong together")]
    Mismatched,
    /// Two shares have the same `x` coordinate.
    #[error("duplicate share")]
    Duplicate,
}

/// One share of a secret. `Debug` shows only public fields.
#[derive(Clone)]
pub struct Share {
    set_id: [u8; SET_ID_LEN],
    threshold: u8,
    x: u8,
    y: Zeroizing<Vec<u8>>,
}

impl Share {
    /// Id of the split this share belongs to (public).
    #[must_use]
    pub fn set_id(&self) -> &[u8; SET_ID_LEN] {
        &self.set_id
    }

    /// Shares needed to rebuild the secret.
    #[must_use]
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The share's index (`x` coordinate), 1 to 255.
    #[must_use]
    pub fn index(&self) -> u8 {
        self.x
    }

    #[cfg(test)]
    pub(crate) fn y_mut(&mut self) -> &mut Vec<u8> {
        &mut self.y
    }

    /// Text form, to hand to one custodian:
    /// `sinete-share-1-<hex(format, set id, threshold, x, y, checksum)>`.
    /// The result is secret.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(Vec::with_capacity(
            3 + SET_ID_LEN + self.y.len() + CHECKSUM_LEN,
        ));
        raw.push(SHARE_FORMAT);
        raw.extend_from_slice(&self.set_id);
        raw.push(self.threshold);
        raw.push(self.x);
        raw.extend_from_slice(&self.y);
        let sum = checksum(&raw);
        raw.extend_from_slice(&sum);
        let mut out = Zeroizing::new(String::with_capacity(SHARE_PREFIX.len() + raw.len() * 2));
        out.push_str(SHARE_PREFIX);
        for b in raw.iter() {
            out.push(hex_digit(b >> 4));
            out.push(hex_digit(b & 0x0f));
        }
        out
    }

    /// Parses the text form. Surrounding whitespace is ignored.
    ///
    /// # Errors
    ///
    /// [`ShamirError::Malformed`] for anything that is not a well-formed
    /// share with a matching checksum.
    pub fn decode(text: &str) -> Result<Self, ShamirError> {
        let hex = text
            .trim()
            .strip_prefix(SHARE_PREFIX)
            .ok_or(ShamirError::Malformed)?;
        if !hex.len().is_multiple_of(2) {
            return Err(ShamirError::Malformed);
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
        for pair in hex.as_bytes().as_chunks::<2>().0 {
            let hi = hex_value(pair[0]).ok_or(ShamirError::Malformed)?;
            let lo = hex_value(pair[1]).ok_or(ShamirError::Malformed)?;
            raw.push((hi << 4) | lo);
        }
        let min = 3 + SET_ID_LEN + 1 + CHECKSUM_LEN;
        if raw.len() < min || raw[0] != SHARE_FORMAT {
            return Err(ShamirError::Malformed);
        }
        let (body, sum) = raw.split_at(raw.len() - CHECKSUM_LEN);
        if checksum(body).as_slice() != sum {
            return Err(ShamirError::Malformed);
        }
        let mut set_id = [0u8; SET_ID_LEN];
        set_id.copy_from_slice(&body[1..=SET_ID_LEN]);
        let threshold = body[1 + SET_ID_LEN];
        let x = body[2 + SET_ID_LEN];
        if threshold < 2 || x == 0 {
            return Err(ShamirError::Malformed);
        }
        Ok(Self {
            set_id,
            threshold,
            x,
            y: Zeroizing::new(body[3 + SET_ID_LEN..].to_vec()),
        })
    }
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Share")
            .field("threshold", &self.threshold)
            .field("index", &self.x)
            .finish_non_exhaustive()
    }
}

/// Splits `secret` into `shares` shares, any `threshold` of which rebuild it.
/// Returns the random set id written into every share, and the shares with
/// indexes `1..=shares`.
///
/// # Errors
///
/// [`ShamirError::InvalidParameters`] unless `2 <= threshold <= shares`,
/// [`ShamirError::EmptySecret`], or [`ShamirError::Random`].
pub fn split(
    secret: &[u8],
    threshold: u8,
    shares: u8,
) -> Result<([u8; SET_ID_LEN], Vec<Share>), ShamirError> {
    if threshold < 2 || threshold > shares {
        return Err(ShamirError::InvalidParameters { threshold, shares });
    }
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }
    let rng = SystemRandom::new();
    let mut set_id = [0u8; SET_ID_LEN];
    rng.fill(&mut set_id).map_err(|_| ShamirError::Random)?;

    let mut ys: Vec<Zeroizing<Vec<u8>>> = (0..shares)
        .map(|_| Zeroizing::new(Vec::with_capacity(secret.len())))
        .collect();
    // coefficients[0] is the secret byte, the rest are random.
    let mut coefficients = Zeroizing::new(vec![0u8; usize::from(threshold)]);
    for &byte in secret {
        coefficients[0] = byte;
        rng.fill(&mut coefficients[1..])
            .map_err(|_| ShamirError::Random)?;
        for (i, y) in ys.iter_mut().enumerate() {
            // i < shares <= 255, so x fits and is never 0.
            let x = u8::try_from(i + 1).map_err(|_| ShamirError::Malformed)?;
            y.push(evaluate(&coefficients, x));
        }
    }
    let shares = ys
        .into_iter()
        .enumerate()
        .map(|(i, y)| {
            Ok(Share {
                set_id,
                threshold,
                x: u8::try_from(i + 1).map_err(|_| ShamirError::Malformed)?,
                y,
            })
        })
        .collect::<Result<Vec<_>, ShamirError>>()?;
    Ok((set_id, shares))
}

/// Rebuilds the secret from at least `threshold` shares of one split.
/// Only the first `threshold` shares are used.
///
/// A wrong (but well-formed) share yields a wrong secret: authenticate the
/// result, as [`crate::sealed_kek`] does.
///
/// # Errors
///
/// [`ShamirError::NotEnoughShares`], [`ShamirError::Mismatched`] or
/// [`ShamirError::Duplicate`].
pub fn combine(shares: &[Share]) -> Result<Zeroizing<Vec<u8>>, ShamirError> {
    let first = shares
        .first()
        .ok_or(ShamirError::NotEnoughShares { have: 0, need: 2 })?;
    let threshold = first.threshold;
    for s in shares {
        if s.set_id != first.set_id || s.threshold != threshold || s.y.len() != first.y.len() {
            return Err(ShamirError::Mismatched);
        }
    }
    for (i, a) in shares.iter().enumerate() {
        if shares[..i].iter().any(|b| b.x == a.x) {
            return Err(ShamirError::Duplicate);
        }
    }
    if shares.len() < usize::from(threshold) {
        return Err(ShamirError::NotEnoughShares {
            have: shares.len(),
            need: threshold,
        });
    }
    let used = &shares[..usize::from(threshold)];

    // Lagrange basis at 0: l_i = prod_{j != i} x_j / (x_j - x_i); in
    // characteristic 2, subtraction is XOR.
    let basis: Vec<u8> = used
        .iter()
        .enumerate()
        .map(|(i, si)| {
            let mut num = 1u8;
            let mut den = 1u8;
            for (j, sj) in used.iter().enumerate() {
                if i != j {
                    num = mul(num, sj.x);
                    den = mul(den, sj.x ^ si.x);
                }
            }
            mul(num, inv(den))
        })
        .collect();

    let mut secret = Zeroizing::new(vec![0u8; first.y.len()]);
    for (k, out) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (s, l) in used.iter().zip(&basis) {
            acc ^= mul(s.y[k], *l);
        }
        *out = acc;
    }
    Ok(secret)
}

/// Horner evaluation of `coefficients` (constant term first) at `x`.
fn evaluate(coefficients: &[u8], x: u8) -> u8 {
    coefficients
        .iter()
        .rev()
        .fold(0u8, |acc, &c| mul(acc, x) ^ c)
}

/// Multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`, without
/// data-dependent branches.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        // mask is 0xff when the low bit of b is set, else 0.
        let mask = 0u8.wrapping_sub(b & 1);
        product ^= a & mask;
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    product
}

/// Multiplicative inverse, `a^254` (and 0 for 0, never used here because
/// share indexes are distinct and non-zero).
fn inv(a: u8) -> u8 {
    // 254 = 0b1111_1110: square-and-multiply with a fixed schedule.
    let mut result = 1u8;
    let mut base = a;
    let mut e = 254u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(e & 1);
        let m = mul(result, base);
        result = (m & mask) | (result & !mask);
        base = mul(base, base);
        e >>= 1;
    }
    result
}

fn checksum(bytes: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(CHECKSUM_DOMAIN);
    ctx.update(bytes);
    let d = ctx.finish();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&d.as_ref()[..CHECKSUM_LEN]);
    out
}

fn hex_digit(v: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(v & 0x0f)])
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn field_arithmetic() {
        // Known AES values: 0x57 * 0x83 = 0xc1, 0x57 * 0x13 = 0xfe.
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "inverse of {a}");
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(a, 0), 0);
        }
    }

    #[test]
    fn any_threshold_subset_rebuilds() {
        let (_, shares) = split(SECRET, 3, 5).unwrap();
        for a in 0..5 {
            for b in 0..5 {
                for c in 0..5 {
                    if a == b || b == c || a == c {
                        continue;
                    }
                    let subset = [shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    assert_eq!(combine(&subset).unwrap().as_slice(), SECRET);
                }
            }
        }
        // More than the threshold also works.
        assert_eq!(combine(&shares).unwrap().as_slice(), SECRET);
    }

    #[test]
    fn fewer_than_threshold_fails() {
        let (_, shares) = split(SECRET, 3, 5).unwrap();
        assert_eq!(
            combine(&shares[..2]).err(),
            Some(ShamirError::NotEnoughShares { have: 2, need: 3 })
        );
    }

    #[test]
    fn threshold_minus_one_shares_carry_no_information() {
        // With 2-of-n, a single share is uniformly distributed: over many
        // splits of the same byte, every value appears.
        let mut seen = [false; 256];
        for _ in 0..4000 {
            let (_, shares) = split(&[0x42], 2, 2).unwrap();
            seen[usize::from(shares[0].y[0])] = true;
        }
        assert!(seen.iter().filter(|s| **s).count() > 240);
    }

    #[test]
    fn wrong_share_gives_wrong_secret() {
        let (_, shares) = split(SECRET, 2, 3).unwrap();
        let mut bad = shares[1].clone();
        bad.y[0] ^= 1;
        let out = combine(&[shares[0].clone(), bad]).unwrap();
        assert_ne!(out.as_slice(), SECRET);
    }

    #[test]
    fn shares_from_another_split_are_rejected() {
        let (_, a) = split(SECRET, 2, 3).unwrap();
        let (_, b) = split(SECRET, 2, 3).unwrap();
        assert_eq!(
            combine(&[a[0].clone(), b[1].clone()]).err(),
            Some(ShamirError::Mismatched)
        );
        assert_eq!(
            combine(&[a[0].clone(), a[0].clone()]).err(),
            Some(ShamirError::Duplicate)
        );
    }

    #[test]
    fn encoding_roundtrip_and_typo_detection() {
        let (_, shares) = split(SECRET, 2, 3).unwrap();
        let text = shares[0].encode();
        let back = Share::decode(&format!("  {}\n", text.as_str())).unwrap();
        assert_eq!(back.index(), 1);
        assert_eq!(back.threshold(), 2);
        assert_eq!(back.set_id(), shares[0].set_id());
        assert_eq!(
            combine(&[back, shares[2].clone()]).unwrap().as_slice(),
            SECRET
        );
        // Flip one hex digit anywhere: the checksum catches it.
        let prefix = SHARE_PREFIX.len();
        for i in prefix..text.len() {
            let mut chars: Vec<char> = text.chars().collect();
            chars[i] = if chars[i] == '0' { '1' } else { '0' };
            let typo: String = chars.into_iter().collect();
            assert_eq!(Share::decode(&typo).err(), Some(ShamirError::Malformed));
        }
        assert!(Share::decode("garbage").is_err());
        assert!(Share::decode(&text[..text.len() - 2]).is_err());
    }

    #[test]
    fn parameters_are_checked() {
        assert!(split(SECRET, 1, 3).is_err());
        assert!(split(SECRET, 4, 3).is_err());
        assert!(split(b"", 2, 3).is_err());
        assert!(split(SECRET, 255, 255).is_ok());
    }

    #[test]
    fn debug_has_no_share_bytes() {
        let (_, shares) = split(SECRET, 2, 2).unwrap();
        let text = format!("{:?}", shares[0]);
        assert!(text.contains("index"));
        assert!(!text.contains("y:"));
    }
}
