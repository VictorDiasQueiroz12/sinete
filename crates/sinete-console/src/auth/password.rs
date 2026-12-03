//! Password hashing with Argon2id.
//!
//! Parameters follow the second recommended option of RFC 9106 §4
//! (64 MiB, 3 passes, 4 lanes, 16-byte salt, 32-byte tag). Verification
//! recomputes the tag with the parameters stored next to it and compares in
//! constant time, so stronger parameters can be rolled out without
//! invalidating existing hashes.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::store::{RandomError, constant_time_eq, fill_random};

/// Salt length in bytes.
pub const SALT_LEN: usize = 16;
/// Tag (output) length in bytes.
pub const TAG_LEN: usize = 32;
/// Longest password accepted, in bytes. Longer inputs are refused before
/// hashing so they cannot be used to burn CPU.
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Errors from hashing.
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    /// The Argon2 parameters are invalid.
    #[error("invalid Argon2 parameters")]
    Params,
    /// The password is empty or longer than [`MAX_PASSWORD_LEN`].
    #[error("password length out of range")]
    Length,
    /// Argon2 failed.
    #[error("argon2 failed")]
    Argon2,
    /// No salt could be generated.
    #[error(transparent)]
    Random(#[from] RandomError),
}

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Passes over memory.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl PasswordParams {
    /// RFC 9106 §4, second recommended option: 64 MiB, t=3, p=4.
    pub const RECOMMENDED: Self = Self {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    fn argon2(self) -> Result<Argon2<'static>, PasswordError> {
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(TAG_LEN))
            .map_err(|_| PasswordError::Params)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// A stored password hash: parameters, salt and tag.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {
    /// Parameters the tag was computed with.
    pub params: PasswordParams,
    /// Random salt.
    pub salt: [u8; SALT_LEN],
    /// Argon2id output.
    pub tag: [u8; TAG_LEN],
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHash")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl PasswordHash {
    /// The PHC string form stored in the database:
    /// `$argon2id$v=19$m=..,t=..,p=..$salt$tag` (base64 without padding).
    #[must_use]
    pub fn to_phc(&self) -> String {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
        format!(
            "$argon2id$v=19$m={},t={},p={}${}${}",
            self.params.m_cost,
            self.params.t_cost,
            self.params.p_cost,
            engine.encode(self.salt),
            engine.encode(self.tag)
        )
    }

    /// Parses [`to_phc`](Self::to_phc). `None` for anything else (other
    /// algorithms, versions, salt or tag lengths).
    #[must_use]
    pub fn from_phc(s: &str) -> Option<Self> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
        let rest = s.strip_prefix("$argon2id$v=19$")?;
        let mut parts = rest.split('$');
        let params = parts.next()?;
        let salt = engine.decode(parts.next()?).ok()?;
        let tag = engine.decode(parts.next()?).ok()?;
        if parts.next().is_some() {
            return None;
        }
        let mut memory = None;
        let mut time = None;
        let mut lanes = None;
        for kv in params.split(',') {
            let (key, value) = kv.split_once('=')?;
            let value: u32 = value.parse().ok()?;
            match key {
                "m" => memory = Some(value),
                "t" => time = Some(value),
                "p" => lanes = Some(value),
                _ => return None,
            }
        }
        Some(Self {
            params: PasswordParams {
                m_cost: memory?,
                t_cost: time?,
                p_cost: lanes?,
            },
            salt: salt.try_into().ok()?,
            tag: tag.try_into().ok()?,
        })
    }
}

/// Hashes and verifies passwords.
#[derive(Clone, Copy, Debug)]
pub struct PasswordHasher {
    params: PasswordParams,
}

impl Default for PasswordHasher {
    fn default() -> Self {
        Self {
            params: PasswordParams::RECOMMENDED,
        }
    }
}

impl PasswordHasher {
    /// Hasher with [`PasswordParams::RECOMMENDED`].
    #[must_use]
    pub fn recommended() -> Self {
        Self::default()
    }

    /// Hasher with custom parameters. Use only to raise the cost, or with
    /// cheap parameters in tests: new hashes are computed with them.
    ///
    /// # Errors
    ///
    /// Fails if Argon2 rejects the parameters.
    pub fn with_params(params: PasswordParams) -> Result<Self, PasswordError> {
        params.argon2()?;
        Ok(Self { params })
    }

    /// Hashes `password` with a fresh random salt.
    ///
    /// # Errors
    ///
    /// Fails if the password length is out of range or no salt can be drawn.
    pub fn hash(&self, password: &SecretString) -> Result<PasswordHash, PasswordError> {
        let pwd = password.expose_secret().as_bytes();
        if pwd.is_empty() || pwd.len() > MAX_PASSWORD_LEN {
            return Err(PasswordError::Length);
        }
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let mut tag = [0u8; TAG_LEN];
        self.params
            .argon2()?
            .hash_password_into(pwd, &salt, &mut tag)
            .map_err(|_| PasswordError::Argon2)?;
        Ok(PasswordHash {
            params: self.params,
            salt,
            tag,
        })
    }

    /// Whether `password` matches `hash`, compared in constant time. Any
    /// failure (bad parameters, oversized input) counts as a mismatch.
    #[must_use]
    pub fn verify(&self, password: &SecretString, hash: &PasswordHash) -> bool {
        let pwd = password.expose_secret().as_bytes();
        if pwd.is_empty() || pwd.len() > MAX_PASSWORD_LEN {
            return false;
        }
        let Ok(argon2) = hash.params.argon2() else {
            return false;
        };
        let mut tag = Zeroizing::new([0u8; TAG_LEN]);
        if argon2
            .hash_password_into(pwd, &hash.salt, tag.as_mut())
            .is_err()
        {
            return false;
        }
        constant_time_eq(tag.as_ref(), &hash.tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> PasswordHasher {
        PasswordHasher::with_params(PasswordParams {
            m_cost: 64,
            t_cost: 1,
            p_cost: 1,
        })
        .unwrap()
    }

    #[test]
    fn recommended_parameters_are_strong() {
        let p = PasswordParams::RECOMMENDED;
        assert!(p.m_cost >= 64 * 1024 && p.t_cost >= 3);
        assert!(p.argon2().is_ok());
    }

    #[test]
    fn verifies_right_password_and_rejects_wrong_one() {
        let h = cheap();
        let hash = h.hash(&SecretString::from("correct horse")).unwrap();
        assert!(h.verify(&SecretString::from("correct horse"), &hash));
        assert!(!h.verify(&SecretString::from("correct hors"), &hash));
        assert!(!h.verify(&SecretString::from(""), &hash));
    }

    #[test]
    fn phc_strings_round_trip() {
        let h = cheap();
        let hash = h.hash(&SecretString::from("correct horse")).unwrap();
        let phc = hash.to_phc();
        assert!(phc.starts_with("$argon2id$v=19$m=64,t=1,p=1$"), "{phc}");
        assert_eq!(PasswordHash::from_phc(&phc), Some(hash));
        assert_eq!(
            PasswordHash::from_phc("$argon2i$v=19$m=64,t=1,p=1$AA$AA"),
            None
        );
        assert_eq!(PasswordHash::from_phc(&format!("{phc}$x")), None);
    }

    #[test]
    fn salts_differ() {
        let h = cheap();
        let a = h.hash(&SecretString::from("x")).unwrap();
        let b = h.hash(&SecretString::from("x")).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.tag, b.tag);
    }

    #[test]
    fn debug_hides_salt_and_tag() {
        let hash = cheap().hash(&SecretString::from("x")).unwrap();
        let shown = format!("{hash:?}");
        assert!(!shown.contains("salt") && !shown.contains("tag"));
    }
}
