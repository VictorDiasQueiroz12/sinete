//! The signature schemes the provider serves, and the rules that refuse the
//! rest.
//!
//! The decision is pure: it reads the flags, the padding structure's hash
//! name and salt, and the digest length that the caller passed to
//! `NCryptSignHash`, and answers with one of six schemes or a refusal. It
//! lives apart from the FFI so that every refusal has a test on any
//! platform.

use serde::{Deserialize, Serialize};

/// `NCryptSignHash` flag: PKCS#1 v1.5 padding (`NCRYPT_PAD_PKCS1_FLAG`).
pub const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x2;
/// `NCryptSignHash` flag: PSS padding (`NCRYPT_PAD_PSS_FLAG`).
pub const NCRYPT_PAD_PSS_FLAG: u32 = 0x8;
/// `NCryptSignHash` flag: the caller wants no user interface
/// (`NCRYPT_SILENT_FLAG`). The provider has no interface of its own.
pub const NCRYPT_SILENT_FLAG: u32 = 0x40;

/// `NTE_BAD_FLAGS`.
pub const NTE_BAD_FLAGS: i32 = 0x8009_0009_u32.cast_signed();
/// `NTE_INVALID_PARAMETER`.
pub const NTE_INVALID_PARAMETER: i32 = 0x8009_0027_u32.cast_signed();
/// `NTE_NOT_SUPPORTED`.
pub const NTE_NOT_SUPPORTED: i32 = 0x8009_0029_u32.cast_signed();

/// The six digest signature schemes, with the names the agent's broker uses
/// on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scheme {
    /// PKCS#1 v1.5 over a SHA-256 digest.
    #[serde(rename = "rsa-pkcs1-sha256")]
    Pkcs1Sha256,
    /// PKCS#1 v1.5 over a SHA-384 digest.
    #[serde(rename = "rsa-pkcs1-sha384")]
    Pkcs1Sha384,
    /// PKCS#1 v1.5 over a SHA-512 digest.
    #[serde(rename = "rsa-pkcs1-sha512")]
    Pkcs1Sha512,
    /// PSS with MGF1 and a salt as long as the hash, SHA-256.
    #[serde(rename = "rsa-pss-sha256")]
    PssSha256,
    /// PSS with MGF1 and a salt as long as the hash, SHA-384.
    #[serde(rename = "rsa-pss-sha384")]
    PssSha384,
    /// PSS with MGF1 and a salt as long as the hash, SHA-512.
    #[serde(rename = "rsa-pss-sha512")]
    PssSha512,
}

impl Scheme {
    /// Every scheme.
    pub const ALL: [Self; 6] = [
        Self::Pkcs1Sha256,
        Self::Pkcs1Sha384,
        Self::Pkcs1Sha512,
        Self::PssSha256,
        Self::PssSha384,
        Self::PssSha512,
    ];

    /// The length of the digest this scheme signs, in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Pkcs1Sha256 | Self::PssSha256 => 32,
            Self::Pkcs1Sha384 | Self::PssSha384 => 48,
            Self::Pkcs1Sha512 | Self::PssSha512 => 64,
        }
    }

    /// The name on the wire.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Pkcs1Sha256 => "rsa-pkcs1-sha256",
            Self::Pkcs1Sha384 => "rsa-pkcs1-sha384",
            Self::Pkcs1Sha512 => "rsa-pkcs1-sha512",
            Self::PssSha256 => "rsa-pss-sha256",
            Self::PssSha384 => "rsa-pss-sha384",
            Self::PssSha512 => "rsa-pss-sha512",
        }
    }
}

/// Why a signing request is refused before it reaches the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// Both or neither padding flag, a flag that is not known, or no
    /// padding structure.
    Flags,
    /// A hash other than SHA-256, SHA-384 or SHA-512 (SHA-1 and the
    /// MD5+SHA-1 of old TLS included), or none.
    Hash,
    /// A digest that is not as long as its hash, no digest, or a PSS salt
    /// that is not as long as the hash.
    Parameter,
}

impl Refusal {
    /// The `NTSTATUS`-style code `NCryptSignHash` returns for it.
    #[must_use]
    pub const fn status(self) -> i32 {
        match self {
            Self::Flags => NTE_BAD_FLAGS,
            Self::Hash => NTE_NOT_SUPPORTED,
            Self::Parameter => NTE_INVALID_PARAMETER,
        }
    }
}

/// Validates the full flag mask before any padding pointer is read.
pub(crate) fn is_pss(flags: u32) -> Result<bool, Refusal> {
    let pss = flags & NCRYPT_PAD_PSS_FLAG != 0;
    let pkcs1 = flags & NCRYPT_PAD_PKCS1_FLAG != 0;
    let known = NCRYPT_PAD_PSS_FLAG | NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG;
    if pss == pkcs1 || flags & !known != 0 {
        return Err(Refusal::Flags);
    }
    Ok(pss)
}

/// The scheme an `NCryptSignHash` call asks for.
///
/// `padding_present` is whether the padding structure pointer was not null;
/// `hash_name` and `salt` come from it (`salt` only for PSS); `digest_len` is
/// the length the caller passed.
///
/// # Errors
///
/// [`Refusal`] for everything that is not PKCS#1 or PSS with SHA-256,
/// SHA-384 or SHA-512, with a digest of the hash's length and, for PSS, a
/// salt of the same length.
pub fn choose(
    flags: u32,
    padding_present: bool,
    hash_name: Option<&str>,
    salt: Option<u32>,
    digest_len: usize,
) -> Result<Scheme, Refusal> {
    if !padding_present {
        return Err(Refusal::Flags);
    }
    let pss = is_pss(flags)?;
    let name = hash_name.ok_or(Refusal::Hash)?;
    let scheme = if name.eq_ignore_ascii_case("SHA256") {
        if pss {
            Scheme::PssSha256
        } else {
            Scheme::Pkcs1Sha256
        }
    } else if name.eq_ignore_ascii_case("SHA384") {
        if pss {
            Scheme::PssSha384
        } else {
            Scheme::Pkcs1Sha384
        }
    } else if name.eq_ignore_ascii_case("SHA512") {
        if pss {
            Scheme::PssSha512
        } else {
            Scheme::Pkcs1Sha512
        }
    } else {
        return Err(Refusal::Hash);
    };
    if digest_len != scheme.digest_len() {
        return Err(Refusal::Parameter);
    }
    if pss && salt.and_then(|salt| usize::try_from(salt).ok()) != Some(scheme.digest_len()) {
        return Err(Refusal::Parameter);
    }
    Ok(scheme)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs1_and_pss_with_sha2_are_served() {
        for (hash, len) in [("SHA256", 32), ("SHA384", 48), ("SHA512", 64)] {
            let pkcs1 = choose(NCRYPT_PAD_PKCS1_FLAG, true, Some(hash), None, len).unwrap();
            let pss = choose(
                NCRYPT_PAD_PSS_FLAG,
                true,
                Some(hash),
                Some(u32::try_from(len).unwrap()),
                len,
            )
            .unwrap();
            assert_eq!(pkcs1.digest_len(), len);
            assert_eq!(pss.digest_len(), len);
            assert_ne!(pkcs1, pss);
        }
        // The silent flag changes nothing.
        let scheme = choose(
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            true,
            Some("sha256"),
            None,
            32,
        );
        assert_eq!(scheme, Ok(Scheme::Pkcs1Sha256));
    }

    #[test]
    fn the_six_schemes_are_distinct_and_named_as_the_broker_names_them() {
        let mut names: Vec<&str> = Scheme::ALL
            .iter()
            .map(|scheme| scheme.wire_name())
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 6);
        for scheme in Scheme::ALL {
            let json = serde_json::to_string(&scheme).unwrap();
            assert_eq!(json, format!("\"{}\"", scheme.wire_name()));
            assert_eq!(serde_json::from_str::<Scheme>(&json).unwrap(), scheme);
        }
    }

    #[test]
    fn sha1_md5_sha1_and_unknown_hashes_are_refused() {
        for hash in ["SHA1", "MD5", "MD5SHA1", "SHA224", "", "SHA256 "] {
            assert_eq!(
                choose(NCRYPT_PAD_PKCS1_FLAG, true, Some(hash), None, 20),
                Err(Refusal::Hash),
                "{hash}"
            );
        }
        assert_eq!(
            choose(NCRYPT_PAD_PKCS1_FLAG, true, None, None, 32),
            Err(Refusal::Hash)
        );
        assert_eq!(Refusal::Hash.status(), NTE_NOT_SUPPORTED);
    }

    #[test]
    fn a_pss_salt_that_is_not_the_hash_size_is_refused() {
        for salt in [None, Some(0), Some(20), Some(31), Some(33), Some(u32::MAX)] {
            assert_eq!(
                choose(NCRYPT_PAD_PSS_FLAG, true, Some("SHA256"), salt, 32),
                Err(Refusal::Parameter),
                "{salt:?}"
            );
        }
        assert_eq!(
            choose(NCRYPT_PAD_PSS_FLAG, true, Some("SHA384"), Some(32), 48),
            Err(Refusal::Parameter)
        );
        assert_eq!(Refusal::Parameter.status(), NTE_INVALID_PARAMETER);
    }

    #[test]
    fn a_digest_of_the_wrong_length_is_refused() {
        for len in [0, 20, 31, 33, 48, 64] {
            assert_eq!(
                choose(NCRYPT_PAD_PKCS1_FLAG, true, Some("SHA256"), None, len),
                Err(Refusal::Parameter),
                "{len}"
            );
        }
    }

    #[test]
    fn bad_flags_and_a_missing_padding_structure_are_refused() {
        for flags in [
            0,
            NCRYPT_SILENT_FLAG,
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_PAD_PSS_FLAG,
            NCRYPT_PAD_PKCS1_FLAG | 0x1,
            NCRYPT_PAD_PSS_FLAG | 0x20,
            0x4,
        ] {
            assert_eq!(
                choose(flags, true, Some("SHA256"), Some(32), 32),
                Err(Refusal::Flags),
                "{flags:#x}"
            );
        }
        assert_eq!(
            choose(NCRYPT_PAD_PKCS1_FLAG, false, Some("SHA256"), None, 32),
            Err(Refusal::Flags)
        );
        assert_eq!(Refusal::Flags.status(), NTE_BAD_FLAGS);
    }
}
