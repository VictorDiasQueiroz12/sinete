//! Sensitive changes and their canonical encoding.
//!
//! A [`Change`] is what administrators approve with their passkeys before
//! the vault applies it (`ApplySignedChange`): a new policy set, a
//! certificate revocation, or adding or removing an admin credential.
//!
//! The console builds the change, encodes it with [`Change::encode`] and
//! asks each approving administrator for a `WebAuthn` assertion whose
//! challenge is [`Change::challenge`]. The vault decodes the exact bytes it
//! receives with [`Change::decode`], which accepts only the canonical
//! encoding (re-encoding must give the same bytes), so two different byte
//! strings can never mean the same change and approvals cannot be moved
//! between changes.
//!
//! # Encoding (version 1)
//!
//! ```text
//! "sinete.change.v1"            16 bytes, magic and domain separator
//! org                           str
//! proposed_by                   str
//! nonce                         16 bytes, random, makes every change unique
//! issued_at, expires_at         i64 big-endian, Unix seconds
//! kind                          u8
//! fields of the kind            str / bytes / u64, in declaration order
//! ```
//!
//! `str` and `bytes` are a `u32` big-endian length followed by the bytes;
//! `str` must be UTF-8. Nothing may follow the last field.

use aws_lc_rs::digest;

/// Magic prefix and domain separator of version 1.
pub const MAGIC: &[u8; 16] = b"sinete.change.v1";

/// Longest accepted validity window of a change.
pub const MAX_VALIDITY_SECONDS: i64 = 7 * 24 * 3600;

/// Largest accepted encoded change.
pub const MAX_ENCODED_LEN: usize = 1 << 20;

const KIND_POLICY_SET: u8 = 1;
const KIND_REVOKE_CERTIFICATE: u8 = 2;
const KIND_ADD_ADMIN_CREDENTIAL: u8 = 3;
const KIND_REMOVE_ADMIN_CREDENTIAL: u8 = 4;

/// Why a change was rejected.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChangeError {
    /// Not a canonical version 1 encoding.
    #[error("malformed change")]
    Malformed,
    /// A required field is empty or too long, or the validity window is
    /// invalid.
    #[error("invalid change: {0}")]
    Invalid(&'static str),
    /// The change is not valid yet or has expired.
    #[error("change is outside its validity window")]
    Expired,
}

/// What the change does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    /// Replace the organization's policies. `base_version` is the version
    /// the administrators reviewed; the vault refuses the change if the
    /// current version is different (no lost updates, no replays).
    PolicySet {
        /// Policy version the change is based on (0 for none).
        base_version: u64,
        /// Cedar policy text.
        policies: String,
    },
    /// Revoke a certificate: it can no longer be used.
    RevokeCertificate {
        /// Certificate id.
        certificate_id: String,
        /// Free-text reason, recorded in the ledger.
        reason: String,
    },
    /// Register an administrator's passkey.
    AddAdminCredential {
        /// Administrator id.
        admin_id: String,
        /// `WebAuthn` credential id.
        credential_id: Vec<u8>,
        /// Uncompressed SEC1 P-256 public key (65 bytes).
        public_key: Vec<u8>,
    },
    /// Remove an administrator's passkey.
    RemoveAdminCredential {
        /// `WebAuthn` credential id.
        credential_id: Vec<u8>,
    },
}

impl ChangeKind {
    /// Stable name, for audit attributes.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::PolicySet { .. } => "policy.set",
            Self::RevokeCertificate { .. } => "certificate.revoke",
            Self::AddAdminCredential { .. } => "admin.credential.add",
            Self::RemoveAdminCredential { .. } => "admin.credential.remove",
        }
    }
}

/// A proposed change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// Organization the change applies to.
    pub org: String,
    /// Administrator who proposed it.
    pub proposed_by: String,
    /// Random bytes that make every change unique.
    pub nonce: [u8; 16],
    /// When it was proposed, Unix seconds.
    pub issued_at: i64,
    /// After this instant (Unix seconds) the change can no longer be applied.
    pub expires_at: i64,
    /// What it does.
    pub kind: ChangeKind,
}

impl Change {
    /// The canonical encoding.
    ///
    /// # Errors
    ///
    /// [`ChangeError::Invalid`] if a field violates the rules checked by
    /// [`Change::validate`].
    pub fn encode(&self) -> Result<Vec<u8>, ChangeError> {
        self.validate()?;
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(MAGIC);
        put(&mut out, self.org.as_bytes())?;
        put(&mut out, self.proposed_by.as_bytes())?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        match &self.kind {
            ChangeKind::PolicySet {
                base_version,
                policies,
            } => {
                out.push(KIND_POLICY_SET);
                out.extend_from_slice(&base_version.to_be_bytes());
                put(&mut out, policies.as_bytes())?;
            }
            ChangeKind::RevokeCertificate {
                certificate_id,
                reason,
            } => {
                out.push(KIND_REVOKE_CERTIFICATE);
                put(&mut out, certificate_id.as_bytes())?;
                put(&mut out, reason.as_bytes())?;
            }
            ChangeKind::AddAdminCredential {
                admin_id,
                credential_id,
                public_key,
            } => {
                out.push(KIND_ADD_ADMIN_CREDENTIAL);
                put(&mut out, admin_id.as_bytes())?;
                put(&mut out, credential_id)?;
                put(&mut out, public_key)?;
            }
            ChangeKind::RemoveAdminCredential { credential_id } => {
                out.push(KIND_REMOVE_ADMIN_CREDENTIAL);
                put(&mut out, credential_id)?;
            }
        }
        if out.len() > MAX_ENCODED_LEN {
            return Err(ChangeError::Invalid("change too large"));
        }
        Ok(out)
    }

    /// Decodes a canonical encoding.
    ///
    /// # Errors
    ///
    /// [`ChangeError::Malformed`] for anything but a canonical version 1
    /// encoding, [`ChangeError::Invalid`] for invalid fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, ChangeError> {
        if bytes.len() > MAX_ENCODED_LEN {
            return Err(ChangeError::Malformed);
        }
        let mut r = Reader(bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(ChangeError::Malformed);
        }
        let org = r.str()?;
        let proposed_by = r.str()?;
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(r.take(16)?);
        let issued_at = r.i64()?;
        let expires_at = r.i64()?;
        let kind = match r.u8()? {
            KIND_POLICY_SET => ChangeKind::PolicySet {
                base_version: r.u64()?,
                policies: r.str()?,
            },
            KIND_REVOKE_CERTIFICATE => ChangeKind::RevokeCertificate {
                certificate_id: r.str()?,
                reason: r.str()?,
            },
            KIND_ADD_ADMIN_CREDENTIAL => ChangeKind::AddAdminCredential {
                admin_id: r.str()?,
                credential_id: r.bytes()?.to_vec(),
                public_key: r.bytes()?.to_vec(),
            },
            KIND_REMOVE_ADMIN_CREDENTIAL => ChangeKind::RemoveAdminCredential {
                credential_id: r.bytes()?.to_vec(),
            },
            _ => return Err(ChangeError::Malformed),
        };
        if !r.0.is_empty() {
            return Err(ChangeError::Malformed);
        }
        let change = Self {
            org,
            proposed_by,
            nonce,
            issued_at,
            expires_at,
            kind,
        };
        // The format has a single encoding per value, but check anyway:
        // the bytes that were signed must be exactly what we apply.
        if change.encode()? != bytes {
            return Err(ChangeError::Malformed);
        }
        Ok(change)
    }

    /// Checks the field rules: non-empty org, proposer and ids, a validity
    /// window of at most [`MAX_VALIDITY_SECONDS`], a 65-byte public key.
    ///
    /// # Errors
    ///
    /// [`ChangeError::Invalid`] naming the first violated rule.
    pub fn validate(&self) -> Result<(), ChangeError> {
        if self.org.is_empty() {
            return Err(ChangeError::Invalid("org is empty"));
        }
        if self.proposed_by.is_empty() {
            return Err(ChangeError::Invalid("proposed_by is empty"));
        }
        let window = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(ChangeError::Invalid("validity window"))?;
        if window <= 0 || window > MAX_VALIDITY_SECONDS {
            return Err(ChangeError::Invalid("validity window"));
        }
        match &self.kind {
            ChangeKind::PolicySet { .. } => {}
            ChangeKind::RevokeCertificate { certificate_id, .. } => {
                if certificate_id.is_empty() {
                    return Err(ChangeError::Invalid("certificate_id is empty"));
                }
            }
            ChangeKind::AddAdminCredential {
                admin_id,
                credential_id,
                public_key,
            } => {
                if admin_id.is_empty() || credential_id.is_empty() {
                    return Err(ChangeError::Invalid("admin credential ids are empty"));
                }
                if public_key.len() != 65 || public_key[0] != 0x04 {
                    return Err(ChangeError::Invalid(
                        "public key must be uncompressed SEC1 P-256",
                    ));
                }
            }
            ChangeKind::RemoveAdminCredential { credential_id } => {
                if credential_id.is_empty() {
                    return Err(ChangeError::Invalid("credential_id is empty"));
                }
            }
        }
        Ok(())
    }

    /// Checks that `now` (Unix seconds) is inside the validity window,
    /// allowing `skew` seconds before `issued_at`.
    ///
    /// # Errors
    ///
    /// [`ChangeError::Expired`].
    pub fn check_time(&self, now: i64, skew: i64) -> Result<(), ChangeError> {
        if now < self.issued_at.saturating_sub(skew) || now > self.expires_at {
            return Err(ChangeError::Expired);
        }
        Ok(())
    }

    /// The `WebAuthn` challenge approvals must sign: SHA-256 of the canonical
    /// encoding (whose magic prefix separates it from any other use).
    ///
    /// # Errors
    ///
    /// As [`Change::encode`].
    pub fn challenge(&self) -> Result<[u8; 32], ChangeError> {
        Ok(challenge_of(&self.encode()?))
    }
}

/// SHA-256 of encoded change bytes: the `WebAuthn` challenge and the id under
/// which the vault records that the change was applied.
#[must_use]
pub fn challenge_of(encoded: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ChangeError> {
    let len = u32::try_from(bytes.len()).map_err(|_| ChangeError::Invalid("field too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ChangeError> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(ChangeError::Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, ChangeError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ChangeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn i64(&mut self) -> Result<i64, ChangeError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ChangeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn bytes(&mut self) -> Result<&'a [u8], ChangeError> {
        let len = u32::from_be_bytes(self.array()?);
        self.take(usize::try_from(len).map_err(|_| ChangeError::Malformed)?)
    }

    fn str(&mut self) -> Result<String, ChangeError> {
        std::str::from_utf8(self.bytes()?)
            .map(str::to_owned)
            .map_err(|_| ChangeError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(kind: ChangeKind) -> Change {
        Change {
            org: "acme".into(),
            proposed_by: "admin:ana".into(),
            nonce: [7; 16],
            issued_at: 1_000,
            expires_at: 4_600,
            kind,
        }
    }

    fn all() -> Vec<Change> {
        vec![
            change(ChangeKind::PolicySet {
                base_version: 3,
                policies: "permit(principal, action, resource);".into(),
            }),
            change(ChangeKind::RevokeCertificate {
                certificate_id: "c1".into(),
                reason: "lost".into(),
            }),
            change(ChangeKind::AddAdminCredential {
                admin_id: "admin:bia".into(),
                credential_id: vec![1, 2, 3],
                public_key: [vec![4], vec![9; 64]].concat(),
            }),
            change(ChangeKind::RemoveAdminCredential {
                credential_id: vec![1, 2, 3],
            }),
        ]
    }

    #[test]
    fn roundtrip() {
        for c in all() {
            let bytes = c.encode().unwrap();
            assert_eq!(Change::decode(&bytes).unwrap(), c);
        }
    }

    #[test]
    fn every_byte_matters() {
        let c = &all()[1];
        let bytes = c.encode().unwrap();
        let challenge = challenge_of(&bytes);
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            // Either it no longer decodes, or it decodes to another change
            // with another challenge.
            if let Ok(other) = Change::decode(&bad) {
                assert_ne!(&other, c);
                assert_ne!(challenge_of(&bad), challenge);
            }
        }
    }

    #[test]
    fn trailing_and_truncated_bytes_are_rejected() {
        let bytes = all()[0].encode().unwrap();
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(Change::decode(&long), Err(ChangeError::Malformed));
        for n in 0..bytes.len() {
            assert!(Change::decode(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn validity_rules() {
        let mut c = all()[0].clone();
        c.expires_at = c.issued_at;
        assert!(c.encode().is_err());
        c.expires_at = c.issued_at + MAX_VALIDITY_SECONDS + 1;
        assert!(c.encode().is_err());
        let c = all()[0].clone();
        assert!(c.check_time(1_000, 0).is_ok());
        assert!(c.check_time(970, 60).is_ok());
        assert_eq!(c.check_time(900, 60), Err(ChangeError::Expired));
        assert_eq!(c.check_time(4_601, 60), Err(ChangeError::Expired));
        let mut bad_key = all()[2].clone();
        if let ChangeKind::AddAdminCredential { public_key, .. } = &mut bad_key.kind {
            public_key[0] = 2;
        }
        assert!(bad_key.encode().is_err());
    }
}
