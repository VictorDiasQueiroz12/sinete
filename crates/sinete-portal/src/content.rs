//! Encryption of recorded session content (request and response bodies).
//!
//! Each tunnel gets its own random 256-bit data encryption key
//! ([`SessionKey`]), wrapped by the audit [`KekProvider`] with the session
//! id bound as AAD. Every staged object is AES-256-GCM under that key with
//! a fresh random 96-bit nonce, and carries the wrapped DEK in its header,
//! so an object can be decrypted with nothing but the audit KEK. A session
//! seals one object per request and per response, far below the 2^32
//! random-nonce bound per key.
//!
//! The object key (`sessions/<session>/<sequence>-request`) and the whole
//! header are authenticated as AAD: an object renamed or moved to another
//! session, a swapped wrapped DEK, or any modified byte does not decrypt.
//!
//! Object layout (all integers big-endian):
//!
//! ```text
//! "SNC1" | session uuid (16) | u16 len | KEK id | u32 KEK version
//!        | u32 len | wrapped DEK | nonce (12) | ciphertext | tag (16)
//! ```
//!
//! The plaintext of an exchange object ([`seal_exchange`]) is
//! `u32 len | JSON metadata | body bytes`.

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use sinete_core::crypto::{CryptoError, Dek, KekProvider, KekRef, WrappedDek};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::recorder::SessionId;

/// Magic and format version of a staged object.
pub const MAGIC: &[u8; 4] = b"SNC1";

// Fixed hash and AAD inputs of stored data, not versions: renaming them would stop existing data from verifying or opening.
const DEK_AAD_DOMAIN: &[u8] = b"sinete.content.v1.dek";
const DATA_AAD_DOMAIN: &[u8] = b"sinete.content.v1.data";

/// Why content could not be sealed or opened. Opening failures are not
/// more specific on purpose.
#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    /// Key generation, wrapping or encryption failed.
    #[error("content encryption failed: {0}")]
    Crypto(#[from] CryptoError),
    /// The object is malformed, tampered with, or for another key.
    #[error("content cannot be opened")]
    Open,
}

/// The per-session content key. Zeroized on drop; no `Debug` of the key.
pub struct SessionKey {
    session: SessionId,
    wrapped: WrappedDek,
    key: RandomizedNonceKey,
    _dek: Dek,
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("kek", &self.wrapped.kek)
            .finish_non_exhaustive()
    }
}

fn bound(domain: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 8 + value.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn aead(dek: &Dek) -> Result<RandomizedNonceKey, CryptoError> {
    RandomizedNonceKey::new(&AES_256_GCM, dek.expose()).map_err(|_| CryptoError::Seal)
}

impl SessionKey {
    /// Generates a DEK for `session` and wraps it with `kek`.
    ///
    /// # Errors
    ///
    /// Fails if the random generator or the KEK provider fails.
    pub fn generate(kek: &dyn KekProvider, session: SessionId) -> Result<Self, ContentError> {
        let dek = Dek::generate()?;
        let wrapped = kek.wrap_dek(&dek, &bound(DEK_AAD_DOMAIN, session.as_uuid().as_bytes()))?;
        Ok(Self {
            session,
            key: aead(&dek)?,
            wrapped,
            _dek: dek,
        })
    }

    /// The KEK that wrapped this session's DEK.
    #[must_use]
    pub fn kek(&self) -> &KekRef {
        &self.wrapped.kek
    }

    fn header(&self) -> Result<Vec<u8>, ContentError> {
        let id = self.wrapped.kek.id.as_bytes();
        let id_len = u16::try_from(id.len()).map_err(|_| CryptoError::Seal)?;
        let wrapped_len = u32::try_from(self.wrapped.bytes.len()).map_err(|_| CryptoError::Seal)?;
        let mut out = Vec::with_capacity(32 + id.len() + self.wrapped.bytes.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(self.session.as_uuid().as_bytes());
        out.extend_from_slice(&id_len.to_be_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(&self.wrapped.kek.version.to_be_bytes());
        out.extend_from_slice(&wrapped_len.to_be_bytes());
        out.extend_from_slice(&self.wrapped.bytes);
        Ok(out)
    }

    /// Encrypts `plaintext` as the object named `object_key`.
    ///
    /// # Errors
    ///
    /// Fails if encryption fails.
    pub fn seal(&self, object_key: &str, plaintext: &[u8]) -> Result<Vec<u8>, ContentError> {
        let header = self.header()?;
        let mut aad = bound(DATA_AAD_DOMAIN, object_key.as_bytes());
        aad.extend_from_slice(&header);
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        let nonce = self
            .key
            .seal_in_place_append_tag(Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::Seal)?;
        let mut out = header;
        out.extend_from_slice(nonce.as_ref());
        out.extend_from_slice(&buf);
        Ok(out)
    }
}

/// A cursor over a byte slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ContentError> {
        if self.0.len() < n {
            return Err(ContentError::Open);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, ContentError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, ContentError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// Decrypts a staged object named `object_key`. Returns the session it
/// belongs to and the plaintext (zeroized on drop).
///
/// # Errors
///
/// [`ContentError::Open`] for any malformed, renamed or tampered object or
/// a KEK that does not unwrap its DEK.
pub fn open(
    kek: &dyn KekProvider,
    object_key: &str,
    object: &[u8],
) -> Result<(SessionId, Zeroizing<Vec<u8>>), ContentError> {
    let mut r = Reader(object);
    if r.take(4)? != MAGIC {
        return Err(ContentError::Open);
    }
    let session = Uuid::from_slice(r.take(16)?).map_err(|_| ContentError::Open)?;
    let id_len = usize::from(r.u16()?);
    let kek_id = std::str::from_utf8(r.take(id_len)?).map_err(|_| ContentError::Open)?;
    let version = r.u32()?;
    let wrapped_len = usize::try_from(r.u32()?).map_err(|_| ContentError::Open)?;
    let wrapped = r.take(wrapped_len)?.to_vec();
    let header_len = object.len() - r.0.len();
    let nonce: [u8; NONCE_LEN] = r
        .take(NONCE_LEN)?
        .try_into()
        .map_err(|_| ContentError::Open)?;
    let wrapped = WrappedDek {
        kek: KekRef {
            id: kek_id.to_owned(),
            version,
        },
        bytes: wrapped,
    };
    let dek = kek
        .unwrap_dek(&wrapped, &bound(DEK_AAD_DOMAIN, session.as_bytes()))
        .map_err(|_| ContentError::Open)?;
    let key = aead(&dek).map_err(|_| ContentError::Open)?;
    let mut aad = bound(DATA_AAD_DOMAIN, object_key.as_bytes());
    aad.extend_from_slice(&object[..header_len]);
    let mut buf = Zeroizing::new(r.0.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            buf.as_mut_slice(),
        )
        .map_err(|_| ContentError::Open)?
        .len();
    buf.truncate(plain_len);
    Ok((SessionId::from_uuid(session), buf))
}

/// Seals exchange metadata and a body as one object.
///
/// # Errors
///
/// Fails if encryption fails.
pub fn seal_exchange(
    key: &SessionKey,
    object_key: &str,
    metadata: &serde_json::Value,
    body: &[u8],
) -> Result<Vec<u8>, ContentError> {
    let meta = serde_json::to_vec(metadata).map_err(|_| CryptoError::Seal)?;
    let meta_len = u32::try_from(meta.len()).map_err(|_| CryptoError::Seal)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(4 + meta.len() + body.len()));
    plain.extend_from_slice(&meta_len.to_be_bytes());
    plain.extend_from_slice(&meta);
    plain.extend_from_slice(body);
    key.seal(object_key, &plain)
}

/// Opens an object made by [`seal_exchange`]: its metadata and body.
///
/// # Errors
///
/// As [`open`], or if the plaintext is not an exchange.
pub fn open_exchange(
    kek: &dyn KekProvider,
    object_key: &str,
    object: &[u8],
) -> Result<(serde_json::Value, Zeroizing<Vec<u8>>), ContentError> {
    let (_, plain) = open(kek, object_key, object)?;
    let mut r = Reader(&plain);
    let meta_len = usize::try_from(r.u32()?).map_err(|_| ContentError::Open)?;
    let meta = serde_json::from_slice(r.take(meta_len)?).map_err(|_| ContentError::Open)?;
    Ok((meta, Zeroizing::new(r.0.to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sinete_core::crypto::LocalKekProvider;

    fn kek() -> LocalKekProvider {
        LocalKekProvider::generate("local:audit").unwrap()
    }

    #[test]
    fn round_trips_and_binds_the_object_key() {
        let kek = kek();
        let session = SessionId::new();
        let key = SessionKey::generate(&kek, session).unwrap();
        let object = key
            .seal("sessions/a/0-request", b"cpf=12345678909")
            .unwrap();
        assert!(!object.windows(11).any(|w| w == b"12345678909"));
        let (s, plain) = open(&kek, "sessions/a/0-request", &object).unwrap();
        assert_eq!(s, session);
        assert_eq!(plain.as_slice(), b"cpf=12345678909");
        assert!(open(&kek, "sessions/a/1-request", &object).is_err());
    }

    #[test]
    fn tampering_and_wrong_keys_fail() {
        let kek1 = kek();
        let key = SessionKey::generate(&kek1, SessionId::new()).unwrap();
        let object = key.seal("k", b"body").unwrap();
        for i in 0..object.len() {
            let mut bad = object.clone();
            bad[i] ^= 1;
            assert!(open(&kek1, "k", &bad).is_err(), "byte {i}");
        }
        assert!(open(&kek1, "k", &object[..object.len() - 1]).is_err());
        assert!(open(&kek(), "k", &object).is_err());
        // The wrapped DEK is bound to the session id: moving an object's
        // header to another session fails.
        let other = SessionKey::generate(&kek1, SessionId::new()).unwrap();
        let mut moved = object.clone();
        moved[4..20].copy_from_slice(other.session.as_uuid().as_bytes());
        assert!(open(&kek1, "k", &moved).is_err());
    }

    #[test]
    fn exchanges_carry_metadata_and_body() {
        let kek = kek();
        let key = SessionKey::generate(&kek, SessionId::new()).unwrap();
        let meta = serde_json::json!({"kind": "request", "target": "/x?y=1"});
        let object = seal_exchange(&key, "k", &meta, b"\x00binary\xff").unwrap();
        let (m, body) = open_exchange(&kek, "k", &object).unwrap();
        assert_eq!(m, meta);
        assert_eq!(body.as_slice(), b"\x00binary\xff");
        assert!(!format!("{key:?}").contains("dek"));
    }
}
