//! Envelope encryption of private key material.
//!
//! Every certificate's private key is encrypted with its own random 256-bit
//! data encryption key (DEK) using AES-256-GCM. The certificate id is bound
//! as additional authenticated data (AAD), so a ciphertext moved to another
//! certificate's row does not decrypt. The DEK is then wrapped by a key
//! encryption key (KEK) that lives outside the database (HSM, KMS or a sealed
//! file), behind the [`KekProvider`] trait.
//!
//! An [`Envelope`] records which KEK id and version wrapped its DEK, so KEKs
//! can be rotated: [`rewrap`] moves an envelope to the current KEK without
//! touching the encrypted key material, and old KEK versions keep
//! unwrapping until every envelope has been rewrapped.
//!
//! All nonces are 96-bit values drawn from the system CSPRNG for every
//! encryption. Each DEK encrypts exactly one plaintext, so nonce reuse under
//! one DEK cannot happen; KEKs wrap many DEKs, and random nonces keep the
//! collision probability negligible far beyond any realistic number of
//! certificates (well under 2^32 wraps per KEK version).

use std::collections::BTreeMap;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use secrecy::{ExposeSecret, SecretBox, SecretSlice};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Length of a DEK and of a local KEK, in bytes (AES-256).
pub const KEY_LEN: usize = 32;

/// Length of the AES-GCM authentication tag, in bytes.
const TAG_LEN: usize = 16;

/// Current [`Envelope`] format.
pub const ENVELOPE_FORMAT: u8 = 1;

// Fixed hash and AAD inputs of stored data, not versions: renaming them would stop existing data from verifying or opening.
const DATA_AAD_DOMAIN: &[u8] = b"sinete.envelope.v1.data";
const DEK_AAD_DOMAIN: &[u8] = b"sinete.envelope.v1.dek";
const LOCAL_KEK_AAD_DOMAIN: &[u8] = b"sinete.kek.local.v1";

/// Why an encryption operation failed.
///
/// Decryption failures are deliberately not more specific: a wrong key, a
/// wrong certificate id and a modified ciphertext are indistinguishable.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The system random number generator failed.
    #[error("random number generator failure")]
    Random,
    /// Encryption failed.
    #[error("encryption failed")]
    Seal,
    /// Authentication failed: wrong key, wrong certificate id or tampered data.
    #[error("decryption failed")]
    Open,
    /// The envelope was wrapped by a KEK this provider does not hold.
    #[error("unknown key encryption key {0}")]
    UnknownKek(KekRef),
    /// The envelope uses a format this version does not understand.
    #[error("unsupported envelope format {0}")]
    UnsupportedFormat(u8),
    /// The KEK backend (HSM, KMS) failed or is unreachable.
    #[error("key encryption key backend failure")]
    Backend,
}

/// A data encryption key: 256 random bits, zeroized on drop, never printed.
pub struct Dek(SecretBox<[u8; KEY_LEN]>);

impl Dek {
    /// Generates a fresh DEK from the system CSPRNG.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] if the random number generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let mut ok = false;
        let key = SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| ok = rng.fill(k).is_ok());
        if ok {
            Ok(Self(key))
        } else {
            Err(CryptoError::Random)
        }
    }

    /// Wraps key bytes, for example after a KMS returned an unwrapped DEK.
    /// The caller's buffer is zeroized when it is dropped.
    #[must_use]
    pub fn from_bytes(bytes: &Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| {
            k.copy_from_slice(bytes.as_ref());
        }))
    }

    /// The raw key bytes, for [`KekProvider`] implementations only.
    #[must_use]
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }
}

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dek([REDACTED])")
    }
}

/// Which KEK wrapped a DEK: a stable id plus a version that increases on
/// every rotation. Not secret.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KekRef {
    /// Stable id of the KEK, such as `local:dev` or a KMS key ARN.
    pub id: String,
    /// Version of the KEK under that id.
    pub version: u32,
}

impl std::fmt::Display for KekRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}#{}", self.id, self.version)
    }
}

/// A DEK wrapped by a KEK. The bytes are opaque and provider specific.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedDek {
    /// The KEK that wrapped this DEK.
    pub kek: KekRef,
    /// Provider-specific wrapped key bytes.
    pub bytes: Vec<u8>,
}

/// A source of key encryption keys: a local sealed file, an HSM or a KMS.
///
/// Implementations must authenticate `aad` (bind it to the wrapped bytes) and
/// must keep unwrapping DEKs wrapped by previous KEK versions until they are
/// retired, so that [`rewrap`] can rotate envelopes gradually.
///
/// The trait is synchronous: the vault calls network-backed providers from a
/// blocking task.
pub trait KekProvider: Send + Sync {
    /// The KEK new DEKs are wrapped with.
    fn current(&self) -> KekRef;

    /// Wraps `dek` with the current KEK, authenticating `aad`.
    ///
    /// # Errors
    ///
    /// Fails if the backend fails.
    fn wrap_dek(&self, dek: &Dek, aad: &[u8]) -> Result<WrappedDek, CryptoError>;

    /// Unwraps a DEK wrapped by any KEK version this provider still holds.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnknownKek`] for a KEK it does not hold,
    /// [`CryptoError::Open`] if the bytes or `aad` do not authenticate.
    fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> Result<Dek, CryptoError>;
}

/// An encrypted private key, ready to be stored. Holds nothing secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Format version ([`ENVELOPE_FORMAT`]).
    pub format: u8,
    /// The DEK, wrapped by a KEK.
    pub dek: WrappedDek,
    /// AES-GCM nonce used with the DEK.
    pub nonce: [u8; NONCE_LEN],
    /// AES-256-GCM ciphertext followed by its 16-byte tag.
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    /// The KEK that wrapped this envelope's DEK.
    #[must_use]
    pub fn kek(&self) -> &KekRef {
        &self.dek.kek
    }
}

/// Encrypts `plaintext` (private key material) for `certificate_id` with a
/// fresh DEK, and wraps the DEK with the provider's current KEK.
///
/// # Errors
///
/// Fails if the random number generator or the KEK provider fails.
pub fn seal(
    kek: &dyn KekProvider,
    certificate_id: &str,
    plaintext: &[u8],
) -> Result<Envelope, CryptoError> {
    let dek = Dek::generate()?;
    let key = aead_key(dek.expose())?;
    // Reserve room for the tag so the buffer never reallocates and leaves a
    // copy of the plaintext behind in freed memory.
    let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
    buf.extend_from_slice(plaintext);
    let nonce = key
        .seal_in_place_append_tag(Aad::from(bound(DATA_AAD_DOMAIN, certificate_id)), &mut buf)
        .map_err(|_| CryptoError::Seal)?;
    let wrapped = kek.wrap_dek(&dek, &bound(DEK_AAD_DOMAIN, certificate_id))?;
    Ok(Envelope {
        format: ENVELOPE_FORMAT,
        dek: wrapped,
        nonce: *nonce.as_ref(),
        ciphertext: buf,
    })
}

/// Decrypts an envelope sealed for `certificate_id`.
///
/// # Errors
///
/// [`CryptoError::Open`] for a wrong KEK, a wrong certificate id or any
/// modification of the envelope; [`CryptoError::UnknownKek`] if the provider
/// no longer holds the KEK version.
pub fn open(
    kek: &dyn KekProvider,
    certificate_id: &str,
    envelope: &Envelope,
) -> Result<SecretSlice<u8>, CryptoError> {
    if envelope.format != ENVELOPE_FORMAT {
        return Err(CryptoError::UnsupportedFormat(envelope.format));
    }
    let dek = kek.unwrap_dek(&envelope.dek, &bound(DEK_AAD_DOMAIN, certificate_id))?;
    let key = aead_key(dek.expose())?;
    let mut buf = Zeroizing::new(envelope.ciphertext.clone());
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(envelope.nonce),
            Aad::from(bound(DATA_AAD_DOMAIN, certificate_id)),
            buf.as_mut_slice(),
        )
        .map_err(|_| CryptoError::Open)?;
    // Exact capacity: converting to a boxed slice does not reallocate.
    let mut out = Vec::with_capacity(plaintext.len());
    out.extend_from_slice(plaintext);
    Ok(SecretSlice::from(out))
}

/// Re-wraps an envelope's DEK with the provider's current KEK. The encrypted
/// key material is unchanged. Returns the envelope as is when it already uses
/// the current KEK.
///
/// # Errors
///
/// Same as [`open`] for the unwrap, and the provider's errors for the wrap.
pub fn rewrap(
    kek: &dyn KekProvider,
    certificate_id: &str,
    envelope: &Envelope,
) -> Result<Envelope, CryptoError> {
    if envelope.format != ENVELOPE_FORMAT {
        return Err(CryptoError::UnsupportedFormat(envelope.format));
    }
    if envelope.dek.kek == kek.current() {
        return Ok(envelope.clone());
    }
    let aad = bound(DEK_AAD_DOMAIN, certificate_id);
    let dek = kek.unwrap_dek(&envelope.dek, &aad)?;
    Ok(Envelope {
        dek: kek.wrap_dek(&dek, &aad)?,
        ..envelope.clone()
    })
}

fn aead_key(bytes: &[u8; KEY_LEN]) -> Result<RandomizedNonceKey, CryptoError> {
    RandomizedNonceKey::new(&AES_256_GCM, bytes).map_err(|_| CryptoError::Seal)
}

/// `domain || len(value) || value`, so the AAD for one certificate id can
/// never equal the AAD for another.
fn bound(domain: &[u8], value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 8 + value.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    out
}

/// **Development and tests only.** KEKs held in process memory.
///
/// The keys are generated at startup (or given as bytes) and vanish with the
/// process, so nothing sealed with them survives a restart unless the caller
/// persisted the key bytes. Production deployments use an HSM or KMS
/// provider, or a provider that loads a sealed KEK file; neither is part of
/// this type.
///
/// Wrapped bytes are `nonce || AES-256-GCM(kek, dek) || tag`, with the KEK id
/// and version bound into the AAD alongside the caller's AAD.
pub struct LocalKekProvider {
    id: String,
    current: u32,
    keys: BTreeMap<u32, RandomizedNonceKey>,
}

impl LocalKekProvider {
    /// Creates a provider with one freshly generated KEK, version 1.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] if the random number generator fails.
    pub fn generate(id: impl Into<String>) -> Result<Self, CryptoError> {
        let mut provider = Self {
            id: id.into(),
            current: 0,
            keys: BTreeMap::new(),
        };
        provider.rotate()?;
        Ok(provider)
    }

    /// Creates a provider from known key bytes as `version`.
    ///
    /// # Errors
    ///
    /// Fails only if the key cannot be loaded into AES-256-GCM.
    pub fn from_key(
        id: impl Into<String>,
        version: u32,
        key: &Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<Self, CryptoError> {
        let mut keys = BTreeMap::new();
        keys.insert(version, aead_key(key)?);
        Ok(Self {
            id: id.into(),
            current: version,
            keys,
        })
    }

    /// Generates a new KEK version and makes it current. Older versions keep
    /// unwrapping. Returns the new KEK reference.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] if the random number generator fails.
    pub fn rotate(&mut self) -> Result<KekRef, CryptoError> {
        let fresh = Dek::generate()?;
        let version = self.current.checked_add(1).ok_or(CryptoError::Seal)?;
        self.keys.insert(version, aead_key(fresh.expose())?);
        self.current = version;
        Ok(self.current())
    }

    /// Forgets a KEK version. DEKs it wrapped can no longer be unwrapped.
    pub fn retire(&mut self, version: u32) {
        if version != self.current {
            self.keys.remove(&version);
        }
    }

    fn kek_aad(&self, version: u32, aad: &[u8]) -> Vec<u8> {
        let mut out = bound(LOCAL_KEK_AAD_DOMAIN, &self.id);
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(aad);
        out
    }
}

impl std::fmt::Debug for LocalKekProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalKekProvider")
            .field("id", &self.id)
            .field("current", &self.current)
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl KekProvider for LocalKekProvider {
    fn current(&self) -> KekRef {
        KekRef {
            id: self.id.clone(),
            version: self.current,
        }
    }

    fn wrap_dek(&self, dek: &Dek, aad: &[u8]) -> Result<WrappedDek, CryptoError> {
        let key = self
            .keys
            .get(&self.current)
            .ok_or_else(|| CryptoError::UnknownKek(self.current()))?;
        let mut buf = Vec::with_capacity(KEY_LEN + TAG_LEN);
        buf.extend_from_slice(dek.expose());
        let nonce = key
            .seal_in_place_append_tag(Aad::from(self.kek_aad(self.current, aad)), &mut buf)
            .map_err(|_| CryptoError::Seal)?;
        let mut bytes = Vec::with_capacity(NONCE_LEN + buf.len());
        bytes.extend_from_slice(nonce.as_ref());
        bytes.extend_from_slice(&buf);
        Ok(WrappedDek {
            kek: self.current(),
            bytes,
        })
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> Result<Dek, CryptoError> {
        if wrapped.kek.id != self.id {
            return Err(CryptoError::UnknownKek(wrapped.kek.clone()));
        }
        let key = self
            .keys
            .get(&wrapped.kek.version)
            .ok_or_else(|| CryptoError::UnknownKek(wrapped.kek.clone()))?;
        if wrapped.bytes.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
            return Err(CryptoError::Open);
        }
        let (nonce, sealed) = wrapped.bytes.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Open)?;
        let mut buf = Zeroizing::new(sealed.to_vec());
        let plain = key
            .open_in_place(
                nonce,
                Aad::from(self.kek_aad(wrapped.kek.version, aad)),
                buf.as_mut_slice(),
            )
            .map_err(|_| CryptoError::Open)?;
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        if plain.len() != KEY_LEN {
            return Err(CryptoError::Open);
        }
        bytes.copy_from_slice(plain);
        Ok(Dek::from_bytes(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const KEY: &[u8] = b"-----PKCS#8 private key bytes-----";

    fn provider() -> LocalKekProvider {
        LocalKekProvider::generate("local:test").unwrap()
    }

    #[test]
    fn roundtrip() {
        let kek = provider();
        let env = seal(&kek, "cert-1", KEY).unwrap();
        assert_eq!(env.kek(), &kek.current());
        assert_ne!(&env.ciphertext[..KEY.len()], KEY);
        let plain = open(&kek, "cert-1", &env).unwrap();
        assert_eq!(plain.expose_secret(), KEY);
    }

    #[test]
    fn wrong_certificate_id_fails() {
        let kek = provider();
        let env = seal(&kek, "cert-1", KEY).unwrap();
        assert_eq!(open(&kek, "cert-2", &env).err(), Some(CryptoError::Open));
        // A prefix of the id must not authenticate either.
        assert_eq!(open(&kek, "cert-", &env).err(), Some(CryptoError::Open));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let kek = provider();
        let env = seal(&kek, "cert-1", KEY).unwrap();
        for i in 0..env.ciphertext.len() {
            let mut bad = env.clone();
            bad.ciphertext[i] ^= 0x01;
            assert_eq!(open(&kek, "cert-1", &bad).err(), Some(CryptoError::Open));
        }
        let mut bad = env.clone();
        bad.ciphertext.truncate(env.ciphertext.len() - 1);
        assert_eq!(open(&kek, "cert-1", &bad).err(), Some(CryptoError::Open));
        let mut bad = env.clone();
        bad.nonce[0] ^= 0x01;
        assert_eq!(open(&kek, "cert-1", &bad).err(), Some(CryptoError::Open));
    }

    #[test]
    fn tampered_wrapped_dek_fails() {
        let kek = provider();
        let env = seal(&kek, "cert-1", KEY).unwrap();
        for i in 0..env.dek.bytes.len() {
            let mut bad = env.clone();
            bad.dek.bytes[i] ^= 0x80;
            assert_eq!(open(&kek, "cert-1", &bad).err(), Some(CryptoError::Open));
        }
    }

    #[test]
    fn swapped_wrapped_dek_fails() {
        let kek = provider();
        let a = seal(&kek, "cert-a", KEY).unwrap();
        let b = seal(&kek, "cert-b", KEY).unwrap();
        let mixed = Envelope {
            dek: b.dek.clone(),
            ..a.clone()
        };
        assert!(open(&kek, "cert-a", &mixed).is_err());
        assert!(open(&kek, "cert-b", &mixed).is_err());
    }

    #[test]
    fn wrong_kek_fails() {
        let kek = provider();
        let env = seal(&kek, "cert-1", KEY).unwrap();
        // Same id and version, different key material.
        let other = LocalKekProvider::generate("local:test").unwrap();
        assert_eq!(open(&other, "cert-1", &env).err(), Some(CryptoError::Open));
        // Different id.
        let other = LocalKekProvider::generate("local:other").unwrap();
        assert!(matches!(
            open(&other, "cert-1", &env),
            Err(CryptoError::UnknownKek(_))
        ));
        // Envelope claiming a version the provider does not hold.
        let mut bad = env.clone();
        bad.dek.kek.version = 9;
        assert!(matches!(
            open(&kek, "cert-1", &bad),
            Err(CryptoError::UnknownKek(_))
        ));
    }

    #[test]
    fn relabelled_kek_version_fails() {
        let mut kek = provider();
        let env = seal(&kek, "cert-1", KEY).unwrap();
        kek.rotate().unwrap();
        // Claiming the newer version for bytes wrapped by version 1.
        let mut bad = env.clone();
        bad.dek.kek.version = 2;
        assert_eq!(open(&kek, "cert-1", &bad).err(), Some(CryptoError::Open));
    }

    #[test]
    fn rotation_and_rewrap() {
        let mut kek = provider();
        let old = seal(&kek, "cert-1", KEY).unwrap();
        let v2 = kek.rotate().unwrap();
        assert_eq!(v2.version, 2);
        // Old envelopes still open after rotation.
        assert_eq!(open(&kek, "cert-1", &old).unwrap().expose_secret(), KEY);
        let new = rewrap(&kek, "cert-1", &old).unwrap();
        assert_eq!(new.kek(), &v2);
        assert_eq!(new.ciphertext, old.ciphertext);
        kek.retire(1);
        assert!(matches!(
            open(&kek, "cert-1", &old),
            Err(CryptoError::UnknownKek(_))
        ));
        assert_eq!(open(&kek, "cert-1", &new).unwrap().expose_secret(), KEY);
        // Rewrap under the wrong id fails and does not produce an envelope.
        assert!(rewrap(&kek, "cert-2", &new).is_ok()); // already current: no-op
        let mut kek3 = kek;
        kek3.rotate().unwrap();
        assert_eq!(rewrap(&kek3, "cert-2", &new).err(), Some(CryptoError::Open));
    }

    #[test]
    fn unknown_format_is_rejected() {
        let kek = provider();
        let mut env = seal(&kek, "cert-1", KEY).unwrap();
        env.format = 2;
        assert_eq!(
            open(&kek, "cert-1", &env).err(),
            Some(CryptoError::UnsupportedFormat(2))
        );
    }

    #[test]
    fn nonces_and_deks_never_repeat() {
        let kek = provider();
        let mut data_nonces = HashSet::new();
        let mut kek_nonces = HashSet::new();
        let mut wrapped = HashSet::new();
        for _ in 0..2000 {
            let env = seal(&kek, "cert-1", KEY).unwrap();
            assert!(data_nonces.insert(env.nonce));
            assert!(kek_nonces.insert(env.dek.bytes[..NONCE_LEN].to_vec()));
            assert!(wrapped.insert(env.dek.bytes.clone()));
        }
    }

    #[test]
    fn debug_output_has_no_key_material() {
        let dek = Dek::generate().unwrap();
        let text = format!("{dek:?}");
        assert_eq!(text, "Dek([REDACTED])");
        let kek = provider();
        let text = format!("{kek:?}");
        assert!(text.contains("local:test"));
        let plain = open(&kek, "c", &seal(&kek, "c", KEY).unwrap()).unwrap();
        assert!(!format!("{plain:?}").contains("PKCS"));
    }
}
