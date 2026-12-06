//! A KEK keyring kept in a file, sealed by a secret split among custodians
//! with Shamir m-of-n ([`crate::shamir`]).
//!
//! # Format
//!
//! [`SealedKekFile`] is a small JSON document. Its header is public (KEK id,
//! share set id, threshold, number of shares); the keyring (every KEK
//! version and which one is current) is one AES-256-GCM ciphertext. The
//! header is bound as AAD, so changing any field, removing a version or
//! rolling the keyring back to an older ciphertext with a different header
//! fails to open. (Replacing the whole file with an older sealed file from
//! the same split is not detected here; old files only contain old KEKs, and
//! the database records which KEK version every envelope needs.)
//!
//! The file key is `HKDF-SHA256(salt = set id, ikm = unseal secret, info =
//! domain || KEK id)`. The unseal secret is 32 random bytes that exist only
//! while [`SealedKekFile::create`] runs and, later, inside [`Unsealer`] for
//! the instant between the last share and the opening. It is never stored.
//!
//! # Unsealing
//!
//! The vault starts sealed. Custodians submit shares one by one to an
//! [`Unsealer`]; once `threshold` distinct shares of the right split are in,
//! it rebuilds the secret, opens the file and returns a [`SealedFileKek`]
//! (a [`KekProvider`]). A wrong share makes the opening fail
//! authentication; the unsealer then forgets every submitted share and
//! starts over.
//!
//! # Rotation
//!
//! [`SealedFileKek::rotate`] adds a new KEK version, makes it current and
//! returns the re-sealed file (same shares, fresh nonce) for the caller to
//! write atomically. Old versions keep unwrapping until
//! [`SealedFileKek::retire`] removes them, after every envelope was
//! rewrapped.

use std::collections::BTreeMap;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, Dek, KEY_LEN, KekProvider, KekRef, WrappedDek};
use crate::shamir::{self, SET_ID_LEN, ShamirError, Share};

/// Current [`SealedKekFile`] format.
pub const SEALED_FILE_FORMAT: u8 = 1;

const TAG_LEN: usize = 16;
// Fixed hash and AAD inputs of stored data, not versions: renaming them would stop existing data from verifying or opening.
const FILE_KEY_DOMAIN: &[u8] = b"sinete.kek.sealed.v1.file-key";
const FILE_AAD_DOMAIN: &[u8] = b"sinete.kek.sealed.v1.file";
const WRAP_AAD_DOMAIN: &[u8] = b"sinete.kek.sealed.v1";
const KEYRING_FORMAT: u8 = 1;
/// More versions than anyone will keep; bounds parsing.
const MAX_VERSIONS: usize = 1024;

/// Why a sealed KEK file could not be created, parsed or opened.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    /// The file is not a sealed KEK file of a known format.
    #[error("malformed sealed KEK file")]
    Malformed,
    /// Splitting or decoding a share failed.
    #[error(transparent)]
    Shamir(#[from] ShamirError),
    /// The share belongs to another split than this file.
    #[error("share does not belong to this sealed file")]
    WrongShareSet,
    /// A share with this index was already submitted.
    #[error("share {0} was already submitted")]
    DuplicateShare(u8),
    /// The shares rebuilt a secret that does not open the file: a wrong or
    /// corrupted share, or a modified file. Submitted shares are discarded.
    #[error("cannot open the sealed file: wrong share or modified file")]
    OpenFailed,
    /// Key generation or encryption failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The sealed file as stored on disk. Holds nothing secret in clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedKekFile {
    id: String,
    set_id: [u8; SET_ID_LEN],
    threshold: u8,
    shares: u8,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileJson {
    format: u8,
    kek_id: String,
    share_set: String,
    threshold: u8,
    shares: u8,
    nonce: String,
    ciphertext: String,
}

impl SealedKekFile {
    /// Creates a keyring with one fresh KEK (version 1) under `id`, seals it
    /// with a fresh secret, and splits the secret into `shares` shares with
    /// the given `threshold`. Hand each share to a different custodian and
    /// never store them next to the file.
    ///
    /// # Errors
    ///
    /// Invalid share parameters, an empty id, or a random generator failure.
    pub fn create(
        id: impl Into<String>,
        threshold: u8,
        shares: u8,
    ) -> Result<(Self, Vec<Share>), SealError> {
        let id = id.into();
        if id.is_empty() {
            return Err(SealError::Malformed);
        }
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        SystemRandom::new()
            .fill(secret.as_mut())
            .map_err(|_| CryptoError::Random)?;
        let (set_id, parts) = shamir::split(secret.as_ref(), threshold, shares)?;
        let file_key = derive_file_key(secret.as_ref(), &set_id, &id)?;
        let first = Dek::generate()?;
        let mut keys = BTreeMap::new();
        keys.insert(1, Zeroizing::new(*first.expose()));
        let header = Header {
            id,
            set_id,
            threshold,
            shares,
        };
        let file = seal_keyring(&header, &file_key, 1, &keys)?;
        Ok((file, parts))
    }

    /// The KEK id stored in the header.
    #[must_use]
    pub fn kek_id(&self) -> &str {
        &self.id
    }

    /// Shares needed to open the file.
    #[must_use]
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Shares that were created.
    #[must_use]
    pub fn shares(&self) -> u8 {
        self.shares
    }

    /// Serializes the file (JSON).
    ///
    /// # Errors
    ///
    /// Never in practice; serialization of plain strings cannot fail.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SealError> {
        let json = FileJson {
            format: SEALED_FILE_FORMAT,
            kek_id: self.id.clone(),
            share_set: hex(&self.set_id),
            threshold: self.threshold,
            shares: self.shares,
            nonce: hex(&self.nonce),
            ciphertext: hex(&self.ciphertext),
        };
        let mut out = serde_json::to_vec_pretty(&json).map_err(|_| SealError::Malformed)?;
        out.push(b'\n');
        Ok(out)
    }

    /// Parses a file written by [`SealedKekFile::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`SealError::Malformed`] for anything else.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        let json: FileJson = serde_json::from_slice(bytes).map_err(|_| SealError::Malformed)?;
        if json.format != SEALED_FILE_FORMAT
            || json.kek_id.is_empty()
            || json.threshold < 2
            || json.threshold > json.shares
        {
            return Err(SealError::Malformed);
        }
        let set_id = unhex(&json.share_set)?
            .try_into()
            .map_err(|_| SealError::Malformed)?;
        let nonce = unhex(&json.nonce)?
            .try_into()
            .map_err(|_| SealError::Malformed)?;
        let ciphertext = unhex(&json.ciphertext)?;
        if ciphertext.len() < TAG_LEN {
            return Err(SealError::Malformed);
        }
        Ok(Self {
            id: json.kek_id,
            set_id,
            threshold: json.threshold,
            shares: json.shares,
            nonce,
            ciphertext,
        })
    }

    /// Opens the file with at least `threshold` shares at once.
    ///
    /// # Errors
    ///
    /// [`SealError::WrongShareSet`] for a share of another split,
    /// [`SealError::OpenFailed`] if the rebuilt secret does not authenticate
    /// the file, or a [`ShamirError`] (too few or duplicate shares).
    pub fn open(&self, shares: &[Share]) -> Result<SealedFileKek, SealError> {
        for s in shares {
            self.check_share(s)?;
        }
        let secret = shamir::combine(shares)?;
        let file_key = derive_file_key(&secret, &self.set_id, &self.id)?;
        let (current, keys) = self.open_keyring(&file_key)?;
        SealedFileKek::new(self.header(), file_key, current, keys)
    }

    fn check_share(&self, share: &Share) -> Result<(), SealError> {
        if share.set_id() != &self.set_id || share.threshold() != self.threshold {
            return Err(SealError::WrongShareSet);
        }
        Ok(())
    }

    fn header(&self) -> Header {
        Header {
            id: self.id.clone(),
            set_id: self.set_id,
            threshold: self.threshold,
            shares: self.shares,
        }
    }

    fn open_keyring(&self, file_key: &FileKey) -> Result<(u32, Keyring), SealError> {
        let key = RandomizedNonceKey::new(&AES_256_GCM, file_key.as_ref())
            .map_err(|_| SealError::OpenFailed)?;
        let mut buf = Zeroizing::new(self.ciphertext.clone());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::from(self.header().aad()),
                buf.as_mut_slice(),
            )
            .map_err(|_| SealError::OpenFailed)?;
        parse_keyring(plain)
    }
}

/// Collects shares from custodians until the threshold is reached, then
/// opens the sealed file.
///
/// `Debug` shows only the progress.
pub struct Unsealer {
    file: SealedKekFile,
    shares: Vec<Share>,
}

/// What happened to a submitted share.
pub enum UnsealProgress {
    /// The share was accepted; more are needed.
    Pending {
        /// Distinct shares accepted so far.
        have: u8,
        /// The threshold.
        need: u8,
    },
    /// The threshold was reached and the file opened.
    Unsealed(SealedFileKek),
}

impl std::fmt::Debug for UnsealProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending { have, need } => write!(f, "Pending({have}/{need})"),
            Self::Unsealed(_) => f.write_str("Unsealed"),
        }
    }
}

impl Unsealer {
    /// Starts unsealing `file`, with no shares.
    #[must_use]
    pub fn new(file: SealedKekFile) -> Self {
        Self {
            file,
            shares: Vec::new(),
        }
    }

    /// Distinct shares accepted so far, and the threshold.
    #[must_use]
    pub fn progress(&self) -> (u8, u8) {
        (
            u8::try_from(self.shares.len()).unwrap_or(u8::MAX),
            self.file.threshold,
        )
    }

    /// Forgets every submitted share.
    pub fn reset(&mut self) {
        self.shares.clear();
    }

    /// Submits one share.
    ///
    /// # Errors
    ///
    /// [`SealError::WrongShareSet`] or [`SealError::DuplicateShare`] reject
    /// only this share. [`SealError::OpenFailed`] means the threshold was
    /// reached but some share was wrong: every share is discarded and
    /// unsealing starts over.
    pub fn submit(&mut self, share: Share) -> Result<UnsealProgress, SealError> {
        self.file.check_share(&share)?;
        if self.shares.iter().any(|s| s.index() == share.index()) {
            return Err(SealError::DuplicateShare(share.index()));
        }
        self.shares.push(share);
        let (have, need) = self.progress();
        if have < need {
            return Ok(UnsealProgress::Pending { have, need });
        }
        let result = self.file.open(&self.shares);
        // Shares are not kept after an attempt, successful or not.
        self.shares.clear();
        match result {
            Ok(kek) => Ok(UnsealProgress::Unsealed(kek)),
            Err(_) => Err(SealError::OpenFailed),
        }
    }
}

impl std::fmt::Debug for Unsealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (have, need) = self.progress();
        f.debug_struct("Unsealer")
            .field("kek_id", &self.file.id)
            .field("have", &have)
            .field("need", &need)
            .finish_non_exhaustive()
    }
}

type FileKey = Zeroizing<[u8; KEY_LEN]>;
type Keyring = BTreeMap<u32, Zeroizing<[u8; KEY_LEN]>>;

#[derive(Clone)]
struct Header {
    id: String,
    set_id: [u8; SET_ID_LEN],
    threshold: u8,
    shares: u8,
}

impl Header {
    fn aad(&self) -> Vec<u8> {
        let mut out = bound(FILE_AAD_DOMAIN, &self.id);
        out.push(SEALED_FILE_FORMAT);
        out.extend_from_slice(&self.set_id);
        out.push(self.threshold);
        out.push(self.shares);
        out
    }
}

/// An opened keyring: a [`KekProvider`] whose KEKs came from a sealed file.
///
/// It also keeps the file key, so it can re-seal the keyring after
/// [`SealedFileKek::rotate`] or [`SealedFileKek::retire`]. Everything is
/// zeroized on drop; `Debug` shows only the id and versions.
pub struct SealedFileKek {
    header: Header,
    file_key: FileKey,
    current: u32,
    raw: Keyring,
    keys: BTreeMap<u32, RandomizedNonceKey>,
}

impl SealedFileKek {
    fn new(
        header: Header,
        file_key: FileKey,
        current: u32,
        raw: Keyring,
    ) -> Result<Self, SealError> {
        let keys = raw
            .iter()
            .map(|(v, k)| {
                RandomizedNonceKey::new(&AES_256_GCM, k.as_ref())
                    .map(|key| (*v, key))
                    .map_err(|_| SealError::Malformed)
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        if !keys.contains_key(&current) {
            return Err(SealError::Malformed);
        }
        Ok(Self {
            header,
            file_key,
            current,
            raw,
            keys,
        })
    }

    /// Versions this keyring holds, oldest first.
    #[must_use]
    pub fn versions(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }

    /// Adds a new KEK version, makes it current and returns its reference
    /// together with the re-sealed file. Write the file atomically before
    /// rewrapping any envelope.
    ///
    /// # Errors
    ///
    /// Random generator or encryption failure; the keyring is unchanged.
    pub fn rotate(&mut self) -> Result<(KekRef, SealedKekFile), SealError> {
        let version = self
            .keys
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(SealError::Malformed)?;
        let fresh = Dek::generate()?;
        let mut raw = self.raw.clone();
        raw.insert(version, Zeroizing::new(*fresh.expose()));
        let file = seal_keyring(&self.header, &self.file_key, version, &raw)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, fresh.expose())
            .map_err(|_| SealError::Malformed)?;
        self.raw = raw;
        self.keys.insert(version, key);
        self.current = version;
        Ok((self.current(), file))
    }

    /// Removes a KEK version (never the current one) and returns the
    /// re-sealed file. Envelopes still wrapped by it can no longer be opened.
    ///
    /// # Errors
    ///
    /// Encryption failure; the keyring is unchanged.
    pub fn retire(&mut self, version: u32) -> Result<SealedKekFile, SealError> {
        if version == self.current {
            return self.to_file();
        }
        let mut raw = self.raw.clone();
        raw.remove(&version);
        let file = seal_keyring(&self.header, &self.file_key, self.current, &raw)?;
        self.raw = raw;
        self.keys.remove(&version);
        Ok(file)
    }

    /// Like [`SealedFileKek::rotate`], but leaves `self` unchanged and
    /// returns the rotated keyring as a new provider. Use it to write the
    /// file durably first and switch providers only afterwards, so a failed
    /// write never leaves envelopes wrapped by a KEK that is not on disk.
    ///
    /// # Errors
    ///
    /// Random generator or encryption failure.
    pub fn rotated(&self) -> Result<(Self, SealedKekFile), SealError> {
        let mut next = self.duplicate()?;
        let (_, file) = next.rotate()?;
        Ok((next, file))
    }

    /// Like [`SealedFileKek::retire`], but leaves `self` unchanged.
    ///
    /// # Errors
    ///
    /// Encryption failure.
    pub fn retired(&self, version: u32) -> Result<(Self, SealedKekFile), SealError> {
        let mut next = self.duplicate()?;
        let file = next.retire(version)?;
        Ok((next, file))
    }

    fn duplicate(&self) -> Result<Self, SealError> {
        Self::new(
            self.header.clone(),
            self.file_key.clone(),
            self.current,
            self.raw.clone(),
        )
    }

    /// The keyring re-sealed as it is now (fresh nonce).
    ///
    /// # Errors
    ///
    /// Encryption failure.
    pub fn to_file(&self) -> Result<SealedKekFile, SealError> {
        seal_keyring(&self.header, &self.file_key, self.current, &self.raw)
    }

    fn wrap_aad(&self, version: u32, aad: &[u8]) -> Vec<u8> {
        let mut out = bound(WRAP_AAD_DOMAIN, &self.header.id);
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(aad);
        out
    }
}

impl std::fmt::Debug for SealedFileKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedFileKek")
            .field("id", &self.header.id)
            .field("current", &self.current)
            .field("versions", &self.versions())
            .finish_non_exhaustive()
    }
}

impl KekProvider for SealedFileKek {
    fn current(&self) -> KekRef {
        KekRef {
            id: self.header.id.clone(),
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
            .seal_in_place_append_tag(Aad::from(self.wrap_aad(self.current, aad)), &mut buf)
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
        if wrapped.kek.id != self.header.id {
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
                Aad::from(self.wrap_aad(wrapped.kek.version, aad)),
                buf.as_mut_slice(),
            )
            .map_err(|_| CryptoError::Open)?;
        if plain.len() != KEY_LEN {
            return Err(CryptoError::Open);
        }
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        bytes.copy_from_slice(plain);
        Ok(Dek::from_bytes(&bytes))
    }
}

fn derive_file_key(secret: &[u8], set_id: &[u8], id: &str) -> Result<FileKey, SealError> {
    let info = bound(FILE_KEY_DOMAIN, id);
    let info = [info.as_slice()];
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, set_id).extract(secret);
    let okm = prk
        .expand(&info, hkdf::HKDF_SHA256)
        .map_err(|_| SealError::OpenFailed)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    okm.fill(key.as_mut()).map_err(|_| SealError::OpenFailed)?;
    Ok(key)
}

fn seal_keyring(
    header: &Header,
    file_key: &FileKey,
    current: u32,
    keys: &Keyring,
) -> Result<SealedKekFile, SealError> {
    if !keys.contains_key(&current) {
        return Err(SealError::Malformed);
    }
    let count = u32::try_from(keys.len()).map_err(|_| SealError::Malformed)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(9 + keys.len() * (4 + KEY_LEN) + TAG_LEN));
    plain.push(KEYRING_FORMAT);
    plain.extend_from_slice(&current.to_be_bytes());
    plain.extend_from_slice(&count.to_be_bytes());
    for (version, key) in keys {
        plain.extend_from_slice(&version.to_be_bytes());
        plain.extend_from_slice(key.as_ref());
    }
    let key =
        RandomizedNonceKey::new(&AES_256_GCM, file_key.as_ref()).map_err(|_| CryptoError::Seal)?;
    let nonce = key
        .seal_in_place_append_tag(Aad::from(header.aad()), &mut *plain)
        .map_err(|_| CryptoError::Seal)?;
    Ok(SealedKekFile {
        id: header.id.clone(),
        set_id: header.set_id,
        threshold: header.threshold,
        shares: header.shares,
        nonce: *nonce.as_ref(),
        ciphertext: plain.to_vec(),
    })
}

fn parse_keyring(plain: &[u8]) -> Result<(u32, Keyring), SealError> {
    let (head, mut rest) = plain.split_at_checked(9).ok_or(SealError::Malformed)?;
    if head[0] != KEYRING_FORMAT {
        return Err(SealError::Malformed);
    }
    let current = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let count = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
    let count = usize::try_from(count).map_err(|_| SealError::Malformed)?;
    if count == 0 || count > MAX_VERSIONS || rest.len() != count * (4 + KEY_LEN) {
        return Err(SealError::Malformed);
    }
    let mut keys = BTreeMap::new();
    for _ in 0..count {
        let (v, tail) = rest.split_at(4);
        let (k, tail) = tail.split_at(KEY_LEN);
        let version = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(k);
        if keys.insert(version, key).is_some() {
            return Err(SealError::Malformed);
        }
        rest = tail;
    }
    if !keys.contains_key(&current) {
        return Err(SealError::Malformed);
    }
    Ok((current, keys))
}

fn bound(domain: &[u8], value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 8 + value.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    out
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

fn unhex(s: &str) -> Result<Vec<u8>, SealError> {
    if !s.len().is_multiple_of(2) {
        return Err(SealError::Malformed);
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let digit = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                _ => None,
            };
            match (digit(p[0]), digit(p[1])) {
                (Some(h), Some(l)) => Ok((h << 4) | l),
                _ => Err(SealError::Malformed),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;
    use crate::crypto::{self, LocalKekProvider};

    const KEY: &[u8] = b"pkcs8 private key bytes";

    fn submit_all(unsealer: &mut Unsealer, shares: &[Share]) -> Result<SealedFileKek, SealError> {
        let mut last = None;
        for s in shares {
            last = Some(unsealer.submit(s.clone())?);
        }
        match last {
            Some(UnsealProgress::Unsealed(kek)) => Ok(kek),
            _ => Err(SealError::OpenFailed),
        }
    }

    #[test]
    fn m_of_n_unseals_and_envelopes_roundtrip() {
        let (file, shares) = SealedKekFile::create("sealed:main", 3, 5).unwrap();
        let file = SealedKekFile::from_bytes(&file.to_bytes().unwrap()).unwrap();
        let mut unsealer = Unsealer::new(file.clone());
        assert!(matches!(
            unsealer.submit(shares[4].clone()).unwrap(),
            UnsealProgress::Pending { have: 1, need: 3 }
        ));
        assert!(matches!(
            unsealer.submit(shares[0].clone()).unwrap(),
            UnsealProgress::Pending { have: 2, need: 3 }
        ));
        let UnsealProgress::Unsealed(kek) = unsealer.submit(shares[2].clone()).unwrap() else {
            panic!("expected unsealed");
        };
        assert_eq!(kek.current().id, "sealed:main");
        assert_eq!(kek.current().version, 1);
        let env = crypto::seal(&kek, "cert-1", KEY).unwrap();

        // Another quorum opens the same keyring.
        let again = file.open(&shares[1..4]).unwrap();
        assert_eq!(
            crypto::open(&again, "cert-1", &env)
                .unwrap()
                .expose_secret(),
            KEY
        );
    }

    #[test]
    fn threshold_minus_one_does_not_unseal() {
        let (file, shares) = SealedKekFile::create("sealed:main", 3, 5).unwrap();
        let mut unsealer = Unsealer::new(file.clone());
        for s in &shares[..2] {
            assert!(matches!(
                unsealer.submit(s.clone()).unwrap(),
                UnsealProgress::Pending { .. }
            ));
        }
        assert!(matches!(
            file.open(&shares[..2]),
            Err(SealError::Shamir(ShamirError::NotEnoughShares { .. }))
        ));
    }

    #[test]
    fn wrong_share_fails_and_resets() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        // A share whose y bytes were altered but whose checksum is valid
        // (re-encoded): the opening fails authentication.
        let text = shares[1].encode();
        let mut raw = Share::decode(&text).unwrap();
        raw = flip_y(&raw);
        let mut unsealer = Unsealer::new(file.clone());
        unsealer.submit(shares[0].clone()).unwrap();
        assert_eq!(unsealer.submit(raw).err(), Some(SealError::OpenFailed));
        assert_eq!(unsealer.progress(), (0, 2));
        // Then the right shares still work.
        assert!(submit_all(&mut unsealer, &shares[1..]).is_ok());

        // A share of another split is rejected outright.
        let (_, other) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        let mut unsealer = Unsealer::new(file);
        assert_eq!(
            unsealer.submit(other[0].clone()).err(),
            Some(SealError::WrongShareSet)
        );
        unsealer.submit(shares[0].clone()).unwrap();
        assert_eq!(
            unsealer.submit(shares[0].clone()).err(),
            Some(SealError::DuplicateShare(1))
        );
    }

    fn flip_y(share: &Share) -> Share {
        let mut s = share.clone();
        s.y_mut()[0] ^= 0x01;
        s
    }

    #[test]
    fn tampered_file_fails() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        for i in 0..file.ciphertext.len() {
            let mut bad = file.clone();
            bad.ciphertext[i] ^= 0x01;
            assert_eq!(bad.open(&shares[..2]).err(), Some(SealError::OpenFailed));
        }
        let mut bad = file.clone();
        bad.nonce[0] ^= 1;
        assert_eq!(bad.open(&shares[..2]).err(), Some(SealError::OpenFailed));
        // Header fields are authenticated too.
        let mut bad = file.clone();
        bad.shares = 4;
        assert_eq!(bad.open(&shares[..2]).err(), Some(SealError::OpenFailed));
        let mut bad = file.clone();
        bad.id = "sealed:other".into();
        assert_eq!(bad.open(&shares[..2]).err(), Some(SealError::OpenFailed));
        // Garbage and unknown fields do not parse.
        assert!(SealedKekFile::from_bytes(b"{}").is_err());
        let text = String::from_utf8(file.to_bytes().unwrap()).unwrap();
        let extra = text.replacen('{', "{\"extra\":1,", 1);
        assert!(SealedKekFile::from_bytes(extra.as_bytes()).is_err());
    }

    #[test]
    fn rotation_keeps_old_versions_until_retired() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 2).unwrap();
        let mut kek = file.open(&shares).unwrap();
        let old = crypto::seal(&kek, "cert-1", KEY).unwrap();
        // The non-mutating form leaves the original untouched.
        let (next, _) = kek.rotated().unwrap();
        assert_eq!(kek.versions(), vec![1]);
        assert_eq!(next.versions(), vec![1, 2]);
        let (v2, file2) = kek.rotate().unwrap();
        assert_eq!(v2.version, 2);
        // The new file opens with the same shares and has both versions.
        let reopened = file2.open(&shares).unwrap();
        assert_eq!(reopened.versions(), vec![1, 2]);
        assert_eq!(reopened.current(), v2);
        let new = crypto::rewrap(&reopened, "cert-1", &old).unwrap();
        assert_eq!(new.kek(), &v2);
        let file3 = kek.retire(1).unwrap();
        let retired = file3.open(&shares).unwrap();
        assert!(matches!(
            crypto::open(&retired, "cert-1", &old),
            Err(CryptoError::UnknownKek(_))
        ));
        assert_eq!(
            crypto::open(&retired, "cert-1", &new)
                .unwrap()
                .expose_secret(),
            KEY
        );
        // A dev KEK with the same id cannot open sealed-file envelopes.
        let dev = LocalKekProvider::generate("sealed:main").unwrap();
        assert!(crypto::open(&dev, "cert-1", &new).is_err());
    }

    #[test]
    fn debug_has_no_secrets() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 2).unwrap();
        let kek = file.open(&shares).unwrap();
        let text = format!("{kek:?} {:?}", Unsealer::new(file));
        assert!(text.contains("sealed:main"));
        assert!(!text.contains("file_key"));
        assert!(!text.contains("raw"));
    }
}
