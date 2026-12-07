//! The pending-login sealing key, derived from the mounted wrapping key.
//!
//! The login code of the vault seals the short-lived state of an in-flight
//! sign-in (nonce, PKCE verifier) before it is stored. Nothing stores the key:
//! every replica holding the same mounted wrapping key derives the same one, so
//! a callback may reach a different replica than the one that began the login.
//! The wrapping key itself never leaves this crate; the login code receives a
//! [`LoginPendingKey`], which can only seal and open.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::A1Error;
use super::envelope::KEY_LEN;

/// Purpose label of the HKDF `info` input. It is fixed in code: a key derived
/// for another purpose from the same wrapping key must use another label.
const LABEL: &[u8] = b"sinete login pending";

/// Length of the derived key, in bytes (AES-256).
const OUTPUT_LEN: usize = KEY_LEN;

/// An HKDF output length for [`aws_lc_rs::hkdf::Prk::expand`].
struct OutputLen(usize);

impl KeyType for OutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Errors with fixed messages that carry no key or plaintext data.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LoginKeyError {
    /// The plaintext could not be sealed.
    #[error("could not seal the pending login state")]
    Seal,
    /// The bytes are truncated, were sealed under another key or another
    /// associated value, or were modified.
    #[error("invalid or unauthenticated pending login state")]
    Open,
}

/// A key that seals and opens the pending state of in-flight logins
/// (AES-256-GCM-SIV).
///
/// It is derived from the mounted wrapping key with HKDF-SHA256 (see
/// [`LocalA1Vault::login_pending_key`](super::LocalA1Vault::login_pending_key)).
/// It offers no accessor for its bytes, and its `Debug` output shows nothing
/// of the key.
#[derive(Clone)]
pub struct LoginPendingKey {
    key: Arc<RandomizedNonceKey>,
}

impl fmt::Debug for LoginPendingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginPendingKey")
            .finish_non_exhaustive()
    }
}

impl LoginPendingKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, A1Error> {
        let key = RandomizedNonceKey::new(&AES_256_GCM_SIV, bytes).map_err(|_| A1Error::Crypto)?;
        Ok(Self { key: Arc::new(key) })
    }

    /// A key from fresh random bytes that is never stored or shared.
    ///
    /// For operator commands that build an OIDC client to read its registration
    /// but never seal a login: nothing sealed under it can be opened later.
    ///
    /// # Errors
    ///
    /// Returns [`A1Error::Crypto`] if the system random generator fails.
    pub fn ephemeral() -> Result<Self, A1Error> {
        let mut bytes = Zeroizing::new([0_u8; OUTPUT_LEN]);
        aws_lc_rs::rand::fill(bytes.as_mut()).map_err(|_| A1Error::Crypto)?;
        Self::from_bytes(bytes.as_ref())
    }

    /// Seals `plaintext`, authenticating `aad` without storing it. The result is
    /// the 12-byte nonce followed by the ciphertext and tag.
    ///
    /// # Errors
    ///
    /// Returns [`LoginKeyError::Seal`] if the cipher fails.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, LoginKeyError> {
        let mut encrypted = Zeroizing::new(plaintext.to_vec());
        let nonce = self
            .key
            .seal_in_place_append_tag(Aad::from(aad), &mut *encrypted)
            .map_err(|_| LoginKeyError::Seal)?;
        let mut sealed = Vec::with_capacity(NONCE_LEN + encrypted.len());
        sealed.extend_from_slice(nonce.as_ref());
        sealed.extend_from_slice(&encrypted);
        Ok(sealed)
    }

    /// Opens bytes produced by [`seal`](Self::seal) with the same `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`LoginKeyError::Open`] for a different key, a different `aad`,
    /// modified or truncated bytes.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, LoginKeyError> {
        if sealed.len() < NONCE_LEN {
            return Err(LoginKeyError::Open);
        }
        let (nonce, encrypted) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| LoginKeyError::Open)?;
        let mut buffer = Zeroizing::new(encrypted.to_vec());
        let opened = self
            .key
            .open_in_place(nonce, Aad::from(aad), buffer.as_mut_slice())
            .map_err(|_| LoginKeyError::Open)?;
        Ok(Zeroizing::new(opened.to_vec()))
    }
}

/// Derives the pending-login key: HKDF-SHA256 with an empty salt, the wrapping
/// key as input keying material, and `info` equal to the label followed by the
/// 16 bytes of the wrapping key's identifier.
pub(super) fn derive(kek: &[u8], kek_id: Uuid) -> Result<LoginPendingKey, A1Error> {
    derive_with_label(kek, LABEL, kek_id)
}

fn derive_with_label(kek: &[u8], label: &[u8], kek_id: Uuid) -> Result<LoginPendingKey, A1Error> {
    let mut bytes = Zeroizing::new([0_u8; OUTPUT_LEN]);
    expand(kek, &[label, kek_id.as_bytes()], bytes.as_mut())?;
    LoginPendingKey::from_bytes(bytes.as_ref())
}

fn expand(secret: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), A1Error> {
    let prk = Salt::new(HKDF_SHA256, &[]).extract(secret);
    prk.expand(info, OutputLen(out.len()))
        .map_err(|_| A1Error::Crypto)?
        .fill(out)
        .map_err(|_| A1Error::Crypto)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use aws_lc_rs::{hmac, rand};

    use super::*;
    use crate::a1::LocalA1Vault;

    const AAD: &[u8] = b"state";
    const PLAINTEXT: &[u8] = b"nonce and verifier";

    fn random_kek() -> [u8; KEY_LEN] {
        let mut kek = [0_u8; KEY_LEN];
        rand::fill(&mut kek).unwrap();
        kek
    }

    fn vault(kek: &[u8], kek_id: Uuid) -> LocalA1Vault {
        LocalA1Vault::read_kek(kek_id, &mut &*kek).unwrap()
    }

    /// Independent HKDF-SHA256 for exactly 32 bytes of output, built on HMAC:
    /// `PRK = HMAC(zeros, IKM)` and `OKM = HMAC(PRK, info || 0x01)`.
    fn hkdf_by_hmac(ikm: &[u8], info: &[u8]) -> [u8; 32] {
        let extract = hmac::Key::new(hmac::HMAC_SHA256, &[0_u8; 32]);
        let prk = hmac::sign(&extract, ikm);
        let expand = hmac::Key::new(hmac::HMAC_SHA256, prk.as_ref());
        let mut input = info.to_vec();
        input.push(1);
        let mut okm = [0_u8; 32];
        okm.copy_from_slice(hmac::sign(&expand, &input).as_ref());
        okm
    }

    #[test]
    fn rfc_5869_case_3_pins_the_hkdf_primitive_with_an_empty_salt() {
        // Public test vector: RFC 5869, appendix A.3 (SHA-256, empty salt and info).
        let ikm = [0x0b_u8; 22];
        let mut okm = [0_u8; 42];
        expand(&ikm, &[], &mut okm).unwrap();
        let expected: [u8; 42] = [
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
            0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
            0x3c, 0x73, 0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8,
        ];
        assert_eq!(okm, expected);
    }

    #[test]
    fn the_derived_key_matches_an_independent_hkdf_over_label_and_key_id() {
        let kek = random_kek();
        let kek_id = Uuid::now_v7();
        let mut info = LABEL.to_vec();
        info.extend_from_slice(kek_id.as_bytes());
        let expected = LoginPendingKey::from_bytes(&hkdf_by_hmac(&kek, &info)).unwrap();

        let sealed = vault(&kek, kek_id)
            .login_pending_key()
            .seal(AAD, PLAINTEXT)
            .unwrap();
        assert_eq!(&**expected.open(AAD, &sealed).unwrap(), PLAINTEXT);
    }

    #[test]
    fn the_same_wrapping_key_gives_the_same_key_in_every_instance() {
        let kek = random_kek();
        let kek_id = Uuid::now_v7();
        let sealed = vault(&kek, kek_id)
            .login_pending_key()
            .seal(AAD, PLAINTEXT)
            .unwrap();
        let opened = vault(&kek, kek_id)
            .login_pending_key()
            .open(AAD, &sealed)
            .unwrap();
        assert_eq!(&**opened, PLAINTEXT);
    }

    #[test]
    fn a_different_wrapping_key_or_identifier_gives_a_different_key() {
        let kek = random_kek();
        let kek_id = Uuid::now_v7();
        let sealed = vault(&kek, kek_id)
            .login_pending_key()
            .seal(AAD, PLAINTEXT)
            .unwrap();
        let other_bytes = vault(&random_kek(), kek_id).login_pending_key();
        assert_eq!(
            other_bytes.open(AAD, &sealed).unwrap_err(),
            LoginKeyError::Open
        );
        let other_id = vault(&kek, Uuid::now_v7()).login_pending_key();
        assert_eq!(
            other_id.open(AAD, &sealed).unwrap_err(),
            LoginKeyError::Open
        );
    }

    #[test]
    fn a_different_label_gives_a_different_key() {
        let kek = random_kek();
        let kek_id = Uuid::now_v7();
        let sealed = derive(&kek, kek_id).unwrap().seal(AAD, PLAINTEXT).unwrap();
        let other = derive_with_label(&kek, b"sinete login pending other", kek_id).unwrap();
        assert_eq!(other.open(AAD, &sealed).unwrap_err(), LoginKeyError::Open);
        let same = derive_with_label(&kek, LABEL, kek_id).unwrap();
        assert_eq!(&**same.open(AAD, &sealed).unwrap(), PLAINTEXT);
    }

    #[test]
    fn tampering_a_wrong_aad_and_truncation_are_refused() {
        let key = derive(&random_kek(), Uuid::now_v7()).unwrap();
        let sealed = key.seal(AAD, PLAINTEXT).unwrap();
        assert_eq!(
            key.open(b"other", &sealed).unwrap_err(),
            LoginKeyError::Open
        );
        for index in [0, NONCE_LEN, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 1;
            assert_eq!(key.open(AAD, &tampered).unwrap_err(), LoginKeyError::Open);
        }
        assert_eq!(
            key.open(AAD, &sealed[..NONCE_LEN - 1]).unwrap_err(),
            LoginKeyError::Open
        );
        assert_eq!(
            key.open(AAD, &sealed[..NONCE_LEN]).unwrap_err(),
            LoginKeyError::Open
        );
    }

    #[test]
    fn sealing_twice_uses_fresh_nonces() {
        let key = derive(&random_kek(), Uuid::now_v7()).unwrap();
        assert_ne!(
            key.seal(AAD, PLAINTEXT).unwrap(),
            key.seal(AAD, PLAINTEXT).unwrap()
        );
    }

    #[test]
    fn debug_output_shows_nothing_of_the_key() {
        let kek = random_kek();
        let kek_id = Uuid::now_v7();
        let rendered = format!("{:?}", derive(&kek, kek_id).unwrap());
        let pretty = format!("{:#?}", derive(&kek, kek_id).unwrap());
        assert_eq!(rendered, "LoginPendingKey { .. }");
        assert_eq!(pretty, "LoginPendingKey { .. }");

        let mut info = LABEL.to_vec();
        info.extend_from_slice(kek_id.as_bytes());
        let key_bytes = hkdf_by_hmac(&kek, &info);
        let hex = key_bytes.iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        });
        let list = format!("{key_bytes:?}");
        for output in [&rendered, &pretty] {
            assert!(!output.contains(&hex));
            assert!(!output.contains(&list));
        }
    }
}
