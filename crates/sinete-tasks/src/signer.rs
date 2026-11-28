//! Signing checkpoint statements (ECDSA P-256, SHA-256, ASN.1 DER).
//!
//! [`CheckpointSigner`] abstracts where the key lives: [`LocalP256Signer`]
//! holds a PKCS#8 key in memory (zeroized by aws-lc-rs on drop); a signer
//! backed by the vault or an HSM can implement the same trait.
//! [`CheckpointKeys`] holds the public keys that verification accepts, by
//! key id, so old keys keep verifying old checkpoints after a rotation.

use std::collections::BTreeMap;
use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use secrecy::{ExposeSecret, SecretSlice};

use crate::BoxFuture;

/// Why signing failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignError {
    /// The key material is not a P-256 PKCS#8 key.
    #[error("invalid checkpoint signing key")]
    InvalidKey,
    /// The signer (local or remote) failed.
    #[error("checkpoint signing failed")]
    Failed,
}

/// Signs checkpoint statements.
pub trait CheckpointSigner: Send + Sync {
    /// Identifies the key; stored with every checkpoint.
    fn key_id(&self) -> &str;

    /// The public key (uncompressed SEC1 point), for [`CheckpointKeys`].
    fn public_key(&self) -> Vec<u8>;

    /// ECDSA P-256 / SHA-256 signature over `message`, ASN.1 DER.
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignError>>;
}

/// A P-256 key held in process memory.
pub struct LocalP256Signer {
    key_id: String,
    key: EcdsaKeyPair,
    rng: SystemRandom,
}

impl fmt::Debug for LocalP256Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalP256Signer")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl LocalP256Signer {
    /// Loads a PKCS#8 (DER) P-256 key.
    ///
    /// # Errors
    ///
    /// [`SignError::InvalidKey`] if it is not one.
    pub fn from_pkcs8(
        key_id: impl Into<String>,
        pkcs8: &SecretSlice<u8>,
    ) -> Result<Self, SignError> {
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.expose_secret())
            .map_err(|_| SignError::InvalidKey)?;
        Ok(Self {
            key_id: key_id.into(),
            key,
            rng: SystemRandom::new(),
        })
    }

    /// Generates a fresh key (for tests and first setup) and returns it with
    /// its PKCS#8 encoding, to be stored sealed.
    ///
    /// # Errors
    ///
    /// [`SignError::Failed`] if key generation fails.
    pub fn generate(key_id: impl Into<String>) -> Result<(Self, SecretSlice<u8>), SignError> {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| SignError::Failed)?;
        let pkcs8: SecretSlice<u8> = doc.as_ref().to_vec().into();
        Ok((Self::from_pkcs8(key_id, &pkcs8)?, pkcs8))
    }
}

impl CheckpointSigner for LocalP256Signer {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignError>> {
        let result = self
            .key
            .sign(&self.rng, message)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| SignError::Failed);
        Box::pin(async move { result })
    }
}

/// Public keys accepted for checkpoint signatures, by key id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointKeys(BTreeMap<String, Vec<u8>>);

impl CheckpointKeys {
    /// No keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds (or replaces) the key `key_id` (uncompressed SEC1 P-256 point).
    #[must_use]
    pub fn with(mut self, key_id: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.0.insert(key_id.into(), public_key);
        self
    }

    /// Whether `signature` by `key_id` over `message` verifies.
    #[must_use]
    pub fn verify(&self, key_id: &str, message: &[u8], signature: &[u8]) -> bool {
        self.0.get(key_id).is_some_and(|pk| {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pk)
                .verify(message, signature)
                .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn signs_and_verifies_only_with_the_right_key() {
        let (signer, pkcs8) = LocalP256Signer::generate("k1").unwrap();
        let sig = signer.sign(b"statement").await.unwrap();
        let keys = CheckpointKeys::new().with("k1", signer.public_key());
        assert!(keys.verify("k1", b"statement", &sig));
        assert!(!keys.verify("k1", b"statemenT", &sig));
        assert!(!keys.verify("k2", b"statement", &sig));
        let (other, _) = LocalP256Signer::generate("k1").unwrap();
        let keys = CheckpointKeys::new().with("k1", other.public_key());
        assert!(!keys.verify("k1", b"statement", &sig));
        let reloaded = LocalP256Signer::from_pkcs8("k1", &pkcs8).unwrap();
        assert_eq!(reloaded.public_key(), signer.public_key());
        assert!(!format!("{signer:?}").contains("key:"));
        assert_eq!(
            LocalP256Signer::from_pkcs8("x", &b"junk".to_vec().into()).err(),
            Some(SignError::InvalidKey)
        );
    }
}
