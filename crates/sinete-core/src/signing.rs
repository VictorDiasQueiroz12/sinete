//! Signing precomputed digests with a decrypted private key.
//!
//! The vault never receives the data being signed, only its hash (a TLS
//! handshake hash, a token challenge, a document digest). The key is parsed
//! from PKCS#8 bytes held in a [`SecretSlice`] and dropped right after use.

use aws_lc_rs::digest::{self, Digest};
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, RsaEncoding, RsaKeyPair,
};
use secrecy::{ExposeSecret, SecretSlice};
use serde::{Deserialize, Serialize};

/// The type of a certificate's private key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA, 2048 to 8192 bits (ICP-Brasil A1 certificates are RSA).
    Rsa,
    /// ECDSA on NIST P-256.
    EcdsaP256,
}

impl KeyAlgorithm {
    /// Stable lowercase name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::EcdsaP256 => "ecdsa-p256",
        }
    }
}

/// A signature scheme applied to a precomputed digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a salt as long as the hash
    /// (what TLS 1.3 requires for RSA client certificates).
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384.
    RsaPssSha384,
    /// RSASSA-PSS with SHA-512.
    RsaPssSha512,
    /// ECDSA P-256 with SHA-256, DER-encoded signature.
    EcdsaP256Sha256,
}

/// The requested algorithm name is not supported.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("unsupported signature algorithm")]
pub struct UnknownAlgorithm;

impl std::str::FromStr for SignatureAlgorithm {
    type Err = UnknownAlgorithm;

    /// Parses the names used in `SignRequest.algorithm`, for example
    /// `rsa-pkcs1-sha256` or `ecdsa-p256-sha256`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "rsa-pkcs1-sha256" => Self::RsaPkcs1Sha256,
            "rsa-pkcs1-sha384" => Self::RsaPkcs1Sha384,
            "rsa-pkcs1-sha512" => Self::RsaPkcs1Sha512,
            "rsa-pss-sha256" => Self::RsaPssSha256,
            "rsa-pss-sha384" => Self::RsaPssSha384,
            "rsa-pss-sha512" => Self::RsaPssSha512,
            "ecdsa-p256-sha256" => Self::EcdsaP256Sha256,
            _ => return Err(UnknownAlgorithm),
        })
    }
}

impl SignatureAlgorithm {
    /// Stable name, the inverse of [`str::parse`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
            Self::RsaPkcs1Sha384 => "rsa-pkcs1-sha384",
            Self::RsaPkcs1Sha512 => "rsa-pkcs1-sha512",
            Self::RsaPssSha256 => "rsa-pss-sha256",
            Self::RsaPssSha384 => "rsa-pss-sha384",
            Self::RsaPssSha512 => "rsa-pss-sha512",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }

    /// The key type this scheme needs.
    #[must_use]
    pub const fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::EcdsaP256Sha256 => KeyAlgorithm::EcdsaP256,
            _ => KeyAlgorithm::Rsa,
        }
    }

    /// The hash the digest must have been computed with.
    #[must_use]
    pub fn digest_algorithm(self) -> &'static digest::Algorithm {
        match self {
            Self::RsaPkcs1Sha256 | Self::RsaPssSha256 | Self::EcdsaP256Sha256 => &digest::SHA256,
            Self::RsaPkcs1Sha384 | Self::RsaPssSha384 => &digest::SHA384,
            Self::RsaPkcs1Sha512 | Self::RsaPssSha512 => &digest::SHA512,
        }
    }

    /// The length the digest must have, in bytes.
    #[must_use]
    pub fn digest_len(self) -> usize {
        self.digest_algorithm().output_len()
    }

    fn rsa_encoding(self) -> Option<&'static dyn RsaEncoding> {
        Some(match self {
            Self::RsaPkcs1Sha256 => &signature::RSA_PKCS1_SHA256,
            Self::RsaPkcs1Sha384 => &signature::RSA_PKCS1_SHA384,
            Self::RsaPkcs1Sha512 => &signature::RSA_PKCS1_SHA512,
            Self::RsaPssSha256 => &signature::RSA_PSS_SHA256,
            Self::RsaPssSha384 => &signature::RSA_PSS_SHA384,
            Self::RsaPssSha512 => &signature::RSA_PSS_SHA512,
            Self::EcdsaP256Sha256 => return None,
        })
    }
}

/// Why a key could not be loaded or a signature produced.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SigningError {
    /// The bytes are not a supported PKCS#8 private key.
    #[error("unsupported or malformed private key")]
    InvalidKey,
    /// The signature scheme does not fit the key type.
    #[error("signature algorithm does not match the key")]
    AlgorithmMismatch,
    /// The digest length does not match the scheme's hash.
    #[error("digest has the wrong length")]
    DigestLength,
    /// The signing operation failed.
    #[error("signing failed")]
    Sign,
}

/// A private key loaded for signing. The underlying key is freed (and
/// cleansed by aws-lc) on drop. Has no `Debug`.
pub enum SigningKey {
    /// An RSA key.
    Rsa(RsaKeyPair),
    /// An ECDSA P-256 key.
    EcdsaP256(EcdsaKeyPair),
}

impl SigningKey {
    /// Loads a PKCS#8 private key of the given type.
    ///
    /// # Errors
    ///
    /// [`SigningError::InvalidKey`] if the bytes are not a key of that type.
    pub fn from_pkcs8(
        algorithm: KeyAlgorithm,
        pkcs8: &SecretSlice<u8>,
    ) -> Result<Self, SigningError> {
        let der = pkcs8.expose_secret();
        match algorithm {
            KeyAlgorithm::Rsa => RsaKeyPair::from_pkcs8(der)
                .map(Self::Rsa)
                .map_err(|_| SigningError::InvalidKey),
            KeyAlgorithm::EcdsaP256 => {
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der)
                    .map(Self::EcdsaP256)
                    .map_err(|_| SigningError::InvalidKey)
            }
        }
    }

    /// Detects the key type of a PKCS#8 private key and loads it.
    ///
    /// # Errors
    ///
    /// [`SigningError::InvalidKey`] if it is neither RSA nor ECDSA P-256.
    pub fn detect(pkcs8: &SecretSlice<u8>) -> Result<Self, SigningError> {
        Self::from_pkcs8(KeyAlgorithm::Rsa, pkcs8)
            .or_else(|_| Self::from_pkcs8(KeyAlgorithm::EcdsaP256, pkcs8))
    }

    /// The key type.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Rsa(_) => KeyAlgorithm::Rsa,
            Self::EcdsaP256(_) => KeyAlgorithm::EcdsaP256,
        }
    }

    /// The public key in the form carried in a certificate's
    /// `subjectPublicKey` bit string: a DER `RSAPublicKey` for RSA, an
    /// uncompressed point for ECDSA.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Rsa(k) => k.public_key().as_ref().to_vec(),
            Self::EcdsaP256(k) => k.public_key().as_ref().to_vec(),
        }
    }

    /// Signs a precomputed `digest` with `algorithm`.
    ///
    /// # Errors
    ///
    /// Fails if the scheme does not fit the key, the digest has the wrong
    /// length, or the operation fails.
    pub fn sign_digest(
        &self,
        algorithm: SignatureAlgorithm,
        digest: &[u8],
    ) -> Result<Vec<u8>, SigningError> {
        if algorithm.key_algorithm() != self.algorithm() {
            return Err(SigningError::AlgorithmMismatch);
        }
        if digest.len() != algorithm.digest_len() {
            return Err(SigningError::DigestLength);
        }
        let digest = Digest::import_less_safe(digest, algorithm.digest_algorithm())
            .map_err(|_| SigningError::DigestLength)?;
        match self {
            Self::Rsa(key) => {
                let encoding = algorithm
                    .rsa_encoding()
                    .ok_or(SigningError::AlgorithmMismatch)?;
                let mut out = vec![0u8; key.public_modulus_len()];
                key.sign_digest(encoding, &digest, &mut out)
                    .map_err(|_| SigningError::Sign)?;
                Ok(out)
            }
            Self::EcdsaP256(key) => key
                .sign_digest(&digest)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| SigningError::Sign),
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::UnparsedPublicKey;

    use super::*;

    fn rsa() -> SecretSlice<u8> {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::Pkcs8V1Der<'_>>::as_der(&key)
            .unwrap();
        SecretSlice::from(der.as_ref().to_vec())
    }

    fn ecdsa() -> SecretSlice<u8> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        SecretSlice::from(doc.as_ref().to_vec())
    }

    #[test]
    fn names_roundtrip() {
        for alg in [
            SignatureAlgorithm::RsaPkcs1Sha256,
            SignatureAlgorithm::RsaPkcs1Sha384,
            SignatureAlgorithm::RsaPkcs1Sha512,
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPssSha384,
            SignatureAlgorithm::RsaPssSha512,
            SignatureAlgorithm::EcdsaP256Sha256,
        ] {
            assert_eq!(alg.name().parse::<SignatureAlgorithm>(), Ok(alg));
        }
        assert!("rsa-pkcs1-md5".parse::<SignatureAlgorithm>().is_err());
    }

    #[test]
    fn rsa_signatures_verify() {
        let key = SigningKey::detect(&rsa()).unwrap();
        assert_eq!(key.algorithm(), KeyAlgorithm::Rsa);
        let msg = b"handshake";
        let cases: [(
            SignatureAlgorithm,
            &'static dyn signature::VerificationAlgorithm,
        ); 2] = [
            (
                SignatureAlgorithm::RsaPkcs1Sha256,
                &signature::RSA_PKCS1_2048_8192_SHA256,
            ),
            (
                SignatureAlgorithm::RsaPssSha256,
                &signature::RSA_PSS_2048_8192_SHA256,
            ),
        ];
        for (alg, verify) in cases {
            let d = digest::digest(alg.digest_algorithm(), msg);
            let sig = key.sign_digest(alg, d.as_ref()).unwrap();
            UnparsedPublicKey::new(verify, key.public_key())
                .verify(msg, &sig)
                .unwrap();
            assert!(
                UnparsedPublicKey::new(verify, key.public_key())
                    .verify(b"other", &sig)
                    .is_err()
            );
        }
    }

    #[test]
    fn ecdsa_signatures_verify() {
        let key = SigningKey::detect(&ecdsa()).unwrap();
        assert_eq!(key.algorithm(), KeyAlgorithm::EcdsaP256);
        let d = digest::digest(&digest::SHA256, b"msg");
        let sig = key
            .sign_digest(SignatureAlgorithm::EcdsaP256Sha256, d.as_ref())
            .unwrap();
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, key.public_key())
            .verify(b"msg", &sig)
            .unwrap();
    }

    #[test]
    fn mismatches_are_rejected() {
        let key = SigningKey::detect(&ecdsa()).unwrap();
        assert_eq!(
            key.sign_digest(SignatureAlgorithm::RsaPkcs1Sha256, &[0; 32])
                .err(),
            Some(SigningError::AlgorithmMismatch)
        );
        assert_eq!(
            key.sign_digest(SignatureAlgorithm::EcdsaP256Sha256, &[0; 20])
                .err(),
            Some(SigningError::DigestLength)
        );
        assert!(SigningKey::from_pkcs8(KeyAlgorithm::Rsa, &ecdsa()).is_err());
        assert!(SigningKey::detect(&SecretSlice::from(vec![1, 2, 3])).is_err());
    }
}
