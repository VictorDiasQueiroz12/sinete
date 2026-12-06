//! Signing with a sealed certificate key.
//!
//! [`sign_sealed`] is the only step between a stored envelope and a signature:
//! it opens the envelope, loads the PKCS#8 key, signs the digest, and drops
//! the plaintext key (which zeroizes it) before returning. The plaintext key
//! never leaves this function. What is signed is the caller's digest, exactly
//! as before this module existed.

use sinete_core::crypto::{self, CryptoError, Envelope, KekProvider};
use sinete_core::signing::{KeyAlgorithm, SignatureAlgorithm, SigningError, SigningKey};

/// Why a sealed key could not sign. The variants keep the three failing steps
/// apart so the caller can map each one as it did before. No variant carries
/// secret data.
#[derive(Debug, thiserror::Error)]
pub enum SignSealedError {
    /// The envelope could not be opened (wrong KEK or AAD, a modified
    /// envelope, or a sealed vault).
    #[error("cannot open the key envelope: {0}")]
    Open(CryptoError),
    /// The opened bytes are not a key of the stated type.
    #[error("cannot load the key: {0}")]
    Load(SigningError),
    /// The digest or the scheme was rejected, or the operation failed.
    #[error("signing failed: {0}")]
    Sign(SigningError),
}

/// Opens `sealed` (whose AAD is `certificate_id`) with `kek`, loads the key
/// as `key_algorithm`, and signs `digest` with `algorithm`.
///
/// The plaintext key and its loaded form are dropped (and cleansed) before
/// this returns, on success and on every error path.
///
/// # Errors
///
/// [`SignSealedError::Open`] if the envelope does not open,
/// [`SignSealedError::Load`] if the key does not load, and
/// [`SignSealedError::Sign`] if the scheme does not fit the key, the digest
/// has the wrong length, or signing fails.
pub fn sign_sealed(
    kek: &dyn KekProvider,
    certificate_id: &str,
    sealed: &Envelope,
    key_algorithm: KeyAlgorithm,
    algorithm: SignatureAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>, SignSealedError> {
    let pkcs8 = crypto::open(kek, certificate_id, sealed).map_err(SignSealedError::Open)?;
    let key = SigningKey::from_pkcs8(key_algorithm, &pkcs8).map_err(SignSealedError::Load)?;
    key.sign_digest(algorithm, digest)
        .map_err(SignSealedError::Sign)
    // `key` and `pkcs8` are dropped (and cleansed) here.
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use aws_lc_rs::digest;
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        self, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, RsaKeyPair, UnparsedPublicKey,
    };
    use secrecy::{ExposeSecret, SecretSlice};
    use sinete_core::crypto::LocalKekProvider;

    use super::*;

    const ID: &str = "00000000-0000-7000-8000-000000000001";
    const MESSAGE: &[u8] = b"tls handshake transcript";

    fn kek() -> LocalKekProvider {
        LocalKekProvider::generate("local:test").unwrap()
    }

    fn rsa_pkcs8() -> Vec<u8> {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        AsDer::<Pkcs8V1Der<'_>>::as_der(&key)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    fn ecdsa_pkcs8() -> Vec<u8> {
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec()
    }

    fn digest_of(alg: SignatureAlgorithm) -> Vec<u8> {
        digest::digest(alg.digest_algorithm(), MESSAGE)
            .as_ref()
            .to_vec()
    }

    /// The steps the vault ran inline before this module existed.
    fn direct(
        kek: &LocalKekProvider,
        sealed: &Envelope,
        key_algorithm: KeyAlgorithm,
        alg: SignatureAlgorithm,
        d: &[u8],
    ) -> Vec<u8> {
        let pkcs8 = crypto::open(kek, ID, sealed).unwrap();
        let key = SigningKey::from_pkcs8(key_algorithm, &pkcs8).unwrap();
        key.sign_digest(alg, d).unwrap()
    }

    fn public_key(key_algorithm: KeyAlgorithm, pkcs8: &[u8]) -> Vec<u8> {
        SigningKey::from_pkcs8(key_algorithm, &SecretSlice::from(pkcs8.to_vec()))
            .unwrap()
            .public_key()
    }

    #[test]
    fn rsa_pkcs1_matches_the_direct_steps_exactly() {
        let kek = kek();
        let pkcs8 = rsa_pkcs8();
        let sealed = crypto::seal(&kek, ID, &pkcs8).unwrap();
        for alg in [
            SignatureAlgorithm::RsaPkcs1Sha256,
            SignatureAlgorithm::RsaPkcs1Sha384,
            SignatureAlgorithm::RsaPkcs1Sha512,
        ] {
            let d = digest_of(alg);
            let new = sign_sealed(&kek, ID, &sealed, KeyAlgorithm::Rsa, alg, &d).unwrap();
            let old = direct(&kek, &sealed, KeyAlgorithm::Rsa, alg, &d);
            assert_eq!(new, old, "{}", alg.name());
        }
    }

    #[test]
    fn rsa_pss_verifies_under_the_public_key() {
        let kek = kek();
        let pkcs8 = rsa_pkcs8();
        let sealed = crypto::seal(&kek, ID, &pkcs8).unwrap();
        let public = public_key(KeyAlgorithm::Rsa, &pkcs8);
        let cases: [(
            SignatureAlgorithm,
            &'static dyn signature::VerificationAlgorithm,
        ); 3] = [
            (
                SignatureAlgorithm::RsaPssSha256,
                &signature::RSA_PSS_2048_8192_SHA256,
            ),
            (
                SignatureAlgorithm::RsaPssSha384,
                &signature::RSA_PSS_2048_8192_SHA384,
            ),
            (
                SignatureAlgorithm::RsaPssSha512,
                &signature::RSA_PSS_2048_8192_SHA512,
            ),
        ];
        for (alg, verify) in cases {
            let d = digest_of(alg);
            let sig = sign_sealed(&kek, ID, &sealed, KeyAlgorithm::Rsa, alg, &d).unwrap();
            UnparsedPublicKey::new(verify, &public)
                .verify(MESSAGE, &sig)
                .unwrap();
        }
    }

    #[test]
    fn ecdsa_verifies_under_the_public_key() {
        let kek = kek();
        let pkcs8 = ecdsa_pkcs8();
        let sealed = crypto::seal(&kek, ID, &pkcs8).unwrap();
        let public = public_key(KeyAlgorithm::EcdsaP256, &pkcs8);
        let alg = SignatureAlgorithm::EcdsaP256Sha256;
        let d = digest_of(alg);
        let sig = sign_sealed(&kek, ID, &sealed, KeyAlgorithm::EcdsaP256, alg, &d).unwrap();
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &public)
            .verify(MESSAGE, &sig)
            .unwrap();
    }

    #[test]
    fn failures_keep_the_three_steps_apart() {
        let kek = kek();
        let pkcs8 = rsa_pkcs8();
        let sealed = crypto::seal(&kek, ID, &pkcs8).unwrap();
        let alg = SignatureAlgorithm::RsaPkcs1Sha256;
        let d = digest_of(alg);

        // Wrong AAD: the envelope does not open.
        assert!(matches!(
            sign_sealed(&kek, "other-id", &sealed, KeyAlgorithm::Rsa, alg, &d),
            Err(SignSealedError::Open(_))
        ));
        // Wrong key type: the key does not load.
        assert!(matches!(
            sign_sealed(&kek, ID, &sealed, KeyAlgorithm::EcdsaP256, alg, &d),
            Err(SignSealedError::Load(_))
        ));
        // Wrong digest length and wrong scheme: signing is refused.
        assert!(matches!(
            sign_sealed(&kek, ID, &sealed, KeyAlgorithm::Rsa, alg, &d[..10]),
            Err(SignSealedError::Sign(SigningError::DigestLength))
        ));
        assert!(matches!(
            sign_sealed(
                &kek,
                ID,
                &sealed,
                KeyAlgorithm::Rsa,
                SignatureAlgorithm::EcdsaP256Sha256,
                &d
            ),
            Err(SignSealedError::Sign(SigningError::AlgorithmMismatch))
        ));
        // A modified envelope does not open.
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(matches!(
            sign_sealed(&kek, ID, &tampered, KeyAlgorithm::Rsa, alg, &d),
            Err(SignSealedError::Open(_))
        ));
        // The plaintext is unchanged by all of this.
        assert_eq!(
            crypto::open(&kek, ID, &sealed).unwrap().expose_secret(),
            pkcs8.as_slice()
        );
    }
}
