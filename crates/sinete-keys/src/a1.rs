//! In-process import, custody and authorized signing for software A1 credentials.
//!
//! See `crates/sinete-vault/README.md` for the operator and caller requirements.

mod envelope;
mod login_key;
mod pkcs12;

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use aws_lc_rs::{aead, digest, signature};
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::Zeroizing;

use self::envelope::KEY_LEN;
pub use self::login_key::{LoginKeyError, LoginPendingKey};

/// The immutable organization and certificate IDs assigned by the vault.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CertificateContext {
    /// The owning organization.
    pub organization_id: Uuid,
    /// The ID of this certificate instance within the organization.
    pub certificate_id: Uuid,
}

impl CertificateContext {
    /// Custody envelopes bind to the immutable version even when the inventory ID is reused.
    #[must_use]
    pub fn for_version(organization_id: Uuid, version_id: Uuid) -> Self {
        Self {
            organization_id,
            certificate_id: version_id,
        }
    }
}

/// The RSA signature schemes supported by local A1 credentials.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
    RsaPssSha256,
}

/// The exact operation a trusted vault caller must authorize.
#[derive(Clone, Copy)]
pub struct SignRequest<'a> {
    /// The expected organization and certificate IDs from trusted state.
    pub context: CertificateContext,
    /// The selected signature scheme.
    pub scheme: SignatureScheme,
    /// A SHA-256 digest computed or verified by the trusted caller.
    pub digest: &'a [u8; 32],
}

/// The certificate material and encrypted key to store under a context.
pub struct SealedA1 {
    /// The exact DER encoding of the matching leaf certificate.
    pub certificate_der: Vec<u8>,
    /// DER intermediates carried by the bundle, ordered from the leaf issuer.
    pub certificate_intermediates: Vec<Vec<u8>>,
    /// The versioned, authenticated encrypted private-key envelope.
    pub envelope: Vec<u8>,
}

/// An in-process A1 vault holding a single operator-provisioned KEK.
pub struct LocalA1Vault {
    kek_id: Uuid,
    kek: aead::RandomizedNonceKey,
    login_pending: LoginPendingKey,
}

/// Errors with fixed messages that omit data from the credential and secret mount.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum A1Error {
    /// The mounted secret could not be opened or read.
    #[error("could not read the mounted A1 wrapping key")]
    ReadKek,
    /// The wrapping-key file was not a regular file of exactly 32 bytes.
    #[error("invalid mounted A1 wrapping key")]
    InvalidKek,
    /// The bundle uses an invalid or unrecognized PKCS#12 structure.
    #[error("invalid or unsupported PKCS#12 bundle")]
    InvalidBundle,
    /// The bundle is missing the integrity check required for import.
    #[error("PKCS#12 bundle is missing its integrity check")]
    MissingBundleIntegrity,
    /// The bundle did not authenticate with the supplied password.
    #[error("PKCS#12 integrity verification failed")]
    BundleIntegrity,
    /// The bundle uses an encryption algorithm unavailable in the allowed profile.
    #[error("unsupported PKCS#12 encryption algorithm")]
    UnsupportedBundleEncryption,
    /// The bundle did not contain exactly one supported RSA private key.
    #[error("expected one supported RSA PKCS#8 private key")]
    InvalidPrivateKey,
    /// No unique certificate matched the key.
    #[error("expected one certificate matching the private key")]
    CertificateMismatch,
    /// The certificate was malformed or unusable for the supported signing schemes.
    #[error("invalid or unsupported signing certificate")]
    InvalidCertificate,
    /// The certificate is expired or is not yet valid.
    #[error("certificate is outside its validity period")]
    CertificateOutsideValidity,
    /// The trusted caller denied the exact signing request.
    #[error("A1 signing request was denied")]
    Denied,
    /// The envelope could not be opened with the supplied context and KEK.
    #[error("invalid or unauthenticated A1 envelope")]
    InvalidEnvelope,
    /// A cryptographic operation failed.
    #[error("A1 cryptographic operation failed")]
    Crypto,
}

impl LocalA1Vault {
    /// The operator-provisioned identity of the loaded wrapping key.
    #[must_use]
    pub fn kek_id(&self) -> Uuid {
        self.kek_id
    }

    /// The key that seals the pending state of in-flight logins.
    ///
    /// Derived at load time with HKDF-SHA256 from the wrapping key: empty salt,
    /// `info` equal to `"sinete login pending v1"` followed by the 16 bytes of
    /// [`kek_id`](Self::kek_id). Nothing stores it, so every replica loading the
    /// same wrapping key under the same identifier derives the same key, and it
    /// changes when the mounted key or its identifier changes.
    #[must_use]
    pub fn login_pending_key(&self) -> LoginPendingKey {
        self.login_pending.clone()
    }

    /// Load a raw 32-byte KEK from an operator-controlled secret mount.
    ///
    /// The path and key identifier must come from trusted process configuration.
    /// The file is read once. The database may store a key identifier, but
    /// must never supply key material or a path to the loader.
    ///
    /// # Errors
    ///
    /// Returns an error for an unreadable file, a non-regular file, an incorrect
    /// key length or a cryptographic initialization failure.
    pub fn from_mounted_kek(kek_id: Uuid, path: &Path) -> Result<Self, A1Error> {
        let mut file = File::open(path).map_err(|_| A1Error::ReadKek)?;
        let metadata = file.metadata().map_err(|_| A1Error::ReadKek)?;
        if !metadata.is_file() || metadata.len() != KEY_LEN as u64 {
            return Err(A1Error::InvalidKek);
        }
        Self::read_kek(kek_id, &mut file)
    }

    fn read_kek(kek_id: Uuid, reader: &mut impl Read) -> Result<Self, A1Error> {
        let mut bytes = Zeroizing::new([0_u8; KEY_LEN]);
        reader.read_exact(bytes.as_mut()).map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof {
                A1Error::InvalidKek
            } else {
                A1Error::ReadKek
            }
        })?;
        let mut extra = Zeroizing::new([0_u8; 1]);
        match reader.read_exact(extra.as_mut()) {
            Ok(()) => return Err(A1Error::InvalidKek),
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => {}
            Err(_) => return Err(A1Error::ReadKek),
        }
        let kek = envelope::aead_key(bytes.as_ref())?;
        // The login key is derived while the bytes are in hand: nothing else
        // in this process keeps the raw wrapping key.
        let login_pending = login_key::derive(bytes.as_ref(), kek_id)?;
        Ok(Self {
            kek_id,
            kek,
            login_pending,
        })
    }

    /// Import a password-protected A1 bundle and seal the matching RSA key.
    ///
    /// The trusted caller provides the assigned certificate context and keeps the
    /// input bundle in a zeroizing buffer. Stores the matching leaf and any
    /// linked intermediates supplied by the bundle.
    /// Issuer trust, revocation and ICP-Brasil eligibility are integration checks.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, unsupported or mismatched key material,
    /// an unusable end-entity certificate or a cryptographic failure.
    pub fn import_pkcs12(
        &self,
        context: CertificateContext,
        bundle: &Zeroizing<Vec<u8>>,
        password: &SecretString,
    ) -> Result<SealedA1, A1Error> {
        let validated = pkcs12::validate(bundle, password)?;
        let fingerprint = certificate_fingerprint(&validated.leaf);
        let envelope = self.seal(context, fingerprint, validated.private_key.as_ref())?;
        Ok(SealedA1 {
            certificate_der: validated.leaf,
            certificate_intermediates: validated.intermediates,
            envelope,
        })
    }

    /// Authorize one operation, reopen the key in memory and sign the digest.
    ///
    /// The caller supplies the persisted certificate and envelope alongside the
    /// independently resolved request context. The local authorization callback
    /// receives that exact request and the SHA-256 hash of the certificate DER,
    /// and must deny on policy errors or missing authorization. The caller must
    /// commit the audit transaction before releasing the signature.
    ///
    /// # Errors
    ///
    /// Returns an error for a denied operation, a mismatched or tampered envelope,
    /// an unusable certificate or a signing failure.
    pub fn sign_authorized(
        &self,
        request: SignRequest<'_>,
        certificate_der: &[u8],
        envelope: &[u8],
        authorize: impl FnOnce(&SignRequest<'_>, &digest::Digest) -> bool,
    ) -> Result<Vec<u8>, A1Error> {
        if certificate_der.is_empty() || certificate_der.len() > pkcs12::MAX_CERTIFICATE_LEN {
            return Err(A1Error::InvalidCertificate);
        }
        let fingerprint = certificate_fingerprint(certificate_der);
        if !authorize(&request, &fingerprint) {
            return Err(A1Error::Denied);
        }

        let key = self.reopen(request.context, fingerprint, envelope)?;
        pkcs12::validate_leaf(certificate_der, &key)?;
        let digest = digest::Digest::import_less_safe(request.digest, &digest::SHA256)
            .map_err(|_| A1Error::Crypto)?;
        let padding: &dyn signature::RsaEncoding = match request.scheme {
            SignatureScheme::RsaPkcs1Sha256 => &signature::RSA_PKCS1_SHA256,
            SignatureScheme::RsaPssSha256 => &signature::RSA_PSS_SHA256,
        };
        let mut signature = vec![0; key.public_modulus_len()];
        key.sign_digest(padding, &digest, &mut signature)
            .map_err(|_| A1Error::Crypto)?;
        Ok(signature)
    }
}

fn certificate_fingerprint(certificate_der: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA256, certificate_der)
}

#[cfg(any(test, feature = "test-support"))]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub use tests::synthetic_pkcs12;
