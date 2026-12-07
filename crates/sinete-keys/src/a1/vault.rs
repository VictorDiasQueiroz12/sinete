use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use aws_lc_rs::{aead, digest, signature};
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::envelope;
use super::envelope::KEY_LEN;
use super::login_key;
use super::pkcs12;
use super::{A1Error, CertificateContext, LoginPendingKey, SealedA1, SignRequest, SignatureScheme};

/// An in-process A1 vault holding a single operator-provisioned KEK.
pub struct LocalA1Vault {
    pub(super) kek_id: Uuid,
    pub(super) kek: aead::RandomizedNonceKey,
    login_pending: LoginPendingKey,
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
    /// `info` equal to `"sinete login pending"` followed by the 16 bytes of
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

    pub(super) fn read_kek(kek_id: Uuid, reader: &mut impl Read) -> Result<Self, A1Error> {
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

        // The length is checked before the key is opened: a digest of another
        // length is a caller error, never a reason to touch the envelope.
        if request.digest.len() != request.scheme.digest_len() {
            return Err(A1Error::Crypto);
        }
        let key = self.reopen(request.context, fingerprint, envelope)?;
        pkcs12::validate_leaf(certificate_der, &key)?;
        let (hash, padding): (&'static digest::Algorithm, &dyn signature::RsaEncoding) =
            match request.scheme {
                SignatureScheme::RsaPkcs1Sha256 => (&digest::SHA256, &signature::RSA_PKCS1_SHA256),
                SignatureScheme::RsaPkcs1Sha384 => (&digest::SHA384, &signature::RSA_PKCS1_SHA384),
                SignatureScheme::RsaPkcs1Sha512 => (&digest::SHA512, &signature::RSA_PKCS1_SHA512),
                SignatureScheme::RsaPssSha256 => (&digest::SHA256, &signature::RSA_PSS_SHA256),
                SignatureScheme::RsaPssSha384 => (&digest::SHA384, &signature::RSA_PSS_SHA384),
                SignatureScheme::RsaPssSha512 => (&digest::SHA512, &signature::RSA_PSS_SHA512),
            };
        let digest =
            digest::Digest::import_less_safe(request.digest, hash).map_err(|_| A1Error::Crypto)?;
        let mut signature = vec![0; key.public_modulus_len()];
        key.sign_digest(padding, &digest, &mut signature)
            .map_err(|_| A1Error::Crypto)?;
        Ok(signature)
    }
}

pub(super) fn certificate_fingerprint(certificate_der: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA256, certificate_der)
}
