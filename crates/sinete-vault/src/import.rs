//! Parsing and sealing of an imported PKCS#12 file.
//!
//! [`parse_and_seal`] is the only step between the `.pfx` bytes and an
//! envelope: it parses the bundle, seals the private key under the current
//! KEK with the new certificate id as AAD, and drops the plaintext key
//! before returning. It touches no database and uses no database type; the
//! store in [`crate::pg`] receives its result and persists it.

use secrecy::{ExposeSecret, SecretString};
use sinete_core::crypto::{self, CryptoError, Envelope, KekProvider};
use sinete_core::pkcs12::{self, Pkcs12Error};
use sinete_core::signing::KeyAlgorithm;
use uuid::Uuid;

/// A parsed certificate with its private key sealed. Holds nothing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedImport {
    /// The new certificate id (UUID v7); its hyphenated lowercase text is
    /// the envelope AAD.
    pub id: Uuid,
    /// Holder name.
    pub holder_name: String,
    /// Holder document (CPF/CNPJ digits) or empty.
    pub holder_document: String,
    /// Leaf subject common name.
    pub common_name: String,
    /// Serial number, lowercase hex.
    pub serial: String,
    /// `notAfter`, seconds since the Unix epoch.
    pub not_after_unix: i64,
    /// Key type.
    pub key_algorithm: KeyAlgorithm,
    /// The leaf's public key.
    pub public_key: Vec<u8>,
    /// DER chain, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The sealed private key.
    pub envelope: Envelope,
}

impl std::fmt::Debug for SealedImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedImport")
            .field("id", &self.id)
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}

/// Why a file could not be parsed and sealed. No variant carries secret data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SealImportError {
    /// The PKCS#12 file was rejected.
    #[error("cannot import the PKCS#12 file: {0}")]
    Pkcs12(#[from] Pkcs12Error),
    /// Sealing failed (for example while the vault is sealed).
    #[error("envelope operation failed: {0}")]
    Crypto(#[from] CryptoError),
}

/// Parses `pfx` with `password`, then seals its private key under the
/// current KEK of `kek`. The plaintext key is dropped (zeroized) before this
/// returns.
///
/// # Errors
///
/// [`SealImportError::Pkcs12`] for a bad file or password,
/// [`SealImportError::Crypto`] if the KEK provider fails.
pub fn parse_and_seal(
    kek: &dyn KekProvider,
    pfx: &[u8],
    password: &SecretString,
) -> Result<SealedImport, SealImportError> {
    let id = Uuid::now_v7();
    let id_text = id.to_string();
    let imported = pkcs12::import_pkcs12(pfx, password)?;
    let envelope = crypto::seal(kek, &id_text, imported.private_key_pkcs8().expose_secret())?;
    let sealed = SealedImport {
        id,
        holder_name: imported.holder_name.clone(),
        holder_document: imported.holder_document.clone(),
        common_name: imported.common_name.clone(),
        serial: imported.serial.clone(),
        not_after_unix: imported.not_after_unix,
        key_algorithm: imported.key_algorithm,
        public_key: imported.public_key.clone(),
        chain: imported.chain.clone(),
        envelope,
    };
    drop(imported);
    Ok(sealed)
}
