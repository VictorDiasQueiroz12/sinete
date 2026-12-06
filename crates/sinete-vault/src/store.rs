//! Where the vault finds certificates and their sealed private keys.
//!
//! The production store is Postgres (in `sinete-db`); this module defines the
//! trait the vault needs and an in-memory implementation for tests and
//! development.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::RwLock;

use sinete_core::crypto::Envelope;
use sinete_core::signing::KeyAlgorithm;

/// A certificate as stored by the vault. Holds nothing secret: the private
/// key is sealed in [`StoredCertificate::sealed_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCertificate {
    /// Certificate id, also the AAD of its envelope.
    pub id: String,
    /// Holder name.
    pub holder_name: String,
    /// Holder document (CPF/CNPJ), may be empty.
    pub holder_document: String,
    /// Serial number, lowercase hex.
    pub serial: String,
    /// `notAfter`, seconds since the Unix epoch.
    pub not_after_unix: i64,
    /// Certificate groups (Cedar `CertGroup` parents).
    pub groups: Vec<String>,
    /// The key type.
    pub key_algorithm: KeyAlgorithm,
    /// The public key, as in the certificate's `subjectPublicKey`.
    pub public_key: Vec<u8>,
    /// DER chain, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The private key, envelope-encrypted.
    pub sealed_key: Envelope,
}

/// The store failed or is unreachable.
#[derive(Debug, thiserror::Error)]
#[error("certificate store unavailable")]
pub struct StoreError;

/// Read access to the certificate catalog.
pub trait CertificateStore: Send + Sync + 'static {
    /// The certificate with this id, if any.
    fn get(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Option<StoredCertificate>, StoreError>> + Send;

    /// Every certificate.
    fn list(&self) -> impl Future<Output = Result<Vec<StoredCertificate>, StoreError>> + Send;
}

/// **Tests and development only.** Certificates in process memory.
#[derive(Debug, Default)]
pub struct InMemoryCertificateStore {
    certs: RwLock<BTreeMap<String, StoredCertificate>>,
}

impl InMemoryCertificateStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a certificate.
    ///
    /// # Errors
    ///
    /// Fails only if the lock was poisoned.
    pub fn insert(&self, cert: StoredCertificate) -> Result<(), StoreError> {
        self.certs
            .write()
            .map_err(|_| StoreError)?
            .insert(cert.id.clone(), cert);
        Ok(())
    }
}

impl CertificateStore for InMemoryCertificateStore {
    fn get(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Option<StoredCertificate>, StoreError>> + Send {
        std::future::ready(
            self.certs
                .read()
                .map_err(|_| StoreError)
                .map(|c| c.get(id).cloned()),
        )
    }

    fn list(&self) -> impl Future<Output = Result<Vec<StoredCertificate>, StoreError>> + Send {
        std::future::ready(
            self.certs
                .read()
                .map_err(|_| StoreError)
                .map(|c| c.values().cloned().collect()),
        )
    }
}
