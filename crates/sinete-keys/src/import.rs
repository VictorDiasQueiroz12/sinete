//! Parsing and sealing of an imported PKCS#12 file.
//!
//! [`parse_and_seal`] is the only step between the `.pfx` bytes and an
//! envelope: it parses the bundle, seals the private key under the current
//! KEK with the new certificate id as AAD, and drops the plaintext key
//! before returning. It touches no database and uses no database type; the
//! store in `sinete-vault` (`pg`) receives its result and persists it.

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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use p12_keystore::{
        EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain,
    };
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use sinete_core::crypto::LocalKekProvider;

    /// A password made for one test run.
    fn one_time_password() -> String {
        Uuid::now_v7().to_string()
    }

    /// A throwaway ICP-Brasil-shaped bundle with a fresh key.
    fn fixture(password: &str) -> Vec<u8> {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.distinguished_name.push(DnType::CommonName, "AC Teste");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "EMPRESA TESTE LTDA:12345678000199");
        let leaf = params.signed_by(&key, &issuer).unwrap();
        let chain = PrivateKeyChain::new(
            b"k".as_slice(),
            PrivateKey::from_der(&key.serialize_der()).unwrap(),
            [
                p12_keystore::Certificate::from_der(leaf.der()).unwrap(),
                p12_keystore::Certificate::from_der(ca_cert.der()).unwrap(),
            ],
        );
        let mut store = KeyStore::new();
        store.add_entry("c", KeyStoreEntry::PrivateKeyChain(chain));
        store
            .writer(password)
            .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
            .mac_algorithm(MacAlgorithm::HmacSha256)
            .encryption_iterations(2048)
            .mac_iterations(2048)
            .write()
            .unwrap()
    }

    /// The sealing steps as `CertificateRepo::import_pkcs12_in` ran them
    /// before the parse moved out of `sinete-db`, kept here as the reference.
    fn sealed_the_old_way(
        kek: &dyn KekProvider,
        id: &str,
        pfx: &[u8],
        password: &SecretString,
    ) -> Envelope {
        let imported = pkcs12::import_pkcs12(pfx, password).unwrap();
        crypto::seal(kek, id, imported.private_key_pkcs8().expose_secret()).unwrap()
    }

    #[test]
    fn sealed_import_opens_to_the_same_key_and_certificate_as_the_old_path() {
        let kek = LocalKekProvider::generate("local:test").unwrap();
        let password = one_time_password();
        let pfx = fixture(&password);
        let password = SecretString::from(password);
        let parsed = pkcs12::import_pkcs12(&pfx, &password).unwrap();

        let sealed = parse_and_seal(&kek, &pfx, &password).unwrap();
        let id = sealed.id.to_string();

        // New path opens to the key the parser yields, and only under its id.
        let opened = crypto::open(&kek, &id, &sealed.envelope).unwrap();
        assert_eq!(
            opened.expose_secret(),
            parsed.private_key_pkcs8().expose_secret()
        );
        assert!(crypto::open(&kek, "other", &sealed.envelope).is_err());

        // The certificate side is exactly what the parser yields.
        assert_eq!(sealed.holder_name, parsed.holder_name);
        assert_eq!(sealed.holder_document, parsed.holder_document);
        assert_eq!(sealed.common_name, parsed.common_name);
        assert_eq!(sealed.serial, parsed.serial);
        assert_eq!(sealed.not_after_unix, parsed.not_after_unix);
        assert_eq!(sealed.key_algorithm, parsed.key_algorithm);
        assert_eq!(sealed.public_key, parsed.public_key);
        assert_eq!(sealed.chain, parsed.chain);

        // Old to new: an envelope sealed by the old steps opens to the same
        // key, under the same id.
        let old = sealed_the_old_way(&kek, &id, &pfx, &password);
        let old_opened = crypto::open(&kek, &id, &old).unwrap();
        assert_eq!(old_opened.expose_secret(), opened.expose_secret());

        // Same stored shape. Nonce and DEK are random, so bytes differ, but
        // format, KEK reference and every length match.
        assert_eq!(old.format, sealed.envelope.format);
        assert_eq!(old.dek.kek, sealed.envelope.dek.kek);
        assert_eq!(old.dek.bytes.len(), sealed.envelope.dek.bytes.len());
        assert_eq!(old.nonce.len(), sealed.envelope.nonce.len());
        assert_eq!(old.ciphertext.len(), sealed.envelope.ciphertext.len());
        assert_ne!(old.nonce, sealed.envelope.nonce);
        assert_eq!(sealed.envelope.dek.kek, kek.current());
    }

    #[test]
    fn a_wrong_password_is_rejected_before_anything_is_sealed() {
        let kek = LocalKekProvider::generate("local:test").unwrap();
        let pfx = fixture(&one_time_password());
        let other = SecretString::from(one_time_password());
        let err = parse_and_seal(&kek, &pfx, &other).unwrap_err();
        assert!(matches!(
            err,
            SealImportError::Pkcs12(Pkcs12Error::BadPasswordOrCorrupt)
        ));
    }

    #[test]
    fn debug_output_holds_no_key_material() {
        let kek = LocalKekProvider::generate("local:test").unwrap();
        let password = one_time_password();
        let sealed =
            parse_and_seal(&kek, &fixture(&password), &SecretString::from(password)).unwrap();
        // `Debug` prints bytes as decimal numbers, so look for those.
        let decimal = |bytes: &[u8]| {
            bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let text = format!("{sealed:?}");
        assert!(!text.contains(&decimal(&sealed.envelope.ciphertext)));
        assert!(!text.contains(&decimal(&sealed.envelope.dek.bytes)));
    }
}
