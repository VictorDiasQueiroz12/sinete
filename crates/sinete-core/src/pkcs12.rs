//! Importing a PKCS#12 (`.pfx`/`.p12`) file: one private key plus its
//! certificate chain.
//!
//! Parsing and decryption use `p12-keystore`, which supports what ICP-Brasil
//! A1 files exported by Windows, `OpenSSL` and Java use:
//!
//! - PBES2 (PBKDF2-HMAC-SHA-256 with AES-CBC), the modern default;
//! - `pbeWithSHAAnd3-KeyTripleDES-CBC`, the legacy key bag encryption;
//! - `pbeWithSHAAnd40BitRC2-CBC`, the legacy certificate bag encryption;
//! - MACs with HMAC-SHA-1 through HMAC-SHA-512.
//!
//! Not supported, returned as [`Pkcs12Error::UnsupportedAlgorithm`]:
//! `pbeWithSHAAnd128BitRC2-CBC`, `pbeWithSHAAnd2-KeyTripleDES-CBC`, the RC4
//! schemes and public-key integrity mode. Files without a MAC are rejected
//! ([`Pkcs12Error::MissingMac`]): the password must authenticate the whole
//! file, not only decrypt the key.
//!
//! Supported keys: RSA (2048 to 8192 bits) and ECDSA P-256. The leaf
//! certificate is the one whose public key matches the private key, not the
//! one the file's `localKeyId` attributes point at.
//!
//! Limitation: `p12-keystore` keeps intermediate plaintext buffers (decrypted
//! safe contents, its own copy of the PKCS#8 key) in ordinary `Vec`s that are
//! not zeroized when dropped. The copies this module owns are held in
//! [`SecretSlice`] and zeroized.

use der::{Decode, Encode};
use p12_keystore::Pkcs12Archive;
use p12_keystore::error::Error as P12Error;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::DirectoryString;

use crate::signing::{KeyAlgorithm, SigningKey};

/// Why a PKCS#12 file could not be imported. No variant carries secret data.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Pkcs12Error {
    /// The file is not valid PKCS#12 DER.
    #[error("malformed PKCS#12 file")]
    Malformed,
    /// The password is wrong or the file was modified (MAC mismatch).
    #[error("wrong password or corrupted file")]
    BadPasswordOrCorrupt,
    /// The file has no MAC, so its integrity cannot be checked.
    #[error("PKCS#12 file has no integrity MAC")]
    MissingMac,
    /// The file uses an encryption or MAC algorithm that is not supported.
    #[error("unsupported PKCS#12 algorithm")]
    UnsupportedAlgorithm,
    /// The file has no private key.
    #[error("no private key in the file")]
    NoPrivateKey,
    /// The file has more than one private key; import them one per file.
    #[error("more than one private key in the file")]
    MultiplePrivateKeys,
    /// The private key is neither RSA nor ECDSA P-256.
    #[error("unsupported private key type")]
    UnsupportedKey,
    /// No certificate in the file matches the private key.
    #[error("no certificate matches the private key")]
    NoMatchingCertificate,
    /// A certificate could not be parsed.
    #[error("invalid certificate")]
    InvalidCertificate,
}

impl From<P12Error> for Pkcs12Error {
    fn from(e: P12Error) -> Self {
        match e {
            P12Error::MacError(_) | P12Error::UnpadError => Self::BadPasswordOrCorrupt,
            P12Error::UnsupportedEncryptionScheme
            | P12Error::UnsupportedMacAlgorithm
            | P12Error::UnsupportedContentType => Self::UnsupportedAlgorithm,
            P12Error::InvalidPrivateKey => Self::UnsupportedKey,
            P12Error::UnsupportedCertificateType | P12Error::X509Error(_) => {
                Self::InvalidCertificate
            }
            _ => Self::Malformed,
        }
    }
}

/// A certificate and its private key, decoded from a PKCS#12 file.
///
/// `Debug` shows only public metadata.
pub struct ImportedCertificate {
    /// DER certificates, leaf first, then its issuers as found in the file.
    pub chain: Vec<Vec<u8>>,
    /// The key type.
    pub key_algorithm: KeyAlgorithm,
    /// The leaf's public key, as in its `subjectPublicKey` bit string.
    pub public_key: Vec<u8>,
    /// Leaf serial number, lowercase hex.
    pub serial: String,
    /// Leaf `notAfter`, seconds since the Unix epoch.
    pub not_after_unix: i64,
    /// Leaf subject common name.
    pub common_name: String,
    /// Holder name: for ICP-Brasil, the part of the CN before `:`.
    pub holder_name: String,
    /// Holder document (CPF or CNPJ digits) from an ICP-Brasil CN of the form
    /// `NAME:DIGITS`, or empty.
    pub holder_document: String,
    private_key: SecretSlice<u8>,
}

impl ImportedCertificate {
    /// The private key as PKCS#8 DER. Seal it with
    /// [`crate::crypto::seal`] and drop this value.
    #[must_use]
    pub fn private_key_pkcs8(&self) -> &SecretSlice<u8> {
        &self.private_key
    }

    /// The leaf certificate, DER.
    #[must_use]
    pub fn leaf(&self) -> &[u8] {
        self.chain.first().map_or(&[], Vec::as_slice)
    }
}

impl std::fmt::Debug for ImportedCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedCertificate")
            .field("key_algorithm", &self.key_algorithm)
            .field("serial", &self.serial)
            .field("not_after_unix", &self.not_after_unix)
            .field("common_name", &self.common_name)
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Decodes a password-protected PKCS#12 file into a certificate chain and
/// private key.
///
/// # Errors
///
/// See [`Pkcs12Error`].
pub fn import_pkcs12(
    data: &[u8],
    password: &SecretString,
) -> Result<ImportedCertificate, Pkcs12Error> {
    import(data, password, true)
}

fn import(
    data: &[u8],
    password: &SecretString,
    require_mac: bool,
) -> Result<ImportedCertificate, Pkcs12Error> {
    if require_mac && !has_mac(data)? {
        return Err(Pkcs12Error::MissingMac);
    }
    let archive = Pkcs12Archive::from_pkcs12(data, password.expose_secret())?;

    let mut keys = archive.keys.iter();
    let bag = keys.next().ok_or(Pkcs12Error::NoPrivateKey)?;
    if keys.next().is_some() {
        return Err(Pkcs12Error::MultiplePrivateKeys);
    }
    let private_key = SecretSlice::from(bag.key.as_der().to_vec());
    let signing = SigningKey::detect(&private_key).map_err(|_| Pkcs12Error::UnsupportedKey)?;
    let key_algorithm = signing.algorithm();
    let public_key = signing.public_key();
    drop(signing);

    let certs = archive
        .certs
        .iter()
        .map(|c| {
            Certificate::from_der(c.cert.as_der()).map_err(|_| Pkcs12Error::InvalidCertificate)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let leaf_index = certs
        .iter()
        .position(|c| {
            c.tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .as_bytes()
                == Some(public_key.as_slice())
        })
        .ok_or(Pkcs12Error::NoMatchingCertificate)?;

    let mut order = vec![leaf_index];
    let mut current = leaf_index;
    loop {
        let tbs = certs[current].tbs_certificate();
        if tbs.issuer() == tbs.subject() {
            break;
        }
        let Some(next) = certs.iter().enumerate().position(|(i, c)| {
            !order.contains(&i) && c.tbs_certificate().subject() == tbs.issuer()
        }) else {
            break;
        };
        order.push(next);
        current = next;
    }

    let chain = order
        .iter()
        .map(|&i| {
            certs[i]
                .to_der()
                .map_err(|_| Pkcs12Error::InvalidCertificate)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let tbs = certs[leaf_index].tbs_certificate();
    let serial = hex(tbs.serial_number().as_bytes());
    let not_after_unix = i64::try_from(tbs.validity().not_after.to_unix_duration().as_secs())
        .map_err(|_| Pkcs12Error::InvalidCertificate)?;
    let common_name = tbs
        .subject()
        .common_name()
        .map_err(|_| Pkcs12Error::InvalidCertificate)?
        .map(|cn| directory_string(&cn))
        .unwrap_or_default();
    let (holder_name, holder_document) = split_icp_cn(&common_name);

    Ok(ImportedCertificate {
        chain,
        key_algorithm,
        public_key,
        serial,
        not_after_unix,
        holder_name: holder_name.to_owned(),
        holder_document: holder_document.to_owned(),
        common_name,
        private_key,
    })
}

/// `PFX ::= SEQUENCE { version, authSafe, macData OPTIONAL }`: a MAC is
/// present when the outer sequence has three elements.
fn has_mac(data: &[u8]) -> Result<bool, Pkcs12Error> {
    let items = Vec::<der::Any>::from_der(data).map_err(|_| Pkcs12Error::Malformed)?;
    Ok(items.len() == 3)
}

fn directory_string(s: &DirectoryString) -> String {
    match s {
        DirectoryString::PrintableString(v) => v.to_string(),
        DirectoryString::TeletexString(v) => v.to_string(),
        DirectoryString::Utf8String(v) => v.clone(),
        DirectoryString::BmpString(v) => v.to_string(),
    }
}

/// ICP-Brasil end-entity CNs read `HOLDER NAME:12345678901` (CPF, 11
/// digits) or `COMPANY NAME:12345678000199` (CNPJ, 14 digits).
fn split_icp_cn(cn: &str) -> (&str, &str) {
    match cn.rsplit_once(':') {
        Some((name, doc))
            if matches!(doc.len(), 11 | 14) && doc.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (name, doc)
        }
        _ => (cn, ""),
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use p12_keystore::{
        EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
        PKCS_RSA_SHA256,
    };

    use super::*;

    const PASSWORD: &str = "correct horse battery staple";

    struct Fixture {
        pfx: Vec<u8>,
        leaf_der: Vec<u8>,
        ca_der: Vec<u8>,
        key_der: Vec<u8>,
    }

    fn fixture(
        alg: &'static rcgen::SignatureAlgorithm,
        enc: EncryptionAlgorithm,
        mac: MacAlgorithm,
    ) -> Fixture {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "AC Teste v5");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(alg).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "EMPRESA TESTE LTDA:12345678000199");
        let leaf = params.signed_by(&leaf_key, &issuer).unwrap();

        let key_der = leaf_key.serialize_der();
        let chain = PrivateKeyChain::new(
            b"key-1".as_slice(),
            PrivateKey::from_der(&key_der).unwrap(),
            [
                p12_keystore::Certificate::from_der(leaf.der()).unwrap(),
                p12_keystore::Certificate::from_der(ca_cert.der()).unwrap(),
            ],
        );
        let mut store = KeyStore::new();
        store.add_entry("cert", KeyStoreEntry::PrivateKeyChain(chain));
        let pfx = store
            .writer(PASSWORD)
            .encryption_algorithm(enc)
            .mac_algorithm(mac)
            .encryption_iterations(2048)
            .mac_iterations(2048)
            .write()
            .unwrap();
        Fixture {
            pfx,
            leaf_der: leaf.der().to_vec(),
            ca_der: ca_cert.der().to_vec(),
            key_der,
        }
    }

    fn password() -> SecretString {
        SecretString::from(PASSWORD)
    }

    fn check(f: &Fixture, alg: KeyAlgorithm) {
        let imported = import_pkcs12(&f.pfx, &password()).unwrap();
        assert_eq!(imported.key_algorithm, alg);
        assert_eq!(imported.chain, vec![f.leaf_der.clone(), f.ca_der.clone()]);
        assert_eq!(imported.leaf(), f.leaf_der.as_slice());
        assert_eq!(
            imported.private_key_pkcs8().expose_secret(),
            f.key_der.as_slice()
        );
        assert_eq!(imported.common_name, "EMPRESA TESTE LTDA:12345678000199");
        assert_eq!(imported.holder_name, "EMPRESA TESTE LTDA");
        assert_eq!(imported.holder_document, "12345678000199");
        assert!(!imported.serial.is_empty());
        assert!(imported.not_after_unix > 0);
    }

    #[test]
    fn imports_rsa_with_pbes2() {
        let f = fixture(
            &PKCS_RSA_SHA256,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            MacAlgorithm::HmacSha256,
        );
        check(&f, KeyAlgorithm::Rsa);
    }

    #[test]
    fn imports_rsa_with_legacy_3des_and_sha1_mac() {
        // What Windows certificate export produces for ICP-Brasil A1 files.
        let f = fixture(
            &PKCS_RSA_SHA256,
            EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
            MacAlgorithm::HmacSha1,
        );
        check(&f, KeyAlgorithm::Rsa);
    }

    #[test]
    fn imports_ecdsa_with_legacy_rc2_40() {
        // The writer's `PbeWithShaAnd40BitRc4Cbc` emits pbeWithSHAAnd40BitRC2-CBC.
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc,
            MacAlgorithm::HmacSha1,
        );
        check(&f, KeyAlgorithm::EcdsaP256);
    }

    #[test]
    fn wrong_password_fails() {
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            MacAlgorithm::HmacSha256,
        );
        assert_eq!(
            import_pkcs12(&f.pfx, &SecretString::from("wrong")).err(),
            Some(Pkcs12Error::BadPasswordOrCorrupt)
        );
    }

    #[test]
    fn tampered_file_fails() {
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
            MacAlgorithm::HmacSha1,
        );
        let mid = f.pfx.len() / 2;
        let mut bad = f.pfx.clone();
        bad[mid] ^= 0x01;
        assert!(import_pkcs12(&bad, &password()).is_err());
        assert_eq!(
            import_pkcs12(b"not a pfx", &password()).err(),
            Some(Pkcs12Error::Malformed)
        );
    }

    /// Re-encodes the PFX without its `macData`.
    fn strip_mac(pfx: &[u8]) -> Vec<u8> {
        let mut items = Vec::<der::Any>::from_der(pfx).unwrap();
        items.truncate(2);
        items.to_der().unwrap()
    }

    #[test]
    fn file_without_mac_is_rejected() {
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            MacAlgorithm::HmacSha256,
        );
        let no_mac = strip_mac(&f.pfx);
        assert_eq!(
            import_pkcs12(&no_mac, &password()).err(),
            Some(Pkcs12Error::MissingMac)
        );
        // The same bytes do decode when the check is skipped, which proves
        // the rejection comes from the MAC policy.
        assert!(import(&no_mac, &password(), false).is_ok());
    }

    #[test]
    fn unsupported_pbe_scheme_is_a_typed_error() {
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
            MacAlgorithm::HmacSha1,
        );
        // Rewrite pbeWithSHAAnd3-KeyTripleDES-CBC (1.2.840.113549.1.12.1.3)
        // into pbeWithSHAAnd128BitRC2-CBC (...1.12.1.5). The MAC would no
        // longer match, so strip it and skip the MAC policy.
        let oid_3des = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
        let mut pfx = strip_mac(&f.pfx);
        let mut patched = 0;
        let mut i = 0;
        while i + oid_3des.len() <= pfx.len() {
            if pfx[i..i + oid_3des.len()] == oid_3des {
                pfx[i + oid_3des.len() - 1] = 0x05;
                patched += 1;
            }
            i += 1;
        }
        assert!(patched > 0);
        assert_eq!(
            import(&pfx, &password(), false).err(),
            Some(Pkcs12Error::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn file_without_key_is_rejected() {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&ca_key)
            .unwrap();
        let mut store = KeyStore::new();
        store.add_entry(
            "ca",
            KeyStoreEntry::Certificate(p12_keystore::Certificate::from_der(cert.der()).unwrap()),
        );
        let pfx = store.writer(PASSWORD).write().unwrap();
        assert_eq!(
            import_pkcs12(&pfx, &password()).err(),
            Some(Pkcs12Error::NoPrivateKey)
        );
    }

    #[test]
    fn key_without_matching_certificate_is_rejected() {
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            MacAlgorithm::HmacSha256,
        );
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let chain = PrivateKeyChain::new(
            b"key-1".as_slice(),
            PrivateKey::from_der(&other.serialize_der()).unwrap(),
            [p12_keystore::Certificate::from_der(&f.leaf_der).unwrap()],
        );
        let mut store = KeyStore::new();
        store.add_entry("cert", KeyStoreEntry::PrivateKeyChain(chain));
        let pfx = store.writer(PASSWORD).write().unwrap();
        assert_eq!(
            import_pkcs12(&pfx, &password()).err(),
            Some(Pkcs12Error::NoMatchingCertificate)
        );
    }

    #[test]
    fn debug_has_no_key_material() {
        let f = fixture(
            &PKCS_ECDSA_P256_SHA256,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            MacAlgorithm::HmacSha256,
        );
        let imported = import_pkcs12(&f.pfx, &password()).unwrap();
        let text = format!("{imported:?} {:?}", password());
        assert!(!text.contains(PASSWORD));
        assert!(!text.contains("private_key"));
    }

    #[test]
    fn icp_cn_split() {
        assert_eq!(
            split_icp_cn("MARIA SOUZA:12345678901"),
            ("MARIA SOUZA", "12345678901")
        );
        assert_eq!(split_icp_cn("server.example"), ("server.example", ""));
        assert_eq!(split_icp_cn("A:B:123"), ("A:B:123", ""));
    }
}
