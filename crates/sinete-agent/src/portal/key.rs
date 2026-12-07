//! The device key and the per-address folder that holds it.
//!
//! One folder per Sinete address, written only by the agent:
//!
//! - `site.json`: the stored discovery document;
//! - `device-key.pem`: the device's P-256 private key (PKCS#8), created at
//!   the first pairing and never sent anywhere;
//! - `device-cert.pem`: the device certificate the Vault returned when the
//!   pairing was redeemed.
//!
//! On Unix the folder is created with mode `0700` and every file with mode
//! `0600`. On Windows the folder lives under `%APPDATA%`, which only the
//! user's account reads. The key is generated with `aws-lc-rs`, held in
//! memory only in a [`Zeroizing`] buffer and shown by neither `Debug` nor
//! any error.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use super::Error;

const SITE_FILE: &str = "site.json";
const KEY_FILE: &str = "device-key.pem";
const CERTIFICATE_FILE: &str = "device-cert.pem";
/// No file in the folder is larger than this; a bigger one is not ours.
const MAX_FILE: usize = 64 * 1024;
/// The DER prefix of a P-256 `SubjectPublicKeyInfo`: SEQUENCE, the
/// `id-ecPublicKey` and `prime256v1` identifiers, then the BIT STRING that
/// holds the 65-byte uncompressed point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const P256_POINT_LEN: usize = 65;

/// The device's P-256 key pair.
pub(super) struct DeviceKey {
    pkcs8: Zeroizing<Vec<u8>>,
    spki: Vec<u8>,
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKey")
            .field("private_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl DeviceKey {
    /// Generates a new key with the system random number generator.
    pub(super) fn generate() -> Result<Self, Error> {
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Random)?;
        Self::from_pkcs8(Zeroizing::new(document.as_ref().to_vec()))
    }

    fn from_pkcs8(pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
            .map_err(|_| Error::DeviceIdentity)?;
        let point = pair.public_key().as_ref();
        if point.len() != P256_POINT_LEN {
            return Err(Error::DeviceIdentity);
        }
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(point);
        Ok(Self { pkcs8, spki })
    }

    /// Parses the PEM form [`DeviceKey::to_pem`] writes: one PKCS#8 key.
    pub(super) fn from_pem(pem: &str) -> Result<Self, Error> {
        match PrivateKeyDer::from_pem_slice(pem.as_bytes()) {
            Ok(PrivateKeyDer::Pkcs8(key)) => {
                Self::from_pkcs8(Zeroizing::new(key.secret_pkcs8_der().to_vec()))
            }
            _ => Err(Error::DeviceIdentity),
        }
    }

    /// The PEM text of the private key (`PRIVATE KEY`, PKCS#8). Only the
    /// key file receives it.
    pub(super) fn to_pem(&self) -> Zeroizing<String> {
        let encoded = Zeroizing::new(STANDARD.encode(&*self.pkcs8));
        let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
        for line in encoded.as_bytes().chunks(64) {
            // Base64 is ASCII.
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        pem
    }

    /// The DER `SubjectPublicKeyInfo` of the public key: all the Vault gets.
    pub(super) fn public_key_der(&self) -> &[u8] {
        &self.spki
    }

    /// The private key for the Edge's mutual TLS.
    pub(super) fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.to_vec()))
    }
}

/// The folder of one Sinete address.
#[derive(Debug, Clone)]
pub(super) struct Store {
    dir: PathBuf,
}

impl Store {
    /// The store at `root/folder`. Touches nothing until it is used.
    pub(super) fn new(root: &Path, folder: &str) -> Self {
        Self {
            dir: root.join(folder),
        }
    }

    /// The folder.
    #[cfg(test)]
    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The stored discovery document, if there is one.
    pub(super) fn read_site(&self) -> Result<Option<String>, Error> {
        self.read(SITE_FILE)
    }

    /// Replaces the stored discovery document.
    pub(super) fn write_site(&self, text: &str) -> Result<(), Error> {
        self.write(SITE_FILE, text.as_bytes())
    }

    /// Deletes the stored discovery document so that the next pairing
    /// fetches it again. A missing file is fine.
    pub(super) fn remove_site(&self) {
        let _ = fs::remove_file(self.dir.join(SITE_FILE));
    }

    /// The stored device certificate (PEM), if there is one.
    pub(super) fn read_certificate(&self) -> Result<Option<String>, Error> {
        self.read(CERTIFICATE_FILE)
    }

    /// Replaces the stored device certificate.
    pub(super) fn write_certificate(&self, pem: &str) -> Result<(), Error> {
        self.write(CERTIFICATE_FILE, pem.as_bytes())
    }

    /// The device key: the one in the folder, or a new one written there.
    /// A new key makes any stored certificate stale, so that is removed. A
    /// key file that exists but cannot be read is an error; it is never
    /// replaced.
    pub(super) fn key(&self) -> Result<DeviceKey, Error> {
        match self.read_key()? {
            Some(key) => Ok(key),
            None => {
                let key = DeviceKey::generate()?;
                self.write(KEY_FILE, key.to_pem().as_bytes())?;
                let _ = fs::remove_file(self.dir.join(CERTIFICATE_FILE));
                Ok(key)
            }
        }
    }

    /// The device key in the folder, if the file exists.
    pub(super) fn read_key(&self) -> Result<Option<DeviceKey>, Error> {
        let path = self.dir.join(KEY_FILE);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Store),
        };
        #[cfg(unix)]
        tighten(&file)?;
        let mut text = Zeroizing::new(String::new());
        file.by_ref()
            .take(read_limit())
            .read_to_string(&mut text)
            .map_err(|_| Error::Store)?;
        if text.len() > MAX_FILE {
            return Err(Error::DeviceIdentity);
        }
        DeviceKey::from_pem(&text).map(Some)
    }

    fn read(&self, name: &str) -> Result<Option<String>, Error> {
        let mut file = match File::open(self.dir.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Store),
        };
        let mut text = String::new();
        file.by_ref()
            .take(read_limit())
            .read_to_string(&mut text)
            .map_err(|_| Error::Store)?;
        if text.len() > MAX_FILE {
            return Err(Error::Store);
        }
        Ok(Some(text))
    }

    /// Writes `name` through a new file in the same folder (never an
    /// existing one, never a link) and renames it into place, so that a
    /// file is either the old one or the whole new one, and is never
    /// readable by anyone else.
    fn write(&self, name: &str, contents: &[u8]) -> Result<(), Error> {
        self.prepare()?;
        let target = self.dir.join(name);
        let temporary = self.dir.join(format!("{name}.new"));
        let _ = fs::remove_file(&temporary);
        if write_new(&temporary, &target, contents).is_err() {
            let _ = fs::remove_file(&temporary);
            return Err(Error::Store);
        }
        Ok(())
    }

    /// Creates the folder (and its parents) closed to other users.
    fn prepare(&self) -> Result<(), Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)
                .map_err(|_| Error::Store)?;
            // A folder that already existed keeps its mode through
            // `create`; the one that holds the key must be closed.
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::Store)
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&self.dir).map_err(|_| Error::Store)
        }
    }
}

/// Creates `temporary` (it must not exist), fills it, and renames it to
/// `target`. On Unix the new file is created with mode `0600`.
fn write_new(temporary: &Path, target: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temporary)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, target)
}

/// How much of a file is read: one byte more than allowed, to tell.
fn read_limit() -> u64 {
    u64::try_from(MAX_FILE + 1).unwrap_or(u64::MAX)
}

/// Removes group and other access from the key file if an earlier tool
/// left it open.
#[cfg(unix)]
fn tighten(file: &File) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = file.metadata().map_err(|_| Error::Store)?;
    if !metadata.is_file() {
        return Err(Error::DeviceIdentity);
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::Store)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sinete_agent_testkit::tempdir::TempDir;

    use super::*;

    fn store(dir: &TempDir) -> Store {
        Store::new(dir.path(), "sinete.example.test")
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_0600_in_a_0700_directory() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDir::new("key-mode");
        // A broader umask-style parent does not matter: the folder itself
        // and the files are closed.
        let store = store(&root);
        store.key().unwrap();
        store.write_certificate("certificate").unwrap();
        store.write_site("{}").unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.dir()), 0o700);
        for name in [KEY_FILE, CERTIFICATE_FILE, SITE_FILE] {
            assert_eq!(mode(&store.dir().join(name)), 0o600, "{name}");
        }
        // No temporary file is left behind.
        let names = fs::read_dir(store.dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            names.iter().map(String::as_str).collect::<Vec<_>>(),
            [CERTIFICATE_FILE, KEY_FILE, SITE_FILE]
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_open_folder_and_key_file_are_closed_when_used() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDir::new("key-tighten");
        let store = store(&root);
        store.key().unwrap();
        fs::set_permissions(store.dir(), fs::Permissions::from_mode(0o755)).unwrap();
        let key_path = store.dir().join(KEY_FILE);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.read_key().unwrap().is_some());
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        store.write_site("{}").unwrap();
        assert_eq!(
            fs::metadata(store.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn the_key_survives_a_reload_and_is_a_p256_public_key() {
        let root = TempDir::new("key-reload");
        let store = store(&root);
        let first = store.key().unwrap();
        let second = store.key().unwrap();
        assert_eq!(first.public_key_der(), second.public_key_der());
        let spki = first.public_key_der();
        assert_eq!(spki.len(), 91);
        assert!(spki.starts_with(&P256_SPKI_PREFIX));
        // The point is uncompressed.
        assert_eq!(spki[P256_SPKI_PREFIX.len()], 0x04);
        let pem = first.to_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(pem.ends_with("-----END PRIVATE KEY-----\n"));
        assert!(pem.lines().all(|line| line.len() <= 64));
        assert_eq!(
            DeviceKey::from_pem(&pem).unwrap().public_key_der(),
            first.public_key_der()
        );
    }

    #[test]
    fn a_key_file_that_cannot_be_read_is_never_replaced() {
        let root = TempDir::new("key-corrupt");
        let store = store(&root);
        let first = store.key().unwrap();
        let path = store.dir().join(KEY_FILE);
        let before = fs::read(&path).unwrap();
        for bad in [
            "not a key",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            fs::write(&path, bad).unwrap();
            assert!(matches!(store.key(), Err(Error::DeviceIdentity)), "{bad}");
            assert_eq!(fs::read(&path).unwrap(), bad.as_bytes());
        }
        fs::write(&path, before).unwrap();
        assert_eq!(
            store.key().unwrap().public_key_der(),
            first.public_key_der()
        );
    }

    #[test]
    fn a_new_key_removes_the_certificate_of_the_old_one() {
        let root = TempDir::new("key-new");
        let store = store(&root);
        store.key().unwrap();
        store.write_certificate("old certificate").unwrap();
        assert!(store.read_certificate().unwrap().is_some());
        fs::remove_file(store.dir().join(KEY_FILE)).unwrap();
        store.key().unwrap();
        assert_eq!(store.read_certificate().unwrap(), None);
    }

    #[test]
    fn debug_never_shows_the_key() {
        let key = DeviceKey::generate().unwrap();
        let secret = STANDARD.encode(&*key.pkcs8);
        let shown = format!("{key:?} {key:#?}");
        assert!(!shown.contains(&secret), "{shown}");
        assert!(shown.contains("[redacted]"));
    }

    #[test]
    fn files_that_are_missing_or_too_large_are_not_read() {
        let root = TempDir::new("store-read");
        let store = store(&root);
        assert_eq!(store.read_site().unwrap(), None);
        assert_eq!(store.read_certificate().unwrap(), None);
        assert!(store.read_key().unwrap().is_none());
        store.write_site("{}").unwrap();
        assert_eq!(store.read_site().unwrap().as_deref(), Some("{}"));
        fs::write(store.dir().join(SITE_FILE), vec![b'a'; MAX_FILE + 1]).unwrap();
        assert!(matches!(store.read_site(), Err(Error::Store)));
        store.remove_site();
        assert_eq!(store.read_site().unwrap(), None);
    }
}
