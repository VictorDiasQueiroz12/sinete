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

use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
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
    ///
    /// The Base64 body and the decoded key are held only in [`Zeroizing`]
    /// buffers that are sized up front, so no growth leaves a copy behind.
    pub(super) fn from_pem(pem: &str) -> Result<Self, Error> {
        const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
        const END: &str = "-----END PRIVATE KEY-----";
        let mut lines = pem.lines().map(str::trim);
        if lines.next() != Some(BEGIN) {
            return Err(Error::DeviceIdentity);
        }
        let mut body = Zeroizing::new(String::with_capacity(pem.len()));
        loop {
            match lines.next() {
                Some(END) => break,
                Some(line) if !line.is_empty() => body.push_str(line),
                Some(_) => {}
                None => return Err(Error::DeviceIdentity),
            }
        }
        if lines.any(|line| !line.is_empty()) || body.is_empty() {
            return Err(Error::DeviceIdentity);
        }
        let mut der = Zeroizing::new(vec![0u8; body.len() / 4 * 3 + 3]);
        let length = STANDARD
            .decode_slice(body.as_bytes(), &mut der)
            .map_err(|_| Error::DeviceIdentity)?;
        der.truncate(length);
        Self::from_pkcs8(der)
    }

    /// The PEM text of the private key (`PRIVATE KEY`, PKCS#8). Only the
    /// key file receives it.
    pub(super) fn to_pem(&self) -> Zeroizing<String> {
        let encoded = Zeroizing::new(STANDARD.encode(&*self.pkcs8));
        // Sized up front so that growing the text never leaves a copy of
        // part of the key in freed memory.
        let mut pem = Zeroizing::new(String::with_capacity(
            encoded.len() + encoded.len() / 64 + 80,
        ));
        pem.push_str("-----BEGIN PRIVATE KEY-----\n");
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

    /// Signs `message` with ECDSA P-256 and SHA-256 and returns the fixed
    /// 64-byte form (`r` then `s`, big endian) the native proof uses.
    pub(super) fn sign_proof(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8)
            .map_err(|_| Error::DeviceIdentity)?;
        let signature = pair
            .sign(&SystemRandom::new(), message)
            .map_err(|_| Error::DeviceIdentity)?;
        <[u8; 64]>::try_from(signature.as_ref()).map_err(|_| Error::DeviceIdentity)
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
    ///
    /// Two creators at once end with one key: the folder is locked while a
    /// key is made (on Unix), and the key is published with a no-replace
    /// operation, so the loser discards its own and reads the winner's.
    pub(super) fn key(&self) -> Result<DeviceKey, Error> {
        if let Some(key) = self.read_key()? {
            return Ok(key);
        }
        self.prepare()?;
        let _lock = self.lock()?;
        if let Some(key) = self.read_key()? {
            return Ok(key);
        }
        let key = DeviceKey::generate()?;
        let temporary = self.temporary(KEY_FILE)?;
        match publish_new(
            &temporary,
            &self.dir.join(KEY_FILE),
            key.to_pem().as_bytes(),
        ) {
            Ok(true) => {
                let _ = fs::remove_file(self.dir.join(CERTIFICATE_FILE));
                Ok(key)
            }
            // Another creator published first: ours is discarded.
            Ok(false) => self.read_key()?.ok_or(Error::Store),
            Err(_) => Err(Error::Store),
        }
    }

    /// The device key in the folder, if the file exists. The folder and the
    /// file must be real (not links) and owned by this user.
    pub(super) fn read_key(&self) -> Result<Option<DeviceKey>, Error> {
        if !self.check_folder()? {
            return Ok(None);
        }
        let Some(mut file) = open_regular(&self.dir.join(KEY_FILE), || Error::DeviceIdentity)?
        else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            tighten(&file)?;
            if file_uid(&file)? != own_uid(&self.dir)? {
                return Err(Error::DeviceIdentity);
            }
        }
        // Pre-sized: reading never reallocates, so no stray copy of the key
        // text is left in freed memory.
        let mut text = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
        (&mut file)
            .take(read_limit())
            .read_to_end(&mut text)
            .map_err(|_| Error::Store)?;
        if text.len() > MAX_FILE {
            return Err(Error::DeviceIdentity);
        }
        let text = std::str::from_utf8(&text).map_err(|_| Error::DeviceIdentity)?;
        DeviceKey::from_pem(text).map(Some)
    }

    fn read(&self, name: &str) -> Result<Option<String>, Error> {
        if !self.check_folder()? {
            return Ok(None);
        }
        let Some(mut file) = open_regular(&self.dir.join(name), || Error::Store)? else {
            return Ok(None);
        };
        let mut text = String::new();
        (&mut file)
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
        let temporary = self.temporary(name)?;
        if write_new(&temporary, contents)
            .and_then(|()| fs::rename(&temporary, &target))
            .is_err()
        {
            let _ = fs::remove_file(&temporary);
            return Err(Error::Store);
        }
        Ok(())
    }

    /// A temporary name in the folder that no other writer will pick.
    fn temporary(&self, name: &str) -> Result<PathBuf, Error> {
        Ok(self.dir.join(format!(".{name}.{}.new", unique_suffix()?)))
    }

    /// Whether the folder exists; an error if it is a link or not a folder,
    /// or (on Unix) not owned by this user.
    fn check_folder(&self) -> Result<bool, Error> {
        let metadata = match fs::symlink_metadata(&self.dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(Error::Store),
        };
        if !metadata.file_type().is_dir() {
            return Err(Error::Store);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != own_uid(&self.dir)? {
                return Err(Error::Store);
            }
        }
        Ok(true)
    }

    /// Locks the folder against other creators for as long as the guard
    /// lives. Only Unix can lock a folder; elsewhere the no-replace publish
    /// alone keeps one key.
    #[cfg_attr(not(unix), allow(clippy::unused_self, clippy::unnecessary_wraps))]
    fn lock(&self) -> Result<FolderLock, Error> {
        #[cfg(unix)]
        {
            let folder = File::open(&self.dir).map_err(|_| Error::Store)?;
            folder.lock().map_err(|_| Error::Store)?;
            Ok(FolderLock {
                _held: Some(folder),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(FolderLock { _held: None })
        }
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
            // `set_permissions` follows links: be sure this is the folder.
            self.check_folder()?;
            // A folder that already existed keeps its mode through
            // `create`; the one that holds the key must be closed.
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::Store)
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&self.dir).map_err(|_| Error::Store)?;
            self.check_folder().map(|_| ())
        }
    }
}

/// Holds the folder's advisory lock until dropped (closing the handle
/// releases it).
struct FolderLock {
    _held: Option<File>,
}

/// Random text for temporary names.
fn unique_suffix() -> Result<String, Error> {
    let mut bytes = [0u8; 12];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| Error::Random)?;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}

/// Opens `path` for reading if it is a regular file and not a link; `None`
/// if it does not exist. `refused` names the error for a link or another
/// kind of file. The file opened must be the one inspected, so a link put
/// in place between the two is refused too (no `O_NOFOLLOW` in the standard
/// library, and `libc` is not a dependency of this crate).
fn open_regular(path: &Path, refused: fn() -> Error) -> Result<Option<File>, Error> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Store),
    };
    if !before.file_type().is_file() {
        return Err(refused());
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Store),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata().map_err(|_| Error::Store)?;
        if opened.dev() != before.dev() || opened.ino() != before.ino() {
            return Err(refused());
        }
    }
    Ok(Some(file))
}

/// The owner of `file`.
#[cfg(unix)]
fn file_uid(file: &File) -> Result<u32, Error> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().map(|m| m.uid()).map_err(|_| Error::Store)
}

/// This process's user id, learnt from a file it creates in `dir` (the
/// standard library has no way to ask).
#[cfg(unix)]
fn own_uid(dir: &Path) -> Result<u32, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let probe = dir.join(format!(".owner.{}.new", unique_suffix()?));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .map_err(|_| Error::Store)?;
    let uid = file_uid(&file);
    drop(file);
    let _ = fs::remove_file(&probe);
    uid
}

/// Creates `temporary` (it must not exist) and fills it. On Unix the new
/// file is created with mode `0600`.
fn write_new(temporary: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temporary)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Publishes `contents` as `target` only if `target` does not exist: writes
/// `temporary`, hard-links it to `target` and removes `temporary`. `false`
/// if `target` was already there (ours is discarded).
fn publish_new(temporary: &Path, target: &Path, contents: &[u8]) -> std::io::Result<bool> {
    let linked = write_new(temporary, contents).and_then(|()| fs::hard_link(temporary, target));
    let _ = fs::remove_file(temporary);
    match linked {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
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

    #[test]
    fn two_creators_at_once_end_with_one_valid_key() {
        use std::sync::{Arc, Barrier};

        let root = TempDir::new("key-race");
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = store(&root);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store.key().map(|key| key.public_key_der().to_vec())
                })
            })
            .collect();
        let keys: Vec<Vec<u8>> = handles
            .into_iter()
            .map(|h| h.join().unwrap().unwrap())
            .collect();
        assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
        let store = store(&root);
        assert_eq!(
            store.read_key().unwrap().unwrap().public_key_der(),
            keys[0].as_slice()
        );
        // Nothing but the key is left in the folder.
        let names: Vec<String> = fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [KEY_FILE]);
    }

    #[test]
    fn publishing_never_replaces_an_existing_file() {
        let root = TempDir::new("key-publish");
        let target = root.path().join("target");
        let first = root.path().join("first.new");
        let second = root.path().join("second.new");
        assert!(publish_new(&first, &target, b"one").unwrap());
        assert!(!publish_new(&second, &target, b"two").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"one");
        assert!(!first.exists() && !second.exists());
    }

    #[test]
    fn a_pem_with_another_label_or_trailing_text_is_refused() {
        let key = DeviceKey::generate().unwrap();
        let pem = key.to_pem();
        assert!(DeviceKey::from_pem(&pem).is_ok());
        assert!(DeviceKey::from_pem(&pem.replace("PRIVATE KEY", "CERTIFICATE")).is_err());
        assert!(DeviceKey::from_pem(&format!("{}junk\n", *pem)).is_err());
        assert!(DeviceKey::from_pem(&pem.replace("-----END PRIVATE KEY-----\n", "")).is_err());
        assert!(DeviceKey::from_pem(&pem.replace('\n', "\r\n")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_key_or_folder_is_refused() {
        use std::os::unix::fs::symlink;

        let root = TempDir::new("key-link");
        let store = store(&root);
        store.key().unwrap();
        let key_path = store.dir().join(KEY_FILE);
        let elsewhere = root.path().join("elsewhere.pem");
        fs::rename(&key_path, &elsewhere).unwrap();
        symlink(&elsewhere, &key_path).unwrap();
        assert!(store.read_key().is_err());
        assert!(store.key().is_err());
        // The link was not followed to replace the key behind it.
        assert!(
            DeviceKey::from_pem(&fs::read_to_string(&elsewhere).unwrap()).is_ok(),
            "target left alone"
        );

        // A folder that is a link.
        let other = TempDir::new("key-link-folder");
        let real = other.path().join("real");
        fs::create_dir(&real).unwrap();
        symlink(&real, root.path().join("linked.example.test")).unwrap();
        let linked = Store::new(root.path(), "linked.example.test");
        assert!(linked.key().is_err());
        assert!(linked.write_site("{}").is_err());
        assert!(fs::read_dir(&real).unwrap().next().is_none());
    }
}
