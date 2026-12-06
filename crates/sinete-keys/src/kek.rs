//! The vault's KEK, which starts sealed.
//!
//! [`KekSlot`] is the [`KekProvider`] the vault uses everywhere. Loaded from
//! a sealed file ([`sinete_core::sealed_kek`]) it starts **sealed**: every
//! wrap and unwrap fails with [`CryptoError::Backend`], the service refuses
//! to sign and `/readyz` answers 503. Custodians submit Shamir shares
//! ([`KekSlot::submit_share`], gRPC `VaultAdmin.Unseal`); at the threshold
//! the file opens and the vault is unsealed.
//!
//! Rotation ([`KekSlot::rotate`]) writes the re-sealed file atomically
//! *before* switching to the new KEK version, so an envelope is never
//! wrapped by a KEK that is not on disk.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use sinete_core::crypto::{CryptoError, Dek, KekProvider, KekRef, WrappedDek};
use sinete_core::sealed_kek::{SealError, SealedFileKek, SealedKekFile, UnsealProgress, Unsealer};
use sinete_core::shamir::Share;

/// Why a KEK operation failed. No variant carries secret data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KekError {
    /// The share text is not a valid share (typo, truncation).
    #[error("malformed share")]
    MalformedShare,
    /// Unsealing or (re)sealing failed.
    #[error(transparent)]
    Seal(#[from] SealError),
    /// The operation needs an unsealed vault.
    #[error("the vault is sealed")]
    Sealed,
    /// The vault is already unsealed.
    #[error("the vault is already unsealed")]
    AlreadyUnsealed,
    /// The KEK does not come from a sealed file, so it cannot be rotated
    /// here.
    #[error("this KEK provider cannot be rotated by the vault")]
    NotRotatable,
    /// Reading or writing the sealed file failed.
    #[error("sealed KEK file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// A lock was poisoned.
    #[error("KEK state unavailable")]
    Unavailable,
}

/// Seal state, safe to log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealStatus {
    /// Whether keys are unavailable.
    pub sealed: bool,
    /// Shares accepted so far (0 when unsealed).
    pub shares_submitted: u8,
    /// Shares needed (0 for a provider that is not a sealed file).
    pub threshold: u8,
    /// The current KEK, when unsealed.
    pub current: Option<KekRef>,
}

enum State {
    Unconfigured,
    Sealed(Unsealer),
    File(Arc<SealedFileKek>),
    Fixed(Arc<dyn KekProvider>),
}

struct Inner {
    state: State,
    /// The sealed file as last read or written, to seal again.
    file: Option<SealedKekFile>,
    /// Where rotations write the file.
    path: Option<PathBuf>,
}

/// The vault's KEK provider, sealed or unsealed. `Debug` shows only the
/// seal status.
pub struct KekSlot {
    inner: RwLock<Inner>,
}

impl std::fmt::Debug for KekSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KekSlot")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl KekSlot {
    /// A permanently unavailable Workspace KEK for the isolated Custody RPC mode.
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            inner: RwLock::new(Inner {
                state: State::Unconfigured,
                file: None,
                path: None,
            }),
        }
    }

    /// A sealed slot for `file`. Rotations write to `path` when given.
    #[must_use]
    pub fn sealed(file: SealedKekFile, path: Option<PathBuf>) -> Self {
        Self {
            inner: RwLock::new(Inner {
                state: State::Sealed(Unsealer::new(file.clone())),
                file: Some(file),
                path,
            }),
        }
    }

    /// Reads a sealed file and returns a sealed slot that rotates in place.
    ///
    /// # Errors
    ///
    /// The file cannot be read or parsed.
    pub fn from_file(path: &Path) -> Result<Self, KekError> {
        let bytes = std::fs::read(path)?;
        let file = SealedKekFile::from_bytes(&bytes)?;
        Ok(Self::sealed(file, Some(path.to_owned())))
    }

    /// An unsealed slot around any provider (a KMS, HSM, or the dev
    /// provider in tests). It cannot be rotated or sealed by the vault.
    #[must_use]
    pub fn unsealed(provider: Arc<dyn KekProvider>) -> Self {
        Self {
            inner: RwLock::new(Inner {
                state: State::Fixed(provider),
                file: None,
                path: None,
            }),
        }
    }

    /// Whether keys are unavailable.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.inner.read().map_or(true, |i| {
            matches!(i.state, State::Sealed(_) | State::Unconfigured)
        })
    }

    /// The seal status.
    #[must_use]
    pub fn status(&self) -> SealStatus {
        let Ok(inner) = self.inner.read() else {
            return SealStatus {
                sealed: true,
                shares_submitted: 0,
                threshold: 0,
                current: None,
            };
        };
        let threshold = inner.file.as_ref().map_or(0, SealedKekFile::threshold);
        match &inner.state {
            State::Unconfigured => SealStatus {
                sealed: true,
                shares_submitted: 0,
                threshold: 0,
                current: None,
            },
            State::Sealed(u) => SealStatus {
                sealed: true,
                shares_submitted: u.progress().0,
                threshold,
                current: None,
            },
            State::File(k) => SealStatus {
                sealed: false,
                shares_submitted: 0,
                threshold,
                current: Some(k.current()),
            },
            State::Fixed(k) => SealStatus {
                sealed: false,
                shares_submitted: 0,
                threshold,
                current: Some(k.current()),
            },
        }
    }

    /// Submits one share (text form). Returns the new status; `sealed` is
    /// false once the threshold was reached and the file opened.
    ///
    /// # Errors
    ///
    /// [`KekError::MalformedShare`], [`KekError::AlreadyUnsealed`], or a
    /// [`SealError`]: a share of another split or a duplicate is rejected
    /// alone; [`SealError::OpenFailed`] discards every submitted share.
    pub fn submit_share(&self, text: &str) -> Result<SealStatus, KekError> {
        let share = Share::decode(text).map_err(|_| KekError::MalformedShare)?;
        {
            let mut inner = self.inner.write().map_err(|_| KekError::Unavailable)?;
            let State::Sealed(unsealer) = &mut inner.state else {
                return Err(KekError::AlreadyUnsealed);
            };
            if let UnsealProgress::Unsealed(kek) = unsealer.submit(share)? {
                inner.state = State::File(Arc::new(kek));
            }
        }
        Ok(self.status())
    }

    /// Drops the keys and goes back to sealed, from the last known file.
    ///
    /// # Errors
    ///
    /// [`KekError::NotRotatable`] for a provider that is not a sealed file.
    pub fn seal(&self) -> Result<(), KekError> {
        let mut inner = self.inner.write().map_err(|_| KekError::Unavailable)?;
        let file = inner.file.clone().ok_or(KekError::NotRotatable)?;
        inner.state = State::Sealed(Unsealer::new(file));
        Ok(())
    }

    /// Adds a KEK version: writes the re-sealed file atomically (when the
    /// slot has a path), then makes the new version current. Blocking I/O:
    /// call it from a blocking task. Afterwards rewrap every envelope.
    ///
    /// # Errors
    ///
    /// [`KekError::Sealed`], [`KekError::NotRotatable`], or the write
    /// failed (the KEK is then unchanged).
    pub fn rotate(&self) -> Result<KekRef, KekError> {
        let mut inner = self.inner.write().map_err(|_| KekError::Unavailable)?;
        let current = match &inner.state {
            State::File(k) => Arc::clone(k),
            State::Unconfigured | State::Sealed(_) => return Err(KekError::Sealed),
            State::Fixed(_) => return Err(KekError::NotRotatable),
        };
        let (next, file) = current.rotated()?;
        if let Some(path) = &inner.path {
            write_atomic(path, &file.to_bytes()?)?;
        }
        let kref = next.current();
        inner.state = State::File(Arc::new(next));
        inner.file = Some(file);
        Ok(kref)
    }

    /// Removes an old KEK version (after every envelope was rewrapped),
    /// writing the file first like [`KekSlot::rotate`].
    ///
    /// # Errors
    ///
    /// As [`KekSlot::rotate`].
    pub fn retire(&self, version: u32) -> Result<(), KekError> {
        let mut inner = self.inner.write().map_err(|_| KekError::Unavailable)?;
        let current = match &inner.state {
            State::File(k) => Arc::clone(k),
            State::Unconfigured | State::Sealed(_) => return Err(KekError::Sealed),
            State::Fixed(_) => return Err(KekError::NotRotatable),
        };
        let (next, file) = current.retired(version)?;
        if let Some(path) = &inner.path {
            write_atomic(path, &file.to_bytes()?)?;
        }
        inner.state = State::File(Arc::new(next));
        inner.file = Some(file);
        Ok(())
    }

    fn provider(&self) -> Option<Arc<dyn KekProvider>> {
        let inner = self.inner.read().ok()?;
        match &inner.state {
            State::Unconfigured | State::Sealed(_) => None,
            State::File(k) => Some(Arc::clone(k) as Arc<dyn KekProvider>),
            State::Fixed(k) => Some(Arc::clone(k)),
        }
    }
}

/// While sealed: `current()` is an empty reference (id `""`, version 0) and
/// every wrap or unwrap fails with [`CryptoError::Backend`].
impl KekProvider for KekSlot {
    fn current(&self) -> KekRef {
        self.provider().map_or_else(
            || KekRef {
                id: String::new(),
                version: 0,
            },
            |k| k.current(),
        )
    }

    fn wrap_dek(&self, dek: &Dek, aad: &[u8]) -> Result<WrappedDek, CryptoError> {
        self.provider()
            .ok_or(CryptoError::Backend)?
            .wrap_dek(dek, aad)
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> Result<Dek, CryptoError> {
        self.provider()
            .ok_or(CryptoError::Backend)?
            .unwrap_dek(wrapped, aad)
    }
}

/// Writes `bytes` to `path` atomically: a temporary file in the same
/// directory (mode 0600 on Unix), fsync, rename, fsync of the directory.
///
/// # Errors
///
/// Any I/O failure; `path` is then unchanged.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut suffix = [0u8; 8];
    aws_lc_rs::rand::fill(&mut suffix).map_err(|_| std::io::Error::other("random"))?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("path has no file name"))?;
    let mut tmp_name = name.to_owned();
    tmp_name.push(format!(".tmp-{}", u64::from_be_bytes(suffix)));
    let tmp = dir.join(tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let result = (|| {
        let mut f = options.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;
    use sinete_core::crypto::{self, LocalKekProvider};

    use super::*;

    fn temp_dir() -> PathBuf {
        let mut n = [0u8; 8];
        aws_lc_rs::rand::fill(&mut n).unwrap();
        let dir = std::env::temp_dir().join(format!("sinete-kek-{}", u64::from_be_bytes(n)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn starts_sealed_and_refuses_keys_until_threshold() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        let slot = KekSlot::sealed(file, None);
        assert!(slot.is_sealed());
        assert!(matches!(
            crypto::seal(&slot, "c", b"k"),
            Err(CryptoError::Backend)
        ));
        let st = slot.submit_share(&shares[2].encode()).unwrap();
        assert!(st.sealed);
        assert_eq!((st.shares_submitted, st.threshold), (1, 2));
        assert!(matches!(
            slot.submit_share("sinete-share-1-00"),
            Err(KekError::MalformedShare)
        ));
        let st = slot.submit_share(&shares[0].encode()).unwrap();
        assert!(!st.sealed);
        assert_eq!(st.current.unwrap().version, 1);
        let env = crypto::seal(&slot, "c", b"key").unwrap();
        assert_eq!(
            crypto::open(&slot, "c", &env).unwrap().expose_secret(),
            b"key"
        );
        assert!(matches!(
            slot.submit_share(&shares[1].encode()),
            Err(KekError::AlreadyUnsealed)
        ));
        // Sealing again drops the keys.
        slot.seal().unwrap();
        assert!(crypto::open(&slot, "c", &env).is_err());
    }

    #[test]
    fn wrong_share_discards_progress() {
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        let (_, other) = SealedKekFile::create("sealed:main", 2, 3).unwrap();
        let slot = KekSlot::sealed(file, None);
        assert!(matches!(
            slot.submit_share(&other[0].encode()),
            Err(KekError::Seal(SealError::WrongShareSet))
        ));
        slot.submit_share(&shares[0].encode()).unwrap();
        assert!(matches!(
            slot.submit_share(&shares[0].encode()),
            Err(KekError::Seal(SealError::DuplicateShare(1)))
        ));
        assert!(slot.is_sealed());
    }

    #[test]
    fn rotation_writes_the_file_before_switching() {
        let dir = temp_dir();
        let path = dir.join("kek.sealed");
        let (file, shares) = SealedKekFile::create("sealed:main", 2, 2).unwrap();
        write_atomic(&path, &file.to_bytes().unwrap()).unwrap();
        let slot = KekSlot::from_file(&path).unwrap();
        assert!(matches!(slot.rotate(), Err(KekError::Sealed)));
        for s in &shares {
            slot.submit_share(&s.encode()).unwrap();
        }
        let old = crypto::seal(&slot, "c", b"key").unwrap();
        let v2 = slot.rotate().unwrap();
        assert_eq!(v2.version, 2);
        // The file on disk has the new version and opens with the same shares.
        let reread = SealedKekFile::from_bytes(&std::fs::read(&path).unwrap()).unwrap();
        let opened = reread.open(&shares).unwrap();
        assert_eq!(opened.versions(), vec![1, 2]);
        let new = crypto::rewrap(&slot, "c", &old).unwrap();
        slot.retire(1).unwrap();
        assert!(crypto::open(&slot, "c", &old).is_err());
        assert!(crypto::open(&slot, "c", &new).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A write failure leaves the KEK unchanged.
        let broken = KekSlot::sealed(reread, Some(dir.join("missing/kek.sealed")));
        for s in &shares {
            broken.submit_share(&s.encode()).unwrap();
        }
        assert!(matches!(broken.rotate(), Err(KekError::Io(_))));
        assert_eq!(broken.current().version, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fixed_providers_cannot_rotate_or_seal() {
        let slot = KekSlot::unsealed(Arc::new(LocalKekProvider::generate("local:dev").unwrap()));
        assert!(!slot.is_sealed());
        assert!(matches!(slot.rotate(), Err(KekError::NotRotatable)));
        assert!(matches!(slot.seal(), Err(KekError::NotRotatable)));
        assert!(!format!("{slot:?}").contains("key"));
    }
}
