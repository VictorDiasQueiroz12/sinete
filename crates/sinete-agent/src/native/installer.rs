//! The installer trait: how certificates reach the operating system.

use std::fmt;
use std::sync::{Mutex, MutexGuard};

/// A certificate to install: the public chain, never a key.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The Vault's opaque id. The key name the system's token or provider
    /// uses to ask the agent for a signature.
    pub id: String,
    /// The name the person sees.
    pub label: String,
    /// End of validity, seconds since the epoch.
    pub not_after: i64,
    /// The DER of the leaf, then the intermediates.
    pub chain: Vec<Vec<u8>>,
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("not_after", &self.not_after)
            .field("chain_len", &self.chain.len())
            .finish()
    }
}

/// A certificate the installer holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledCertificate {
    /// The id it was installed with.
    pub id: String,
    /// The label it was installed with.
    pub label: String,
}

/// Why the operating system's store could not be read or changed.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstallError {
    /// The store cannot be read.
    #[error("cannot read the operating system's certificate store")]
    Read,
    /// The macOS token driver is unavailable to its hosting app.
    #[error("the macOS token extension is not enabled")]
    MacOsExtensionDisabled,
    /// The store refused a change.
    #[error("the operating system's certificate store refused the change")]
    Change,
}

/// Puts the organization's certificates into the operating system and takes
/// them out. One implementation per system: `CryptoTokenKit` on macOS, the
/// key storage provider and the `CurrentUser\My` and `CurrentUser\CA`
/// stores on Windows. The calls are blocking and short.
///
/// An implementation holds only certificates the agent put there, reports
/// exactly those from [`Installer::installed`], and never touches a trust
/// setting or a root.
pub trait Installer: Send + Sync + 'static {
    /// Whether the operating system's component that serves the
    /// certificates is there (the Windows provider is registered).
    /// When it is not, the engine installs nothing
    /// and reports [`NativeState::ComponentMissing`](crate::ipc::protocol::NativeState).
    /// The default is `true`.
    fn component_ready(&self) -> bool {
        true
    }

    /// The certificates this installer holds now.
    ///
    /// # Errors
    ///
    /// [`InstallError::Read`] if the store cannot be read.
    fn installed(&self) -> Result<Vec<InstalledCertificate>, InstallError>;

    /// Adds `certificate`, or replaces the one with the same id. The same
    /// id always means the same content: a renewed certificate has a new
    /// id.
    ///
    /// # Errors
    ///
    /// [`InstallError::Change`] if the store refused.
    fn install(&self, certificate: &Certificate) -> Result<(), InstallError>;

    /// Removes the certificate with `id`, with its intermediates that no
    /// other certificate of this installer needs. A certificate that is not
    /// there is not an error.
    ///
    /// # Errors
    ///
    /// [`InstallError::Change`] if the store refused.
    fn remove(&self, id: &str) -> Result<(), InstallError>;
}

/// An installer that keeps the certificates in memory: the fake for tests
/// and for the slices that have no real store yet.
#[derive(Default)]
pub struct MemoryInstaller {
    items: Mutex<Vec<Certificate>>,
    refuse: Mutex<bool>,
    component_missing: Mutex<bool>,
}

impl fmt::Debug for MemoryInstaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryInstaller")
            .field("ids", &self.ids())
            .finish_non_exhaustive()
    }
}

impl MemoryInstaller {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A store that already holds `certificates`, as after a crash.
    #[must_use]
    pub fn holding(certificates: Vec<Certificate>) -> Self {
        Self {
            items: Mutex::new(certificates),
            refuse: Mutex::new(false),
            component_missing: Mutex::new(false),
        }
    }

    /// The ids held now, sorted.
    #[must_use]
    pub fn ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .items()
            .map(|items| items.iter().map(|item| item.id.clone()).collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    /// The certificate held with `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<Certificate> {
        self.items()
            .ok()?
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }

    /// Makes the system's component "missing" (or there again).
    pub fn set_component_missing(&self, missing: bool) {
        if let Ok(mut flag) = self.component_missing.lock() {
            *flag = missing;
        }
    }

    /// Makes every later change fail (or work again): the store "refuses".
    pub fn refuse_changes(&self, refuse: bool) {
        if let Ok(mut flag) = self.refuse.lock() {
            *flag = refuse;
        }
    }

    fn items(&self) -> Result<MutexGuard<'_, Vec<Certificate>>, InstallError> {
        self.items.lock().map_err(|_| InstallError::Read)
    }

    fn refusing(&self) -> bool {
        self.refuse.lock().map_or(true, |flag| *flag)
    }
}

impl Installer for MemoryInstaller {
    fn component_ready(&self) -> bool {
        self.component_missing.lock().is_ok_and(|missing| !*missing)
    }

    fn installed(&self) -> Result<Vec<InstalledCertificate>, InstallError> {
        Ok(self
            .items()?
            .iter()
            .map(|item| InstalledCertificate {
                id: item.id.clone(),
                label: item.label.clone(),
            })
            .collect())
    }

    fn install(&self, certificate: &Certificate) -> Result<(), InstallError> {
        if self.refusing() {
            return Err(InstallError::Change);
        }
        let mut items = self.items().map_err(|_| InstallError::Change)?;
        items.retain(|item| item.id != certificate.id);
        items.push(certificate.clone());
        Ok(())
    }

    fn remove(&self, id: &str) -> Result<(), InstallError> {
        if self.refusing() {
            return Err(InstallError::Change);
        }
        self.items()
            .map_err(|_| InstallError::Change)?
            .retain(|item| item.id != id);
        Ok(())
    }
}
