//! [`Portal`]: the device flow for one Sinete.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use url::Url;

use super::key::Store;
use super::native::NativeClient;
use super::pair::{self, Begin};
use super::site::{self, Address, Settings};
use super::{Error, EventSender, Pairing, Session};

/// What the pairing and the engine share: the address, the folder and the
/// settings in force.
pub(super) struct Shared {
    address: Address,
    store: Store,
    settings: Mutex<Option<Arc<Settings>>>,
}

impl Shared {
    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is, as in the rest of the agent"
    )]
    fn lock(&self) -> MutexGuard<'_, Option<Arc<Settings>>> {
        self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn settings(&self) -> Option<Arc<Settings>> {
        self.lock().clone()
    }

    /// Stores `settings` as the ones in force: first in the Sinete's
    /// folder, then in memory.
    pub(super) fn adopt(&self, settings: Arc<Settings>) -> Result<(), Error> {
        self.store.write_site(&settings.to_json()?)?;
        *self.lock() = Some(settings);
        Ok(())
    }

    /// Keeps the device certificate the Vault issued.
    pub(super) fn keep_certificate(&self, pem: &str) -> Result<(), Error> {
        self.store.write_certificate(pem)
    }

    fn forget(&self) {
        self.store.remove_site();
        *self.lock() = None;
    }
}

/// The device flow for one Sinete: discovery and pairing.
///
/// Built from the address the person typed and the agent's data folder; no
/// file is written by the person. It fetches the Sinete's settings at the
/// first pairing and keeps them, the device key and the device certificate
/// in the Sinete's folder ([`Portal::open`]). Share it behind an [`Arc`].
pub struct Portal {
    shared: Arc<Shared>,
    client: reqwest::Client,
    verify: Url,
    reauth: Url,
}

impl fmt::Debug for Portal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Portal")
            .field("address", &self.shared.address.shown())
            .field("folder", &self.shared.store)
            .finish_non_exhaustive()
    }
}

impl Portal {
    /// Opens the state of the Sinete at `address` (what the person typed,
    /// such as `sinete.company.com`) inside `data_dir`, in the folder
    /// `<data_dir>/<address>/`. Nothing is fetched; a stored copy of the
    /// Sinete's settings is read if there is one.
    ///
    /// `extra_ca` is for labs and tests only: when given, it is the only
    /// CA file trusted for the Sinete's HTTPS, in place of the system's
    /// roots. The desktop app never passes it.
    ///
    /// # Errors
    ///
    /// [`Error::Address`] if the address is not acceptable,
    /// [`Error::Store`] if the folder cannot be read, [`Error::Certificate`]
    /// or [`Error::PairService`] if the HTTPS client cannot be built.
    pub fn open(address: &str, data_dir: &Path, extra_ca: Option<&Path>) -> Result<Self, Error> {
        let address = Address::parse(address)?;
        let store = Store::new(data_dir, address.folder());
        // A stored copy that is not valid is dropped: the next pairing
        // fetches the settings again over verified HTTPS.
        let settings = match store.read_site()? {
            Some(text) => {
                if let Ok(settings) = Settings::from_stored(&address, &text) {
                    Some(Arc::new(settings))
                } else {
                    store.remove_site();
                    None
                }
            }
            None => None,
        };
        Ok(Self {
            client: pair::client(extra_ca)?,
            verify: address.devices()?,
            reauth: address.reauth()?,
            shared: Arc::new(Shared {
                address,
                store,
                settings: Mutex::new(settings),
            }),
        })
    }

    /// The Sinete's address as the person typed it, normalised (`host` or
    /// `host:port`).
    #[must_use]
    pub fn address(&self) -> &str {
        self.shared.address.shown()
    }

    /// Whether this computer holds the Sinete's settings and a device
    /// certificate from an earlier pairing. The session itself lives in
    /// memory only: each run pairs again to get one.
    #[must_use]
    pub fn is_paired(&self) -> bool {
        self.shared.settings().is_some()
            && self
                .shared
                .store
                .read_certificate()
                .is_ok_and(|certificate| certificate.is_some())
    }

    /// Console page where the user confirms their identity again.
    #[must_use]
    pub fn confirmation_uri(&self) -> &Url {
        &self.reauth
    }

    /// Asks the Sinete for a pairing code. Fetches the Sinete's settings
    /// first when none are stored, and makes the device key on the first
    /// pairing. Sends the public key, the computer's name and system, and
    /// nothing else about the computer. Emits [`PairingCode`](super::PortalEvent::PairingCode);
    /// the caller shows the code and the address, then calls
    /// [`Pairing::complete`].
    ///
    /// # Errors
    ///
    /// [`Error::NoNetwork`] or [`Error::NotASinete`] while fetching the
    /// settings, [`Error::Store`] or [`Error::DeviceIdentity`] for the key
    /// file, [`Error::Random`], [`Error::PairService`] or
    /// [`Error::PairResponse`].
    pub async fn start_pairing(&self, events: &EventSender) -> Result<Pairing, Error> {
        let (settings, fresh) = match self.shared.settings() {
            Some(settings) => (settings, false),
            None => (
                Arc::new(site::discover(&self.client, &self.shared.address).await?),
                true,
            ),
        };
        let key = self.shared.store.key()?;
        pair::start(
            &self.client,
            Begin {
                settings,
                fresh,
                verify: self.verify.clone(),
                key: &key,
                shared: Arc::clone(&self.shared),
            },
            events,
        )
        .await
    }

    /// The client of the native routes for `session`: the certificate list
    /// and the signature, each request carrying the session and a proof by
    /// this computer's device key.
    ///
    /// # Errors
    ///
    /// [`Error::NotPaired`] if there is no device key, [`Error::Store`] or
    /// [`Error::DeviceIdentity`] if it cannot be read.
    pub fn native(&self, session: &Session) -> Result<NativeClient, Error> {
        let key = self.shared.store.read_key()?.ok_or(Error::NotPaired)?;
        Ok(NativeClient::new(
            self.client.clone(),
            self.shared.address.native_certificates()?,
            self.shared.address.native_sign()?,
            session.clone(),
            key,
        ))
    }

    /// Drops the Sinete's stored settings, so that the next pairing fetches
    /// them again. Whoever sees
    /// [`SecurityChanged`](super::PortalEvent::SecurityChanged) does it here.
    /// The device key and certificate stay.
    pub fn forget_settings(&self) {
        self.shared.forget();
    }
}
