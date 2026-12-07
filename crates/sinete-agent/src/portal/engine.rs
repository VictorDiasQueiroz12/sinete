//! [`Portal`]: the device flow for one Sinete.

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::StatusCode;
use rustls::ClientConfig;
use secrecy::ExposeSecret;
use serde::Serialize;
use tokio::time;
use url::Url;

use super::browser;
use super::config;
use super::event;
use super::key::Store;
use super::pair::{self, Begin};
use super::request;
use super::site::{self, Address, RawPortals, Settings};
use super::{Edge, Error, EventSender, Pairing, PortalEvent, PortalInfo, Session};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to wait before asking again while no portal is available.
const RECHECK: Duration = Duration::from_secs(15);
const MAX_PORTALS_RESPONSE: usize = 16 * 1024;

/// What the Sinete offers this person on this computer right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// An administrator has not released this computer yet.
    NotReleased,
    /// The computer is released, but no portal is available for this
    /// person yet.
    NoPortals,
    /// The portals this person may open. One opens at once, several are
    /// offered to pick from.
    Portals(Vec<PortalInfo>),
    /// The Sinete's certificates no longer match what this computer stored
    /// when it was paired: pair again. [`Portal::portals`] never answers
    /// this; a front end that sees [`PortalEvent::SecurityChanged`] reports
    /// it in the same place.
    SecurityChanged,
}

/// What the pairing and the portal share: the address, the folder and the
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

/// The device flow for one Sinete.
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
    portals: Url,
    recheck: Duration,
}

impl fmt::Debug for Portal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Portal")
            .field("address", &self.shared.address.shown())
            .field("folder", &self.shared.store)
            .finish_non_exhaustive()
    }
}

/// What a request through the Edge needs from the stored identity.
struct Identity {
    settings: Arc<Settings>,
    edge: Arc<ClientConfig>,
    portal: Arc<ClientConfig>,
    pins: String,
}

#[derive(Serialize)]
struct PortalsRequest<'a> {
    device_id: &'a str,
    token: &'a str,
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
            portals: address.portals()?,
            shared: Arc::new(Shared {
                address,
                store,
                settings: Mutex::new(settings),
            }),
            recheck: RECHECK,
        })
    }

    /// How long to wait between two checks while no portal is available
    /// (15 s by default). Labs and tests shorten it.
    #[must_use]
    pub fn with_recheck_interval(mut self, interval: Duration) -> Self {
        self.recheck = interval;
        self
    }

    /// How long to wait between two checks while no portal is available.
    #[must_use]
    pub fn recheck_interval(&self) -> Duration {
        self.recheck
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

    /// Console page where the user confirms their identity when a
    /// certificate rule asks for recent MFA.
    #[must_use]
    pub fn confirmation_uri(&self) -> &Url {
        &self.reauth
    }

    /// Asks the Sinete for a pairing code. Fetches the Sinete's settings
    /// first when none are stored, and makes the device key on the first
    /// pairing. Sends the public key, the computer's name and system, and
    /// nothing else about the computer. Emits [`PortalEvent::PairingCode`];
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

    /// Asks the Vault which portals this person may open on this computer
    /// and emits [`PortalEvent::DeviceNotReleased`],
    /// [`PortalEvent::NoPortals`] or [`PortalEvent::Portals`].
    ///
    /// # Errors
    ///
    /// [`Error::Expired`] if the session is over, [`Error::SessionInvalid`]
    /// if the Vault refuses the session, [`Error::PairService`] or
    /// [`Error::PairResponse`] otherwise.
    pub async fn portals(
        &self,
        session: &Session,
        events: &EventSender,
    ) -> Result<Availability, Error> {
        if session.is_expired() {
            return Err(Error::Expired);
        }
        let response = self
            .client
            .post(self.portals.clone())
            .json(&PortalsRequest {
                device_id: &session.device_id,
                token: session.token.expose_secret(),
            })
            .send()
            .await
            .map_err(|_| Error::PairService)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                event::emit(events, PortalEvent::SessionInvalid);
                return Err(Error::SessionInvalid);
            }
            _ => return Err(Error::PairService),
        }
        let bytes = pair::read_limited(response, MAX_PORTALS_RESPONSE).await?;
        let list = serde_json::from_slice::<RawPortals>(&bytes)
            .map_err(|_| Error::PairResponse)?
            .check()?;
        let availability = if !list.released {
            event::emit(events, PortalEvent::DeviceNotReleased);
            Availability::NotReleased
        } else if list.portals.is_empty() {
            event::emit(events, PortalEvent::NoPortals);
            Availability::NoPortals
        } else {
            event::emit(events, PortalEvent::Portals(list.portals.clone()));
            Availability::Portals(list.portals)
        };
        Ok(availability)
    }

    /// Asks for the portals ([`Portal::portals`]) until at least one is
    /// available, waiting the recheck interval (15 s) between two asks, and
    /// returns them.
    ///
    /// # Errors
    ///
    /// As [`Portal::portals`]; [`Error::Expired`] (with
    /// [`PortalEvent::SessionExpired`]) when the session ends first.
    pub async fn wait_for_portals(
        &self,
        session: &Session,
        events: &EventSender,
    ) -> Result<Vec<PortalInfo>, Error> {
        loop {
            if let Availability::Portals(portals) = self.portals(session, events).await? {
                return Ok(portals);
            }
            if time::timeout_at(session.until, time::sleep(self.recheck))
                .await
                .is_err()
            {
                event::emit(events, PortalEvent::SessionExpired);
                return Err(Error::Expired);
            }
        }
    }

    /// Drops the Sinete's stored settings, so that the next pairing fetches
    /// them again. [`Portal::get`] does it by itself when it reports
    /// [`PortalEvent::SecurityChanged`]; whoever sees that event from the
    /// browser does it here. The device key and certificate stay.
    pub fn forget_settings(&self) {
        self.shared.forget();
    }

    /// Sends one GET for `portal` through the Edge and returns the portal's
    /// HTTP status. With `output`, a successful body is written to that new
    /// file (mode `0600` on Unix).
    ///
    /// Emits [`PortalEvent::AssuranceRequired`], [`PortalEvent::Denied`],
    /// [`PortalEvent::DeviceNotReleased`], [`PortalEvent::SecurityChanged`],
    /// [`PortalEvent::SessionInvalid`] or [`PortalEvent::SessionExpired`]
    /// when the request ends for that reason.
    ///
    /// # Errors
    ///
    /// [`Error::NotPaired`] before the first pairing, [`Error::Expired`],
    /// [`Error::SessionInvalid`], [`Error::DeviceNotReleased`],
    /// [`Error::SecurityChanged`], [`Error::PortalTimeout`], an Edge or
    /// portal error, or [`Error::Output`] if the file cannot be created.
    pub async fn get(
        &self,
        session: &Session,
        portal: &PortalInfo,
        output: Option<&Path>,
        events: &EventSender,
    ) -> Result<StatusCode, Error> {
        let identity = self.identity()?;
        let edge = Self::edge(&identity, session, portal)?;
        let result = time::timeout_at(
            session.until,
            time::timeout(
                REQUEST_TIMEOUT,
                request::get(&edge, portal.url(), Arc::clone(&identity.portal), output),
            ),
        )
        .await
        .map_err(|_| Error::Expired)
        .and_then(|result| result.map_err(|_| Error::PortalTimeout))
        .and_then(|result| result);
        match &result {
            Err(Error::AssuranceRequired) => event::emit(
                events,
                PortalEvent::AssuranceRequired {
                    confirmation_uri: self.reauth.clone(),
                },
            ),
            Err(Error::EdgeDenied(status)) => {
                event::emit(events, PortalEvent::Denied { status: *status });
            }
            Err(Error::DeviceNotReleased) => event::emit(events, PortalEvent::DeviceNotReleased),
            Err(Error::SecurityChanged) => {
                self.shared.forget();
                event::emit(events, PortalEvent::SecurityChanged);
            }
            Err(Error::SessionInvalid) => event::emit(events, PortalEvent::SessionInvalid),
            Err(Error::Expired) => event::emit(events, PortalEvent::SessionExpired),
            _ => {}
        }
        result
    }

    /// Starts the Chromium-compatible `browser` on `portal` with a
    /// temporary profile and a loopback proxy that only tunnels to that
    /// portal through the Edge. The browser is told to accept chains that
    /// contain the portal CA's key the Sinete published; only that browser
    /// process is.
    ///
    /// Emits [`PortalEvent::BrowserStarted`] once the browser runs, then
    /// [`PortalEvent::AssuranceRequired`], [`PortalEvent::Denied`],
    /// [`PortalEvent::DeviceNotReleased`] or [`PortalEvent::SecurityChanged`]
    /// for refused tunnels, which leave the browser open. It ends, closing
    /// the browser and removing its profile, when the browser exits
    /// ([`PortalEvent::BrowserClosed`]), the session expires
    /// ([`PortalEvent::SessionExpired`]), the Edge marks a refused tunnel as
    /// an invalid device session ([`PortalEvent::SessionInvalid`], once,
    /// however many tunnels it refuses) or `shutdown` completes.
    /// The proxy listens on loopback only and needs no terminal: the engine
    /// answers its password challenge over the browser's control channel.
    /// On Windows the browser is started through a launcher that passes it
    /// the pipe's handles.
    ///
    /// # Errors
    ///
    /// [`Error::NotPaired`] before the first pairing, [`Error::Browser`] if
    /// the browser or the proxy cannot start or the browser exits with a
    /// failure, [`Error::Expired`] when the session ends first,
    /// [`Error::SessionInvalid`] when the Edge no longer accepts it, or the
    /// error `shutdown` returns.
    pub async fn browse(
        &self,
        session: &Session,
        portal: &PortalInfo,
        browser: &Path,
        events: &EventSender,
        shutdown: impl Future<Output = Result<(), Error>>,
    ) -> Result<(), Error> {
        let identity = self.identity()?;
        let edge = Self::edge(&identity, session, portal)?;
        browser::serve(
            edge,
            browser::Launch {
                url: portal.url(),
                reauth: &self.reauth,
                executable: browser,
                spki_pins: Some(identity.pins.as_str()),
            },
            events,
            shutdown,
        )
        .await
    }

    /// The Sinete's settings, the device certificate and key from the
    /// folder, as the TLS configurations a tunnel needs.
    fn identity(&self) -> Result<Identity, Error> {
        let settings = self.shared.settings().ok_or(Error::NotPaired)?;
        let certificate = self
            .shared
            .store
            .read_certificate()?
            .ok_or(Error::NotPaired)?;
        let chain = config::certificates(&certificate).map_err(|_| Error::DeviceIdentity)?;
        let key = self.shared.store.read_key()?.ok_or(Error::NotPaired)?;
        Ok(Identity {
            edge: config::edge_tls(settings.edge_ca(), chain, key.private_key())?,
            portal: config::portal_tls(settings.portal_ca())?,
            pins: config::browser_spki_pins(settings.portal_ca())?,
            settings,
        })
    }

    fn edge(identity: &Identity, session: &Session, portal: &PortalInfo) -> Result<Edge, Error> {
        Ok(Edge {
            address: identity.settings.edge_address().to_owned(),
            name: identity.settings.edge_name().clone(),
            tls: Arc::clone(&identity.edge),
            target: portal.target()?,
            authorities: portal.authorities().to_vec(),
            session: session.clone(),
        })
    }
}
