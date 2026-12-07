//! [`Portal`]: the device flow for one configured portal.

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::time;
use url::Url;

use super::browser;
use super::config;
use super::event;
use super::pair;
use super::request;
use super::{Config, Edge, Error, EventSender, Pairing, PortalEvent, Session};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The device flow for one configured portal.
///
/// Holds the verified endpoints, the device identity's TLS configurations
/// and an HTTPS client for the Console. Share it behind an [`Arc`].
pub struct Portal {
    device_id: String,
    console: Url,
    client: reqwest::Client,
    edge_address: String,
    edge_name: ServerName<'static>,
    edge_tls: Arc<ClientConfig>,
    site: Url,
    site_tls: Arc<ClientConfig>,
    target: String,
    authorities: Vec<String>,
    reauth: Url,
    browser_pins: Option<String>,
}

impl fmt::Debug for Portal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Portal")
            .field("device_id", &self.device_id)
            .field("console", &self.console.as_str())
            .field("edge_address", &self.edge_address)
            .field("portal", &self.site.as_str())
            .finish_non_exhaustive()
    }
}

impl Portal {
    /// Validates `config` and loads the device identity and CAs it names.
    ///
    /// # Errors
    ///
    /// [`Error::Config`], [`Error::Certificate`], [`Error::BrowserPortalCa`]
    /// or [`Error::DeviceIdentity`] when the configuration or a file it names
    /// is not acceptable, [`Error::PairService`] if the Console client cannot
    /// be built.
    pub fn new(config: &Config) -> Result<Self, Error> {
        let endpoints = config.endpoints()?;
        let device = config.identity()?;
        let browser_pins = config::browser_spki_pins(config.browser_portal_ca.as_deref())?;
        let client = pair::client(config.console_ca.as_deref())?;
        let hostname = endpoints.portal.host_str().ok_or(Error::Config)?;
        let port = endpoints
            .portal
            .port_or_known_default()
            .ok_or(Error::Config)?;
        let target = format!("{hostname}:{port}");
        let reauth = endpoints
            .console
            .join("/auth/reauth")
            .map_err(|_| Error::Config)?;
        Ok(Self {
            device_id: device.id,
            console: endpoints.console,
            client,
            edge_address: config.edge_address.clone(),
            edge_name: endpoints.edge_name,
            edge_tls: device.edge,
            site: endpoints.portal,
            site_tls: device.portal,
            target,
            authorities: Vec::new(),
            reauth,
            browser_pins,
        })
    }

    /// Sets the other `host:port` authorities of the application that the
    /// browser may tunnel to through the Edge: its other hosts and its
    /// third-party resource hosts. The portal's own address is always allowed
    /// and need not be listed. The list comes from the Console's portal list
    /// (`authorities` of each entry).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if an entry is not a bare `host:443` authority (a
    /// DNS name, port 443, no user information, no wildcard) or is repeated.
    pub fn with_authorities(mut self, authorities: &[String]) -> Result<Self, Error> {
        self.authorities = checked_authorities(&self.target, authorities)?;
        Ok(self)
    }

    /// Reads the configuration at `path` and builds the portal from it.
    ///
    /// # Errors
    ///
    /// [`Error::ConfigRead`] if the file cannot be read, otherwise as
    /// [`Portal::new`].
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::new(&Config::load(path)?)
    }

    /// Device identifier from the device certificate's URI SAN.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The configured portal address.
    #[must_use]
    pub fn portal_url(&self) -> &Url {
        &self.site
    }

    /// Console page where the user confirms their identity when a
    /// certificate rule asks for recent MFA.
    #[must_use]
    pub fn confirmation_uri(&self) -> &Url {
        &self.reauth
    }

    /// Asks the Console for a pairing code. Emits
    /// [`PortalEvent::PairingCode`]; the caller shows the code and the
    /// address, then calls [`Pairing::complete`].
    ///
    /// # Errors
    ///
    /// [`Error::Random`], [`Error::PairService`] or [`Error::PairResponse`].
    pub async fn start_pairing(&self, events: &EventSender) -> Result<Pairing, Error> {
        pair::start(&self.client, &self.console, &self.device_id, events).await
    }

    /// Sends one GET for the portal address through the Edge and returns the
    /// portal's HTTP status. With `output`, a successful body is written to
    /// that new file (mode `0600` on Unix).
    ///
    /// Emits [`PortalEvent::AssuranceRequired`], [`PortalEvent::Denied`],
    /// [`PortalEvent::SessionInvalid`] or [`PortalEvent::SessionExpired`]
    /// when the request ends for that reason.
    ///
    /// # Errors
    ///
    /// [`Error::Expired`], [`Error::SessionInvalid`],
    /// [`Error::PortalTimeout`], an Edge or portal error, or
    /// [`Error::Output`] if the file cannot be created.
    pub async fn get(
        &self,
        session: &Session,
        output: Option<&Path>,
        events: &EventSender,
    ) -> Result<StatusCode, Error> {
        let edge = self.edge(session);
        let result = time::timeout_at(
            session.until,
            time::timeout(
                REQUEST_TIMEOUT,
                request::get(&edge, &self.site, Arc::clone(&self.site_tls), output),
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
            Err(Error::SessionInvalid) => event::emit(events, PortalEvent::SessionInvalid),
            Err(Error::Expired) => event::emit(events, PortalEvent::SessionExpired),
            _ => {}
        }
        result
    }

    /// Starts the Chromium-compatible `browser` with a temporary profile and
    /// a loopback proxy that only tunnels to the portal through the Edge.
    /// With `browser_portal_ca` configured, the browser is told to accept
    /// chains that contain that CA's key; only that browser process is.
    ///
    /// Emits [`PortalEvent::BrowserStarted`] once the browser runs, then
    /// [`PortalEvent::AssuranceRequired`] or [`PortalEvent::Denied`] for
    /// refused tunnels, which leave the browser open. It ends, closing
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
    /// [`Error::Browser`] if the browser or the proxy cannot start or the
    /// browser exits with a failure, [`Error::Expired`] when the session
    /// ends first, [`Error::SessionInvalid`] when the Edge no longer accepts
    /// it, or the error `shutdown` returns.
    pub async fn browse(
        &self,
        session: &Session,
        browser: &Path,
        events: &EventSender,
        shutdown: impl Future<Output = Result<(), Error>>,
    ) -> Result<(), Error> {
        browser::serve(
            self.edge(session),
            browser::Launch {
                url: &self.site,
                reauth: &self.reauth,
                executable: browser,
                spki_pins: self.browser_pins.as_deref(),
            },
            events,
            shutdown,
        )
        .await
    }

    fn edge(&self, session: &Session) -> Edge {
        Edge {
            address: self.edge_address.clone(),
            name: self.edge_name.clone(),
            tls: Arc::clone(&self.edge_tls),
            target: self.target.clone(),
            authorities: self.authorities.clone(),
            session: session.clone(),
        }
    }
}

/// Normalizes the application's other authorities: bare `host:443` DNS names,
/// lowercase, none repeated and none equal to the portal's own `target`.
fn checked_authorities(target: &str, authorities: &[String]) -> Result<Vec<String>, Error> {
    let mut checked: Vec<String> = Vec::with_capacity(authorities.len());
    for authority in authorities {
        let parsed = authority
            .parse::<http::uri::Authority>()
            .map_err(|_| Error::Config)?;
        let name = parsed.host();
        let dns = name.contains('.')
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        if !dns || parsed.port_u16() != Some(443) || authority.contains('@') {
            return Err(Error::Config);
        }
        let canonical = format!("{}:443", name.to_ascii_lowercase());
        if canonical.eq_ignore_ascii_case(target) || checked.contains(&canonical) {
            return Err(Error::Config);
        }
        checked.push(canonical);
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn authorities_are_bare_dns_hosts_on_443_without_repeats() {
        let ok = checked_authorities(
            "portal.example.test:443",
            &list(&["SSO.example.test:443", "captcha.third.test:443"]),
        )
        .unwrap();
        assert_eq!(ok, ["sso.example.test:443", "captcha.third.test:443"]);
        assert!(
            checked_authorities("portal.example.test:443", &[])
                .unwrap()
                .is_empty()
        );
        for bad in [
            "sso.example.test",
            "sso.example.test:8443",
            "*.example.test:443",
            "127.0.0.1:443",
            "user@sso.example.test:443",
            "localhost:443",
            "https://sso.example.test:443",
            "portal.example.test:443",
        ] {
            assert!(
                checked_authorities("portal.example.test:443", &list(&[bad])).is_err(),
                "{bad}"
            );
        }
        assert!(
            checked_authorities(
                "portal.example.test:443",
                &list(&["a.example.test:443", "A.example.test:443"]),
            )
            .is_err()
        );
    }
}
