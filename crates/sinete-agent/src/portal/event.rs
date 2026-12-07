use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use secrecy::SecretString;
use tokio::sync::mpsc;
use url::Url;

use super::{PROXY_USER, PortalInfo};

/// Where the engine reports [`PortalEvent`]s. Unbounded so that the engine
/// never waits for, nor drops an event because of, a slow consumer; a
/// dropped receiver only discards the events. Every operation reports a
/// handful of events, plus one per refused tunnel in browser mode.
pub type EventSender = mpsc::UnboundedSender<PortalEvent>;

/// Something the user may have to see while a portal operation runs.
///
/// Each operation also returns how it ended; the events that repeat that
/// outcome exist so that a consumer that only watches the channel sees it.
/// `Debug` never shows the proxy password.
#[derive(Debug)]
#[non_exhaustive]
pub enum PortalEvent {
    /// The Console issued a pairing code: the user compares it on the
    /// verification page in the browser that holds their company session.
    PairingCode(PairingCode),
    /// The pairing window closed or the Console refused the pairing.
    PairingExpired,
    /// The Console issued a device session.
    SessionOpened {
        /// Time until the session expires.
        expires_in: Duration,
    },
    /// The device session reached its expiry.
    SessionExpired,
    /// The Edge marked a refused tunnel as an invalid device session: it no
    /// longer accepts this session (the Edge does not say why). The user
    /// pairs the device again; retrying with the same session fails.
    SessionInvalid,
    /// A certificate rule asks for recent identity confirmation: the user
    /// opens this page in their usual browser, then retries the portal.
    AssuranceRequired {
        /// The Console's confirmation page.
        confirmation_uri: Url,
    },
    /// The Edge knows this computer, but an administrator has not released
    /// it: nothing can be opened on it yet. The person asks an
    /// administrator; the agent checks again by itself.
    DeviceNotReleased,
    /// This computer is released, but no portal is available for this
    /// person yet.
    NoPortals,
    /// The portals this person may open on this computer. One means the
    /// app opens it at once; several mean the person picks.
    Portals(Vec<PortalInfo>),
    /// The Sinete's certificates no longer match what this computer stored
    /// when it was paired. The stored settings were dropped; the person
    /// pairs again, which fetches them anew.
    SecurityChanged,
    /// The Edge refused a tunnel with this HTTP status.
    Denied {
        /// HTTP status of the refusal.
        status: u16,
    },
    /// The loopback proxy is ready; the isolated browser asks for these
    /// credentials in its proxy prompt.
    ProxyCredentials(ProxyCredentials),
    /// The isolated browser exited or was closed.
    BrowserClosed,
}

/// What the user needs to approve a pairing. The code is compared by the
/// user and is not a credential on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCode {
    pub(super) device_name: String,
    pub(super) user_code: String,
    pub(super) verification_uri: Url,
}

impl PairingCode {
    /// The computer's name shown next to the code, as the approval page
    /// shows it.
    #[must_use]
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// Code to compare on the verification page (`XXXXX-XXXXX`).
    #[must_use]
    pub fn user_code(&self) -> &str {
        &self.user_code
    }

    /// The Console's device approval page.
    #[must_use]
    pub fn verification_uri(&self) -> &Url {
        &self.verification_uri
    }
}

/// Basic credentials for the loopback proxy of one browser session.
///
/// The password is random, lives only as long as this value and the proxy,
/// and is never shown by `Debug`. The proxy itself keeps only an HMAC of it.
pub struct ProxyCredentials {
    pub(super) address: SocketAddr,
    pub(super) password: SecretString,
}

impl ProxyCredentials {
    /// Proxy user name, always [`PROXY_USER`].
    #[must_use]
    pub fn username(&self) -> &'static str {
        PROXY_USER
    }

    /// Ephemeral proxy password. Expose it only to show it to the user.
    #[must_use]
    pub fn password(&self) -> &SecretString {
        &self.password
    }

    /// Loopback address of the proxy.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("address", &self.address)
            .field("username", &PROXY_USER)
            .field("password", &"[redacted]")
            .finish()
    }
}

pub(super) fn emit(events: &EventSender, event: PortalEvent) {
    // A caller that stopped listening does not stop the operation.
    let _ = events.send(event);
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use secrecy::ExposeSecret;

    use super::*;
    use crate::portal::Session;

    #[test]
    fn debug_never_shows_the_proxy_password_or_the_session_token() {
        let password = "proxy-password-that-must-not-leak";
        let token = "sat.session-token-that-must-not-leak";
        let session = Session {
            token: Arc::new(String::from(token).into()),
            until: tokio::time::Instant::now() + Duration::from_secs(60),
            device_id: "pc-1".into(),
        };
        let uri = Url::parse("https://console.example.test/devices").unwrap();
        let credentials = ProxyCredentials {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
            password: String::from(password).into(),
        };
        let events = [
            PortalEvent::PairingCode(PairingCode {
                device_name: "Ana's Mac".into(),
                user_code: "ABCDE-FGHJK".into(),
                verification_uri: uri.clone(),
            }),
            PortalEvent::PairingExpired,
            PortalEvent::SessionOpened {
                expires_in: session.expires_in(),
            },
            PortalEvent::SessionExpired,
            PortalEvent::SessionInvalid,
            PortalEvent::AssuranceRequired {
                confirmation_uri: uri,
            },
            PortalEvent::DeviceNotReleased,
            PortalEvent::NoPortals,
            PortalEvent::Portals(Vec::new()),
            PortalEvent::SecurityChanged,
            PortalEvent::Denied { status: 403 },
            PortalEvent::ProxyCredentials(credentials),
            PortalEvent::BrowserClosed,
        ];
        for event in &events {
            let shown = format!("{event:?} {event:#?}");
            assert!(!shown.contains(password), "{shown}");
            assert!(!shown.contains(token), "{shown}");
        }
        let shown = format!("{session:?}");
        assert!(!shown.contains(token), "{shown}");
        // The password is still there for the one place that shows it.
        let PortalEvent::ProxyCredentials(credentials) = &events[11] else {
            panic!("expected the credentials");
        };
        assert_eq!(credentials.password().expose_secret(), password);
    }
}
