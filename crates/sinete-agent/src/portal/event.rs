use std::time::Duration;

use tokio::sync::mpsc;
use url::Url;

/// Where the engine reports [`PortalEvent`]s. Unbounded so that the engine
/// never waits for, nor drops an event because of, a slow consumer; a
/// dropped receiver only discards the events. Every operation reports a
/// handful of events.
pub type EventSender = mpsc::UnboundedSender<PortalEvent>;

/// Something the user may have to see while the device flow runs.
///
/// Each operation also returns how it ended; the events that repeat that
/// outcome exist so that a consumer that only watches the channel sees it.
/// No event carries the session token or any key.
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
    /// The Sinete no longer accepts this session (it does not say why). The
    /// user pairs the device again; retrying with the same session fails.
    SessionInvalid,
    /// An administrator has not released this computer: nothing can be
    /// used on it yet. The person asks an administrator.
    DeviceNotReleased,
    /// The Sinete's certificates no longer match what this computer stored
    /// when it was paired. The stored settings were dropped; the person
    /// pairs again, which fetches them anew.
    SecurityChanged,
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

pub(super) fn emit(events: &EventSender, event: PortalEvent) {
    // A caller that stopped listening does not stop the operation.
    let _ = events.send(event);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::portal::Session;

    #[test]
    fn debug_never_shows_the_session_token() {
        let token = "sat.session-token-that-must-not-leak";
        let session = Session {
            token: Arc::new(String::from(token).into()),
            until: tokio::time::Instant::now() + Duration::from_secs(60),
            device_id: "pc-1".into(),
        };
        let uri = Url::parse("https://console.example.test/devices").unwrap();
        let events = [
            PortalEvent::PairingCode(PairingCode {
                device_name: "Ana's Mac".into(),
                user_code: "ABCDE-FGHJK".into(),
                verification_uri: uri,
            }),
            PortalEvent::PairingExpired,
            PortalEvent::SessionOpened {
                expires_in: session.expires_in(),
            },
            PortalEvent::SessionExpired,
            PortalEvent::SessionInvalid,
            PortalEvent::DeviceNotReleased,
            PortalEvent::SecurityChanged,
        ];
        for event in &events {
            let shown = format!("{event:?} {event:#?}");
            assert!(!shown.contains(token), "{shown}");
        }
        let shown = format!("{session:?}");
        assert!(!shown.contains(token), "{shown}");
    }
}
