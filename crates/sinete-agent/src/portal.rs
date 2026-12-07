//! The live device flow: pairing, the Edge tunnel and the configured portal.
//!
//! A [`Portal`] is built from an agent [`Config`]. It pairs the device
//! identity with the user's corporate SSO session through the Sinete Console
//! ([`Portal::start_pairing`], then [`Pairing::complete`]), and uses the
//! resulting [`Session`] either for one GET through the Edge
//! ([`Portal::get`]) or for an isolated browser behind a loopback proxy
//! ([`Portal::browse`]).
//!
//! The engine never writes to a terminal and never opens the user's
//! browser. What the user has to see (the pairing code, a confirmation
//! link) is reported as a [`PortalEvent`] on the
//! [`EventSender`] the caller passes to each operation; the caller decides
//! how to show it and whether to call [`open_default_browser`].
//!
//! The device session token stays inside [`Session`] and is never exposed.
//! The ephemeral proxy password never leaves the engine: the isolated
//! browser is started with a control channel on a private pipe, and the
//! engine answers the proxy's challenge over it, so nobody types or sees
//! the password (see the `cdp` module).

mod browser;
mod cdp;
mod config;
mod edge;
mod engine;
mod error;
mod event;
mod launcher;
mod opener;
mod pair;
mod request;

use self::edge::Edge;

pub use self::browser::PROXY_USER;
pub use self::config::Config;
pub use self::edge::EDGE_ALPN;
pub use self::engine::Portal;
pub use self::error::Error;
pub use self::event::{EventSender, PairingCode, PortalEvent};
pub use self::launcher::{LAUNCHER_FLAG, run_browser_launcher};
pub use self::opener::{
    MAX_URL_LEN, OpenerOs, is_safe_url, open_default_browser, open_url, opener_command,
};
pub use self::pair::{Pairing, Session, TOKEN_PREFIX};
