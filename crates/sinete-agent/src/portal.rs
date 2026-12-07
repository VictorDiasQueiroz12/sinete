//! The live device flow: discovery, pairing, the Edge tunnel and the
//! portals a person may open.
//!
//! A [`Portal`] is built from one input, the address of the person's
//! Sinete ([`Portal::open`]). The first pairing fetches the Sinete's
//! settings (`GET /.well-known/sinete`), makes the device key and sends only
//! its public half ([`Portal::start_pairing`], then [`Pairing::complete`]);
//! the Sinete's settings, the key and the device certificate the Vault
//! returns are kept in one folder per address under the agent's data
//! folder, written only by the agent. The resulting [`Session`] lists the
//! portals the person may open ([`Portal::portals`]) and is used either for
//! one GET through the Edge ([`Portal::get`]) or for an isolated browser
//! behind a loopback proxy ([`Portal::browse`]).
//!
//! The engine never writes to a terminal and never opens the user's
//! browser. What the user has to see (the pairing code, a confirmation
//! link, the portals) is reported as a [`PortalEvent`] on the
//! [`EventSender`] the caller passes to each operation; the caller decides
//! how to show it and whether to call [`open_default_browser`].
//!
//! The device session token stays inside [`Session`] and is never exposed,
//! and the device key never leaves its file except as a public key.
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
mod key;
mod launcher;
mod opener;
mod pair;
mod request;
mod site;

use self::edge::Edge;

pub use self::browser::PROXY_USER;
pub use self::edge::EDGE_ALPN;
pub use self::engine::{Availability, Portal};
pub use self::error::Error;
pub use self::event::{EventSender, PairingCode, PortalEvent};
pub use self::launcher::{LAUNCHER_FLAG, run_browser_launcher};
pub use self::opener::{
    MAX_URL_LEN, OpenerOs, is_safe_url, open_default_browser, open_url, opener_command,
};
pub use self::pair::{Pairing, Session, TOKEN_PREFIX};
pub use self::site::{PortalInfo, default_data_dir, stored_sinetes};
