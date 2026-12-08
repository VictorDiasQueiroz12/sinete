//! The live device flow: discovery and pairing.
//!
//! A [`Portal`] is built from one input, the address of the person's
//! Sinete ([`Portal::open`]). The first pairing fetches the Sinete's
//! settings (`GET /.well-known/sinete`), makes the device key and sends only
//! its public half ([`Portal::start_pairing`], then [`Pairing::complete`]);
//! the Sinete's settings, the key and the device certificate the Vault
//! returns are kept in one folder per address under the agent's data
//! folder, written only by the agent. The resulting [`Session`] is the
//! device's bearer session.
//!
//! The agent opens no portal: there is no isolated browser, no loopback
//! proxy and no tunnel to the Edge here. The certificates a person may use
//! reach the operating system's own store instead.
//!
//! The engine never writes to a terminal and never opens the user's
//! browser. What the user has to see (the pairing code, a confirmation
//! link) is reported as a [`PortalEvent`] on the [`EventSender`] the caller
//! passes to each operation; the caller decides how to show it and whether
//! to call [`open_default_browser`] for the verification page.
//!
//! The device session token stays inside [`Session`] and is only handed out
//! as a secret by [`Session::bearer`]; the device key never leaves its file
//! except as a public key.

mod config;
mod engine;
mod error;
mod event;
mod key;
mod native;
mod opener;
mod pair;
mod site;

pub use self::engine::Portal;
pub use self::error::Error;
pub use self::event::{EventSender, PairingCode, PortalEvent};
pub use self::native::{
    Algorithm, DenyReason, MAX_NAME_CHARS, NativeCertificate, NativeClient, NativeError,
    NativeList, ProgramClaim, SignInput, clean_name,
};
pub use self::opener::{
    MAX_URL_LEN, OpenerOs, is_safe_url, open_default_browser, open_url, opener_command,
};
#[cfg(windows)]
#[doc(hidden)]
pub use self::pair::computer_name;
pub use self::pair::{Pairing, Session, TOKEN_PREFIX};
pub use self::site::{default_data_dir, stored_sinetes};
