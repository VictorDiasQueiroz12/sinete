//! Device agent for the user's PC.
//!
//! [`portal`] pairs a provisioned device identity with the user's corporate
//! SSO session: discovery of the Sinete's settings, the device key and
//! certificate, and the device session. The agent opens no portal. The
//! `sinete-agent pair` command is a terminal front end for it.
//!
//! [`native`] keeps the operating system's own certificate store equal to
//! the list the Vault allows on this computer, and serves the local broker
//! that the macOS extension and the Windows key storage provider call.
//!
//! Requests from the desktop app are answered by a [`service::Handler`]:
//! the live device flow ([`service::PortalHandler`]), which the app runs in
//! its own process and calls directly, or simulated data for the demo
//! ([`service::FakeHandler`]), served over the local OS-authenticated
//! channel ([`ipc`]).

pub mod ipc;
pub mod native;
pub mod portal;
pub mod service;
pub mod store;
