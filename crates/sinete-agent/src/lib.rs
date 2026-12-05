//! Device agent for the user's PC.
//!
//! [`portal`] pairs a provisioned device identity with the user's corporate
//! SSO session and connects to a configured HTTPS portal through the Sinete
//! Edge. The device private key remains on the device and the portal's
//! certificate signing key remains in the Vault. The `sinete-agent portal`
//! command is a terminal front end for it.
//!
//! The desktop app talks to the agent through the local OS-authenticated
//! channel ([`ipc`]), answered by a [`service::Handler`]: simulated data
//! for the demo ([`service::FakeHandler`]) or the live device flow
//! ([`service::PortalHandler`]).

pub mod ipc;
pub mod portal;
pub mod service;
