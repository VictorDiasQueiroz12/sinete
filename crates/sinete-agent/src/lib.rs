//! Device agent for the user's PC.
//!
//! [`portal`] pairs a provisioned device identity with the user's corporate
//! SSO session and connects to a configured HTTPS portal through the Sinete
//! Edge. The device private key remains on the device and the portal's
//! certificate signing key remains in the Vault. The `sinete-agent portal`
//! command is a terminal front end for it.
//!
//! The desktop preview uses the local OS-authenticated channel ([`ipc`])
//! and simulated service responses.

pub mod ipc;
pub mod portal;
pub mod service;
