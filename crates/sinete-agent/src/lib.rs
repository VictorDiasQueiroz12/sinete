//! Device agent for the user's PC.
//!
//! The `sinete-agent portal` command pairs a provisioned device identity
//! with the user's corporate SSO session and connects to configured HTTPS
//! portals through the Sinete Edge. The device private key remains on the
//! device and the portal's certificate signing key remains in the Vault.
//!
//! The desktop preview uses the local OS-authenticated channel ([`ipc`])
//! and simulated service responses.

pub mod ipc;
pub mod service;
