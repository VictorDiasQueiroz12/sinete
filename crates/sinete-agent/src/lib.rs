//! Sinete agent service for the user's PC (phase 4).
//!
//! Runs without a UI and holds everything sensitive on the PC:
//!
//! - the device key, kept in the TPM and used for the mTLS tunnel to the edge;
//! - the login token, bound to the device key;
//! - the local proxy that receives the policy's domains through the PAC file;
//! - the relay for requests coming from the KSP and PKCS#11 modules.
//!
//! The iced app (`sinete-agent-ui`) talks to this service over an
//! OS-authenticated local channel ([`ipc`]) and never sees keys or tokens.

pub mod ipc;
pub mod service;
