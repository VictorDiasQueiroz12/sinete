//! The Sinete vault: the only process that holds keys. It evaluates Cedar
//! policies, signs hashes, applies quorum-approved changes and records its
//! own audit events.
//!
//! - [`service`] implements the `Vault` gRPC service: policy, envelope
//!   decryption, signing, an audit commit before any signature leaves, and
//!   `ApplySignedChange` with `WebAuthn` quorum verification.
//! - [`admin`] implements `VaultAdmin` for operators: unseal, import,
//!   revoke, KEK rotation.
//! - [`policy`] holds the policies and reloads them on `NOTIFY`; the KEK
//!   slot (starts sealed) lives in `sinete_keys::kek`.
//! - [`store`], [`audit`], [`session`] and [`changes`] define what the
//!   services need, with in-memory implementations for tests; [`pg`] has
//!   the Postgres implementations over `sinete-db`.
//! - [`server`] runs everything: gRPC over mTLS ([`server::VaultServer`])
//!   plus `/livez` and `/readyz`. [`client`] connects to it.
//! - The optional custody HTTPS listener isolates local PKCS#12 intake
//!   (`sinete_keys::a1`) and stores encrypted credentials pending release.

pub mod admin;
pub mod audit;
pub mod changes;
pub mod client;
mod config;
mod custody;
mod health;
pub mod login;
pub mod pg;
pub mod policy;
mod process;
pub mod server;
pub mod service;
pub mod session;
pub mod store;

pub use self::config::{
    AgentConfig, ApprovalsConfig, Config, ConfigError, DEFAULT_GRPC_PORT, DatabaseConfig,
    Installation, KekConfig, LoginConfig, TlsConfig, check_public_origin,
};
pub use self::custody::CustodyConfig;
pub use self::health::{DEFAULT_PORT, router};
pub use self::process::run;
