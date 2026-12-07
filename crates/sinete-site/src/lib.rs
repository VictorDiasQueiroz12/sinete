//! The Sinete console serves the admin UI and downloads.
//!
//! The console holds no login code. Sign-in, sessions, passkey registration,
//! device pairing and user disabling are served by the Vault; the console
//! renders pages from what the Vault answers.

mod approval_keys;
pub mod approvals;
mod auth;
mod config;
mod custody_gateway;
mod device_pair;
mod downloads;
mod history;
mod http;
mod inventory;
mod policy_admin;
pub mod primitives;
pub mod release_catalog;
mod review;
mod server;
mod session_source;
mod store;
mod tls;
mod ui;
mod usage;
pub mod user_id;
pub mod vault;
pub mod webauthn;

pub use self::config::{Config, DEFAULT_PORT};
pub(crate) use self::config::{
    validate_application_ids, validate_approval_quorum, validate_release_cache_dir,
};
pub use self::server::{authenticated_router, router, run, run_with_approvals, run_with_pool};
pub use auth::AuthError;
pub use custody_gateway::CustodyGatewayConfig;
pub use tls::TlsConfig;
