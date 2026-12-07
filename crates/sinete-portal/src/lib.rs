//! The Sinete edge (Borda): the only process exposed to PCs and portals. TLS
//! proxy, token relay and the signing API. It never holds certificate keys.
//!
//! Modules:
//!
//! - [`config`]: the `[edge]` table of `sinete.toml`.
//! - [`identity`]: device mTLS and session tokens on the proxy listener.
//! - [`ca`]: the company CA that mints leaf certificates for portal hosts.
//! - [`signer`]: remote signing of TLS client handshakes by the vault.
//! - [`grpc`]: the production signer, over the vault's gRPC service.
//! - [`recorder`]: recording of every session and request.
//! - [`content`]: encryption of recorded bodies.
//! - [`ledger`]: the production recorder (ledger + `content_staging`).
//! - [`proxy`]: the `CONNECT` proxy that ties them together.
//!
//! Host-to-application resolution, observation mode and the country packs
//! live in `sinete-packs`.
//!
//! [`EdgeServer::serve`] runs the process with its production parts
//! ([`EdgeDeps::production`]).

pub mod ca;
pub mod config;
pub mod content;
mod deps;
mod error;
pub mod grpc;
pub mod identity;
pub mod ledger;
pub mod proxy;
pub mod recorder;
mod routes;
mod server;
pub mod signer;

pub use config::{Config, DEFAULT_PORT};

pub use self::deps::EdgeDeps;
pub use self::error::EdgeError;
pub use self::routes::router;
pub use self::server::{EdgeServer, run, run_with_proxy};
