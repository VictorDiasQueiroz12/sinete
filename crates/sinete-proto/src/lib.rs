//! Internal gRPC contracts between the Sinete processes, generated from
//! `proto/` at build time with `tonic-prost-build` and `protox`.
//!
//! - [`v1`] is package `sinete.v1`: the [`v1::vault_server::Vault`] service
//!   the vault implements and the [`v1::vault_client::VaultClient`] the edge
//!   and console use.

/// Package `sinete.v1`.
#[allow(
    missing_docs,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    rust_2018_idioms
)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/sinete.v1.rs"));
}
