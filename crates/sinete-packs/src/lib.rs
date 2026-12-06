//! Country pack data and loaders: the application registry, the pack
//! parser used by the edge, and the vault's own pack parser.
//!
//! Modules:
//!
//! - [`apps`]: portal host to application resolution (exact hosts only).
//! - [`packs`]: country packs (`packs/*/pack.toml`) loaded into the apps.
//! - [`config`]: the application settings shared with the edge configuration.
//! - [`vault_hosts`]: the vault's private parser, kept apart from [`packs`]
//!   on purpose.

pub mod apps;
pub mod config;
pub mod packs;
pub mod vault_hosts;

#[cfg(test)]
mod parity_tests;
