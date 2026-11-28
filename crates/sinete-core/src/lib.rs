//! Shared building blocks for every Sinete process.
//!
//! This crate has no network or database code. It holds the types that the
//! vault, edge and console processes agree on:
//!
//! - [`audit`] has the audit events, which by design cannot be logged or serialized
//!   anywhere except into the ledger.
//! - [`ledger`] has the hash chain that makes the history tamper-evident.
//! - [`id`] has the identifiers.
//! - [`crypto`] has the envelope encryption of private keys (per-certificate
//!   DEK, wrapped by a KEK behind [`crypto::KekProvider`]).
//! - [`pkcs12`] imports `.pfx` files into a certificate chain and key.
//! - [`signing`] signs precomputed digests with a decrypted key.
//! - [`policy`] evaluates Cedar policies, deny by default.

pub mod audit;
pub mod crypto;
pub mod id;
pub mod ledger;
pub mod merkle;
pub mod pkcs12;
pub mod policy;
pub mod signing;
pub mod tsa;
