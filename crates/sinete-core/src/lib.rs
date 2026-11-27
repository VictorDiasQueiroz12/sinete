//! Shared building blocks for every Sinete process.
//!
//! This crate has no network or database code. It holds the types that the
//! vault, edge and console processes agree on:
//!
//! - [`audit`] has the audit events, which by design cannot be logged or serialized
//!   anywhere except into the ledger.
//! - [`ledger`] has the hash chain that makes the history tamper-evident.
//! - [`id`] has the identifiers.

pub mod audit;
pub mod id;
pub mod ledger;
