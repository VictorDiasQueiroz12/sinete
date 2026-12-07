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
//! - [`shamir`] and [`sealed_kek`] keep the KEK keyring in a file sealed by
//!   an m-of-n split secret, opened with an [`sealed_kek::Unsealer`].
//! - [`pki`] is the internal CA and the mTLS configuration between the
//!   processes.
//! - [`change`] is the canonical encoding of sensitive changes and
//!   [`webauthn`] verifies the administrators' passkey approvals of them.
//! - [`routes`] is the table of the public HTTP routes.

pub mod audit;
pub mod change;
pub mod crypto;
pub mod id;
pub mod ledger;
pub mod merkle;
pub mod pkcs12;
pub mod pki;
pub mod policy;
pub mod routes;
pub mod sealed_kek;
pub mod shamir;
pub mod signing;
pub mod tsa;
pub mod webauthn;
