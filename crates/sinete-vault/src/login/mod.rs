//! Login inside the Vault (plan 0003). The custody listener serves it; the
//! gateway does not route to it yet (slice L6).
//!
//! The Vault owns the tables behind browser sessions, OIDC links, pending
//! logins and users, and talks to the identity provider itself. This module
//! receives a `LoginPendingKey` and a `fetch::FetchGuard` and never names the
//! key slot or the key provider.
//!
//! - `error` and `proof`: the failure type of the storage operations, and the
//!   login tokens with the hash the database stores.
//! - `store`: the SQL the console runs today, ported so the Vault runs it
//!   under its own database role.
//! - `oidc`: the `OpenID` Connect client, policy settings and ID-token checks.
//! - `fetch`: the guard on every outbound request to an identity provider.
//! - `session`: cookies and the session facts the console reads.
//! - `pages`: the pages the login routes render.
//! - `admin`: disabling a user, and the operator's policy commands.
//! - `prune`: deleting expired sessions and pending logins.
//! - `pairing`: device pairing and the agent session token.
//! - `device_key`, `device_ca` and `devices`: the agent's public key and the id
//!   derived from it, the CA that signs its certificate, and the release and
//!   revocation of a device (plan 0005).
//! - `discovery` and `portals`: the document at `/.well-known/sinete` and the
//!   list of portals a released device may open.
//! - `passkeys`, `approval` and `webauthn`: passkey registration, approval
//!   assertions with the passkey counter, and the registration verifier.

pub mod admin;
pub(crate) mod approval;
#[cfg(all(test, sinete_db_tests))]
mod approval_tests;
pub(crate) mod device_ca;
pub(crate) mod device_key;
pub(crate) mod devices;
pub(crate) mod discovery;
pub(crate) mod error;
pub(crate) mod fetch;
pub(crate) mod oidc;
pub(crate) mod pages;
pub(crate) mod pairing;
pub(crate) mod passkeys;
pub(crate) mod portals;
pub(crate) mod proof;
pub(crate) mod prune;
pub(crate) mod session;
pub(crate) mod store;
#[cfg(all(test, sinete_db_tests))]
mod store_tests;
#[cfg(all(test, sinete_db_tests))]
mod upgrade_tests;
pub(crate) mod webauthn;
#[cfg(test)]
pub(crate) mod webauthn_test_support;
#[cfg(test)]
mod webauthn_tests;

pub(crate) use self::error::LoginError;
pub(crate) use self::proof::{new_proof, proof_hash};
pub(crate) use self::session::SESSION_SECONDS;
