//! Login inside the Vault (plan 0003). The custody listener serves it; the
//! gateway does not route to it yet (slice L6).
//!
//! The Vault owns the tables behind browser sessions, OIDC links, pending
//! logins and users, and talks to the identity provider itself. This module
//! receives a `LoginPendingKey` and a `fetch::FetchGuard` and never names the
//! key slot or the key provider.
//!
//! - `store`: the SQL the console runs today, ported so the Vault runs it
//!   under its own database role.
//! - `oidc`: the `OpenID` Connect client, policy settings and ID-token checks.
//! - `fetch`: the guard on every outbound request to an identity provider.
//! - `session`: cookies and the session facts the console reads.
//! - `pages`: the pages the login routes render.
//! - `admin`: disabling a user, and the operator's policy commands.
//! - `prune`: deleting expired sessions and pending logins.
//! - `pairing`: device pairing and the agent session token.
//! - `passkeys`, `approval` and `webauthn`: passkey registration, approval
//!   assertions with the passkey counter, and the registration verifier.

pub mod admin;
pub(crate) mod approval;
#[cfg(all(test, sinete_db_tests))]
mod approval_tests;
pub(crate) mod fetch;
pub(crate) mod oidc;
pub(crate) mod pages;
pub(crate) mod pairing;
pub(crate) mod passkeys;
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

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Lifetime of a browser session.
pub(crate) const SESSION_SECONDS: i64 = 8 * 60 * 60;

/// Failure of a login storage operation.
///
/// Variants carry no data: a database error can echo key values and a login
/// token must never reach a log line.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LoginError {
    /// The database failed or refused the statement.
    #[error("login storage failed")]
    Storage,
    /// The audit event could not be linked into the ledger.
    #[error("login audit write failed")]
    Audit,
    /// The system random generator failed.
    #[error("could not generate a login token")]
    Random,
    /// A value could not be encoded into a header.
    #[error("could not encode a login cookie")]
    Encoding,
    /// No live session, pending login or account matches.
    #[error("unauthorized")]
    Unauthorized,
    /// The write conflicts with the installed organization.
    #[error("conflicting login state")]
    Conflict,
    /// The identity is not admitted to this installation.
    #[error("identity not admitted")]
    AdmissionDenied,
    /// The first login of an installation must come from an administrator.
    #[error("bootstrap requires an administrator")]
    BootstrapRoleRequired,
    /// The first login of an installation lacks fresh assurance.
    #[error("bootstrap requires fresh login assurance")]
    LoginAssuranceRequired,
    /// The signed identity is linked to another account than the session's.
    #[error("identity linked to another account")]
    AccountMismatch,
    /// The SSO registration is no longer the active one.
    #[error("inactive custody SSO registration")]
    InactivePolicy,
}

impl From<sqlx::Error> for LoginError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

/// Generates a 256-bit token as 64 lowercase hex characters.
///
/// The database stores only [`proof_hash`] of it.
///
/// # Errors
/// Fails if the system random generator fails.
pub(crate) fn new_proof() -> Result<SecretString, LoginError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut random = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *random)
        .map_err(|_| LoginError::Random)?;
    let mut encoded = String::with_capacity(64);
    for &byte in random.iter() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded.into())
}

/// Hashes a token from [`new_proof`] for storage and lookup.
///
/// # Errors
/// Fails with [`LoginError::Unauthorized`] if the token is not 64 lowercase
/// hex characters.
pub(crate) fn proof_hash(proof: &SecretString) -> Result<Vec<u8>, LoginError> {
    let proof = proof.expose_secret();
    if proof.len() != 64
        || !proof
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(LoginError::Unauthorized);
    }
    Ok(digest::digest(&SHA256, proof.as_bytes()).as_ref().to_vec())
}
