//! Login inside the Vault (plan 0003). Nothing here is routed yet.
//!
//! The Vault owns the tables behind browser sessions, OIDC links, pending
//! logins and users, and talks to the identity provider itself.
//!
//! - [`store`]: the SQL the console runs today, ported so the Vault runs it
//!   under its own database role.
//! - [`oidc`]: the `OpenID` Connect client, policy settings and ID-token checks.
//! - [`fetch`]: the guard on every outbound request to an identity provider.

pub mod fetch;
pub mod oidc;
pub(crate) mod store;

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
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
    /// A token or input has the wrong shape.
    #[error("invalid login input")]
    Input,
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
    /// The SSO registration is no longer the active one.
    #[error("inactive custody SSO registration")]
    InactivePolicy,
}

impl From<sqlx::Error> for LoginError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

/// The delegated role in a verified federated identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// No privileged access.
    Member,
    /// Read access to the history.
    Auditor,
    /// Administrator access.
    Administrator,
}

/// Lifetime of an admitted identity's administrator or auditor access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lease {
    /// Access lasts through the locally authenticated session.
    ProviderSession,
    /// Access ends when this Unix time passes, within the local session.
    VerifiedUntil(i64),
}

/// A verified federated identity and its optional confirmation leases.
///
/// Holds no secret: the issuer and subject are public identifiers.
pub(crate) struct Identity {
    /// Issuer URL of the identity provider.
    pub(crate) issuer: String,
    /// Subject identifier at that issuer.
    pub(crate) subject: String,
    /// Name to show for a newly provisioned account.
    pub(crate) display_name: Option<String>,
    /// Issue time of the ID token, Unix seconds.
    pub(crate) issued_at: i64,
    /// Role delegated by the token.
    pub(crate) role: Role,
    /// Lifetime of the privileged role, when there is one.
    pub(crate) privilege: Option<Lease>,
    /// End of the confirmation to use certificates, Unix seconds.
    pub(crate) use_confirmed_until: Option<i64>,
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
    Ok(digest(&SHA256, proof.as_bytes()).as_ref().to_vec())
}
