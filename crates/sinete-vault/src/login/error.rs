//! The failure of a login storage operation.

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
