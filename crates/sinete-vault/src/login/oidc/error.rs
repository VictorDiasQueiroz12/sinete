//! The sanitized error categories of the OIDC client.

use super::{FederatedRole, VerifiedObservation};

/// Sanitized OIDC error categories. Provider text, response data and underlying
/// errors are deliberately omitted from their display and debug formatting.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OidcError {
    /// The local provider registration is invalid.
    #[error("invalid OIDC registration")]
    InvalidConfig,
    /// Cryptographic randomness was unavailable.
    #[error("OIDC randomness unavailable")]
    Randomness,
    /// The system clock is invalid.
    #[error("OIDC clock unavailable")]
    Clock,
    /// The callback query is malformed or fails issuer validation.
    #[error("invalid OIDC callback")]
    InvalidCallback,
    /// The browser transaction is expired or does not match the callback.
    #[error("invalid or expired OIDC transaction")]
    InvalidTransaction,
    /// Login transaction storage failed.
    #[error("cannot seal OIDC transaction")]
    Seal,
    /// The provider returned an authorization error.
    #[error("OIDC authorization was unsuccessful")]
    AuthorizationFailed,
    /// The HTTP client could not be initialized or a request failed.
    #[error("OIDC HTTP request failed")]
    Http,
    /// The response status, encoding, size or token response is invalid.
    #[error("invalid OIDC endpoint response")]
    InvalidResponse,
    /// No unique eligible signature verification key was available.
    #[error("invalid OIDC signing keys")]
    InvalidKeys,
    /// The ID token failed signature or claim validation.
    #[error("invalid OIDC ID token")]
    InvalidIdToken,
    /// The operator's discovery document could not be trusted.
    #[error("invalid OIDC discovery metadata")]
    InvalidDiscovery,
    /// The policy file cannot be read or is too large.
    #[error("login.policy_file cannot be read or is too large")]
    PolicyFile,
    /// The CA bundle cannot be read or is too large.
    #[error("login.ca_file cannot be read or is too large")]
    CaFile,
    /// The file named by `oidc.authentication.client_secret_file` cannot be read.
    #[error("the file named by oidc.authentication.client_secret_file cannot be read")]
    ClientSecretFile,
    /// The valid token does not contain the configured admission permission.
    #[error("OIDC admission denied")]
    AdmissionDenied(VerifiedObservation),
    /// The token does not prove the required authentication level or freshness.
    #[error("OIDC authentication assurance required")]
    AssuranceRequired {
        /// The verified token the assurance was missing from.
        observation: VerifiedObservation,
        /// The role the token's claims map to.
        role: FederatedRole,
    },
}
