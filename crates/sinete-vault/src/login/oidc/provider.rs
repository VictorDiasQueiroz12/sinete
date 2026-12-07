//! The operator's registration: where its files are, what it holds, how it is
//! loaded and the fingerprint pending logins and sessions are bound to.

use std::path::PathBuf;

use aws_lc_rs::digest;
use secrecy::SecretString;
use sinete_keys::a1::LoginPendingKey;

use super::settings::{self, AssurancePolicy};
use super::{AdminPolicy, OidcClient, OidcError, Origin};
use crate::login::fetch::FetchGuard;

pub(super) const PRIVILEGED_TTL: u64 = 300;

pub(super) const MAX_ISSUER_BYTES: usize = 1024;

/// Local administrator's registration. URLs must be absolute HTTPS URLs
/// without credentials, query strings or fragments. The issuer and registered
/// callback URI are kept verbatim for protocol comparisons.
pub(super) struct ProviderConfig {
    /// Exact OIDC issuer identifier.
    pub(super) issuer: String,
    /// Authorization endpoint for the browser redirect.
    pub(super) authorization_endpoint: String,
    /// Token endpoint for server-side code redemption.
    pub(super) token_endpoint: String,
    /// Source of the issuer's public signature verification keys.
    pub(super) jwks_uri: String,
    /// OIDC client identifier as registered with the provider.
    pub(super) client_id: String,
    pub(super) policy: AssurancePolicy,
    /// Exact HTTPS redirect URI registered with the provider.
    pub(super) redirect_uri: String,
    /// Token endpoint client authentication method.
    pub(super) authentication: ClientAuthentication,
    /// Require the RFC 9207 authorization response issuer.
    ///
    /// Set to true when supported. Otherwise each issuer must have its own
    /// registered callback URI, and the handler must enforce which URI was hit.
    pub(super) require_response_issuer: bool,
    pub(super) admin: AdminPolicy,
    pub(super) ca_pem: Option<Vec<u8>>,
}

/// Supported token endpoint client authentication methods.
pub(super) enum ClientAuthentication {
    /// An explicitly registered public client using PKCE.
    Public,
    /// A confidential client registered for OAuth `client_secret_basic`. The
    /// secret is read from the file the policy names, never inline.
    ClientSecretBasic { client_secret: SecretString },
}

/// Where the operator's OIDC inputs are: the policy file and, optionally, a CA
/// bundle for the identity provider. They come from the top-level `[login]`
/// table (see [`crate::LoginConfig`]) and from nothing else.
#[derive(Clone, Debug)]
pub(crate) struct OidcFiles {
    /// The policy file.
    pub(crate) policy: PathBuf,
    /// PEM bundle that is the only trust for the provider's TLS certificate.
    pub(crate) ca: Option<PathBuf>,
}

/// Loads the operator's OIDC registration and discovers the provider's endpoints.
///
/// The policy file and the CA bundle are the ones named by `files`. The client
/// seals pending logins with `pending_key` and sends every request through
/// `fetch`, whose address rules the policy file cannot change.
///
/// # Errors
///
/// Returns an error for an unreadable or invalid file, a discovery document
/// that cannot be trusted, or a failed fetch.
pub(crate) async fn configured(
    files: &OidcFiles,
    origin: &Origin,
    pending_key: LoginPendingKey,
    fetch: &FetchGuard,
) -> Result<OidcClient, OidcError> {
    settings::configured(files, origin, pending_key, fetch).await
}

/// Checks the inputs that need no network: the policy file is the current
/// format and valid, and the client-secret file it names and the CA bundle can
/// be read.
///
/// # Errors
///
/// Returns the category of the first input that is missing or invalid.
pub(crate) fn preflight(files: &OidcFiles) -> Result<(), OidcError> {
    settings::preflight(files)
}

/// The registration fingerprint of a policy: what pending logins and sessions
/// are bound to, and what `activate-policy` records.
///
/// The byte sequence is fixed: an installation's active registration was
/// computed from it, and the golden vector in the tests pins it. The domain
/// label below is a constant of the computation, not a selectable version.
pub(super) fn registration(config: &ProviderConfig) -> [u8; 32] {
    fn field(binding: &mut digest::Context, value: &str) {
        binding.update(value.as_bytes());
        binding.update(&[0]);
    }

    fn fields(binding: &mut digest::Context, values: &[String]) {
        binding.update(&(values.len() as u64).to_be_bytes());
        for value in values {
            field(binding, value);
        }
    }

    let mut binding = digest::Context::new(&digest::SHA256);
    // Fixed hash inputs, not versions: stored registration fingerprints include
    // this label and the `privileged-session:v2` one below.
    binding.update(b"sinete:oidc:registration:v1\0");
    for value in [
        &config.issuer,
        &config.authorization_endpoint,
        &config.token_endpoint,
        &config.jwks_uri,
        &config.client_id,
        &config.redirect_uri,
    ] {
        field(&mut binding, value);
    }
    let policy = &config.policy;
    field(&mut binding, &policy.admission.claim);
    fields(&mut binding, &policy.admission.any_of);
    binding.update(&[u8::from(policy.login_requires_mfa())]);
    fields(&mut binding, &policy.accepted_acr);
    binding.update(&policy.max_age_seconds.to_be_bytes());
    if !policy.privileged_requires_mfa() {
        // Keep already activated verified_mfa policies byte-for-byte compatible.
        binding.update(b"sinete:oidc:privileged-provider-session\0");
    }
    binding.update(&[
        u8::from(config.require_response_issuer),
        u8::from(matches!(
            config.authentication,
            ClientAuthentication::Public
        )),
    ]);
    let admin = &config.admin;
    binding.update(b"sinete:oidc:admin\0");
    binding.update(b"sinete:oidc:privileged-session:v2\0");
    field(&mut binding, &admin.organization);
    field(&mut binding, &admin.role_claim);
    fields(&mut binding, &admin.admin_roles);
    fields(&mut binding, &admin.auditor_roles);
    if let Some(pem) = &config.ca_pem {
        binding.update(b"sinete:oidc:ca\0");
        binding.update(digest::digest(&digest::SHA256, pem).as_ref());
    }
    let mut registration = [0; 32];
    registration.copy_from_slice(binding.finish().as_ref());
    registration
}
