//! The configured relying party: the client of one provider registration, its
//! construction and the facts about it the rest of the Vault reads.

use jsonwebtoken::crypto::CryptoProvider;
use reqwest::Url;
use secrecy::ExposeSecret;
use serde::Serialize;
use sinete_keys::a1::LoginPendingKey;

use super::{
    AdminPolicy, ClientAuthentication, MAX_ISSUER_BYTES, OidcError, ProviderConfig, endpoints,
    provider, rules,
};
use crate::login::fetch::{FetchGuard, GuardedClient};

/// A reusable client for one administrator-configured provider registration.
pub(crate) struct OidcClient {
    pub(super) config: ProviderConfig,
    pub(super) authorization_endpoint: Url,
    pub(super) token_endpoint: Url,
    pub(super) jwks_uri: Url,
    pub(super) registration: [u8; 32],
    pub(super) pending_key: LoginPendingKey,
    pub(super) http: GuardedClient,
}

impl OidcClient {
    /// Constructs a client from local administrator configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the registration is invalid or TLS setup fails.
    pub(super) fn new(
        config: ProviderConfig,
        pending_key: LoginPendingKey,
        fetch: &FetchGuard,
    ) -> Result<Self, OidcError> {
        if !rules::valid_code(&config.client_id)
            || config.issuer.len() > MAX_ISSUER_BYTES
            || matches!(&config.authentication, ClientAuthentication::ClientSecretBasic { client_secret }
                if !rules::valid_code(client_secret.expose_secret()))
            || CryptoProvider::try_get_default().is_none()
        {
            return Err(OidcError::InvalidConfig);
        }

        endpoints::fetch_url(&config.issuer)?;
        endpoints::https_url(&config.redirect_uri)?;
        let authorization_endpoint = endpoints::fetch_url(&config.authorization_endpoint)?;
        let token_endpoint = endpoints::fetch_url(&config.token_endpoint)?;
        let jwks_uri = endpoints::fetch_url(&config.jwks_uri)?;
        config.admin.validate()?;
        config.policy.validate(&config.admin)?;
        let registration = provider::registration(&config);

        let http = endpoints::guarded_client(fetch, config.ca_pem.as_deref())?;

        Ok(Self {
            config,
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            registration,
            pending_key,
            http,
        })
    }

    /// The registration fingerprint pending logins and sessions are bound to.
    #[must_use]
    pub(crate) fn registration(&self) -> &[u8] {
        &self.registration
    }

    /// Binds pending requests and issued sessions to the active database revision.
    pub(crate) fn bind_registration(&mut self, effective: [u8; 32]) {
        self.registration = effective;
    }

    /// Whether administrative or audit access requires fresh MFA.
    #[must_use]
    pub(crate) fn privileged_requires_mfa(&self) -> bool {
        self.config.policy.privileged_requires_mfa()
    }

    /// Whether any MFA evidence is configured for this provider.
    #[must_use]
    pub(crate) fn has_accepted_acr(&self) -> bool {
        !self.config.policy.accepted_acr().is_empty()
    }

    /// Returns non-secret operator settings for the Console.
    #[must_use]
    pub(crate) fn policy_summary(&self) -> PolicySummary<'_> {
        let admission = self.config.policy.admission();
        let admin = &self.config.admin;
        PolicySummary {
            issuer: &self.config.issuer,
            client_id: &self.config.client_id,
            organization: admin.organization.as_str(),
            admission_claim: admission.claim.as_str(),
            admission_values: &admission.any_of,
            role_claim: admin.role_claim.as_str(),
            admin_roles: &admin.admin_roles,
            auditor_roles: &admin.auditor_roles,
            login_requires_mfa: self.config.policy.login_requires_mfa(),
            privileged_requires_mfa: self.privileged_requires_mfa(),
            accepted_acr: self.config.policy.accepted_acr(),
            max_age_seconds: self.config.policy.max_age(),
        }
    }

    /// The exact issuer identifier.
    #[must_use]
    pub(crate) fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// The mapping from the provider's role claim to local privileges.
    #[must_use]
    pub(crate) fn admin_policy(&self) -> &AdminPolicy {
        &self.config.admin
    }
}

/// A read-only view of the OIDC settings the operator can display.
#[derive(Serialize)]
pub(crate) struct PolicySummary<'a> {
    /// Exact OIDC issuer.
    pub(crate) issuer: &'a str,
    /// Configured OAuth client identifier.
    pub(crate) client_id: &'a str,
    /// The local organization label used at setup.
    pub(crate) organization: &'a str,
    /// The ID token claim required for admission.
    pub(crate) admission_claim: &'a str,
    /// A token needs at least one of these values in the admission claim.
    pub(crate) admission_values: &'a [String],
    /// The ID token claim which maps to local roles.
    pub(crate) role_claim: &'a str,
    /// Claim values granting the administrator role.
    pub(crate) admin_roles: &'a [String],
    /// Claim values granting the auditor role.
    pub(crate) auditor_roles: &'a [String],
    /// Whether a normal Console login requires the configured MFA evidence.
    pub(crate) login_requires_mfa: bool,
    /// Whether administrative or audit access requires fresh MFA.
    pub(crate) privileged_requires_mfa: bool,
    /// Authentication context classes accepted from the configured issuer.
    pub(crate) accepted_acr: &'a [String],
    /// Maximum age of fresh MFA in seconds.
    pub(crate) max_age_seconds: u64,
}
