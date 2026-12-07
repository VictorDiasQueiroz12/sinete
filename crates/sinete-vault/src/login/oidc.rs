//! Explicitly configured `OpenID` Connect relying party for sign-in, in the Vault.
//!
//! A port of `sinete-site`'s `oidc.rs` (plan 0003, slice L2). The site keeps its
//! own copy until its login code is deleted; the two must stay equal, which the
//! registration and ID-token vectors in both test modules enforce. What differs:
//! the pending login is sealed with a key derived from the mounted wrapping key
//! ([`LoginPendingKey`]) instead of a per-process key, and every outbound request
//! goes through the [`fetch`](super::fetch) guard.
//!
//! After [`OidcClient::begin`], store the pending login in trusted server-side
//! session storage before redirecting. At the callback, parse the query with
//! [`Callback::parse`], select the provider recorded at initiation, and atomically
//! take the pending login by (browser session, state), before calling
//! [`OidcClient::complete`]. Never restore it on error. Expire stored entries using
//! [`PendingLogin::expires_at`]. Keep callback queries and redirect locations out
//! of logs. The application maps the verified (issuer, subject) to an explicitly
//! linked local identity and applies its own access and second-factor policies.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{constant_time, digest, rand};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::crypto::CryptoProvider;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::{RequestBuilder, Url, header};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sinete_keys::a1::LoginPendingKey;
use url::{Host, form_urlencoded};
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::fetch::{FetchError, FetchGuard, GuardedClient};

mod settings;

use settings::AssurancePolicy;

/// Lifetime of a started login, in seconds.
pub(crate) const LOGIN_TTL: u32 = 300;
const AUTH_CLOCK_SKEW: u64 = 5;
const PRIVILEGED_TTL: u64 = 300;
/// Path of the callback route, appended to the origin to form the redirect URI.
pub(crate) const CALLBACK_PATH: &str = "/auth/oidc/callback";
const MAX_QUERY_BYTES: usize = 16 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_JWKS_BYTES: usize = 128 * 1024;
const MAX_JWKS_KEYS: usize = 64;
const MAX_CONFIG_BYTES: usize = 4096;
const MAX_ISSUER_BYTES: usize = 1024;
const SECRET_ENCODED_LEN: usize = 43;

/// The exact public HTTPS origin of the installation, such as
/// `https://vault.example.test`. The redirect URI registered with the identity
/// provider is this origin followed by [`CALLBACK_PATH`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    value: String,
}

impl Origin {
    /// Parses a canonical origin: `https`, a DNS name as host (lowercase labels
    /// of letters, digits and hyphens, a dot, a top-level label with a letter;
    /// no IP literal, no underscore, no bare `localhost`), an optional
    /// non-default port, no path, query, fragment or credentials. A
    /// `*.localhost` name is accepted, as in the console's TLS single sign-on
    /// profile; the Vault has no plain-HTTP development mode.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidConfig`] for anything else.
    pub(crate) fn parse(value: &str) -> Result<Self, OidcError> {
        let url = Url::parse(value).map_err(|_| OidcError::InvalidConfig)?;
        let Some(Host::Domain(host)) = url.host() else {
            return Err(OidcError::InvalidConfig);
        };
        if url.scheme() != "https"
            || !is_dns_name(host)
            || url.port() == Some(0)
            || url.origin().ascii_serialization() != value
        {
            return Err(OidcError::InvalidConfig);
        }
        Ok(Self {
            value: value.to_owned(),
        })
    }

    /// The origin as written, without a trailing slash.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

/// Local administrator's registration. URLs must be absolute HTTPS URLs
/// without credentials, query strings or fragments. The issuer and registered
/// callback URI are kept verbatim for protocol comparisons.
struct ProviderConfig {
    /// Exact OIDC issuer identifier.
    issuer: String,
    /// Authorization endpoint for the browser redirect.
    authorization_endpoint: String,
    /// Token endpoint for server-side code redemption.
    token_endpoint: String,
    /// Source of the issuer's public signature verification keys.
    jwks_uri: String,
    /// OIDC client identifier as registered with the provider.
    client_id: String,
    policy: AssurancePolicy,
    /// Exact HTTPS redirect URI registered with the provider.
    redirect_uri: String,
    /// Token endpoint client authentication method.
    authentication: ClientAuthentication,
    /// Require the RFC 9207 authorization response issuer.
    ///
    /// Set to true when supported. Otherwise each issuer must have its own
    /// registered callback URI, and the handler must enforce which URI was hit.
    require_response_issuer: bool,
    admin: AdminPolicy,
    ca_pem: Option<Vec<u8>>,
}

/// Mapping from the provider's role claim to the privileges of one installation.
pub(crate) struct AdminPolicy {
    role_claim: String,
    admin_roles: Vec<String>,
    auditor_roles: Vec<String>,
    /// The local organization label used at setup.
    pub(crate) organization: String,
}

impl AdminPolicy {
    fn validate(&self) -> Result<(), OidcError> {
        if !settings::valid_claim_name(&self.role_claim)
            || !settings::valid_claim_values(&self.admin_roles)
            || (!self.auditor_roles.is_empty()
                && !settings::valid_claim_values(&self.auditor_roles))
            || self
                .auditor_roles
                .iter()
                .any(|role| self.admin_roles.contains(role))
            || !valid_name(&self.organization)
        {
            return Err(OidcError::InvalidConfig);
        }
        Ok(())
    }

    fn role(
        &self,
        extra: &BTreeMap<String, serde_json::Value>,
    ) -> Result<FederatedRole, OidcError> {
        let Some(value) = extra.get(&self.role_claim) else {
            return Ok(FederatedRole::Member);
        };
        let roles = value.as_array().ok_or(OidcError::InvalidIdToken)?;
        let mut admin = false;
        let mut auditor = false;
        for role in roles {
            let role = role.as_str().ok_or(OidcError::InvalidIdToken)?;
            admin |= self.admin_roles.iter().any(|expected| expected == role);
            auditor |= self.auditor_roles.iter().any(|expected| expected == role);
        }
        Ok(match (admin, auditor) {
            (true, _) => FederatedRole::Administrator,
            (false, true) => FederatedRole::Auditor,
            (false, false) => FederatedRole::Member,
        })
    }
}

/// Supported token endpoint client authentication methods.
enum ClientAuthentication {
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

/// A reusable client for one administrator-configured provider registration.
pub(crate) struct OidcClient {
    config: ProviderConfig,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    registration: [u8; 32],
    pending_key: LoginPendingKey,
    http: GuardedClient,
}

/// What a pending login was started for. It is part of the associated data of
/// the sealed state, so a state sealed for one flow does not open for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// A person signs in.
    Login,
    /// A signed-in person confirms their identity again, in the session with
    /// this id. The id is bound into the sealed state.
    Reauth(Uuid),
    /// A signed-in person links an external account. The Vault does not serve
    /// it (the console's link route is dead in custody); the tag exists so the
    /// layout is the one the plan fixes.
    Link,
}

impl Flow {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Login => b"login",
            Self::Reauth(_) => b"reauth",
            Self::Link => b"link",
        }
    }

    /// The session a confirmation is for: the fifth part of the associated data.
    fn session(self) -> Option<Uuid> {
        match self {
            Self::Reauth(session) => Some(session),
            Self::Login | Self::Link => None,
        }
    }
}

/// Fixed tag at the start of the associated data of a sealed pending login.
const PENDING_AAD_TAG: &[u8] = b"sinete login pending aad";

/// The associated data of a sealed pending login: the concatenation, each part
/// preceded by its length as eight big-endian bytes, of the fixed
/// [`PENDING_AAD_TAG`], the OAuth `state`, the SHA-256 hash of the
/// browser-binding cookie, the [`Flow`] tag and, for a confirmation, the 16
/// bytes of the session it is for (an empty part for the other flows). A row
/// whose browser hash, flow or confirmed session was rewritten does not open.
/// Not bound: the pending row's `link_session_id`, because the Vault serves no
/// link flow and refuses a row that has one.
fn pending_aad(state: &str, browser_hash: &[u8], flow: Flow) -> Vec<u8> {
    let session = flow.session();
    let session: &[u8] = session.as_ref().map_or(&[], |id| id.as_bytes().as_slice());
    let parts: [&[u8]; 5] = [
        PENDING_AAD_TAG,
        state.as_bytes(),
        browser_hash,
        flow.tag(),
        session,
    ];
    let mut aad = Vec::with_capacity(parts.iter().map(|part| 8 + part.len()).sum());
    for part in parts {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// A prepared browser redirect and its associated server-side transaction.
pub(crate) struct AuthorizationRequest {
    /// Redirect location containing state and nonce. Forward it without logging.
    pub(crate) location: SecretString,
    /// Transaction to store against the initiating browser session and state.
    pub(crate) pending: PendingLogin,
}

/// A short-lived login transaction. Its serialized form contains secrets and
/// belongs only in trusted server-side session storage, never in a cookie.
/// Deserialization is for restoring trusted storage immediately after an atomic take.
#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub(crate) struct PendingLogin {
    state: String,
    nonce: String,
    verifier: String,
    expires_at: u64,
    registration: [u8; 32],
    require_fresh_auth: bool,
}

impl PendingLogin {
    /// Opaque state to index within the initiating browser session.
    #[must_use]
    pub(crate) fn state(&self) -> &str {
        &self.state
    }

    /// Exclusive expiration time in seconds since the Unix epoch.
    #[must_use]
    pub(crate) fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The time when the browser-bound authorization request was created.
    #[must_use]
    pub(crate) fn requested_at(&self) -> u64 {
        self.expires_at.saturating_sub(u64::from(LOGIN_TTL))
    }
}

/// Parsed authorization query. It carries an untrusted code and state.
pub(crate) struct Callback {
    state: SecretString,
    code: Option<SecretString>,
    issuer: Option<String>,
}

impl Callback {
    /// Parses the raw callback query, without the leading question mark.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidCallback`] for oversized, duplicate or
    /// malformed protocol parameters.
    pub(crate) fn parse(query: &str) -> Result<Self, OidcError> {
        if query.len() > MAX_QUERY_BYTES
            || query
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() || byte == b'#')
            || query.match_indices('%').any(|(index, _)| {
                query
                    .as_bytes()
                    .get(index + 1..index + 3)
                    .is_none_or(|hex| !hex.iter().all(u8::is_ascii_hexdigit))
            })
        {
            return Err(OidcError::InvalidCallback);
        }

        let mut state = None;
        let mut code = None;
        let mut issuer = None;
        let mut error = None;
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            match name.as_ref() {
                "state" if state.is_none() => state = Some(SecretString::from(value.into_owned())),
                "code" if code.is_none() => code = Some(SecretString::from(value.into_owned())),
                "iss" if issuer.is_none() => issuer = Some(value.into_owned()),
                "error" if error.is_none() => error = Some(SecretString::from(value.into_owned())),
                "state" | "code" | "iss" | "error" => return Err(OidcError::InvalidCallback),
                _ => {}
            }
        }

        let state = state.ok_or(OidcError::InvalidCallback)?;
        if state.expose_secret().len() != SECRET_ENCODED_LEN
            || !state.expose_secret().bytes().all(is_base64url)
            || code.is_some() == error.is_some()
            || code
                .as_ref()
                .is_some_and(|code| !valid_code(code.expose_secret()))
            || error
                .as_ref()
                .is_some_and(|error| error.expose_secret().is_empty())
            || issuer.as_ref().is_some_and(String::is_empty)
        {
            return Err(OidcError::InvalidCallback);
        }
        Ok(Self {
            state,
            code,
            issuer,
        })
    }

    /// State used for the session-scoped atomic take of the pending login.
    #[must_use]
    pub(crate) fn state(&self) -> &str {
        self.state.expose_secret()
    }
}

/// The delegated role in a verified federated identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FederatedRole {
    /// Admitted, without a delegated role.
    Member,
    /// May read the audit trail.
    Auditor,
    /// May administer the installation.
    Administrator,
}

/// Lifetime of an admitted identity's administrator or auditor access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivilegedLease {
    /// Access lasts through the locally authenticated session.
    ProviderSession,
    /// Access ends when fresh MFA evidence expires, within the local session.
    VerifiedUntil(i64),
}

/// Verified federated identity and its optional confirmation leases.
pub(crate) struct FederatedIdentity {
    /// Exact, verified issuer identifier.
    pub(crate) issuer: String,
    /// Verified case-sensitive subject within the issuer.
    pub(crate) subject: String,
    /// A display name from the token, if it passes the local name rules.
    pub(crate) display_name: Option<String>,
    /// The ID token's issuance time, in seconds since the Unix epoch.
    pub(crate) issued_at: i64,
    /// The role the token's claims map to.
    pub(crate) role: FederatedRole,
    /// Assurance verified for this identity's administrator or auditor role.
    pub(crate) privilege: Option<PrivilegedLease>,
    /// V1 confirmation for certificate use, available independently of role.
    pub(crate) use_confirmed_until: Option<i64>,
}

impl FederatedIdentity {
    /// Returns a role observation only when the verified token is recent enough
    /// for this browser-bound request.
    #[must_use]
    pub(crate) fn recent_observation(&self, requested_at: u64) -> Option<VerifiedObservation> {
        let issued_at = u64::try_from(self.issued_at).ok()?;
        if !recent_issuance(issued_at, requested_at) {
            return None;
        }
        Some(VerifiedObservation {
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            issued_at: self.issued_at,
        })
    }
}

/// Evidence of a recently verified token for one exact federated identity.
pub(crate) struct VerifiedObservation {
    /// The verified OIDC issuer.
    pub(crate) issuer: String,
    /// The verified stable subject.
    pub(crate) subject: String,
    /// The signed ID token's issuance timestamp.
    pub(crate) issued_at: i64,
}

impl fmt::Debug for VerifiedObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedObservation")
            .finish_non_exhaustive()
    }
}

impl VerifiedObservation {
    fn from_claims(claims: &IdClaims, requested_at: u64) -> Result<Self, OidcError> {
        // A stale token can fail the current operation without changing the
        // existing account's admission or roles.
        if !recent_issuance(claims.iat, requested_at) {
            return Err(OidcError::InvalidIdToken);
        }
        Ok(Self {
            issuer: claims.iss.clone(),
            subject: claims.sub.clone(),
            issued_at: i64::try_from(claims.iat).map_err(|_| OidcError::InvalidIdToken)?,
        })
    }
}

fn recent_issuance(issued_at: u64, requested_at: u64) -> bool {
    issued_at >= requested_at.saturating_sub(AUTH_CLOCK_SKEW)
}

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

impl OidcClient {
    /// Constructs a client from local administrator configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the registration is invalid or TLS setup fails.
    fn new(
        config: ProviderConfig,
        pending_key: LoginPendingKey,
        fetch: &FetchGuard,
    ) -> Result<Self, OidcError> {
        if !valid_code(&config.client_id)
            || config.issuer.len() > MAX_ISSUER_BYTES
            || matches!(&config.authentication, ClientAuthentication::ClientSecretBasic { client_secret }
                if !valid_code(client_secret.expose_secret()))
            || CryptoProvider::try_get_default().is_none()
        {
            return Err(OidcError::InvalidConfig);
        }

        fetch_url(&config.issuer)?;
        https_url(&config.redirect_uri)?;
        let authorization_endpoint = fetch_url(&config.authorization_endpoint)?;
        let token_endpoint = fetch_url(&config.token_endpoint)?;
        let jwks_uri = fetch_url(&config.jwks_uri)?;
        config.admin.validate()?;
        config.policy.validate(&config.admin)?;
        let registration = registration(&config);

        let http = guarded_client(fetch, config.ca_pem.as_deref())?;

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

    /// Starts a five-minute Authorization Code flow using PKCE S256.
    ///
    /// # Errors
    ///
    /// Returns an error if randomness or the clock is unavailable.
    pub(crate) fn begin(
        &self,
        linking: bool,
        require_fresh_auth: bool,
    ) -> Result<AuthorizationRequest, OidcError> {
        let mut pending = PendingLogin {
            state: String::new(),
            nonce: String::new(),
            verifier: String::new(),
            expires_at: unix_now()?.saturating_add(u64::from(LOGIN_TTL)),
            registration: self.registration,
            require_fresh_auth,
        };
        pending.state = random_value()?;
        pending.nonce = random_value()?;
        pending.verifier = random_value()?;

        let challenge = pkce_challenge(&pending.verifier);
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("response_mode", "query"),
            ("scope", "openid profile"),
        ]);
        if self.config.policy.login_requires_mfa() || require_fresh_auth {
            let acr_values = self.config.policy.accepted_acr().join(" ");
            url.query_pairs_mut().append_pair("acr_values", &acr_values);
        }
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("state", pending.state.as_str()),
            ("nonce", pending.nonce.as_str()),
            ("code_challenge_method", "S256"),
            ("code_challenge", challenge.as_str()),
        ]);
        if linking {
            url.query_pairs_mut().append_pair("prompt", "login");
        }
        if require_fresh_auth {
            url.query_pairs_mut().append_pair("max_age", "0");
        }
        let location = SecretString::from(String::from(url));
        Ok(AuthorizationRequest { location, pending })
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

    /// Protects the transaction before it is stored. The key derives from the
    /// mounted wrapping key, so any replica that holds the same key can resume
    /// the transaction. The associated data binds the state, the hash of the
    /// browser-binding cookie, the kind of flow and, for a confirmation, the
    /// session it is for (see [`pending_aad`]), so a row whose browser hash or
    /// session columns were rewritten no longer opens.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Seal`] if serialization or encryption fails.
    pub(crate) fn seal_pending(
        &self,
        pending: &PendingLogin,
        browser_hash: &[u8],
        flow: Flow,
    ) -> Result<Vec<u8>, OidcError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(pending).map_err(|_| OidcError::Seal)?);
        self.pending_key
            .seal(
                &pending_aad(pending.state(), browser_hash, flow),
                &plaintext,
            )
            .map_err(|_| OidcError::Seal)
    }

    /// Opens a transaction sealed by [`seal_pending`](Self::seal_pending) under
    /// the same key, the same `state`, the same browser hash and the same flow.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidTransaction`] for another key, another state,
    /// browser or flow, or modified or truncated bytes.
    pub(crate) fn open_pending(
        &self,
        state: &str,
        browser_hash: &[u8],
        flow: Flow,
        bytes: Vec<u8>,
    ) -> Result<PendingLogin, OidcError> {
        let bytes = Zeroizing::new(bytes);
        let opened = self
            .pending_key
            .open(&pending_aad(state, browser_hash, flow), &bytes)
            .map_err(|_| OidcError::InvalidTransaction)?;
        serde_json::from_slice(&opened).map_err(|_| OidcError::InvalidTransaction)
    }

    /// Exchanges a callback and returns the authenticated federated identity.
    ///
    /// Call only after atomically removing the pending login from the initiating
    /// browser session. Pass the registered callback URI corresponding to the
    /// actual matched server route, independent of untrusted request headers.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid transactions, provider failures or invalid tokens.
    pub(crate) async fn complete(
        &self,
        callback_uri: &str,
        pending: PendingLogin,
        callback: Callback,
        require_fresh_auth: bool,
    ) -> Result<FederatedIdentity, OidcError> {
        let code = self.check_callback(callback_uri, &pending, &callback, unix_now()?)?;
        let request = self.token_request(code, &pending.verifier);
        let tokens: TokenResponse =
            fetch_json(&self.http, request, MAX_TOKEN_RESPONSE_BYTES).await?;
        if tokens.error.is_some() {
            return Err(OidcError::InvalidResponse);
        }

        let id_token = tokens.id_token.expose_secret();
        let kid = signing_key_id(id_token)?;
        let keys: KeySet = fetch_json(
            &self.http,
            self.http.get(self.jwks_uri.clone()),
            MAX_JWKS_BYTES,
        )
        .await?;
        let key = verification_key(&keys, kid.as_deref())?;
        let now = unix_now()?;
        if now >= pending.expires_at {
            return Err(OidcError::InvalidTransaction);
        }

        verify_id_token(
            id_token,
            &key,
            &self.config,
            &pending.nonce,
            now,
            pending.requested_at(),
            require_fresh_auth || pending.require_fresh_auth,
        )
    }

    fn check_callback<'a>(
        &self,
        callback_uri: &str,
        pending: &PendingLogin,
        callback: &'a Callback,
        now: u64,
    ) -> Result<&'a str, OidcError> {
        if pending.registration != self.registration
            || now >= pending.expires_at
            || constant_time::verify_slices_are_equal(
                pending.state.as_bytes(),
                callback.state().as_bytes(),
            )
            .is_err()
        {
            return Err(OidcError::InvalidTransaction);
        }
        if callback_uri != self.config.redirect_uri
            || match &callback.issuer {
                Some(issuer) => *issuer != self.config.issuer,
                None => self.config.require_response_issuer,
            }
        {
            return Err(OidcError::InvalidCallback);
        }
        callback
            .code
            .as_ref()
            .map(ExposeSecret::expose_secret)
            .ok_or(OidcError::AuthorizationFailed)
    }

    fn token_request(&self, code: &str, verifier: &str) -> RequestBuilder {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("code_verifier", verifier),
        ];
        let request = self.http.post(self.token_endpoint.clone());
        match &self.config.authentication {
            ClientAuthentication::Public => request.form(&[
                form[0],
                form[1],
                form[2],
                form[3],
                ("client_id", self.config.client_id.as_str()),
            ]),
            ClientAuthentication::ClientSecretBasic { client_secret } => {
                let username: String =
                    form_urlencoded::byte_serialize(self.config.client_id.as_bytes()).collect();
                let password: Zeroizing<String> = Zeroizing::new(
                    form_urlencoded::byte_serialize(client_secret.expose_secret().as_bytes())
                        .collect(),
                );
                request
                    .basic_auth(username, Some(password.as_str()))
                    .form(&form)
            }
        }
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: SecretString,
    error: Option<SecretString>,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    #[serde(rename = "key_ops")]
    operations: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: u64,
    iat: u64,
    nonce: SecretString,
    acr: Option<String>,
    auth_time: Option<u64>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

fn signing_key_id(token: &str) -> Result<Option<String>, OidcError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(OidcError::InvalidIdToken);
    }
    let header = jsonwebtoken::decode_header(token).map_err(|_| OidcError::InvalidIdToken)?;
    if header.alg != Algorithm::RS256
        || header.crit.is_some()
        || header.enc.is_some()
        || header.zip.is_some()
        || header.extras.inner().contains_key("b64")
        || header.kid.as_ref().is_some_and(String::is_empty)
    {
        return Err(OidcError::InvalidIdToken);
    }
    Ok(header.kid)
}

fn verification_key(keys: &KeySet, kid: Option<&str>) -> Result<DecodingKey, OidcError> {
    if keys.keys.len() > MAX_JWKS_KEYS {
        return Err(OidcError::InvalidKeys);
    }
    let mut eligible = keys.keys.iter().filter(|key| {
        kid.is_none_or(|kid| key.kid.as_deref() == Some(kid))
            && key.kty == "RSA"
            && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
            && key.usage.as_deref().is_none_or(|usage| usage == "sig")
            && key
                .operations
                .as_deref()
                .is_none_or(|ops| matches!(ops, [op] if op == "verify"))
    });
    let key = eligible.next().ok_or(OidcError::InvalidKeys)?;
    if eligible.next().is_some() {
        return Err(OidcError::InvalidKeys);
    }
    let n = key.n.as_deref().ok_or(OidcError::InvalidKeys)?;
    let e = key.e.as_deref().ok_or(OidcError::InvalidKeys)?;
    // At most an 8192-bit modulus and a 64-bit public exponent.
    if n.len() > 1366 || e.len() > 11 {
        return Err(OidcError::InvalidKeys);
    }
    let n = URL_SAFE_NO_PAD
        .decode(n)
        .map_err(|_| OidcError::InvalidKeys)?;
    let e = URL_SAFE_NO_PAD
        .decode(e)
        .map_err(|_| OidcError::InvalidKeys)?;
    if n.len() < 256
        || n.first()
            .is_none_or(|byte| *byte == 0 || (n.len() == 256 && *byte < 128))
        || e.first().is_none_or(|byte| *byte == 0)
    {
        return Err(OidcError::InvalidKeys);
    }
    Ok(DecodingKey::from_rsa_raw_components(&n, &e))
}

fn verify_id_token(
    token: &str,
    key: &DecodingKey,
    config: &ProviderConfig,
    nonce: &str,
    now: u64,
    requested_at: u64,
    require_fresh_auth: bool,
) -> Result<FederatedIdentity, OidcError> {
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.set_issuer(&[&config.issuer]);
    validation.set_audience(&[&config.client_id]);

    let claims = jsonwebtoken::decode::<IdClaims>(token, key, &validation)
        .map_err(|_| OidcError::InvalidIdToken)?
        .claims;
    let audience_matches = match &claims.aud {
        Audience::Single(audience) => audience == &config.client_id,
        Audience::Multiple(audiences) => {
            matches!(audiences.as_slice(), [audience] if audience == &config.client_id)
        }
    };
    if !audience_matches
        || claims
            .azp
            .as_ref()
            .is_some_and(|azp| azp != &config.client_id)
        || claims.exp <= now
        || claims.iat >= claims.exp
        || claims.iat > now.saturating_add(60)
        || !recent_issuance(claims.iat, requested_at)
        || claims.sub.is_empty()
        || claims.sub.len() > 255
        || !claims.sub.is_ascii()
        || claims.sub.bytes().any(|byte| byte.is_ascii_control())
        || constant_time::verify_slices_are_equal(
            claims.nonce.expose_secret().as_bytes(),
            nonce.as_bytes(),
        )
        .is_err()
    {
        return Err(OidcError::InvalidIdToken);
    }

    let issued_at = i64::try_from(claims.iat).map_err(|_| OidcError::InvalidIdToken)?;
    if !config.policy.admission().admits(&claims.extra) {
        return Err(OidcError::AdmissionDenied(
            VerifiedObservation::from_claims(&claims, requested_at)?,
        ));
    }
    let role = config.admin.role(&claims.extra)?;
    let confirmed_until = confirmation_lease(
        &claims,
        &config.policy,
        role,
        now,
        requested_at,
        require_fresh_auth,
    )?;
    let privilege = match role {
        FederatedRole::Member => None,
        _ if config.policy.privileged_requires_mfa() => {
            confirmed_until.map(PrivilegedLease::VerifiedUntil)
        }
        _ => Some(PrivilegedLease::ProviderSession),
    };
    let display_name = ["name", "preferred_username"]
        .iter()
        .filter_map(|claim| claims.extra.get(*claim)?.as_str())
        .find(|value| valid_name(value))
        .map(str::to_owned);
    Ok(FederatedIdentity {
        issuer: claims.iss,
        subject: claims.sub,
        display_name,
        issued_at,
        role,
        privilege,
        use_confirmed_until: confirmed_until,
    })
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

fn confirmation_lease(
    claims: &IdClaims,
    policy: &AssurancePolicy,
    role: FederatedRole,
    now: u64,
    requested_at: u64,
    require_fresh_auth: bool,
) -> Result<Option<i64>, OidcError> {
    let proof_error = || match VerifiedObservation::from_claims(claims, requested_at) {
        Ok(observation) => OidcError::AssuranceRequired { observation, role },
        Err(error) => error,
    };
    let privileged_role = matches!(role, FederatedRole::Administrator | FederatedRole::Auditor);
    // An admitted identity may have lost its privileged role since its earlier
    // login. Return that observation so the caller can demote the basic session.
    let requires_fresh_proof = require_fresh_auth && privileged_role;
    let requires_proof = policy.login_requires_mfa() || requires_fresh_proof;
    let accepted_acr = claims
        .acr
        .as_ref()
        .is_some_and(|acr| policy.accepted_acr().contains(acr));
    if requires_proof && !accepted_acr {
        return Err(proof_error());
    }

    // Explicit elevate/bootstrap requests bind the evidence to this login.
    let authenticated_at = claims.auth_time.filter(|authenticated_at| {
        *authenticated_at >= requested_at.saturating_sub(5)
            && *authenticated_at <= claims.iat
            && *authenticated_at <= now.saturating_add(5)
    });
    if requires_fresh_proof && authenticated_at.is_none() {
        return Err(proof_error());
    }
    if !accepted_acr || !require_fresh_auth {
        return Ok(None);
    }
    let Some(authenticated_at) = authenticated_at else {
        return Ok(None);
    };
    let expires_at = claims
        .exp
        .min(now.min(authenticated_at).saturating_add(policy.max_age()));
    if expires_at <= now {
        if !privileged_role {
            return Ok(None);
        }
        return Err(proof_error());
    }
    Ok(Some(
        i64::try_from(expires_at).map_err(|_| OidcError::InvalidIdToken)?,
    ))
}

/// The registration fingerprint of a policy: what pending logins and sessions
/// are bound to, and what `activate-policy` records.
///
/// The byte sequence is fixed: an installation's active registration was
/// computed from it, and the golden vector in the tests pins it. The domain
/// label below is a constant of the computation, not a selectable version.
fn registration(config: &ProviderConfig) -> [u8; 32] {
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

/// Builds the guarded HTTP client, trusting only `ca_pem` if one is given.
fn guarded_client(fetch: &FetchGuard, ca_pem: Option<&[u8]>) -> Result<GuardedClient, OidcError> {
    fetch.client(ca_pem).map_err(|error| match error {
        FetchError::InvalidCa => OidcError::InvalidConfig,
        _ => OidcError::Http,
    })
}

/// Fetches a JSON document through the guard and parses it.
async fn fetch_json<T: serde::de::DeserializeOwned>(
    client: &GuardedClient,
    request: RequestBuilder,
    limit: usize,
) -> Result<T, OidcError> {
    let request = request.header(header::ACCEPT, "application/json, application/jwk-set+json");
    let body = client
        .fetch(request, limit)
        .await
        .map_err(|error| match error {
            FetchError::Size | FetchError::Redirect | FetchError::Response => {
                OidcError::InvalidResponse
            }
            _ => OidcError::Http,
        })?;
    serde_json::from_slice(&body).map_err(|_| OidcError::InvalidResponse)
}

fn https_url(value: &str) -> Result<Url, OidcError> {
    let authority = value
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next());
    if value.len() > MAX_CONFIG_BYTES
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b'\\')
        || authority.is_none_or(|host| host.is_empty() || host.contains('@'))
    {
        return Err(OidcError::InvalidConfig);
    }
    let url = Url::parse(value).map_err(|_| OidcError::InvalidConfig)?;
    if url.host().is_none() || url.query().is_some() || url.fragment().is_some() {
        return Err(OidcError::InvalidConfig);
    }
    Ok(url)
}

/// An [`https_url`] whose host is a name, never an IP literal in any notation
/// the URL parser normalizes to an address (`127.0.0.1`, `0x7f.1`,
/// `2130706433`, `[::1]`). Used for the issuer and every endpoint, because the
/// Vault fetches from them.
fn fetch_url(value: &str) -> Result<Url, OidcError> {
    let url = https_url(value)?;
    match url.host() {
        Some(Host::Domain(_)) => Ok(url),
        _ => Err(OidcError::InvalidConfig),
    }
}

fn unix_now() -> Result<u64, OidcError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| OidcError::Clock)
}

fn random_value() -> Result<String, OidcError> {
    let mut bytes = Zeroizing::new([0; 32]);
    rand::fill(&mut bytes[..]).map_err(|_| OidcError::Randomness)?;
    Ok(URL_SAFE_NO_PAD.encode(&bytes[..]))
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()).as_ref())
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

/// The console's rule for a host name (`sinete-site`, `auth.rs`).
fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.as_bytes().iter().any(u8::is_ascii_lowercase))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_name(value: &str) -> bool {
    value.trim() == value
        && (1..=120).contains(&value.chars().count())
        && !value.chars().any(char::is_control)
}

fn valid_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CONFIG_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

#[cfg(test)]
mod tests {
    use super::*;

    use aws_lc_rs::{
        aead::NONCE_LEN,
        rsa::{KeyPair, KeySize},
        signature::{KeyPair as _, RSA_PKCS1_SHA256},
    };
    use serde_json::{Value, json};
    use sinete_keys::a1::LocalA1Vault;
    use url::form_urlencoded::{Serializer, parse};
    const ISSUER: &str = "https://idp.example.test";
    const REDIRECT: &str = "https://console.example.test/oidc/example";
    const CLIENT_ID: &str = "console";
    const TRUSTED_ACR: &str = "urn:example:strong";

    /// A client with a pending key of its own and the system lookup.
    fn new_client(config: ProviderConfig) -> OidcClient {
        OidcClient::new(
            config,
            pending_key(&TestKek::new()),
            &FetchGuard::new(false),
        )
        .unwrap()
    }

    /// A mounted wrapping key of random bytes, removed when dropped.
    pub(super) struct TestKek {
        path: PathBuf,
        id: Uuid,
    }

    impl TestKek {
        pub(super) fn new() -> Self {
            let id = Uuid::now_v7();
            let path = std::env::temp_dir().join(format!("sinete-login-kek-{id}"));
            let mut bytes = Zeroizing::new([0_u8; 32]);
            rand::fill(&mut bytes[..]).unwrap();
            std::fs::write(&path, &bytes[..]).unwrap();
            Self { path, id }
        }
    }

    impl Drop for TestKek {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// The pending key a Vault derives from `kek`.
    pub(super) fn pending_key(kek: &TestKek) -> LoginPendingKey {
        LocalA1Vault::from_mounted_kek(kek.id, &kek.path)
            .unwrap()
            .login_pending_key()
    }

    /// The hash of a browser-binding cookie nobody else holds.
    fn browser_hash() -> Vec<u8> {
        digest::digest(&digest::SHA256, random_value().unwrap().as_bytes())
            .as_ref()
            .to_vec()
    }

    fn config() -> ProviderConfig {
        ProviderConfig {
            issuer: ISSUER.into(),
            authorization_endpoint: format!("{ISSUER}/authorize"),
            token_endpoint: format!("{ISSUER}/token"),
            jwks_uri: format!("{ISSUER}/jwks"),
            client_id: CLIENT_ID.into(),
            policy: AssurancePolicy {
                admission: settings::AdmissionPolicy {
                    claim: "sinete_roles".into(),
                    any_of: vec!["sinete-access".into()],
                },
                login: settings::LoginAssurance::VerifiedMfa,
                privileged: settings::PrivilegedAssurance::VerifiedMfa,
                accepted_acr: vec![TRUSTED_ACR.into()],
                max_age_seconds: 120,
            },
            redirect_uri: REDIRECT.into(),
            authentication: ClientAuthentication::Public,
            require_response_issuer: true,
            admin: AdminPolicy {
                role_claim: "sinete_roles".into(),
                admin_roles: vec!["sinete-admin".into()],
                auditor_roles: vec!["sinete-auditor".into()],
                organization: "Sample Org".into(),
            },
            ca_pem: None,
        }
    }

    /// A policy with two accepted ACR values and the given login assurance.
    fn policy_config(login: settings::LoginAssurance) -> ProviderConfig {
        let mut config = config();
        config.policy.login = login;
        config
            .policy
            .accepted_acr
            .push("urn:example:stronger".into());
        config
    }

    /// The registration of `policy_config(ProviderSession)`, computed by the
    /// release that still had the `version` key. An installation's active
    /// registration is this kind of value; it must never change for the same
    /// policy content.
    pub(super) const GOLDEN_REGISTRATION: [u8; 32] = [
        0x43, 0x37, 0x11, 0xec, 0x06, 0xe9, 0x52, 0x8b, 0xc5, 0x19, 0x72, 0xec, 0xde, 0x7e, 0x4f,
        0x4b, 0x79, 0x54, 0xa4, 0x78, 0xd7, 0x7b, 0x44, 0x85, 0xb3, 0x02, 0x89, 0x59, 0xcc, 0x18,
        0x9d, 0x8e,
    ];

    #[test]
    fn registers_the_golden_fingerprint_and_binds_the_policy() {
        let mut config = policy_config(settings::LoginAssurance::ProviderSession);
        let original = registration(&config);
        assert_eq!(original, GOLDEN_REGISTRATION);
        assert_ne!(
            original,
            registration(&policy_config(settings::LoginAssurance::VerifiedMfa))
        );
        let mut provider = policy_config(settings::LoginAssurance::ProviderSession);
        provider.policy.privileged = settings::PrivilegedAssurance::ProviderSession;
        assert_ne!(original, registration(&provider));
        config.policy.admission.any_of.push("extra-group".into());
        assert_ne!(original, registration(&config));
    }

    #[test]
    fn login_requests_and_seals_the_required_assurance() {
        let client = new_client(policy_config(settings::LoginAssurance::ProviderSession));
        let login = client.begin(false, false).unwrap();
        let location = Url::parse(login.location.expose_secret()).unwrap();
        assert!(
            !location
                .query_pairs()
                .any(|(key, _)| key == "acr_values" || key == "max_age")
        );
        assert!(!login.pending.require_fresh_auth);

        let reauth = client.begin(false, true).unwrap();
        let location = Url::parse(reauth.location.expose_secret()).unwrap();
        let params: std::collections::HashMap<_, _> = location.query_pairs().collect();
        assert_eq!(
            params["acr_values"],
            "urn:example:strong urn:example:stronger"
        );
        assert_eq!(params["max_age"], "0");
        let browser = browser_hash();
        let session = Uuid::now_v7();
        let sealed = client
            .seal_pending(&reauth.pending, &browser, Flow::Reauth(session))
            .unwrap();
        let restored = client
            .open_pending(
                reauth.pending.state(),
                &browser,
                Flow::Reauth(session),
                sealed,
            )
            .unwrap();
        assert!(restored.require_fresh_auth);

        let strict = new_client(policy_config(settings::LoginAssurance::VerifiedMfa));
        let login = strict.begin(false, false).unwrap();
        let location = Url::parse(login.location.expose_secret()).unwrap();
        assert!(location.query_pairs().any(|(key, _)| key == "acr_values"));
        assert!(!login.pending.require_fresh_auth);
    }

    fn query(pairs: &[(&str, &str)]) -> String {
        let mut serializer = Serializer::new(String::new());
        serializer.extend_pairs(pairs.iter().copied());
        serializer.finish()
    }

    #[test]
    fn stored_login_requires_the_initiating_state_and_an_intact_ciphertext() {
        let client = new_client(config());
        let login = client.begin(false, false).unwrap();
        let state = login.pending.state();
        let browser = browser_hash();
        let encoded = client
            .seal_pending(&login.pending, &browser, Flow::Login)
            .unwrap();
        let restored = client
            .open_pending(state, &browser, Flow::Login, encoded.clone())
            .unwrap();
        assert!(
            constant_time::verify_slices_are_equal(restored.state().as_bytes(), state.as_bytes())
                .is_ok()
        );
        assert!(
            client
                .open_pending("another-state", &browser, Flow::Login, encoded.clone())
                .is_err()
        );
        let mut tampered = encoded;
        tampered[NONCE_LEN] ^= 1;
        assert!(
            client
                .open_pending(state, &browser, Flow::Login, tampered)
                .is_err()
        );
    }

    #[test]
    fn pkce_s256_matches_rfc_7636() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    #[allow(
        clippy::manual_assert_eq,
        reason = "Do not print login proofs on assertion failure"
    )]
    fn authorization_and_token_request_share_the_registered_callback_and_pkce() {
        let client = new_client(config());
        let start = client.begin(false, false).unwrap();
        let other = client.begin(true, true).unwrap();
        assert!(start.pending.state != other.pending.state);
        assert!(start.pending.nonce != other.pending.nonce);
        assert!(start.pending.verifier != other.pending.verifier);

        let location = Url::parse(start.location.expose_secret()).unwrap();
        let params: std::collections::HashMap<_, _> = location.query_pairs().collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["response_mode"], "query");
        assert_eq!(params["scope"], "openid profile");
        assert_eq!(params["acr_values"], TRUSTED_ACR);
        assert!(!params.contains_key("prompt"));
        assert!(!params.contains_key("max_age"));
        assert_eq!(params["redirect_uri"], REDIRECT);
        assert_eq!(params["code_challenge_method"], "S256");
        assert!(params["state"] == start.pending.state);
        assert!(params["nonce"] == start.pending.nonce);
        assert!(params["code_challenge"] == pkce_challenge(&start.pending.verifier));
        let link = Url::parse(other.location.expose_secret()).unwrap();
        assert!(
            link.query_pairs()
                .any(|(key, value)| key == "prompt" && value == "login")
        );

        let confirmation = client.begin(false, true).unwrap();
        let confirmation_url = Url::parse(confirmation.location.expose_secret()).unwrap();
        assert!(
            confirmation_url
                .query_pairs()
                .any(|(key, value)| key == "max_age" && value == "0")
        );

        let request = client
            .token_request("test-code", &start.pending.verifier)
            .build()
            .unwrap();
        let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
        let params: std::collections::HashMap<_, _> = parse(body).collect();
        assert_eq!(params["grant_type"], "authorization_code");
        assert_eq!(params["redirect_uri"], REDIRECT);
        assert_eq!(params["client_id"], CLIENT_ID);
        assert!(params["code_verifier"] == start.pending.verifier);
    }

    #[test]
    #[allow(
        clippy::manual_assert_eq,
        reason = "Do not print credentials on assertion failure"
    )]
    fn basic_auth_encodes_client_credentials_and_keeps_the_header_sensitive() {
        let mut config = config();
        config.client_id = "test:client".into();
        config.authentication = ClientAuthentication::ClientSecretBasic {
            client_secret: SecretString::from(" +%"),
        };
        let client = new_client(config);
        let confirmation = client.begin(false, true).unwrap();
        let confirmation_url = Url::parse(confirmation.location.expose_secret()).unwrap();
        assert!(
            confirmation_url
                .query_pairs()
                .any(|(key, value)| key == "max_age" && value == "0")
        );

        let request = client
            .token_request("test-code", "test-verifier")
            .build()
            .unwrap();
        let authorization = &request.headers()[header::AUTHORIZATION];

        assert!(authorization.is_sensitive());
        let encoded = authorization
            .to_str()
            .unwrap()
            .strip_prefix("Basic ")
            .unwrap();
        let credentials = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert!(credentials == b"test%3Aclient:+%2B%25");
        let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
        assert!(!parse(body).any(|(name, _)| name == "client_id" || name == "client_secret"));
    }

    #[test]
    fn callback_checks_the_transaction_and_response_issuer_before_exchange() {
        let client = new_client(config());
        let pending = client.begin(false, false).unwrap().pending;
        let now = pending.expires_at() - 1;
        let make_callback = |issuer| {
            Callback::parse(&query(&[
                ("state", pending.state()),
                ("iss", issuer),
                ("code", "test-code"),
            ]))
            .unwrap()
        };

        let callback = make_callback(ISSUER);
        assert!(
            client
                .check_callback(REDIRECT, &pending, &callback, now)
                .is_ok()
        );
        assert!(matches!(
            client.check_callback(REDIRECT, &pending, &callback, pending.expires_at()),
            Err(OidcError::InvalidTransaction)
        ));
        let unrelated = client.begin(false, false).unwrap().pending;
        assert!(matches!(
            client.check_callback(REDIRECT, &unrelated, &callback, now),
            Err(OidcError::InvalidTransaction)
        ));
        let mut changed = config();
        changed.policy.accepted_acr = vec!["urn:example:new-policy".into()];
        let changed = new_client(changed);
        assert!(matches!(
            changed.check_callback(REDIRECT, &pending, &callback, now),
            Err(OidcError::InvalidTransaction)
        ));
        assert!(matches!(
            client.check_callback(
                REDIRECT,
                &pending,
                &make_callback("https://other.test"),
                now
            ),
            Err(OidcError::InvalidCallback)
        ));
        assert!(matches!(
            client.check_callback(
                "https://console.example.test/oidc/other",
                &pending,
                &callback,
                now
            ),
            Err(OidcError::InvalidCallback)
        ));

        let missing_issuer =
            Callback::parse(&query(&[("state", pending.state()), ("code", "test-code")])).unwrap();
        assert!(matches!(
            client.check_callback(REDIRECT, &pending, &missing_issuer, now),
            Err(OidcError::InvalidCallback)
        ));
        let denied = Callback::parse(&query(&[
            ("state", pending.state()),
            ("iss", ISSUER),
            ("error", "access_denied"),
        ]))
        .unwrap();
        assert!(matches!(
            client.check_callback(REDIRECT, &pending, &denied, now),
            Err(OidcError::AuthorizationFailed)
        ));
    }

    #[test]
    fn authorization_query_rejects_duplicates_and_ambiguous_responses() {
        let state = "A".repeat(SECRET_ENCODED_LEN);
        for suffix in [
            "code=a&code=b",
            "code=a&error=denied",
            "code=",
            "code=a&iss=a&iss=b",
            "code=bad%2",
        ] {
            let query = format!("state={state}&{suffix}");
            assert!(matches!(
                Callback::parse(&query),
                Err(OidcError::InvalidCallback)
            ));
        }
        assert!(Callback::parse(&format!("state={state}&%73tate={state}&code=a")).is_err());
        assert!(Callback::parse(&"a".repeat(MAX_QUERY_BYTES + 1)).is_err());
    }

    #[test]
    fn endpoint_configuration_requires_unambiguous_https_urls() {
        for url in [
            "http://idp.example.test",
            "https://user@idp.example.test",
            "https://@idp.example.test",
            "https:///idp.example.test",
            "https://idp.example.test/path#fragment",
            "https://idp.example.test/path?state=override",
            "https://idp.example.test/path\n",
        ] {
            assert!(matches!(https_url(url), Err(OidcError::InvalidConfig)));
        }
        assert!(https_url(ISSUER).is_ok());
    }

    fn sign(claims: &Value, header: &Value, pair: &KeyPair) -> String {
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let message = format!("{protected}.{payload}");
        let mut signature = vec![0; 256];
        pair.sign(
            &RSA_PKCS1_SHA256,
            &rand::SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "admission and confirmation boundaries reuse a single RSA fixture"
    )]
    fn checks_admission_before_granting_any_role_or_session() {
        let nonce = random_value().unwrap();
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = pair.public_key();
        let key = DecodingKey::from_rsa_components(
            &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        )
        .unwrap();
        let now = unix_now().unwrap();
        let header = json!({"kid": "key-1", "alg": "RS256"});
        let mut claims = json!({
            "iss": ISSUER, "aud": CLIENT_ID, "sub": "CaseSensitive-1",
            "iat": now, "exp": now + 300, "nonce": nonce
        });
        let verify = |config: &ProviderConfig, claims: &Value, fresh: bool| {
            verify_id_token(
                &sign(claims, &header, &pair),
                &key,
                config,
                &nonce,
                now,
                now,
                fresh,
            )
        };
        let policy = policy_config(settings::LoginAssurance::ProviderSession);
        let Err(OidcError::AdmissionDenied(denial)) = verify(&policy, &claims, false) else {
            panic!("expected a verified rejection");
        };
        assert_eq!(denial.issuer, ISSUER);
        assert_eq!(denial.subject, "CaseSensitive-1");
        assert_eq!(denial.issued_at, i64::try_from(now).unwrap());
        assert!(!format!("{denial:?}").contains("CaseSensitive-1"));
        for (field, value) in [("iat", json!(now - 6)), ("nonce", json!("different-nonce"))] {
            let mut stale_or_invalid = claims.clone();
            stale_or_invalid[field] = value;
            assert!(matches!(
                verify(&policy, &stale_or_invalid, false),
                Err(OidcError::InvalidIdToken)
            ));
        }
        for role_claim in [
            json!(["sinete-admin"]),
            json!("sinete-access"),
            json!(["sinete-access", 7]),
            json!(["Sinete-Access", "sinete-admin"]),
        ] {
            claims["sinete_roles"] = role_claim;
            assert!(matches!(
                verify(&policy, &claims, false),
                Err(OidcError::AdmissionDenied(_))
            ));
        }

        let strict = policy_config(settings::LoginAssurance::VerifiedMfa);
        claims["sinete_roles"] = json!(["sinete-access", "sinete-auditor"]);
        assert!(matches!(
            verify(&strict, &claims, true),
            Err(OidcError::AssuranceRequired {
                role: FederatedRole::Auditor,
                ..
            })
        ));
        claims["sinete_roles"] = json!(["sinete-access", "sinete-admin"]);
        let identity = verify(&policy, &claims, false).unwrap();
        assert!(matches!(identity.role, FederatedRole::Administrator));
        assert!(identity.privilege.is_none());
        assert!(identity.use_confirmed_until.is_none());
        assert!(matches!(
            verify(&strict, &claims, false),
            Err(OidcError::AssuranceRequired { .. })
        ));
        assert!(matches!(
            verify(&policy, &claims, true),
            Err(OidcError::AssuranceRequired { .. })
        ));

        claims["acr"] = json!("urn:example:stronger");
        claims["auth_time"] = json!(now - 6);
        assert!(verify(&strict, &claims, false).unwrap().privilege.is_none());
        assert!(matches!(
            verify(&policy, &claims, true),
            Err(OidcError::AssuranceRequired { .. })
        ));
        claims["auth_time"] = json!(now);
        assert_eq!(
            verify(&policy, &claims, true).unwrap().privilege,
            Some(PrivilegedLease::VerifiedUntil(
                i64::try_from(now + 120).unwrap()
            ))
        );
        assert!(verify(&policy, &claims, false).unwrap().privilege.is_none());

        claims["sinete_roles"] = json!(["sinete-access"]);
        claims.as_object_mut().unwrap().remove("acr");
        let demoted = verify(&policy, &claims, true).unwrap();
        assert!(matches!(demoted.role, FederatedRole::Member));
        assert!(demoted.privilege.is_none());
        assert!(demoted.use_confirmed_until.is_none());

        claims["acr"] = json!(TRUSTED_ACR);
        let confirmed = verify(&policy, &claims, true).unwrap();
        assert!(matches!(confirmed.role, FederatedRole::Member));
        assert!(confirmed.privilege.is_none());
        assert_eq!(
            confirmed.use_confirmed_until,
            Some(i64::try_from(now + 120).unwrap())
        );
    }

    #[test]
    fn provider_session_privilege_is_independent_of_certificate_mfa() {
        let nonce = random_value().unwrap();
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = pair.public_key();
        let key = DecodingKey::from_rsa_components(
            &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        )
        .unwrap();
        let now = unix_now().unwrap();
        let header = json!({"kid": "key-1", "alg": "RS256"});
        let mut claims = json!({
            "iss": ISSUER, "aud": CLIENT_ID, "sub": "CaseSensitive-1",
            "iat": now, "exp": now + 300, "nonce": nonce,
            "sinete_roles": ["sinete-access", "sinete-admin"]
        });
        let verify = |config: &ProviderConfig, claims: &Value, fresh: bool| {
            verify_id_token(
                &sign(claims, &header, &pair),
                &key,
                config,
                &nonce,
                now,
                now,
                fresh,
            )
        };

        let mut provider = policy_config(settings::LoginAssurance::ProviderSession);
        provider.policy.privileged = settings::PrivilegedAssurance::ProviderSession;
        let configured_acr = std::mem::take(&mut provider.policy.accepted_acr);

        let admin = verify(&provider, &claims, false).unwrap();
        assert_eq!(admin.role, FederatedRole::Administrator);
        assert_eq!(admin.privilege, Some(PrivilegedLease::ProviderSession));
        assert!(admin.use_confirmed_until.is_none());

        claims["sinete_roles"] = json!(["sinete-access", "sinete-auditor"]);
        let auditor = verify(&provider, &claims, false).unwrap();
        assert_eq!(auditor.role, FederatedRole::Auditor);
        assert_eq!(auditor.privilege, Some(PrivilegedLease::ProviderSession));
        assert!(auditor.use_confirmed_until.is_none());

        claims["sinete_roles"] = json!(["sinete-access", "Sinete-Admin"]);
        let member = verify(&provider, &claims, false).unwrap();
        assert_eq!(member.role, FederatedRole::Member);
        assert!(member.privilege.is_none());

        claims["sinete_roles"] = json!(["sinete-admin"]);
        assert!(matches!(
            verify(&provider, &claims, false),
            Err(OidcError::AdmissionDenied(_))
        ));

        claims["sinete_roles"] = json!(["sinete-access", "sinete-admin"]);
        claims["acr"] = json!(TRUSTED_ACR);
        claims["auth_time"] = json!(now);
        assert!(
            verify(&provider, &claims, false)
                .unwrap()
                .use_confirmed_until
                .is_none()
        );
        provider.policy.accepted_acr = configured_acr;
        assert!(
            verify(&provider, &claims, false)
                .unwrap()
                .use_confirmed_until
                .is_none()
        );
        let confirmed = verify(&provider, &claims, true).unwrap();
        assert_eq!(confirmed.privilege, Some(PrivilegedLease::ProviderSession));
        assert_eq!(
            confirmed.use_confirmed_until,
            Some(i64::try_from(now + 120).unwrap())
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "invalid claims and role observations reuse one RSA fixture"
    )]
    fn verifies_signed_id_token_and_rejects_invalid_claims_and_signatures() {
        let nonce = random_value().unwrap();
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = pair.public_key();
        let jwk = json!({
            "kty": "RSA", "kid": "key-1", "alg": "RS256", "use": "sig", "key_ops": ["verify"],
            "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        });
        let keys = serde_json::from_value(json!({"keys": [&jwk]})).unwrap();
        let now = unix_now().unwrap();
        let claims = json!({
            "iss": ISSUER, "aud": [CLIENT_ID], "sub": "CaseSensitive-1",
            "iat": now, "exp": now + 300, "nonce": nonce, "acr": TRUSTED_ACR,
            "sinete_roles": ["sinete-access"],
            "email": "ignored@example.test", "amr": ["mfa"]
        });
        let header = json!({"kid": "key-1", "alg": "RS256"});
        let token = sign(&claims, &header, &pair);
        let kid = signing_key_id(&token).unwrap();
        let key = verification_key(&keys, kid.as_deref()).unwrap();
        let config = config();
        let identity = verify_id_token(&token, &key, &config, &nonce, now, now, false).unwrap();
        assert_eq!(identity.issuer, ISSUER);
        assert_eq!(identity.subject, "CaseSensitive-1");
        assert!(matches!(identity.role, FederatedRole::Member));
        assert!(identity.privilege.is_none());

        for (claim, value) in [
            ("iss", json!(format!("{ISSUER}/"))),
            ("aud", json!("other-client")),
            ("aud", json!([CLIENT_ID, "additional-audience"])),
            ("azp", json!("other-client")),
            ("sub", json!("")),
            ("sub", json!("x".repeat(256))),
            ("exp", json!(now)),
            ("iat", json!(now + 61)),
            ("nbf", json!(now + 300)),
            ("nonce", json!("other-nonce")),
            ("acr", json!("urn:example:weak")),
        ] {
            let mut invalid = claims.clone();
            invalid[claim] = value;
            let token = sign(&invalid, &header, &pair);
            assert!(
                verify_id_token(&token, &key, &config, &nonce, now, now, false).is_err(),
                "{claim}"
            );
        }
        for claim in ["nonce", "acr"] {
            let mut missing_claim = claims.clone();
            missing_claim.as_object_mut().unwrap().remove(claim);
            let token = sign(&missing_claim, &header, &pair);
            assert!(
                verify_id_token(&token, &key, &config, &nonce, now, now, false).is_err(),
                "{claim}"
            );
        }

        let bad_signer = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let token = sign(&claims, &header, &bad_signer);
        assert!(verify_id_token(&token, &key, &config, &nonce, now, now, false).is_err());
        for header in [
            json!({"alg":"HS256", "kid":"key-1"}),
            json!({"alg":"none"}),
            json!({"alg":"RS256", "crit":["unknown"], "unknown":true}),
        ] {
            assert!(signing_key_id(&sign(&claims, &header, &pair)).is_err());
        }

        let duplicates = serde_json::from_value(json!({"keys": [&jwk, &jwk]})).unwrap();
        assert!(verification_key(&duplicates, Some("key-1")).is_err());
        assert!(verification_key(&keys, Some("other-key")).is_err());
        let mut encryption_key = jwk;
        encryption_key["use"] = json!("enc");
        let keys = serde_json::from_value(json!({"keys": [encryption_key]})).unwrap();
        assert!(verification_key(&keys, Some("key-1")).is_err());
    }

    /// A policy whose role claim (`groups`) is not its admission claim
    /// (`access`), so a test of the roles reads the role path and nothing else.
    fn separate_claims_config() -> ProviderConfig {
        let mut config = config();
        config.policy.admission.claim = "access".into();
        config.admin.role_claim = "groups".into();
        config
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "the role claim and the lease windows reuse one RSA fixture"
    )]
    fn the_role_claim_and_the_lease_windows_follow_the_signed_claims() {
        let nonce = random_value().unwrap();
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = pair.public_key();
        let key = DecodingKey::from_rsa_components(
            &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        )
        .unwrap();
        let now = unix_now().unwrap();
        let header = json!({"kid": "key-1", "alg": "RS256"});
        let mut claims = json!({
            "iss": ISSUER, "aud": CLIENT_ID, "sub": "CaseSensitive-1",
            "iat": now, "exp": now + 300, "nonce": nonce, "acr": TRUSTED_ACR,
            "auth_time": now, "access": ["sinete-access"]
        });
        let config = separate_claims_config();
        let verify = |claims: &Value, fresh: bool| {
            verify_id_token(
                &sign(claims, &header, &pair),
                &key,
                &config,
                &nonce,
                now,
                now,
                fresh,
            )
        };
        let lease = |until: u64| {
            Some(PrivilegedLease::VerifiedUntil(
                i64::try_from(until).unwrap(),
            ))
        };

        // No role claim, or roles in the admission claim: a member.
        assert_eq!(verify(&claims, false).unwrap().role, FederatedRole::Member);
        claims["access"] = json!(["sinete-access", "sinete-admin", "sinete-auditor"]);
        let member = verify(&claims, true).unwrap();
        assert_eq!(member.role, FederatedRole::Member);
        assert!(member.privilege.is_none());
        claims["access"] = json!(["sinete-access"]);

        // The role claim must be an array of strings.
        claims["groups"] = json!("sinete-admin");
        assert!(matches!(
            verify(&claims, false),
            Err(OidcError::InvalidIdToken)
        ));
        claims["groups"] = json!(["sinete-admin", 0]);
        assert!(matches!(
            verify(&claims, false),
            Err(OidcError::InvalidIdToken)
        ));

        // Values match exactly, and the administrator role wins.
        claims["groups"] = json!(["Sinete-Admin"]);
        assert_eq!(verify(&claims, false).unwrap().role, FederatedRole::Member);
        claims["groups"] = json!(["sinete-auditor"]);
        assert_eq!(verify(&claims, false).unwrap().role, FederatedRole::Auditor);
        claims["groups"] = json!(["sinete-auditor", "sinete-admin"]);
        assert_eq!(
            verify(&claims, false).unwrap().role,
            FederatedRole::Administrator
        );

        // A privileged lease starts at `auth_time` and never outlives the token
        // or the policy's maximum age; a re-authentication needs a recent one.
        claims["groups"] = json!(["sinete-auditor"]);
        assert!(verify(&claims, false).unwrap().privilege.is_none());
        assert_eq!(verify(&claims, true).unwrap().privilege, lease(now + 120));
        claims["auth_time"] = json!(now - 3);
        assert_eq!(
            verify(&claims, true).unwrap().privilege,
            lease(now - 3 + 120)
        );
        claims["auth_time"] = json!(now);
        claims["exp"] = json!(now + 10);
        assert_eq!(verify(&claims, true).unwrap().privilege, lease(now + 10));
        claims["exp"] = json!(now + 300);
        for auth_time in [now - 6, now + 1] {
            claims["auth_time"] = json!(auth_time);
            assert!(verify(&claims, false).unwrap().privilege.is_none());
            assert!(matches!(
                verify(&claims, true),
                Err(OidcError::AssuranceRequired {
                    role: FederatedRole::Auditor,
                    ..
                })
            ));
        }
        claims.as_object_mut().unwrap().remove("auth_time");
        assert!(matches!(
            verify(&claims, true),
            Err(OidcError::AssuranceRequired { .. })
        ));

        // A member needs no fresh authentication time.
        claims["groups"] = json!(["Sinete-Admin"]);
        claims["auth_time"] = json!(now - 6);
        let member = verify(&claims, true).unwrap();
        assert_eq!(member.role, FederatedRole::Member);
        assert!(member.privilege.is_none());
    }

    #[test]
    fn pending_login_resumes_on_another_instance() {
        let kek = TestKek::new();
        let first = OidcClient::new(config(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
        let second = OidcClient::new(config(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
        let login = first.begin(false, true).unwrap();
        let state = login.pending.state();
        let browser = browser_hash();
        let session = Uuid::now_v7();
        let sealed = first
            .seal_pending(&login.pending, &browser, Flow::Reauth(session))
            .unwrap();

        let restored = second
            .open_pending(state, &browser, Flow::Reauth(session), sealed)
            .unwrap();
        assert!(
            constant_time::verify_slices_are_equal(restored.state().as_bytes(), state.as_bytes())
                .is_ok()
        );
        assert!(restored.require_fresh_auth);
        assert_eq!(restored.registration, second.registration);
        assert_eq!(restored.expires_at(), login.pending.expires_at());
    }

    #[test]
    fn tampered_pending_state_rejected() {
        let kek = TestKek::new();
        let client = OidcClient::new(config(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
        let login = client.begin(false, false).unwrap();
        let state = login.pending.state();
        let browser = browser_hash();
        let sealed = client
            .seal_pending(&login.pending, &browser, Flow::Login)
            .unwrap();
        let refused = |result: Result<PendingLogin, OidcError>| {
            matches!(result, Err(OidcError::InvalidTransaction))
        };

        // A client built from another mounted key cannot open it.
        let other = OidcClient::new(
            config(),
            pending_key(&TestKek::new()),
            &FetchGuard::new(false),
        )
        .unwrap();
        assert!(refused(other.open_pending(
            state,
            &browser,
            Flow::Login,
            sealed.clone()
        )));

        // Another state is another associated value.
        let different = client.begin(false, false).unwrap().pending;
        assert!(refused(client.open_pending(
            different.state(),
            &browser,
            Flow::Login,
            sealed.clone()
        )));
        assert!(refused(client.open_pending(
            "another-state",
            &browser,
            Flow::Login,
            sealed.clone()
        )));

        // Any modified byte, a truncation or an empty input.
        for index in [0, NONCE_LEN - 1, NONCE_LEN, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 1;
            assert!(
                refused(client.open_pending(state, &browser, Flow::Login, tampered)),
                "{index}"
            );
        }
        assert!(refused(client.open_pending(
            state,
            &browser,
            Flow::Login,
            sealed[..NONCE_LEN].to_vec()
        )));
        assert!(refused(client.open_pending(
            state,
            &browser,
            Flow::Login,
            sealed[..sealed.len() - 1].to_vec()
        )));
        assert!(refused(client.open_pending(
            state,
            &browser,
            Flow::Login,
            Vec::new()
        )));
        assert!(
            client
                .open_pending(state, &browser, Flow::Login, sealed)
                .is_ok()
        );
    }

    #[test]
    fn pending_state_is_bound_to_its_browser_and_its_flow() {
        let client = new_client(config());
        let login = client.begin(false, false).unwrap();
        let state = login.pending.state();
        let browser = browser_hash();
        let sealed = client
            .seal_pending(&login.pending, &browser, Flow::Login)
            .unwrap();
        let refused = |result: Result<PendingLogin, OidcError>| {
            matches!(result, Err(OidcError::InvalidTransaction))
        };

        // A row whose browser column was rewritten to another browser's hash.
        assert!(refused(client.open_pending(
            state,
            &browser_hash(),
            Flow::Login,
            sealed.clone()
        )));
        // A row whose flow columns were rewritten: login as reauth or link.
        for flow in [Flow::Reauth(Uuid::now_v7()), Flow::Link] {
            assert!(refused(client.open_pending(
                state,
                &browser,
                flow,
                sealed.clone()
            )));
        }
        // The same holds for every sealed flow against the others.
        let session = Uuid::now_v7();
        for (sealed_for, opened_as) in [
            (Flow::Reauth(session), Flow::Login),
            (Flow::Reauth(session), Flow::Link),
            (Flow::Link, Flow::Login),
            (Flow::Link, Flow::Reauth(session)),
        ] {
            let sealed = client
                .seal_pending(&login.pending, &browser, sealed_for)
                .unwrap();
            assert!(refused(
                client.open_pending(state, &browser, opened_as, sealed)
            ));
        }
        assert!(
            client
                .open_pending(state, &browser, Flow::Login, sealed)
                .is_ok()
        );
    }

    #[test]
    fn a_confirmation_state_does_not_open_for_another_session() {
        let client = new_client(config());
        let login = client.begin(false, true).unwrap();
        let state = login.pending.state();
        let browser = browser_hash();
        let session = Uuid::now_v7();
        let sealed = client
            .seal_pending(&login.pending, &browser, Flow::Reauth(session))
            .unwrap();
        assert!(matches!(
            client.open_pending(
                state,
                &browser,
                Flow::Reauth(Uuid::now_v7()),
                sealed.clone()
            ),
            Err(OidcError::InvalidTransaction)
        ));
        assert!(
            client
                .open_pending(state, &browser, Flow::Reauth(session), sealed)
                .is_ok()
        );
    }

    #[test]
    fn pending_aad_prefixes_every_part_with_its_length() {
        let browser = [1_u8, 2, 3];
        let session = Uuid::now_v7();
        let aad = pending_aad("state", &browser, Flow::Reauth(session));
        let mut expected = Vec::new();
        for part in [
            PENDING_AAD_TAG,
            b"state".as_slice(),
            browser.as_slice(),
            b"reauth".as_slice(),
            session.as_bytes().as_slice(),
        ] {
            expected.extend_from_slice(&(part.len() as u64).to_be_bytes());
            expected.extend_from_slice(part);
        }
        assert_eq!(aad, expected);
        // The other flows carry an empty fifth part.
        assert!(pending_aad("state", &browser, Flow::Login).ends_with(&[0; 8]));
        // Moving a byte between neighbouring parts changes the layout.
        assert_ne!(
            pending_aad("state", &[1, 2, 3], Flow::Login),
            pending_aad("statf", &[1, 2, 3], Flow::Login)
        );
        assert_ne!(
            pending_aad("stat", &[b'e', 1, 2, 3], Flow::Login),
            pending_aad("state", &[1, 2, 3], Flow::Login)
        );
    }

    #[test]
    fn the_private_address_setting_is_not_part_of_the_registration() {
        let kek = TestKek::new();
        let builders: [fn() -> ProviderConfig; 2] = [config, || {
            policy_config(settings::LoginAssurance::VerifiedMfa)
        }];
        for build in builders {
            let closed =
                OidcClient::new(build(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
            let open = OidcClient::new(build(), pending_key(&kek), &FetchGuard::new(true)).unwrap();
            assert_eq!(closed.registration(), open.registration());
            assert_eq!(closed.registration(), registration(&build()).as_slice());
        }
    }

    #[test]
    fn issuer_and_endpoints_must_be_names_not_ip_literals() {
        for url in [
            "https://127.0.0.1",
            "https://127.0.0.1:8443/realms/work",
            "https://10.0.0.5/",
            "https://169.254.169.254/latest",
            "https://[::1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://[64:ff9b::c0a8:101]/",
            "https://0x7f.1/",
            "https://0177.0.0.1/",
            "https://127.1/",
            "https://2130706433/",
        ] {
            assert!(
                matches!(fetch_url(url), Err(OidcError::InvalidConfig)),
                "{url}"
            );
        }
        // A name is accepted here; what it resolves to is the guard's concern.
        for url in [
            ISSUER,
            "https://localhost/realms/work",
            "https://idp.example.test:8443/a",
        ] {
            assert!(fetch_url(url).is_ok(), "{url}");
        }

        let literal = "https://192.168.1.10";
        let mutations: [fn(&mut ProviderConfig, &str); 4] = [
            |config, value| config.issuer = value.into(),
            |config, value| config.authorization_endpoint = value.into(),
            |config, value| config.token_endpoint = value.into(),
            |config, value| config.jwks_uri = value.into(),
        ];
        for mutate in mutations {
            let mut invalid = config();
            mutate(&mut invalid, literal);
            let result = OidcClient::new(
                invalid,
                pending_key(&TestKek::new()),
                &FetchGuard::new(true),
            );
            assert!(matches!(result, Err(OidcError::InvalidConfig)));
        }
    }

    #[test]
    fn origin_is_a_canonical_https_origin() {
        for value in [
            "https://vault.example.test",
            "https://vault.example.test:8443",
            "https://console.localhost:7443",
            "https://a-b.c1.example.test",
        ] {
            assert_eq!(Origin::parse(value).unwrap().as_str(), value);
        }
        for value in [
            "http://vault.example.test",
            "https://vault.example.test/",
            "https://vault.example.test/path",
            "https://vault.example.test:443",
            "https://user@vault.example.test",
            "https://vault.example.test:0",
            "https://localhost",
            "https://localhost:7443",
            "http://localhost:7403",
            "https://127.0.0.1",
            "https://[::1]",
            "https://my_host.example.test",
            "https://example.123",
            "https://-a.example.test",
            "https://a-.example.test",
            "https://Vault.Example.test",
            "vault.example.test",
            "",
        ] {
            assert!(Origin::parse(value).is_err(), "{value}");
        }
    }
}
