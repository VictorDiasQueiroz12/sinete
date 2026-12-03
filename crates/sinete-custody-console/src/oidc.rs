//! Explicitly configured OIDC relying party for console sign-in.
//!
//! After [`OidcClient::begin`], store the pending login in trusted server-side
//! session storage before redirecting. At the callback, parse the query with
//! [`Callback::parse`], select the provider recorded at initiation, and atomically
//! take the pending login by (browser session, state), before calling
//! [`OidcClient::complete`]. Never restore it on error. Expire stored entries using
//! [`PendingLogin::expires_at`]. Keep callback queries and redirect locations out
//! of logs. The application maps the verified (issuer, subject) to an explicitly
//! linked local identity and applies its own access and second-factor policies.

use std::{
    collections::BTreeMap,
    env, fs,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    aead::{AES_256_GCM_SIV, Aad, NONCE_LEN, Nonce, RandomizedNonceKey},
    constant_time::verify_slices_are_equal,
    digest, rand,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, crypto::CryptoProvider, decode, decode_header,
};
use reqwest::{Client, RequestBuilder, Url, header};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::form_urlencoded::byte_serialize;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::auth::{Origin, validate_name};

pub(crate) const LOGIN_TTL: u32 = 300;
const PRIVILEGED_TTL: u64 = 300;
pub(crate) const CALLBACK_PATH: &str = "/auth/oidc/callback";
const MAX_CONFIG_FILE_BYTES: usize = 32 * 1024;
const MAX_QUERY_BYTES: usize = 16 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_JWKS_BYTES: usize = 128 * 1024;
const MAX_JWKS_KEYS: usize = 64;
const MAX_CONFIG_BYTES: usize = 4096;
const MAX_ISSUER_BYTES: usize = 1024;
const SECRET_ENCODED_LEN: usize = 43;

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
    /// Exact authentication context accepted from the signed ID token.
    trusted_acr: String,
    /// Exact HTTPS redirect URI registered with the provider.
    redirect_uri: String,
    /// Token endpoint client authentication method.
    authentication: ClientAuthentication,
    /// Require the RFC 9207 authorization response issuer.
    ///
    /// Set to true when supported. Otherwise each issuer must have its own
    /// registered callback URI, and the handler must enforce which URI was hit.
    require_response_issuer: bool,
    admin: Option<AdminPolicy>,
    ca_pem: Option<Vec<u8>>,
}

pub(crate) struct AdminPolicy {
    role_claim: String,
    admin_role: String,
    auditor_role: Option<String>,
    pub(crate) organization: String,
}

impl AdminPolicy {
    fn validate(&self) -> Result<(), OidcError> {
        if self.role_claim.is_empty()
            || self.role_claim.len() > 128
            || [
                "iss",
                "sub",
                "aud",
                "azp",
                "exp",
                "iat",
                "nonce",
                "acr",
                "auth_time",
            ]
            .contains(&self.role_claim.as_str())
            || !self
                .role_claim
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            || !valid_code(&self.admin_role)
            || self
                .auditor_role
                .as_ref()
                .is_some_and(|role| !valid_code(role) || role == &self.admin_role)
            || validate_name(&self.organization).is_err()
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
            admin |= role == self.admin_role;
            auditor |= self.auditor_role.as_deref() == Some(role);
        }
        Ok(match (admin, auditor) {
            (true, _) => FederatedRole::Administrator,
            (false, true) => FederatedRole::Auditor,
            (false, false) => FederatedRole::Member,
        })
    }
}

/// Supported token endpoint client authentication methods.
#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum ClientAuthentication {
    /// An explicitly registered public client using PKCE.
    Public,
    /// A confidential client registered for OAuth `client_secret_basic`.
    ClientSecretBasic { client_secret: SecretString },
}

// The operator points SINETE_CONSOLE_OIDC_CONFIG at a local TOML file.
// The [provider] table describes one static registration.
// [provider.authentication] selects "public" or "client_secret_basic".
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    enabled: bool,
    provider: Option<StaticProvider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticProvider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    client_id: String,
    authentication: ClientAuthentication,
    trusted_acr: String,
    require_response_issuer: bool,
    role_claim: Option<String>,
    admin_role: Option<String>,
    auditor_role: Option<String>,
    organization: Option<String>,
}

pub(crate) fn configured(origin: &Origin, sso_only: bool) -> Result<Option<OidcClient>, OidcError> {
    let Some(path) = env::var_os("SINETE_CONSOLE_OIDC_CONFIG") else {
        return Ok(None);
    };
    let mut input = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .map_err(|_| OidcError::InvalidConfig)?
        .take(MAX_CONFIG_FILE_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|_| OidcError::InvalidConfig)?;
    if input.len() > MAX_CONFIG_FILE_BYTES {
        return Err(OidcError::InvalidConfig);
    }
    let input = std::str::from_utf8(&input).map_err(|_| OidcError::InvalidConfig)?;
    let settings: Settings = toml::from_str(input).map_err(|_| OidcError::InvalidConfig)?;
    if !settings.enabled {
        return Ok(None);
    }
    if !origin.is_secure() {
        return Err(OidcError::InvalidConfig);
    }
    let provider = settings.provider.ok_or(OidcError::InvalidConfig)?;
    let admin = if sso_only {
        Some(AdminPolicy {
            role_claim: provider.role_claim.ok_or(OidcError::InvalidConfig)?,
            admin_role: provider.admin_role.ok_or(OidcError::InvalidConfig)?,
            auditor_role: provider.auditor_role,
            organization: provider.organization.ok_or(OidcError::InvalidConfig)?,
        })
    } else {
        None
    };
    let ca_pem = env::var_os("SINETE_CONSOLE_OIDC_CA_FILE")
        .map(|path| {
            let mut pem = Vec::new();
            fs::File::open(path)
                .map_err(|_| OidcError::InvalidConfig)?
                .take(MAX_JWKS_BYTES as u64 + 1)
                .read_to_end(&mut pem)
                .map_err(|_| OidcError::InvalidConfig)?;
            if pem.is_empty() || pem.len() > MAX_JWKS_BYTES {
                return Err(OidcError::InvalidConfig);
            }
            Ok(pem)
        })
        .transpose()?;
    OidcClient::new(ProviderConfig {
        issuer: provider.issuer,
        authorization_endpoint: provider.authorization_endpoint,
        token_endpoint: provider.token_endpoint,
        jwks_uri: provider.jwks_uri,
        client_id: provider.client_id,
        trusted_acr: provider.trusted_acr,
        redirect_uri: format!("{}{CALLBACK_PATH}", origin.value),
        authentication: provider.authentication,
        require_response_issuer: provider.require_response_issuer,
        admin,
        ca_pem,
    })
    .map(Some)
}

/// A reusable client for one administrator-configured provider registration.
pub(crate) struct OidcClient {
    config: ProviderConfig,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    registration: [u8; 32],
    pending_key: RandomizedNonceKey,
    http: Client,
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
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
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
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FederatedRole {
    Member,
    Auditor,
    Administrator,
}

/// Verified federated identity and its optional privileged lease.
pub(crate) struct FederatedIdentity {
    /// Exact, verified issuer identifier.
    pub(crate) issuer: String,
    /// Verified case-sensitive subject within the issuer.
    pub(crate) subject: String,
    pub(crate) display_name: Option<String>,
    pub(crate) issued_at: i64,
    pub(crate) role: FederatedRole,
    pub(crate) privileged_until: Option<i64>,
}

/// Sanitized OIDC error categories. Provider text, response data and underlying
/// errors are deliberately omitted.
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
}

impl OidcClient {
    /// Constructs a client from local administrator configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the registration is invalid or TLS setup fails.
    fn new(config: ProviderConfig) -> Result<Self, OidcError> {
        if !valid_code(&config.client_id)
            || config.issuer.len() > MAX_ISSUER_BYTES
            || config.trusted_acr.is_empty()
            || config.trusted_acr.len() > MAX_CONFIG_BYTES
            || !config
                .trusted_acr
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || matches!(&config.authentication, ClientAuthentication::ClientSecretBasic { client_secret }
                if !valid_code(client_secret.expose_secret()))
            || CryptoProvider::try_get_default().is_none()
        {
            return Err(OidcError::InvalidConfig);
        }

        https_url(&config.issuer)?;
        https_url(&config.redirect_uri)?;
        let authorization_endpoint = https_url(&config.authorization_endpoint)?;
        let token_endpoint = https_url(&config.token_endpoint)?;
        let jwks_uri = https_url(&config.jwks_uri)?;
        if let Some(admin) = &config.admin {
            admin.validate()?;
        }

        // Invalidate in-flight requests when the registration changes. The
        // fields below cannot contain NUL, so framing is unambiguous.
        let mut binding = digest::Context::new(&digest::SHA256);
        for field in [
            config.issuer.as_str(),
            config.authorization_endpoint.as_str(),
            config.token_endpoint.as_str(),
            config.jwks_uri.as_str(),
            config.client_id.as_str(),
            config.redirect_uri.as_str(),
            config.trusted_acr.as_str(),
        ] {
            binding.update(field.as_bytes());
            binding.update(&[0]);
        }
        binding.update(&[
            u8::from(config.require_response_issuer),
            u8::from(matches!(
                &config.authentication,
                ClientAuthentication::Public
            )),
        ]);
        if let Some(admin) = &config.admin {
            binding.update(b"sinete:oidc:admin\0");
            // Previous builds treated the base deadline as the role deadline.
            // They must reject sessions issued with separate privilege leases.
            binding.update(b"sinete:oidc:privileged-session:v2\0");
            for field in [&admin.organization, &admin.role_claim, &admin.admin_role] {
                binding.update(field.as_bytes());
                binding.update(&[0]);
            }
            if let Some(auditor) = &admin.auditor_role {
                binding.update(b"sinete:oidc:auditor\0");
                binding.update(auditor.as_bytes());
                binding.update(&[0]);
            }
        }
        if let Some(pem) = &config.ca_pem {
            binding.update(b"sinete:oidc:ca\0");
            binding.update(digest::digest(&digest::SHA256, pem).as_ref());
        }
        let mut registration = [0; 32];
        registration.copy_from_slice(binding.finish().as_ref());

        let mut pending_key_bytes = Zeroizing::new([0; 32]);
        rand::fill(&mut pending_key_bytes[..]).map_err(|_| OidcError::Randomness)?;
        let pending_key = RandomizedNonceKey::new(&AES_256_GCM_SIV, &pending_key_bytes[..])
            .map_err(|_| OidcError::Seal)?;

        let mut http = Client::builder()
            .tls_backend_rustls()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5));
        if let Some(pem) = &config.ca_pem {
            let certs =
                reqwest::Certificate::from_pem_bundle(pem).map_err(|_| OidcError::InvalidConfig)?;
            if certs.is_empty() {
                return Err(OidcError::InvalidConfig);
            }
            http = http.tls_certs_only(certs);
        }
        let http = http.build().map_err(|_| OidcError::Http)?;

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
        };
        pending.state = random_value()?;
        pending.nonce = random_value()?;
        pending.verifier = random_value()?;

        let challenge = pkce_challenge(&pending.verifier);
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("response_mode", "query"),
            (
                "scope",
                if self.config.admin.is_some() {
                    "openid profile"
                } else {
                    "openid"
                },
            ),
            ("acr_values", &self.config.trusted_acr),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &self.config.redirect_uri),
            ("state", &pending.state),
            ("nonce", &pending.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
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

    pub(crate) fn registration(&self) -> &[u8] {
        &self.registration
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.config.issuer
    }

    pub(crate) fn admin_policy(&self) -> Option<&AdminPolicy> {
        self.config.admin.as_ref()
    }

    /// Protects the transaction before it is stored. The initiating console
    /// instance holds the key and can resume the transaction until it restarts.
    pub(crate) fn seal_pending(&self, pending: &PendingLogin) -> Result<Vec<u8>, OidcError> {
        let mut encrypted =
            Zeroizing::new(serde_json::to_vec(pending).map_err(|_| OidcError::Seal)?);
        let nonce = self
            .pending_key
            .seal_in_place_append_tag(Aad::from(pending.state().as_bytes()), &mut *encrypted)
            .map_err(|_| OidcError::Seal)?;
        let mut bytes = Vec::with_capacity(NONCE_LEN + encrypted.len());
        bytes.extend_from_slice(nonce.as_ref());
        bytes.extend_from_slice(&encrypted);
        Ok(bytes)
    }

    pub(crate) fn open_pending(
        &self,
        state: &str,
        bytes: Vec<u8>,
    ) -> Result<PendingLogin, OidcError> {
        let mut bytes = Zeroizing::new(bytes);
        if bytes.len() < NONCE_LEN {
            return Err(OidcError::InvalidTransaction);
        }
        let (nonce, encrypted) = bytes.split_at_mut(NONCE_LEN);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| OidcError::InvalidTransaction)?;
        let opened = self
            .pending_key
            .open_in_place(nonce, Aad::from(state.as_bytes()), encrypted)
            .map_err(|_| OidcError::InvalidTransaction)?;
        serde_json::from_slice(opened).map_err(|_| OidcError::InvalidTransaction)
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
        let tokens: TokenResponse = fetch_json(request, MAX_TOKEN_RESPONSE_BYTES).await?;
        if tokens.error.is_some() {
            return Err(OidcError::InvalidResponse);
        }

        let id_token = tokens.id_token.expose_secret();
        let kid = signing_key_id(id_token)?;
        let keys: KeySet = fetch_json(self.http.get(self.jwks_uri.clone()), MAX_JWKS_BYTES).await?;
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
            pending.expires_at.saturating_sub(u64::from(LOGIN_TTL)),
            require_fresh_auth,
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
            || verify_slices_are_equal(pending.state.as_bytes(), callback.state().as_bytes())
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
                let username: String = byte_serialize(self.config.client_id.as_bytes()).collect();
                let password: Zeroizing<String> = Zeroizing::new(
                    byte_serialize(client_secret.expose_secret().as_bytes()).collect(),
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
    acr: String,
    auth_time: Option<u64>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

fn signing_key_id(token: &str) -> Result<Option<String>, OidcError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(OidcError::InvalidIdToken);
    }
    let header = decode_header(token).map_err(|_| OidcError::InvalidIdToken)?;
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

    let claims = decode::<IdClaims>(token, key, &validation)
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
        || claims.acr != config.trusted_acr
        || claims.exp <= now
        || claims.iat >= claims.exp
        || claims.iat > now.saturating_add(60)
        || claims.sub.is_empty()
        || claims.sub.len() > 255
        || !claims.sub.is_ascii()
        || claims.sub.bytes().any(|byte| byte.is_ascii_control())
        || verify_slices_are_equal(claims.nonce.expose_secret().as_bytes(), nonce.as_bytes())
            .is_err()
    {
        return Err(OidcError::InvalidIdToken);
    }

    let role = match &config.admin {
        Some(admin) => admin.role(&claims.extra)?,
        None => FederatedRole::Member,
    };
    let verified_auth_time = claims.auth_time.filter(|authenticated_at| {
        *authenticated_at >= requested_at.saturating_sub(5) && *authenticated_at <= claims.iat
    });
    if require_fresh_auth && verified_auth_time.is_none() {
        return Err(OidcError::InvalidIdToken);
    }

    // An existing provider session is enough for normal console access. A
    // privileged role requires authentication fresh for this request.
    let privileged_until = match (role, verified_auth_time) {
        (FederatedRole::Administrator | FederatedRole::Auditor, Some(authenticated_at)) => {
            let expires_at = claims
                .exp
                .min(now.min(authenticated_at).saturating_add(PRIVILEGED_TTL));
            if expires_at <= now {
                return Err(OidcError::InvalidIdToken);
            }
            Some(i64::try_from(expires_at).map_err(|_| OidcError::InvalidIdToken)?)
        }
        _ => None,
    };
    let display_name = ["name", "preferred_username"]
        .iter()
        .filter_map(|claim| claims.extra.get(*claim)?.as_str())
        .find(|value| validate_name(value).is_ok())
        .map(str::to_owned);
    Ok(FederatedIdentity {
        issuer: claims.iss,
        subject: claims.sub,
        display_name,
        issued_at: i64::try_from(claims.iat).map_err(|_| OidcError::InvalidIdToken)?,
        role,
        privileged_until,
    })
}

async fn fetch_json<T: serde::de::DeserializeOwned>(
    request: RequestBuilder,
    limit: usize,
) -> Result<T, OidcError> {
    let mut response = request
        .header(header::ACCEPT, "application/json, application/jwk-set+json")
        .send()
        .await
        .map_err(|_| OidcError::Http)?;
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(OidcError::InvalidResponse);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(limit));
    while let Some(chunk) = response.chunk().await.map_err(|_| OidcError::Http)? {
        if chunk.len() > limit - body.len() {
            return Err(OidcError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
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

fn valid_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CONFIG_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::{
        rsa::{KeyPair, KeySize},
        signature::{KeyPair as _, RSA_PKCS1_SHA256},
    };
    use serde_json::{Value, json};
    use url::form_urlencoded::{Serializer, parse};

    const ISSUER: &str = "https://idp.example.test";
    const REDIRECT: &str = "https://console.example.test/oidc/example";
    const CLIENT_ID: &str = "console";
    const NONCE: &str = "test-nonce";
    const TRUSTED_ACR: &str = "urn:example:strong";

    fn config() -> ProviderConfig {
        ProviderConfig {
            issuer: ISSUER.into(),
            authorization_endpoint: format!("{ISSUER}/authorize"),
            token_endpoint: format!("{ISSUER}/token"),
            jwks_uri: format!("{ISSUER}/jwks"),
            client_id: CLIENT_ID.into(),
            trusted_acr: TRUSTED_ACR.into(),
            redirect_uri: REDIRECT.into(),
            authentication: ClientAuthentication::Public,
            require_response_issuer: true,
            admin: None,
            ca_pem: None,
        }
    }

    pub(crate) fn sso_client(origin: &Origin) -> OidcClient {
        OidcClient::new(ProviderConfig {
            redirect_uri: format!("{}{CALLBACK_PATH}", origin.value),
            admin: Some(AdminPolicy {
                role_claim: "roles".into(),
                admin_role: "admin".into(),
                auditor_role: None,
                organization: "Example".into(),
            }),
            ..config()
        })
        .unwrap()
    }

    fn query(pairs: &[(&str, &str)]) -> String {
        let mut serializer = Serializer::new(String::new());
        serializer.extend_pairs(pairs.iter().copied());
        serializer.finish()
    }

    #[test]
    fn stored_login_requires_the_initiating_state_and_an_intact_ciphertext() {
        let client = OidcClient::new(config()).unwrap();
        let login = client.begin(false, false).unwrap();
        let state = login.pending.state();
        let encoded = client.seal_pending(&login.pending).unwrap();
        let restored = client.open_pending(state, encoded.clone()).unwrap();
        assert!(verify_slices_are_equal(restored.state().as_bytes(), state.as_bytes()).is_ok());
        assert!(
            client
                .open_pending("another-state", encoded.clone())
                .is_err()
        );
        let mut tampered = encoded;
        tampered[NONCE_LEN] ^= 1;
        assert!(client.open_pending(state, tampered).is_err());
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
        let client = OidcClient::new(config()).unwrap();
        let start = client.begin(false, false).unwrap();
        let other = client.begin(true, true).unwrap();
        assert!(start.pending.state != other.pending.state);
        assert!(start.pending.nonce != other.pending.nonce);
        assert!(start.pending.verifier != other.pending.verifier);

        let location = Url::parse(start.location.expose_secret()).unwrap();
        let params: std::collections::HashMap<_, _> = location.query_pairs().collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["response_mode"], "query");
        assert_eq!(params["scope"], "openid");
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
        let client = OidcClient::new(config).unwrap();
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
        let client = OidcClient::new(config()).unwrap();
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
        changed.trusted_acr = "urn:example:new-policy".into();
        let changed = OidcClient::new(changed).unwrap();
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
        reason = "invalid claims and role observations reuse one RSA fixture"
    )]
    fn verifies_signed_id_token_and_rejects_invalid_claims_and_signatures() {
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
            "iat": now, "exp": now + 300, "nonce": NONCE, "acr": TRUSTED_ACR,
            "email": "ignored@example.test", "amr": ["mfa"]
        });
        let header = json!({"kid": "key-1", "alg": "RS256"});
        let token = sign(&claims, &header, &pair);
        let kid = signing_key_id(&token).unwrap();
        let key = verification_key(&keys, kid.as_deref()).unwrap();
        let config = config();
        let identity = verify_id_token(&token, &key, &config, NONCE, now, now, false).unwrap();
        assert_eq!(identity.issuer, ISSUER);
        assert_eq!(identity.subject, "CaseSensitive-1");
        assert!(matches!(identity.role, FederatedRole::Member));
        assert!(identity.privileged_until.is_none());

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
                verify_id_token(&token, &key, &config, NONCE, now, now, false).is_err(),
                "{claim}"
            );
        }
        for claim in ["nonce", "acr"] {
            let mut missing_claim = claims.clone();
            missing_claim.as_object_mut().unwrap().remove(claim);
            let token = sign(&missing_claim, &header, &pair);
            assert!(
                verify_id_token(&token, &key, &config, NONCE, now, now, false).is_err(),
                "{claim}"
            );
        }

        let bad_signer = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let token = sign(&claims, &header, &bad_signer);
        assert!(verify_id_token(&token, &key, &config, NONCE, now, now, false).is_err());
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

        let mut config = config;
        config.admin = Some(AdminPolicy {
            role_claim: "sinete_roles".into(),
            admin_role: "sinete-admin".into(),
            auditor_role: Some("sinete-auditor".into()),
            organization: "Sample Org".into(),
        });
        let mut claims = claims;
        claims["auth_time"] = json!(now);
        let verify = |claims: &Value| {
            verify_id_token(
                &sign(claims, &header, &pair),
                &key,
                &config,
                NONCE,
                now,
                now,
                false,
            )
        };
        assert!(verify(&claims).unwrap().privileged_until.is_none());
        let verify_reauth = |claims: &Value| {
            verify_id_token(
                &sign(claims, &header, &pair),
                &key,
                &config,
                NONCE,
                now,
                now,
                true,
            )
        };
        assert!(matches!(
            verify_reauth(&claims).unwrap().role,
            FederatedRole::Member
        ));
        claims["auth_time"] = json!(now - 6);
        assert!(verify_reauth(&claims).is_err());
        claims["auth_time"] = json!(now);
        claims["sinete_roles"] = json!(["Sinete-Admin"]);
        assert!(verify(&claims).unwrap().privileged_until.is_none());
        claims["sinete_roles"] = json!(["sinete-auditor"]);
        let auditor = verify(&claims).unwrap();
        assert!(matches!(auditor.role, FederatedRole::Auditor));
        assert_eq!(
            auditor.privileged_until,
            Some(i64::try_from(now + PRIVILEGED_TTL).unwrap())
        );
        claims["auth_time"] = json!(now - 3);
        assert_eq!(
            verify(&claims).unwrap().privileged_until,
            Some(i64::try_from(now - 3 + PRIVILEGED_TTL).unwrap())
        );
        claims["auth_time"] = json!(now - 6);
        assert!(verify(&claims).unwrap().privileged_until.is_none());
        assert!(verify_reauth(&claims).is_err());
        claims["auth_time"] = json!(now);
        claims["sinete_roles"] = json!(["sinete-auditor", "sinete-admin"]);
        assert!(matches!(
            verify(&claims).unwrap().role,
            FederatedRole::Administrator
        ));
        claims["sinete_roles"] = json!("sinete-admin");
        assert!(verify(&claims).is_err());
        claims["sinete_roles"] = json!(["sinete-admin", 0]);
        assert!(verify(&claims).is_err());
        claims["sinete_roles"] = json!(["sinete-admin"]);
        claims["auth_time"] = json!(now - 6);
        assert!(verify(&claims).unwrap().privileged_until.is_none());
        assert!(verify_reauth(&claims).is_err());
    }
}
