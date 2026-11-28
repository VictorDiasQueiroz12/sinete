//! OIDC single sign-on: authorization code flow with PKCE (ADR 0006).
//!
//! Implemented on aws-lc-rs and the console's own HTTPS client: the
//! `openidconnect` crate would pull in `ring` through its HTTP and JOSE
//! dependencies, which the workspace forbids.
//!
//! # Flow
//!
//! 1. `GET /login/oidc` draws `state`, `nonce` and a PKCE `code_verifier`
//!    (32 random bytes each), stores them server side under the SHA-256 of a
//!    new pre-auth cookie (`__Host-sinete_oidc`, `SameSite=Lax` so it comes
//!    back on the provider's top-level redirect, ten minutes), and redirects
//!    to the provider with `code_challenge = BASE64URL(SHA-256(verifier))`,
//!    `code_challenge_method=S256` (never `plain`).
//! 2. `GET /login/oidc/callback` takes (and deletes) that state, compares
//!    `state` in constant time, exchanges the code at the token endpoint with
//!    the verifier, and validates the ID token: signature with a key from the
//!    provider's JWKS (`RS256` or `ES256` only; `none`, HMAC and anything
//!    else are refused, and so are tokens with `crit`), `iss` exactly the
//!    configured issuer, `aud` containing our client id (and `azp` equal to
//!    it when present or when there are several audiences), `exp`, `nbf`,
//!    `iat` (not in the future, not older than `max_auth_age_secs`) with 60 s
//!    of skew, and `nonce` equal to ours.
//! 3. The person is found by `(iss, sub)`, never by e-mail; unknown people
//!    are provisioned only if `jit_provisioning` is on and the e-mail is
//!    verified and not used by another account. Group claims are mapped to
//!    Sinete groups through `group_map` (unmapped values are ignored); they
//!    never grant the administrator role, which only a local membership
//!    does.
//! 4. If `amr`/`acr` prove multi-factor authentication the session is
//!    authenticated; otherwise the person must also present a Sinete passkey
//!    or TOTP code, as after a password.
//!
//! Discovery and the JWKS are cached for an hour; an unknown `kid` refreshes
//! the JWKS at most once a minute (key rotation without a restart, without
//! letting tokens with random `kid`s hammer the provider).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::auth::normalize_email;
use crate::auth::webauthn::{b64, unb64};
use crate::http_client::{HttpClient, url_escape};
use crate::store::{constant_time_eq, sha256};

/// Accepted clock skew.
pub const SKEW_SECS: i64 = 60;
/// How long discovery and the JWKS are cached.
pub const CACHE_TTL: Duration = Duration::from_secs(3600);
/// Least time between two JWKS refreshes caused by an unknown `kid`.
pub const JWKS_REFRESH_MIN: Duration = Duration::from_secs(60);

fn default_scopes() -> Vec<String> {
    ["openid", "email", "profile"].map(String::from).to_vec()
}

fn default_groups_claim() -> String {
    "groups".to_owned()
}

fn default_algs() -> Vec<String> {
    vec!["RS256".to_owned(), "ES256".to_owned()]
}

fn default_mfa_amr() -> Vec<String> {
    vec!["mfa".to_owned()]
}

const fn default_max_auth_age() -> u64 {
    600
}

/// OIDC settings, the `[console.oidc]` table of `sinete.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Issuer identifier, exactly as in the provider's discovery document
    /// (`https://...`).
    pub issuer: String,
    /// Client id registered at the provider.
    pub client_id: String,
    /// File holding the client secret (`client_secret_basic`). Without it
    /// the console is a public client protected by PKCE only.
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    /// Redirect URI registered at the provider. Default:
    /// `{public_origin}/login/oidc/callback`.
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// Scopes requested.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Claim holding the person's groups.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Provider group value → Sinete group name. Unmapped values are
    /// ignored.
    #[serde(default)]
    pub group_map: BTreeMap<String, String>,
    /// `amr` values that prove multi-factor authentication (RFC 8176). Two
    /// distinct factor families in `amr` (for example `pwd` and `otp`) count
    /// as well.
    #[serde(default = "default_mfa_amr")]
    pub mfa_amr: Vec<String>,
    /// `acr` values that prove multi-factor authentication.
    #[serde(default)]
    pub mfa_acr: Vec<String>,
    /// Create unknown people on their first login. Off by default.
    #[serde(default)]
    pub jit_provisioning: bool,
    /// Organization new people are created in.
    #[serde(default)]
    pub organization: Option<String>,
    /// Accepted ID token algorithms; a subset of `RS256` and `ES256`.
    #[serde(default = "default_algs")]
    pub algorithms: Vec<String>,
    /// Extra CA (PEM) trusted for the provider's TLS.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Oldest `iat` accepted, in seconds.
    #[serde(default = "default_max_auth_age")]
    pub max_auth_age_secs: u64,
}

/// Why SSO failed. Logged for operators; users see a generic message.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// Fetching discovery, the JWKS or the token failed.
    #[error("identity provider request failed: {0}")]
    Http(String),
    /// The discovery document or JWKS is invalid or for another issuer.
    #[error("invalid provider metadata: {0}")]
    Metadata(&'static str),
    /// The token endpoint refused the code.
    #[error("token exchange refused (HTTP {0})")]
    Token(u16),
    /// The ID token is malformed.
    #[error("malformed ID token")]
    Malformed,
    /// Algorithm not allowed, or no matching key.
    #[error("ID token algorithm or key not accepted")]
    Algorithm,
    /// The signature does not verify.
    #[error("ID token signature does not verify")]
    Signature,
    /// A claim is wrong (named, never its value).
    #[error("ID token claim {0} not accepted")]
    Claim(&'static str),
    /// The configuration is invalid.
    #[error("invalid OIDC configuration: {0}")]
    Config(&'static str),
}

/// The provider's discovery document (the fields used).
#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    /// `issuer`.
    pub issuer: String,
    /// `authorization_endpoint`.
    pub authorization_endpoint: String,
    /// `token_endpoint`.
    pub token_endpoint: String,
    /// `jwks_uri`.
    pub jwks_uri: String,
}

/// One key of a JWKS.
#[derive(Clone, Debug, Deserialize)]
pub struct Jwk {
    /// `kty`.
    pub kty: String,
    /// `kid`.
    #[serde(default)]
    pub kid: Option<String>,
    /// `use`.
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    /// `alg`.
    #[serde(default)]
    pub alg: Option<String>,
    /// RSA modulus.
    #[serde(default)]
    pub n: Option<String>,
    /// RSA exponent.
    #[serde(default)]
    pub e: Option<String>,
    /// EC curve.
    #[serde(default)]
    pub crv: Option<String>,
    /// EC x.
    #[serde(default)]
    pub x: Option<String>,
    /// EC y.
    #[serde(default)]
    pub y: Option<String>,
}

/// A JWKS.
#[derive(Clone, Debug, Deserialize)]
pub struct Jwks {
    /// `keys`.
    pub keys: Vec<Jwk>,
}

/// Validated claims of an ID token.
#[derive(Clone, Debug)]
pub struct IdClaims {
    /// `iss`.
    pub issuer: String,
    /// `sub`.
    pub subject: String,
    /// `email`, normalized.
    pub email: Option<String>,
    /// `email_verified`.
    pub email_verified: Option<bool>,
    /// `name`.
    pub name: Option<String>,
    /// Sinete groups mapped from the group claim.
    pub groups: Vec<String>,
    /// Whether `amr`/`acr` prove multi-factor authentication.
    pub mfa: bool,
}

/// What the redirect to the provider needs, kept server side.
pub struct AuthRequest {
    /// Where to send the browser.
    pub url: String,
    /// `state` (raw bytes).
    pub state: [u8; 32],
    /// `nonce` (raw bytes).
    pub nonce: [u8; 32],
    /// PKCE verifier (base64url of 32 random bytes).
    pub code_verifier: SecretString,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Default)]
struct Cache {
    discovery: Option<(Discovery, Instant)>,
    jwks: Option<(Jwks, Instant)>,
    last_forced: Option<Instant>,
}

/// An OIDC relying party for one provider.
pub struct OidcClient {
    config: OidcConfig,
    redirect_uri: String,
    client_secret: Option<SecretString>,
    http: Arc<dyn HttpClient>,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for OidcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcClient")
            .field("issuer", &self.config.issuer)
            .field("client_id", &self.config.client_id)
            .finish_non_exhaustive()
    }
}

impl OidcClient {
    /// A client for `config`, redirecting back to `public_origin` unless
    /// `redirect_uri` is set. The client secret is passed already read.
    ///
    /// # Errors
    ///
    /// [`OidcError::Config`] for a non-https issuer or redirect URI, or an
    /// algorithm outside `RS256`/`ES256`.
    pub fn new(
        config: OidcConfig,
        public_origin: &str,
        client_secret: Option<SecretString>,
        http: Arc<dyn HttpClient>,
    ) -> Result<Self, OidcError> {
        if !config.issuer.starts_with("https://") {
            return Err(OidcError::Config("issuer must be https"));
        }
        if config.client_id.is_empty() {
            return Err(OidcError::Config("client_id is empty"));
        }
        if config.algorithms.is_empty()
            || config
                .algorithms
                .iter()
                .any(|a| a != "RS256" && a != "ES256")
        {
            return Err(OidcError::Config("algorithms must be RS256 and/or ES256"));
        }
        let redirect_uri = config
            .redirect_uri
            .clone()
            .unwrap_or_else(|| format!("{public_origin}/login/oidc/callback"));
        if !redirect_uri.starts_with("https://") {
            return Err(OidcError::Config("redirect_uri must be https"));
        }
        Ok(Self {
            config,
            redirect_uri,
            client_secret,
            http,
            cache: Mutex::new(Cache::default()),
        })
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    async fn fetch_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T, OidcError> {
        let res = self
            .http
            .get(url)
            .await
            .map_err(|e| OidcError::Http(e.to_string()))?;
        if res.status != 200 {
            return Err(OidcError::Http(format!("HTTP {}", res.status)));
        }
        serde_json::from_slice(&res.body).map_err(|_| OidcError::Metadata("not valid JSON"))
    }

    /// The discovery document, cached.
    ///
    /// # Errors
    ///
    /// Fetch failures, or a document for another issuer or with non-https
    /// endpoints.
    pub async fn discovery(&self) -> Result<Discovery, OidcError> {
        let mut cache = self.cache.lock().await;
        if let Some((d, at)) = &cache.discovery
            && at.elapsed() < CACHE_TTL
        {
            return Ok(d.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let d: Discovery = self.fetch_json(&url).await?;
        if d.issuer != self.config.issuer {
            return Err(OidcError::Metadata(
                "issuer does not match the configuration",
            ));
        }
        for endpoint in [&d.authorization_endpoint, &d.token_endpoint, &d.jwks_uri] {
            if !endpoint.starts_with("https://") {
                return Err(OidcError::Metadata("endpoints must be https"));
            }
        }
        cache.discovery = Some((d.clone(), Instant::now()));
        Ok(d)
    }

    async fn jwks(&self, force: bool) -> Result<Jwks, OidcError> {
        let jwks_uri = self.discovery().await?.jwks_uri;
        let mut cache = self.cache.lock().await;
        let fresh = cache
            .jwks
            .as_ref()
            .filter(|(_, at)| at.elapsed() < CACHE_TTL)
            .map(|(k, _)| k.clone());
        let may_force = cache
            .last_forced
            .is_none_or(|t| t.elapsed() >= JWKS_REFRESH_MIN);
        match fresh {
            Some(keys) if !force || !may_force => return Ok(keys),
            _ => {}
        }
        let keys: Jwks = self.fetch_json(&jwks_uri).await?;
        if force {
            cache.last_forced = Some(Instant::now());
        }
        cache.jwks = Some((keys.clone(), Instant::now()));
        Ok(keys)
    }

    /// Draws state, nonce and verifier and builds the authorization URL.
    ///
    /// # Errors
    ///
    /// Discovery failures, or the random number generator failing.
    pub async fn begin(&self) -> Result<AuthRequest, OidcError> {
        let d = self.discovery().await?;
        let mut state = [0u8; 32];
        let mut nonce = [0u8; 32];
        let mut verifier = zeroize::Zeroizing::new([0u8; 32]);
        for buf in [&mut state[..], &mut nonce[..], &mut verifier[..]] {
            crate::store::fill_random(buf)
                .map_err(|_| OidcError::Config("random number generator failed"))?;
        }
        let code_verifier = SecretString::from(b64(verifier.as_ref()));
        let challenge = b64(&sha256(code_verifier.expose_secret().as_bytes()));
        let scope = self.config.scopes.join(" ");
        let query = [
            ("response_type", "code"),
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("scope", scope.as_str()),
            ("state", &b64(&state)),
            ("nonce", &b64(&nonce)),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]
        .iter()
        .map(|(k, v)| format!("{k}={}", url_escape(v)))
        .collect::<Vec<_>>()
        .join("&");
        let sep = if d.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        Ok(AuthRequest {
            url: format!("{}{sep}{query}", d.authorization_endpoint),
            state,
            nonce,
            code_verifier,
        })
    }

    /// Exchanges an authorization code and validates the ID token against
    /// `nonce`, at `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Any failed exchange or validation step.
    pub async fn complete(
        &self,
        code: &str,
        code_verifier: &SecretString,
        nonce: &[u8; 32],
        now: i64,
    ) -> Result<IdClaims, OidcError> {
        let d = self.discovery().await?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("code_verifier", code_verifier.expose_secret()),
        ];
        let basic = self
            .client_secret
            .as_ref()
            .map(|s| (self.config.client_id.as_str(), s));
        let res = self
            .http
            .post_form(&d.token_endpoint, &form, basic)
            .await
            .map_err(|e| OidcError::Http(e.to_string()))?;
        if res.status != 200 {
            return Err(OidcError::Token(res.status));
        }
        let token: TokenResponse =
            serde_json::from_slice(&res.body).map_err(|_| OidcError::Malformed)?;
        let id_token = SecretString::from(token.id_token);
        self.validate(id_token.expose_secret(), nonce, now).await
    }

    /// Validates an ID token (signature and claims).
    ///
    /// # Errors
    ///
    /// Any failed check.
    pub async fn validate(
        &self,
        token: &str,
        nonce: &[u8; 32],
        now: i64,
    ) -> Result<IdClaims, OidcError> {
        let parts: Vec<&str> = token.split('.').collect();
        let [h, p, s] = parts.as_slice() else {
            return Err(OidcError::Malformed);
        };
        let header: Value = serde_json::from_slice(&unb64(h).map_err(|_| OidcError::Malformed)?)
            .map_err(|_| OidcError::Malformed)?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(OidcError::Malformed)?;
        if header.get("crit").is_some() || !self.config.algorithms.iter().any(|a| a == alg) {
            return Err(OidcError::Algorithm);
        }
        let kid = header.get("kid").and_then(Value::as_str);
        let signed = format!("{h}.{p}");
        let signature = unb64(s).map_err(|_| OidcError::Malformed)?;

        let mut keys = self.jwks(false).await?;
        if select_key(&keys, alg, kid).is_none() {
            keys = self.jwks(true).await?;
        }
        let key = select_key(&keys, alg, kid).ok_or(OidcError::Algorithm)?;
        verify_signature(alg, key, signed.as_bytes(), &signature)?;

        let claims: Value = serde_json::from_slice(&unb64(p).map_err(|_| OidcError::Malformed)?)
            .map_err(|_| OidcError::Malformed)?;
        self.check_claims(&claims, nonce, now)
    }

    fn check_claims(&self, c: &Value, nonce: &[u8; 32], now: i64) -> Result<IdClaims, OidcError> {
        let str_claim = |k: &str| c.get(k).and_then(Value::as_str);
        let num = |k: &str| c.get(k).and_then(Value::as_i64);

        if str_claim("iss") != Some(self.config.issuer.as_str()) {
            return Err(OidcError::Claim("iss"));
        }
        let client = self.config.client_id.as_str();
        let audiences: Vec<&str> = match c.get("aud") {
            Some(Value::String(a)) => vec![a.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => return Err(OidcError::Claim("aud")),
        };
        if !audiences.contains(&client) {
            return Err(OidcError::Claim("aud"));
        }
        match str_claim("azp") {
            Some(azp) if azp != client => return Err(OidcError::Claim("azp")),
            None if audiences.len() > 1 => return Err(OidcError::Claim("azp")),
            _ => {}
        }
        let exp = num("exp").ok_or(OidcError::Claim("exp"))?;
        if now >= exp.saturating_add(SKEW_SECS) {
            return Err(OidcError::Claim("exp"));
        }
        let iat = num("iat").ok_or(OidcError::Claim("iat"))?;
        let max_age = i64::try_from(self.config.max_auth_age_secs).unwrap_or(i64::MAX);
        if iat > now.saturating_add(SKEW_SECS) || now.saturating_sub(iat) > max_age {
            return Err(OidcError::Claim("iat"));
        }
        if let Some(nbf) = c.get("nbf") {
            let nbf = nbf.as_i64().ok_or(OidcError::Claim("nbf"))?;
            if nbf > now.saturating_add(SKEW_SECS) {
                return Err(OidcError::Claim("nbf"));
            }
        }
        let expected = b64(nonce);
        let got = str_claim("nonce").ok_or(OidcError::Claim("nonce"))?;
        if !constant_time_eq(got.as_bytes(), expected.as_bytes()) {
            return Err(OidcError::Claim("nonce"));
        }
        let subject = str_claim("sub")
            .filter(|s| !s.is_empty() && s.len() <= 255)
            .ok_or(OidcError::Claim("sub"))?;

        let groups = match c.get(&self.config.groups_claim) {
            Some(Value::Array(values)) => {
                let mut mapped: Vec<String> = values
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|g| self.config.group_map.get(g).cloned())
                    .collect();
                mapped.sort();
                mapped.dedup();
                mapped
            }
            _ => Vec::new(),
        };
        Ok(IdClaims {
            issuer: self.config.issuer.clone(),
            subject: subject.to_owned(),
            email: str_claim("email").map(normalize_email),
            email_verified: c.get("email_verified").and_then(Value::as_bool),
            name: str_claim("name").map(|n| n.chars().take(200).collect()),
            groups,
            mfa: self.proves_mfa(c),
        })
    }

    fn proves_mfa(&self, c: &Value) -> bool {
        let amr: Vec<&str> = c
            .get("amr")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if amr
            .iter()
            .any(|v| self.config.mfa_amr.iter().any(|m| m == v))
        {
            return true;
        }
        // RFC 8176 values by factor family: knowledge, possession, inherence.
        let family = |v: &str| match v {
            "pwd" | "pin" | "kba" => Some(0),
            "hwk" | "swk" | "otp" | "sms" | "tel" | "sc" => Some(1),
            "fpt" | "face" | "iris" | "retina" | "vbm" | "bio" => Some(2),
            _ => None,
        };
        let mut seen = [false; 3];
        for v in &amr {
            if let Some(f) = family(v) {
                seen[f] = true;
            }
        }
        if seen.iter().filter(|s| **s).count() >= 2 {
            return true;
        }
        c.get("acr")
            .and_then(Value::as_str)
            .is_some_and(|acr| self.config.mfa_acr.iter().any(|m| m == acr))
    }
}

fn select_key<'a>(keys: &'a Jwks, alg: &str, kid: Option<&str>) -> Option<&'a Jwk> {
    let kty = match alg {
        "RS256" => "RSA",
        "ES256" => "EC",
        _ => return None,
    };
    let candidates: Vec<&Jwk> = keys
        .keys
        .iter()
        .filter(|k| k.kty == kty)
        .filter(|k| k.use_.as_deref().is_none_or(|u| u == "sig"))
        .filter(|k| k.alg.as_deref().is_none_or(|a| a == alg))
        .collect();
    match kid {
        Some(kid) => candidates
            .into_iter()
            .find(|k| k.kid.as_deref() == Some(kid)),
        None if candidates.len() == 1 => candidates.into_iter().next(),
        None => None,
    }
}

fn verify_signature(
    alg: &str,
    key: &Jwk,
    message: &[u8],
    signature: &[u8],
) -> Result<(), OidcError> {
    let field = |v: &Option<String>| {
        v.as_deref()
            .ok_or(OidcError::Algorithm)
            .and_then(|s| unb64(s).map_err(|_| OidcError::Algorithm))
    };
    match alg {
        "RS256" => {
            let components = RsaPublicKeyComponents {
                n: field(&key.n)?,
                e: field(&key.e)?,
            };
            components
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .map_err(|_| OidcError::Signature)
        }
        "ES256" => {
            if key.crv.as_deref() != Some("P-256") {
                return Err(OidcError::Algorithm);
            }
            let (x, y) = (field(&key.x)?, field(&key.y)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(OidcError::Algorithm);
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .map_err(|_| OidcError::Signature)
        }
        _ => Err(OidcError::Algorithm),
    }
}
