//! The authorization request (PKCE, state, nonce, `max_age`, `acr_values`) and the
//! callback query it comes back in.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{digest, rand};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use url::form_urlencoded;
use zeroize::Zeroizing;

use super::{LOGIN_TTL, OidcClient, OidcError, PendingLogin, rules};

pub(super) const MAX_QUERY_BYTES: usize = 16 * 1024;

pub(super) const SECRET_ENCODED_LEN: usize = 43;

/// A prepared browser redirect and its associated server-side transaction.
pub(crate) struct AuthorizationRequest {
    /// Redirect location containing state and nonce. Forward it without logging.
    pub(crate) location: SecretString,
    /// Transaction to store against the initiating browser session and state.
    pub(crate) pending: PendingLogin,
}

/// Parsed authorization query. It carries an untrusted code and state.
pub(crate) struct Callback {
    pub(super) state: SecretString,
    pub(super) code: Option<SecretString>,
    pub(super) issuer: Option<String>,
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
                .is_some_and(|code| !rules::valid_code(code.expose_secret()))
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

impl OidcClient {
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
}

pub(super) fn unix_now() -> Result<u64, OidcError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| OidcError::Clock)
}

pub(super) fn random_value() -> Result<String, OidcError> {
    let mut bytes = Zeroizing::new([0; 32]);
    rand::fill(&mut bytes[..]).map_err(|_| OidcError::Randomness)?;
    Ok(URL_SAFE_NO_PAD.encode(&bytes[..]))
}

pub(super) fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()).as_ref())
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}
