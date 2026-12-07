//! The token exchange and the verification of the ID token it returns: issuer,
//! audience, `azp`, nonce, `auth_time`, `acr`, admission and role.

use aws_lc_rs::constant_time;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::RequestBuilder;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use url::form_urlencoded;
use zeroize::Zeroizing;

use super::identity::{self, Audience, IdClaims};
use super::jwks::{self, KeySet};
use super::{
    Callback, ClientAuthentication, FederatedIdentity, FederatedRole, MAX_JWKS_BYTES, OidcClient,
    OidcError, PendingLogin, PrivilegedLease, ProviderConfig, VerifiedObservation, authorization,
    endpoints, rules,
};

const MAX_TOKEN_BYTES: usize = 16 * 1024;

const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct TokenResponse {
    id_token: SecretString,
    error: Option<SecretString>,
}

impl OidcClient {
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
        let code = self.check_callback(
            callback_uri,
            &pending,
            &callback,
            authorization::unix_now()?,
        )?;
        let request = self.token_request(code, &pending.verifier);
        let tokens: TokenResponse =
            endpoints::fetch_json(&self.http, request, MAX_TOKEN_RESPONSE_BYTES).await?;
        if tokens.error.is_some() {
            return Err(OidcError::InvalidResponse);
        }

        let id_token = tokens.id_token.expose_secret();
        let kid = signing_key_id(id_token)?;
        let keys: KeySet = endpoints::fetch_json(
            &self.http,
            self.http.get(self.jwks_uri.clone()),
            MAX_JWKS_BYTES,
        )
        .await?;
        let key = jwks::verification_key(&keys, kid.as_deref())?;
        let now = authorization::unix_now()?;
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

    pub(super) fn check_callback<'a>(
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

    pub(super) fn token_request(&self, code: &str, verifier: &str) -> RequestBuilder {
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

pub(super) fn signing_key_id(token: &str) -> Result<Option<String>, OidcError> {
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

pub(super) fn verify_id_token(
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
        || !identity::recent_issuance(claims.iat, requested_at)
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
    let confirmed_until = identity::confirmation_lease(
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
        .find(|value| rules::valid_name(value))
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
