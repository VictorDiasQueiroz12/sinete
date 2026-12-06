use std::net::SocketAddr;

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{Config, ui::AccessPage};

pub(crate) const SESSION_SECONDS: i64 = 8 * 60 * 60;
pub(crate) const CEREMONY_SECONDS: i64 = 120;
pub(crate) const INVITE_SECONDS: i64 = 24 * 60 * 60;

/// An error configuring or using console authentication.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// The configured application pack is unreadable or invalid.
    #[error("invalid console application pack")]
    ApplicationPack,
    /// The public origin is absent, invalid or unsafe for the listener.
    #[error(
        "configure a canonical HTTPS console origin or explicitly enable localhost development"
    )]
    Origin,
    /// The custody gateway URL or mutual TLS configuration is invalid.
    #[error(
        "configure console.custody_gateway with a private HTTPS deletion URL, CA and client identity"
    )]
    CustodyGateway,
    /// The custody gateway needs a single exact HTTPS public origin for both services.
    #[error(
        "console.custody_gateway requires an HTTPS console.origin and a matching or omitted console.vault_origin"
    )]
    CustodyGatewayOrigin,
    /// SSO-only mode requires an enabled OIDC provider and an explicit role mapping.
    #[error("configure a valid OIDC provider and administrator role for SSO-only mode")]
    RequiredSso,
    /// The configured issuer could not provide valid discovery metadata.
    #[error("cannot validate OIDC discovery; check the issuer, HTTPS CA and endpoint metadata")]
    SsoDiscovery,
    /// The policy file does not match the active database revision.
    #[error("the mounted OIDC policy is inactive; check policy-status and the mounted policy")]
    InactiveSsoPolicy,
    /// An initialized installation keeps its public origin and organization name.
    #[error("SSO policy activation requires the installed console origin and organization name")]
    SsoInstallationMismatch,
    /// An administrator or organization name did not meet the input rules.
    #[error("invalid organization, username or display name")]
    Input,
    /// The bootstrap, account or invitation is already present or has changed.
    #[error("the requested bootstrap, account or invitation is already present or has changed")]
    Conflict,
    #[doc(hidden)]
    #[error("a valid grant, ceremony or login is required")]
    Unauthorized,
    #[doc(hidden)]
    #[error("the operation is not allowed")]
    Forbidden,
    #[doc(hidden)]
    #[error("this identity has not been granted access to Sinete")]
    AdmissionDenied,
    #[doc(hidden)]
    #[error("an administrator must initialize this installation")]
    BootstrapRoleRequired,
    #[doc(hidden)]
    #[error("your provider must confirm the configured authentication level to sign in")]
    LoginAssuranceRequired,
    #[doc(hidden)]
    #[error("confirm your identity to continue this operation")]
    AssuranceRequired,
    #[doc(hidden)]
    #[error("this sign-in attempt expired or was already used")]
    OidcAttemptExpired,
    #[doc(hidden)]
    #[error("the sign-in response from your provider could not be accepted")]
    OidcFailed,
    #[doc(hidden)]
    #[error("confirm your identity using the same account")]
    OidcAccountMismatch,
    /// A legacy configuration attempts to opt out of required SSO.
    #[error("local console authentication is disabled; remove console.sso_only = false")]
    LocalAuthDisabled,
    #[doc(hidden)]
    #[error("unable to generate a secure random value")]
    Random,
    #[doc(hidden)]
    #[error("console authentication storage failed")]
    Storage,
    #[doc(hidden)]
    #[error("console audit write failed")]
    Audit,
    #[doc(hidden)]
    #[error("console authentication data could not be encoded or decoded")]
    Data,
    /// The configured session source did not answer; the visitor is not signed out.
    #[error("the session service is unavailable")]
    Unavailable,
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        if matches!(error, sqlx::Error::Database(ref db) if db.is_unique_violation()) {
            Self::Conflict
        } else {
            Self::Storage
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Input | Self::OidcFailed => StatusCode::BAD_REQUEST,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Unauthorized | Self::OidcAttemptExpired => StatusCode::UNAUTHORIZED,
            Self::Forbidden
            | Self::AdmissionDenied
            | Self::BootstrapRoleRequired
            | Self::LoginAssuranceRequired
            | Self::AssuranceRequired
            | Self::OidcAccountMismatch => StatusCode::FORBIDDEN,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if status == StatusCode::SERVICE_UNAVAILABLE {
            tracing::warn!("console session source unavailable");
        }
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self, "console authentication operation failed");
        }
        let page = match self {
            Self::AdmissionDenied => Some(AccessPage::AdmissionDenied),
            Self::BootstrapRoleRequired => Some(AccessPage::BootstrapRoleRequired),
            Self::LoginAssuranceRequired => Some(AccessPage::LoginAssuranceRequired),
            Self::AssuranceRequired => Some(AccessPage::AssuranceRequired),
            Self::OidcAttemptExpired => Some(AccessPage::OidcAttemptExpired),
            Self::OidcFailed => Some(AccessPage::OidcFailed),
            Self::OidcAccountMismatch => Some(AccessPage::OidcAccountMismatch),
            _ => None,
        };
        let needs_confirmation = matches!(self, Self::AssuranceRequired);
        let mut response = (status, self.to_string()).into_response();
        if let Some(page) = page {
            response.extensions_mut().insert(page);
        }
        if needs_confirmation {
            response.headers_mut().insert(
                "x-sinete-auth-result",
                HeaderValue::from_static("assurance-required"),
            );
        }
        response
    }
}

/// Whether the browser says a state-changing request comes from this origin.
///
/// Every `Sec-Fetch-Site` value other than `same-origin` (`cross-site`,
/// `same-site`, `none`) is refused, as are repeated headers where any one
/// differs. A request without the header passes this check: non-browser
/// clients such as the desktop app do not send it, and the exact `Origin`
/// check still applies to browser writes.
pub(crate) fn fetch_site_allows(headers: &HeaderMap) -> bool {
    headers
        .get_all("sec-fetch-site")
        .iter()
        .all(|value| value.as_bytes() == b"same-origin")
}

#[derive(Clone)]
pub(crate) struct Origin {
    pub(crate) value: String,
    pub(crate) rp_id: String,
    secure: bool,
}

impl Origin {
    pub(crate) fn is_secure(&self) -> bool {
        self.secure
    }

    pub(crate) fn from_config(config: &Config) -> Result<Self, AuthError> {
        let value = config.origin.as_deref().ok_or(AuthError::Origin)?;
        let uri = value.parse::<Uri>().map_err(|_| AuthError::Origin)?;
        let authority = uri.authority().ok_or(AuthError::Origin)?;
        let host = authority.host();
        let scheme = uri.scheme_str().ok_or(AuthError::Origin)?;
        let secure = scheme == "https";
        let port = authority.port_u16();
        let default_port = if secure { 443 } else { 80 };
        let canonical = match port {
            Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
            _ => format!("{scheme}://{host}"),
        };
        if value != canonical || matches!(port, Some(0)) {
            return Err(AuthError::Origin);
        }
        if host == "localhost" {
            if !local_origin_allowed(config.listen, scheme, port, config.allow_insecure_loopback) {
                return Err(AuthError::Origin);
            }
        } else if !secure
            || !is_dns_name(host)
            || (host.ends_with(".localhost") && !(config.sso_only && config.tls.is_some()))
        {
            return Err(AuthError::Origin);
        }
        Ok(Self {
            value: value.to_owned(),
            rp_id: host.to_owned(),
            secure,
        })
    }

    pub(crate) fn accepts(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        origins
            .next()
            .is_some_and(|origin| origin.as_bytes() == self.value.as_bytes())
            && origins.next().is_none()
    }

    fn cookie_name(&self, kind: CookieKind) -> &'static str {
        match (self.secure, kind) {
            (true, CookieKind::Session) => "__Host-sinete-session",
            (true, CookieKind::Ceremony) => "__Host-sinete-ceremony",
            (_, CookieKind::Oidc) => "__Host-sinete-oidc",
            (false, CookieKind::Session) => "sinete-dev-session",
            (false, CookieKind::Ceremony) => "sinete-dev-ceremony",
        }
    }

    pub(crate) fn cookie_hash(&self, headers: &HeaderMap, kind: CookieKind) -> Option<Vec<u8>> {
        let name = self.cookie_name(kind);
        if matches!(kind, CookieKind::Oidc) && !self.secure {
            return None;
        }
        let mut tokens = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|cookies| cookies.split(';'))
            .filter_map(|cookie| cookie.trim().split_once('='))
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| value);
        let value = tokens.next()?;
        if tokens.next().is_some() {
            return None;
        }
        proof_hash(value).ok()
    }

    pub(crate) fn cookie(
        &self,
        kind: CookieKind,
        proof: Option<&SecretString>,
    ) -> Result<HeaderValue, AuthError> {
        if matches!(kind, CookieKind::Oidc) && !self.secure {
            return Err(AuthError::Origin);
        }
        let (value, max_age) = match proof {
            Some(proof) => (proof.expose_secret(), kind.seconds()),
            None => ("", 0),
        };
        let name = self.cookie_name(kind);
        let secure = if self.secure { "; Secure" } else { "" };
        let same_site = if matches!(kind, CookieKind::Oidc) {
            "Lax"
        } else {
            "Strict"
        };
        let encoded = Zeroizing::new(format!(
            "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite={same_site}{secure}"
        ));
        let mut header = HeaderValue::from_str(&encoded).map_err(|_| AuthError::Data)?;
        header.set_sensitive(true);
        Ok(header)
    }
}

fn local_origin_allowed(
    listen: SocketAddr,
    scheme: &str,
    port: Option<u16>,
    enabled: bool,
) -> bool {
    enabled && scheme == "http" && listen.ip().is_loopback() && port.unwrap_or(80) == listen.port()
}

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

#[derive(Clone, Copy)]
pub(crate) enum CookieKind {
    Session,
    Ceremony,
    Oidc,
}

impl CookieKind {
    fn seconds(self) -> i64 {
        match self {
            Self::Session => SESSION_SECONDS,
            Self::Ceremony => CEREMONY_SECONDS,
            Self::Oidc => i64::from(crate::oidc::LOGIN_TTL),
        }
    }
}

pub(crate) fn new_proof() -> Result<SecretString, AuthError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut random = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *random)
        .map_err(|_| AuthError::Random)?;
    let mut encoded = String::with_capacity(64);
    for &byte in random.iter() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded.into())
}

pub(crate) fn proof_hash(proof: &str) -> Result<Vec<u8>, AuthError> {
    if proof.len() != 64
        || !proof
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AuthError::Unauthorized);
    }
    Ok(digest(&SHA256, proof.as_bytes()).as_ref().to_vec())
}

#[derive(Deserialize)]
pub(crate) struct AccountName {
    pub(crate) username: String,
    pub(crate) display_name: String,
}

impl AccountName {
    pub(crate) fn validate(&self) -> Result<(), AuthError> {
        let mut bytes = self.username.bytes();
        if self.username.len() > 64
            || !bytes
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err(AuthError::Input);
        }
        validate_name(&self.display_name)
    }
}

pub(crate) fn validate_name(value: &str) -> Result<(), AuthError> {
    if value.trim() == value
        && (1..=120).contains(&value.chars().count())
        && !value.chars().any(char::is_control)
    {
        Ok(())
    } else {
        Err(AuthError::Input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_an_explicit_loopback_origin_and_listener() {
        let mut config = Config {
            origin: Some("http://localhost:7403".to_owned()),
            ..Config::default()
        };
        assert!(matches!(
            Origin::from_config(&config),
            Err(AuthError::Origin)
        ));
        config.allow_insecure_loopback = true;
        assert!(Origin::from_config(&config).is_ok());
        config.listen.set_port(7404);
        assert!(matches!(
            Origin::from_config(&config),
            Err(AuthError::Origin)
        ));
        config.listen = "0.0.0.0:7403".parse().unwrap();
        assert!(matches!(
            Origin::from_config(&config),
            Err(AuthError::Origin)
        ));
    }

    #[test]
    fn fetch_metadata_must_say_same_origin_when_present() {
        let mut headers = HeaderMap::new();
        assert!(fetch_site_allows(&headers), "absent: non-browser client");
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(fetch_site_allows(&headers));
        for value in ["cross-site", "same-site", "none", "", "Same-Origin"] {
            headers.insert("sec-fetch-site", HeaderValue::from_str(value).unwrap());
            assert!(!fetch_site_allows(&headers), "{value:?}");
        }
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        headers.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(
            !fetch_site_allows(&headers),
            "a repeated header cannot hide a value"
        );
    }

    #[test]
    fn requires_one_exact_origin_for_browser_writes() {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let mut headers = HeaderMap::new();
        assert!(!origin.accepts(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://example.test"),
        );
        assert!(!origin.accepts(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.test"),
        );
        assert!(origin.accepts(&headers));
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://example.test"),
        );
        assert!(!origin.accepts(&headers));
    }

    #[test]
    fn localhost_subdomain_requires_sso_only_and_native_tls() {
        let mut config = Config {
            origin: Some("https://console.localhost:7443".to_owned()),
            sso_only: false,
            tls: Some(crate::TlsConfig {
                cert_path: "cert.pem".into(),
                key_path: "key.pem".into(),
            }),
            ..Config::default()
        };
        assert!(Origin::from_config(&config).is_err());
        config.sso_only = true;
        assert!(Origin::from_config(&config).is_ok());
        config.tls = None;
        assert!(Origin::from_config(&config).is_err());
    }

    #[test]
    fn https_cookies_are_host_only_and_sensitive() {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let token = new_proof().unwrap();
        let cookie = origin.cookie(CookieKind::Session, Some(&token)).unwrap();
        assert!(cookie.is_sensitive());
        assert!(
            cookie
                .to_str()
                .unwrap()
                .starts_with("__Host-sinete-session=")
        );
        assert!(cookie.to_str().unwrap().contains("; Path=/;"));
        assert!(
            cookie
                .to_str()
                .unwrap()
                .contains("; HttpOnly; SameSite=Strict; Secure")
        );
        assert!(!cookie.to_str().unwrap().contains("Domain="));

        let oidc = origin.cookie(CookieKind::Oidc, Some(&token)).unwrap();
        let value = oidc.to_str().unwrap();
        assert!(oidc.is_sensitive());
        assert!(value.starts_with("__Host-sinete-oidc="));
        assert!(value.contains("; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure"));

        let insecure = Origin::from_config(&Config {
            origin: Some("http://localhost:7403".to_owned()),
            allow_insecure_loopback: true,
            ..Config::default()
        })
        .unwrap();
        assert!(matches!(
            insecure.cookie(CookieKind::Oidc, Some(&token)),
            Err(AuthError::Origin)
        ));
    }
}
