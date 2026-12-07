use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::Config;
use crate::ui::AccessPage;

/// The name of the session cookie. The Vault sets it (`__Host-` prefix, so only
/// over HTTPS); the console only reads it.
const SESSION_COOKIE: &str = "__Host-sinete-session";

/// An error configuring or using console authentication.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// The configured application pack is unreadable or invalid.
    #[error("invalid console application pack")]
    ApplicationPack,
    /// The public origin is absent or is not a canonical HTTPS origin.
    #[error("configure public_origin as a canonical HTTPS origin")]
    Origin,
    /// The custody gateway URLs or mutual TLS configuration are invalid or missing.
    #[error(
        "configure console.custody_gateway with delete_url and session_url (private HTTPS URLs ending in /a1/delete and /internal/login/session), ca_path, cert_path and key_path (the CA bundle and the client identity)"
    )]
    CustodyGateway,
    /// `console.release_cache_dir` is not an absolute path to an existing directory.
    #[error("console.release_cache_dir must be an absolute path to an existing directory")]
    ReleaseCacheDir,
    /// `console.application_ids` names an application the pack lacks, or twice.
    #[error("console.application_ids must name each application of console.application_pack once")]
    ApplicationIds,
    /// The approval quorum is outside the range every process shares.
    #[error("console.usage_approval_quorum must be between 1 and 10")]
    ApprovalQuorum,
    /// A request field did not meet the input rules.
    #[error("invalid input")]
    Input,
    /// The record is already present or has changed.
    #[error("the record is already present or has changed")]
    Conflict,
    #[doc(hidden)]
    #[error("a valid grant, ceremony or login is required")]
    Unauthorized,
    #[doc(hidden)]
    #[error("the operation is not allowed")]
    Forbidden,
    #[doc(hidden)]
    #[error("confirm your identity to continue this operation")]
    AssuranceRequired,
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
            Self::Input => StatusCode::BAD_REQUEST,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden | Self::AssuranceRequired => StatusCode::FORBIDDEN,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if status == StatusCode::SERVICE_UNAVAILABLE {
            tracing::warn!("console session source unavailable");
        }
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self, "console authentication operation failed");
        }
        let needs_confirmation = matches!(self, Self::AssuranceRequired);
        let mut response = (status, self.to_string()).into_response();
        if needs_confirmation {
            response
                .extensions_mut()
                .insert(AccessPage::AssuranceRequired);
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
}

impl Origin {
    pub(crate) fn from_config(config: &Config) -> Result<Self, AuthError> {
        let value = config.origin.as_deref().ok_or(AuthError::Origin)?;
        let uri = value.parse::<Uri>().map_err(|_| AuthError::Origin)?;
        let authority = uri.authority().ok_or(AuthError::Origin)?;
        let host = authority.host();
        let port = authority.port_u16();
        let canonical = match port {
            Some(port) if port != 443 => format!("https://{host}:{port}"),
            _ => format!("https://{host}"),
        };
        if uri.scheme_str() != Some("https")
            || value != canonical
            || matches!(port, Some(0))
            || !is_dns_name(host)
            || (host.ends_with(".localhost") && config.tls.is_none())
        {
            return Err(AuthError::Origin);
        }
        Ok(Self {
            value: value.to_owned(),
            rp_id: host.to_owned(),
        })
    }

    pub(crate) fn accepts(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        origins
            .next()
            .is_some_and(|origin| origin.as_bytes() == self.value.as_bytes())
            && origins.next().is_none()
    }

    /// The SHA-256 of the session cookie of the request, if it carries exactly
    /// one well-formed one. The console never sets the cookie: the Vault does.
    #[allow(
        clippy::unused_self,
        reason = "the cookie name no longer depends on the origin; callers keep asking it"
    )]
    pub(crate) fn cookie_hash(&self, headers: &HeaderMap) -> Option<Vec<u8>> {
        let mut tokens = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|cookies| cookies.split(';'))
            .filter_map(|cookie| cookie.trim().split_once('='))
            .filter(|(key, _)| *key == SESSION_COOKIE)
            .map(|(_, value)| value);
        let value = tokens.next()?;
        if tokens.next().is_some() {
            return None;
        }
        proof_hash(value).ok()
    }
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
    Ok(digest::digest(&SHA256, proof.as_bytes()).as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_is_a_canonical_https_origin_and_plain_http_is_refused() {
        for bad in [
            "http://localhost:7403",
            "http://console.example.test",
            "https://localhost:7403",
            "https://console.example.test/",
            "https://console.example.test:443",
        ] {
            let config = Config {
                origin: Some(bad.to_owned()),
                ..Config::default()
            };
            assert!(
                matches!(Origin::from_config(&config), Err(AuthError::Origin)),
                "{bad}"
            );
        }
        let config = Config {
            origin: Some("https://console.example.test:7443".to_owned()),
            ..Config::default()
        };
        assert!(Origin::from_config(&config).is_ok());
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
    fn localhost_subdomain_requires_native_tls() {
        let mut config = Config {
            origin: Some("https://console.localhost:7443".to_owned()),
            tls: Some(crate::TlsConfig {
                cert_path: "cert.pem".into(),
                key_path: "key.pem".into(),
            }),
            ..Config::default()
        };
        assert!(Origin::from_config(&config).is_ok());
        config.tls = None;
        assert!(Origin::from_config(&config).is_err());
    }

    #[test]
    fn the_session_cookie_is_read_only_when_exactly_one_well_formed_value_is_present() {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let token = new_proof().unwrap();
        let value = secrecy::ExposeSecret::expose_secret(&token).to_owned();
        let with = |cookie: String| {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
            headers
        };
        let expected = proof_hash(&value).unwrap();
        assert_eq!(
            origin.cookie_hash(&with(format!("__Host-sinete-session={value}"))),
            Some(expected.clone())
        );
        assert_eq!(
            origin.cookie_hash(&with(format!("a=b; __Host-sinete-session={value}; c=d"))),
            Some(expected)
        );
        for (case, cookie) in [
            format!("sinete-dev-session={value}"),
            format!("__Host-sinete-session={value}; __Host-sinete-session={value}"),
            "__Host-sinete-session=not-a-token".to_owned(),
            format!("__Host-sinete-session={}", value.to_uppercase()),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(origin.cookie_hash(&with(cookie)).is_none(), "case {case}");
        }
        assert!(origin.cookie_hash(&HeaderMap::new()).is_none());
    }
}
