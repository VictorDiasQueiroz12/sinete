//! Endpoint URLs and the guarded fetch of discovery and key documents.

use reqwest::{RequestBuilder, Url, header};
use url::Host;

use super::{MAX_CONFIG_BYTES, OidcError};
use crate::login::fetch::{FetchError, FetchGuard, GuardedClient};

/// Builds the guarded HTTP client, trusting only `ca_pem` if one is given.
pub(super) fn guarded_client(
    fetch: &FetchGuard,
    ca_pem: Option<&[u8]>,
) -> Result<GuardedClient, OidcError> {
    fetch.client(ca_pem).map_err(|error| match error {
        FetchError::InvalidCa => OidcError::InvalidConfig,
        _ => OidcError::Http,
    })
}

/// Fetches a JSON document through the guard and parses it.
pub(super) async fn fetch_json<T: serde::de::DeserializeOwned>(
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

pub(super) fn https_url(value: &str) -> Result<Url, OidcError> {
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
pub(super) fn fetch_url(value: &str) -> Result<Url, OidcError> {
    let url = https_url(value)?;
    match url.host() {
        Some(Host::Domain(_)) => Ok(url),
        _ => Err(OidcError::InvalidConfig),
    }
}
