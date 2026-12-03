//! RFC 3161 transport: [`TsaClient`] sends a DER `TimeStampReq` and returns
//! the DER `TimeStampResp`; [`HttpTsaClient`] does it over HTTPS
//! (`application/timestamp-query`, RFC 3161 section 3.4). Verification is
//! always done by the caller with `sinete_core::tsa::verify_response`.

use bytes::Bytes;
use http::{Request, Uri, header};

use crate::BoxFuture;
use crate::http::{HttpClient, HttpError};

/// Why the TSA could not be reached.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TsaClientError {
    /// Transport failure.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The TSA answered with an HTTP error or the wrong content type.
    #[error("TSA answered HTTP {0}")]
    Status(u16),
}

/// Sends time-stamp requests.
pub trait TsaClient: Send + Sync {
    /// Sends `request` (DER) and returns the response (DER), unverified.
    fn timestamp(&self, request: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TsaClientError>>;
}

/// A TSA reached over HTTPS.
#[derive(Clone, Debug)]
pub struct HttpTsaClient {
    http: HttpClient,
    url: Uri,
}

impl HttpTsaClient {
    /// Responses larger than this are rejected (tokens are a few KiB).
    pub const MAX_RESPONSE: usize = 64 * 1024;

    /// A client posting to `url`.
    #[must_use]
    pub fn new(http: HttpClient, url: Uri) -> Self {
        Self {
            http: http.with_max_response(Self::MAX_RESPONSE),
            url,
        }
    }
}

impl TsaClient for HttpTsaClient {
    fn timestamp(&self, request: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TsaClientError>> {
        Box::pin(async move {
            let req = Request::post(self.url.clone())
                .header(header::CONTENT_TYPE, "application/timestamp-query")
                .header(header::ACCEPT, "application/timestamp-reply")
                .body(Bytes::from(request))
                .map_err(|_| HttpError::InvalidUrl("TSA URL"))?;
            let resp = self.http.send(req).await?;
            let ct_ok = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/timestamp-reply"));
            if !resp.status().is_success() || !ct_ok {
                return Err(TsaClientError::Status(resp.status().as_u16()));
            }
            Ok(resp.into_body().to_vec())
        })
    }
}
