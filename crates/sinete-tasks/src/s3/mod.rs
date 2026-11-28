//! A minimal S3 client: `PutObject` with Object Lock in compliance mode and
//! `GetObjectLockConfiguration`, signed with [`sigv4`] over [`HttpClient`].
//!
//! Every PUT carries:
//!
//! - `x-amz-object-lock-mode: COMPLIANCE` and
//!   `x-amz-object-lock-retain-until-date`, so not even the bucket owner can
//!   delete or overwrite the version before that date;
//! - `x-amz-content-sha256` (signed) and `x-amz-checksum-sha256`, so S3
//!   rejects a body that changed in transit (S3 requires an integrity
//!   checksum on Object Lock uploads).
//!
//! The PUT counts as confirmed only on a 2xx response; if S3 echoes a
//! SHA-256 checksum, it must equal ours.

pub mod sigv4;

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::http::{HttpClient, HttpError};
pub use sigv4::Credentials;

/// Why an S3 call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum S3Error {
    /// Transport failure.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// Signing failed.
    #[error(transparent)]
    Sign(#[from] sigv4::SigV4Error),
    /// S3 answered with an error status.
    #[error("S3 returned {status} {code}")]
    Status {
        /// HTTP status.
        status: u16,
        /// The S3 error code (`<Code>`), if any.
        code: String,
    },
    /// S3 stored a different checksum than we sent.
    #[error("S3 checksum does not match the uploaded content")]
    ChecksumMismatch,
    /// The configuration cannot form a valid request.
    #[error("invalid S3 configuration: {0}")]
    Config(&'static str),
}

/// Where and how to reach the bucket.
#[derive(Clone)]
pub struct S3Config {
    /// Endpoint, for example `https://s3.sa-east-1.amazonaws.com`.
    pub endpoint: Uri,
    /// Region used in the signature, for example `sa-east-1`.
    pub region: String,
    /// The bucket (created beforehand with Object Lock enabled).
    pub bucket: String,
    /// Path-style URLs (`endpoint/bucket/key`), needed by most
    /// S3-compatible servers; otherwise virtual-hosted (`bucket.endpoint`).
    pub path_style: bool,
    /// Credentials.
    pub credentials: Credentials,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// A confirmed PUT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutOutcome {
    /// The version id S3 assigned (Object Lock buckets are versioned).
    pub version_id: Option<String>,
}

/// The S3 client.
#[derive(Clone, Debug)]
pub struct S3Client {
    http: HttpClient,
    config: S3Config,
}

impl S3Client {
    /// A client for `config` over `http`.
    ///
    /// # Errors
    ///
    /// [`S3Error::Config`] if the endpoint has no scheme or host, or the
    /// bucket name is empty or contains `/`.
    pub fn new(http: HttpClient, config: S3Config) -> Result<Self, S3Error> {
        if config.endpoint.scheme().is_none() || config.endpoint.host().is_none() {
            return Err(S3Error::Config("endpoint must be an absolute URL"));
        }
        if config.bucket.is_empty() || config.bucket.contains('/') {
            return Err(S3Error::Config("invalid bucket name"));
        }
        Ok(Self { http, config })
    }

    /// The bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.config.bucket
    }

    fn url(&self, key: Option<&str>, query: Option<&str>) -> Result<(Uri, String), S3Error> {
        let ep = &self.config.endpoint;
        let scheme = ep.scheme_str().unwrap_or("https");
        let authority = ep
            .authority()
            .ok_or(S3Error::Config("endpoint has no host"))?
            .as_str();
        let base = ep.path().trim_end_matches('/');
        let key = key.map(|k| sigv4::uri_encode(k, true)).unwrap_or_default();
        let (host, path) = if self.config.path_style {
            let bucket = sigv4::uri_encode(&self.config.bucket, false);
            (authority.to_owned(), format!("{base}/{bucket}/{key}"))
        } else {
            (
                format!("{}.{authority}", self.config.bucket),
                format!("{base}/{key}"),
            )
        };
        let path = match query {
            Some(q) => format!("{path}?{q}"),
            None => path,
        };
        let uri = format!("{scheme}://{host}{path}")
            .parse::<Uri>()
            .map_err(|_| S3Error::Config("cannot build URL"))?;
        Ok((uri, host))
    }

    async fn send(
        &self,
        method: Method,
        uri: Uri,
        host: &str,
        mut headers: HeaderMap,
        body: Bytes,
        payload_sha256: &str,
    ) -> Result<http::Response<Bytes>, S3Error> {
        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(host).map_err(|_| S3Error::Config("host"))?,
        );
        sigv4::sign(
            &method,
            &uri,
            &mut headers,
            payload_sha256,
            &self.config.credentials,
            &self.config.region,
            "s3",
            OffsetDateTime::now_utc(),
        )?;
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(body)
            .map_err(|_| S3Error::Config("request"))?;
        *req.headers_mut() = headers;
        Ok(self.http.send(req).await?)
    }

    /// Whether the bucket reports Object Lock enabled
    /// (`GetObjectLockConfiguration`). A bucket without an Object Lock
    /// configuration yields `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Transport failures and error statuses other than "not found".
    pub async fn object_lock_enabled(&self) -> Result<bool, S3Error> {
        let (uri, host) = self.url(None, Some("object-lock="))?;
        let resp = self
            .send(
                Method::GET,
                uri,
                &host,
                HeaderMap::new(),
                Bytes::new(),
                sigv4::EMPTY_SHA256,
            )
            .await?;
        let body = String::from_utf8_lossy(resp.body());
        if resp.status() == StatusCode::NOT_FOUND
            && error_code(&body) == "ObjectLockConfigurationNotFoundError"
        {
            return Ok(false);
        }
        if !resp.status().is_success() {
            return Err(status_error(resp.status(), &body));
        }
        let compact: String = body.split_whitespace().collect();
        Ok(compact.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"))
    }

    /// Stores `body` under `key`, locked in compliance mode until
    /// `retain_until`. `sha256` must be the SHA-256 of `body`; the caller
    /// checks it (S3 checks it again).
    ///
    /// # Errors
    ///
    /// Transport failures, error statuses and checksum mismatches. Only
    /// `Ok` means the object is stored.
    pub async fn put_locked(
        &self,
        key: &str,
        body: Bytes,
        sha256: &[u8; 32],
        content_type: &str,
        retain_until: OffsetDateTime,
    ) -> Result<PutOutcome, S3Error> {
        if key.is_empty() {
            return Err(S3Error::Config("empty object key"));
        }
        let (uri, host) = self.url(Some(key), None)?;
        let checksum = B64.encode(sha256);
        let until = retain_until
            .to_offset(time::UtcOffset::UTC)
            .replace_nanosecond(0)
            .unwrap_or(retain_until)
            .format(&Rfc3339)
            .map_err(|_| S3Error::Config("retain-until date"))?;
        let mut headers = HeaderMap::new();
        let hv = |v: &str| HeaderValue::from_str(v).map_err(|_| S3Error::Config("header value"));
        headers.insert(http::header::CONTENT_TYPE, hv(content_type)?);
        headers.insert("x-amz-checksum-sha256", hv(&checksum)?);
        headers.insert(
            "x-amz-object-lock-mode",
            HeaderValue::from_static("COMPLIANCE"),
        );
        headers.insert("x-amz-object-lock-retain-until-date", hv(&until)?);
        let resp = self
            .send(Method::PUT, uri, &host, headers, body, &sigv4::hex(sha256))
            .await?;
        if !resp.status().is_success() {
            return Err(status_error(
                resp.status(),
                &String::from_utf8_lossy(resp.body()),
            ));
        }
        if let Some(echo) = resp.headers().get("x-amz-checksum-sha256")
            && echo.as_bytes() != checksum.as_bytes()
        {
            return Err(S3Error::ChecksumMismatch);
        }
        Ok(PutOutcome {
            version_id: resp
                .headers()
                .get("x-amz-version-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        })
    }
}

fn error_code(body: &str) -> &str {
    body.split_once("<Code>")
        .and_then(|(_, rest)| rest.split_once("</Code>"))
        .map_or("", |(code, _)| code.trim())
}

fn status_error(status: StatusCode, body: &str) -> S3Error {
    let code: String = error_code(body)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    S3Error::Status {
        status: status.as_u16(),
        code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::TlsOptions;
    use secrecy::SecretString;

    fn client(path_style: bool) -> S3Client {
        S3Client::new(
            HttpClient::new(&TlsOptions::default()).unwrap(),
            S3Config {
                endpoint: "https://s3.sa-east-1.amazonaws.com".parse().unwrap(),
                region: "sa-east-1".into(),
                bucket: "sinete-audit".into(),
                path_style,
                credentials: Credentials {
                    access_key_id: "AKID".into(),
                    secret_access_key: SecretString::from("SECRETKEY"),
                    session_token: None,
                },
            },
        )
        .unwrap()
    }

    #[test]
    fn urls_are_built_and_keys_encoded() {
        let (u, h) = client(true).url(Some("a b/c.bin"), None).unwrap();
        assert_eq!(
            u.to_string(),
            "https://s3.sa-east-1.amazonaws.com/sinete-audit/a%20b/c.bin"
        );
        assert_eq!(h, "s3.sa-east-1.amazonaws.com");
        let (u, h) = client(false).url(None, Some("object-lock=")).unwrap();
        assert_eq!(
            u.to_string(),
            "https://sinete-audit.s3.sa-east-1.amazonaws.com/?object-lock="
        );
        assert_eq!(h, "sinete-audit.s3.sa-east-1.amazonaws.com");
    }

    #[test]
    fn config_debug_hides_the_secret() {
        let shown = format!("{:?}", client(true));
        assert!(!shown.contains("SECRETKEY"), "{shown}");
    }

    #[test]
    fn error_codes_are_extracted_and_sanitized() {
        assert_eq!(
            error_code("<Error><Code>AccessDenied</Code></Error>"),
            "AccessDenied"
        );
        let e = status_error(StatusCode::FORBIDDEN, "<Code>Bad\nCode<script></Code>");
        assert!(matches!(e, S3Error::Status { status: 403, code } if code == "BadCodescript"));
    }
}
