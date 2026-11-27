//! Recording of proxied requests and responses.
//!
//! The proxy awaits [`RequestRecorder::record_request`] before it forwards a
//! request. If recording fails, the request is not forwarded (fail closed).
//! The production recorder writes the record into the ledger in the same
//! transaction as the audit event; that lives with the vault/db work and
//! plugs in here.
//!
//! Credentials never reach a record: the values of `Cookie`, `Set-Cookie`,
//! `Authorization` and `Proxy-Authorization` are replaced by their SHA-256,
//! so the history can still show that two requests carried the same
//! session without holding the session itself.
//!
//! Records implement neither `Debug` nor `Serialize`: the request target
//! and headers may carry personal data and must not end up in logs.

use std::fmt::Write as _;
use std::sync::Mutex;

use aws_lc_rs::digest;
use http::HeaderMap;
use uuid::Uuid;

use crate::apps::AppId;
use crate::signer::BoxFuture;

/// Headers whose values are recorded only as a SHA-256.
pub const SENSITIVE_HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
];

/// Id of one proxied session (one browser tunnel). Version 7 UUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(Uuid);

impl SessionId {
    /// A new, time-ordered id.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// The underlying UUID.
    #[must_use]
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

/// A recorded header value.
#[derive(Clone, PartialEq, Eq)]
pub enum RecordedValue {
    /// The value as sent (lossy UTF-8).
    Plain(String),
    /// Lowercase hex SHA-256 of the raw value; used for credentials.
    Sha256(String),
}

/// One recorded header.
#[derive(Clone)]
pub struct RecordedHeader {
    /// Lowercase header name.
    pub name: String,
    /// The value, or its hash.
    pub value: RecordedValue,
}

/// A request, as recorded before it is forwarded.
#[derive(Clone)]
pub struct RequestRecord {
    /// Proxied session.
    pub session: SessionId,
    /// Position of the request in the session, from 0.
    pub sequence: u64,
    /// Application.
    pub app: AppId,
    /// Portal host.
    pub host: String,
    /// HTTP method.
    pub method: String,
    /// Path and query.
    pub target: String,
    /// Headers, credentials hashed.
    pub headers: Vec<RecordedHeader>,
    /// Lowercase hex SHA-256 of the body.
    pub body_sha256: String,
    /// Body length in bytes.
    pub body_len: u64,
}

/// A response, as recorded before it is returned to the browser.
#[derive(Clone)]
pub struct ResponseRecord {
    /// Proxied session.
    pub session: SessionId,
    /// Sequence of the request this answers.
    pub sequence: u64,
    /// Application.
    pub app: AppId,
    /// HTTP status code.
    pub status: u16,
    /// Headers, credentials (`Set-Cookie`) hashed.
    pub headers: Vec<RecordedHeader>,
}

/// Why a record could not be written.
#[derive(Debug, thiserror::Error)]
#[error("recording failed: {0}")]
pub struct RecordError(pub String);

/// Writes request and response records. Implementations must only return
/// `Ok` once the record is durable.
pub trait RequestRecorder: Send + Sync + 'static {
    /// Records a request. The proxy forwards it only after `Ok`.
    fn record_request<'a>(
        &'a self,
        record: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>>;

    /// Records a response. The proxy returns it to the browser only after
    /// `Ok`.
    fn record_response<'a>(
        &'a self,
        record: &'a ResponseRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>>;
}

/// Lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Turns headers into recorded headers, hashing [`SENSITIVE_HEADERS`].
#[must_use]
pub fn record_headers(headers: &HeaderMap) -> Vec<RecordedHeader> {
    headers
        .iter()
        .map(|(name, value)| {
            let name = name.as_str().to_owned();
            let value = if SENSITIVE_HEADERS.contains(&name.as_str()) {
                RecordedValue::Sha256(sha256_hex(value.as_bytes()))
            } else {
                RecordedValue::Plain(String::from_utf8_lossy(value.as_bytes()).into_owned())
            };
            RecordedHeader { name, value }
        })
        .collect()
}

/// A recorder that keeps records in memory. **Tests and development only**:
/// nothing is durable.
#[derive(Default)]
pub struct MemoryRecorder {
    requests: Mutex<Vec<RequestRecord>>,
    responses: Mutex<Vec<ResponseRecord>>,
}

impl MemoryRecorder {
    /// An empty recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests recorded so far.
    #[must_use]
    pub fn requests(&self) -> Vec<RequestRecord> {
        self.requests.lock().map(|r| r.clone()).unwrap_or_default()
    }

    /// Responses recorded so far.
    #[must_use]
    pub fn responses(&self) -> Vec<ResponseRecord> {
        self.responses.lock().map(|r| r.clone()).unwrap_or_default()
    }
}

impl RequestRecorder for MemoryRecorder {
    fn record_request<'a>(
        &'a self,
        record: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            self.requests
                .lock()
                .map_err(|_| RecordError("lock poisoned".into()))?
                .push(record.clone());
            Ok(())
        })
    }

    fn record_response<'a>(
        &'a self,
        record: &'a ResponseRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            self.responses
                .lock()
                .map_err(|_| RecordError("lock poisoned".into()))?
                .push(record.clone());
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn hashes_credentials_and_keeps_the_rest() {
        let mut h = HeaderMap::new();
        h.insert("cookie", HeaderValue::from_static("SESSION=s3cr3t"));
        h.insert("authorization", HeaderValue::from_static("Bearer tok"));
        h.insert("set-cookie", HeaderValue::from_static("a=b"));
        h.insert("proxy-authorization", HeaderValue::from_static("Basic x"));
        h.insert("accept", HeaderValue::from_static("text/html"));
        let recorded = record_headers(&h);
        for r in &recorded {
            match (r.name.as_str(), &r.value) {
                ("accept", RecordedValue::Plain(v)) => assert_eq!(v, "text/html"),
                ("cookie", RecordedValue::Sha256(v)) => {
                    assert_eq!(v, &sha256_hex(b"SESSION=s3cr3t"));
                }
                (
                    "authorization" | "set-cookie" | "proxy-authorization",
                    RecordedValue::Sha256(v),
                ) => {
                    assert_eq!(v.len(), 64);
                }
                (name, _) => panic!("unexpected recording of {name}"),
            }
        }
        assert_eq!(recorded.len(), 5);
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
