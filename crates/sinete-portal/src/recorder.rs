//! Recording of proxied sessions, requests and responses.
//!
//! The proxy opens a [`SessionRecorder`] for each tunnel
//! ([`RequestRecorder::open_session`]) before it serves anything in it, and
//! awaits [`SessionRecorder::record_request`] before it forwards a request.
//! If either fails, nothing is forwarded (fail closed). Response bodies are
//! streamed to the browser through a bounded tee
//! ([`crate::proxy::tee`]); what it captured is handed to
//! [`SessionRecorder::record_response_body`] once the body ends (or the
//! browser goes away), with a `truncated` flag if the body was longer than
//! the limit.
//!
//! The production recorder is [`crate::ledger::LedgerRecorder`]: metadata in
//! the ledger, bodies encrypted into `content_staging`.
//!
//! Credentials never reach a record in clear: the values of `Cookie`,
//! `Set-Cookie`, `Authorization` and `Proxy-Authorization` are replaced by
//! their SHA-256, so the history can still show that two requests carried
//! the same session without holding the session itself. Bodies may hold
//! credentials (login forms); they are only ever stored encrypted.
//!
//! Records implement neither `Debug` nor `Serialize`: the request target,
//! headers and bodies may carry personal data and must not end up in logs.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use bytes::Bytes;
use http::HeaderMap;
use uuid::Uuid;

use crate::identity::DeviceIdentity;
use crate::signer::BoxFuture;
use sinete_packs::apps::{AppId, CertificateId};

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

    /// Wraps an existing id (read back from a record).
    #[must_use]
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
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

/// A tunnel, as recorded when it opens.
#[derive(Clone)]
pub struct SessionInfo {
    /// Session id.
    pub session: SessionId,
    /// Application.
    pub app: AppId,
    /// Portal host.
    pub host: String,
    /// False for an unlisted host in observation mode.
    pub listed: bool,
    /// The application runs in observation mode.
    pub observation: bool,
    /// Ledger actor (from the session verifier).
    pub actor: String,
    /// The device.
    pub device: DeviceIdentity,
    /// Source address of the PC.
    pub source_ip: Option<IpAddr>,
    /// Trace id (also sent to the vault).
    pub trace_id: String,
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
    /// The whole body (bounded by the proxy's request limit).
    pub body: Bytes,
    /// Lowercase hex SHA-256 of the body.
    pub body_sha256: String,
    /// Body length in bytes.
    pub body_len: u64,
    /// Certificate the tunnel authenticates with, if any.
    pub certificate: Option<CertificateId>,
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

/// A response body, as captured by the tee after it was streamed.
#[derive(Clone)]
pub struct ResponseBodyRecord {
    /// The response this body belongs to.
    pub response: ResponseRecord,
    /// The captured bytes: the whole body, or its first
    /// `max_recorded_response_body` bytes if `truncated`.
    pub captured: Bytes,
    /// Bytes streamed to the browser in total.
    pub body_len: u64,
    /// Lowercase hex SHA-256 of all streamed bytes (not only the captured
    /// ones).
    pub body_sha256: String,
    /// The body was longer than the capture limit.
    pub truncated: bool,
    /// The body ended normally (false: upstream error or browser gone).
    pub complete: bool,
}

/// How a tunnel ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSummary {
    /// Requests seen in the tunnel (forwarded or not).
    pub requests: u64,
}

/// Why a record could not be written.
#[derive(Debug, thiserror::Error)]
#[error("recording failed: {0}")]
pub struct RecordError(pub String);

/// Opens the recording of each tunnel. Implementations must only return
/// `Ok` once the session-opened record is durable.
pub trait RequestRecorder: Send + Sync + 'static {
    /// Records that a tunnel opened. The proxy serves nothing in the tunnel
    /// unless this succeeds.
    fn open_session<'a>(
        &'a self,
        session: &'a SessionInfo,
    ) -> BoxFuture<'a, Result<Arc<dyn SessionRecorder>, RecordError>>;
}

/// The recording of one tunnel. Implementations must only return `Ok` once
/// the record is durable.
pub trait SessionRecorder: Send + Sync + 'static {
    /// Records a request. The proxy forwards it only after `Ok`.
    fn record_request<'a>(
        &'a self,
        record: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>>;

    /// Records a response head. The proxy returns it to the browser only
    /// after `Ok`.
    fn record_response<'a>(
        &'a self,
        record: &'a ResponseRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>>;

    /// Records a response body after it was streamed. Failures can only be
    /// logged: the bytes already reached the browser.
    fn record_response_body(
        &self,
        record: ResponseBodyRecord,
    ) -> BoxFuture<'_, Result<(), RecordError>>;

    /// Records that the tunnel closed.
    fn close(&self, summary: SessionSummary) -> BoxFuture<'_, Result<(), RecordError>>;
}

/// Lowercase hex of `data`.
#[must_use]
pub fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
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

#[derive(Default)]
struct MemoryLog {
    sessions: Vec<SessionInfo>,
    closed: Vec<(SessionId, SessionSummary)>,
    requests: Vec<RequestRecord>,
    responses: Vec<ResponseRecord>,
    bodies: Vec<ResponseBodyRecord>,
}

/// A recorder that keeps records in memory, unencrypted. **Tests and
/// development only**: nothing is durable.
#[derive(Default)]
pub struct MemoryRecorder {
    log: Arc<Mutex<MemoryLog>>,
}

struct MemorySession {
    id: SessionId,
    log: Arc<Mutex<MemoryLog>>,
}

fn poisoned<T>(_: T) -> RecordError {
    RecordError("lock poisoned".into())
}

impl MemoryRecorder {
    /// An empty recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read<T>(&self, f: impl FnOnce(&MemoryLog) -> T) -> Option<T> {
        self.log.lock().ok().map(|log| f(&log))
    }

    /// Sessions opened so far.
    #[must_use]
    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.read(|l| l.sessions.clone()).unwrap_or_default()
    }

    /// Sessions closed so far.
    #[must_use]
    pub fn closed(&self) -> Vec<(SessionId, SessionSummary)> {
        self.read(|l| l.closed.clone()).unwrap_or_default()
    }

    /// Requests recorded so far.
    #[must_use]
    pub fn requests(&self) -> Vec<RequestRecord> {
        self.read(|l| l.requests.clone()).unwrap_or_default()
    }

    /// Responses recorded so far.
    #[must_use]
    pub fn responses(&self) -> Vec<ResponseRecord> {
        self.read(|l| l.responses.clone()).unwrap_or_default()
    }

    /// Response bodies recorded so far.
    #[must_use]
    pub fn bodies(&self) -> Vec<ResponseBodyRecord> {
        self.read(|l| l.bodies.clone()).unwrap_or_default()
    }
}

impl RequestRecorder for MemoryRecorder {
    fn open_session<'a>(
        &'a self,
        session: &'a SessionInfo,
    ) -> BoxFuture<'a, Result<Arc<dyn SessionRecorder>, RecordError>> {
        Box::pin(async move {
            self.log
                .lock()
                .map_err(poisoned)?
                .sessions
                .push(session.clone());
            Ok(Arc::new(MemorySession {
                id: session.session,
                log: Arc::clone(&self.log),
            }) as Arc<dyn SessionRecorder>)
        })
    }
}

impl SessionRecorder for MemorySession {
    fn record_request<'a>(
        &'a self,
        record: &'a RequestRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            self.log
                .lock()
                .map_err(poisoned)?
                .requests
                .push(record.clone());
            Ok(())
        })
    }

    fn record_response<'a>(
        &'a self,
        record: &'a ResponseRecord,
    ) -> BoxFuture<'a, Result<(), RecordError>> {
        Box::pin(async move {
            self.log
                .lock()
                .map_err(poisoned)?
                .responses
                .push(record.clone());
            Ok(())
        })
    }

    fn record_response_body(
        &self,
        record: ResponseBodyRecord,
    ) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            self.log.lock().map_err(poisoned)?.bodies.push(record);
            Ok(())
        })
    }

    fn close(&self, summary: SessionSummary) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            self.log
                .lock()
                .map_err(poisoned)?
                .closed
                .push((self.id, summary));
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
