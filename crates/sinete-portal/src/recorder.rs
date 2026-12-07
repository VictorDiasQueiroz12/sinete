//! Recording of proxied sessions and exchanges: metadata only.
//!
//! The Edge never records the content of portal traffic (decision record
//! G13). Nothing of a body, a query string or a header reaches a record:
//! not stored, not hashed, not counted beyond a length. What is recorded for
//! each exchange is who (session, person, device), what (portal application,
//! host, method, path without query, the certificate that signed, if any),
//! and how it went (status, byte counts, start time, duration).
//!
//! The proxy opens a [`SessionRecorder`] for each tunnel
//! ([`RequestRecorder::open_session`]) before it serves anything in it, and
//! awaits [`SessionRecorder::record_request`] before it forwards a request.
//! If either fails, nothing is forwarded (fail closed). The exchange's
//! outcome ([`ExchangeRecord`]) is recorded once the response body has ended
//! (or the browser went away): the bytes already reached the browser by then,
//! so a failure there is logged, not enforced.
//!
//! The production recorder is [`crate::ledger::LedgerRecorder`]: one ledger
//! event per record.
//!
//! Records implement neither `Debug` nor `Serialize`: the path and the host
//! are browsing data and must not end up in logs.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use uuid::Uuid;

use crate::identity::DeviceIdentity;
use crate::signer::BoxFuture;
use sinete_packs::apps::{AppId, CertificateId};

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
    /// For a third-party pass-through host, the application's own host it
    /// serves; `None` for the application's own hosts. Recorded on every
    /// event of the session so the audit can tell the two apart.
    pub passthrough_for: Option<String>,
    /// Source address of the PC.
    pub source_ip: Option<IpAddr>,
    /// Trace id (also sent to the vault).
    pub trace_id: String,
}

/// A request, as recorded before it is forwarded. No header, no query
/// string and no body.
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
    /// Path without the query string and without path parameters
    /// (see [`recorded_path`]).
    pub path: String,
    /// Certificate the tunnel authenticates with, if any. The Vault's
    /// identifier binds the certificate version.
    pub certificate: Option<CertificateId>,
    /// When the request arrived, in milliseconds since the Unix epoch.
    pub started_unix_ms: u64,
}

/// How an exchange ended, as recorded once its response body is done.
#[derive(Clone)]
pub struct ExchangeRecord {
    /// Proxied session.
    pub session: SessionId,
    /// Sequence of the request this answers.
    pub sequence: u64,
    /// HTTP status code the browser got.
    pub status: u16,
    /// Bytes of request body sent to the portal.
    pub request_bytes: u64,
    /// Bytes of response body sent to the browser.
    pub response_bytes: u64,
    /// When the request arrived, in milliseconds since the Unix epoch.
    pub started_unix_ms: u64,
    /// Time from the request's arrival to the end of the response body.
    pub duration_ms: u64,
    /// The response body ended normally (false: the portal failed, the vault
    /// refused, or the browser went away).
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

    /// Records how an exchange ended, after its response was streamed.
    /// Failures can only be logged: the bytes already reached the browser.
    fn record_exchange(&self, record: ExchangeRecord) -> BoxFuture<'_, Result<(), RecordError>>;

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

/// Milliseconds since the Unix epoch (0 if the clock is before it).
#[must_use]
pub fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Longest path kept in a record, in bytes.
const MAX_RECORDED_PATH: usize = 2048;

/// The part of a request target that may be recorded: the path, without the
/// query string and without path parameters (`;name=value` on a segment,
/// where some servers carry the session id), cut at `MAX_RECORDED_PATH`
/// bytes.
#[must_use]
pub fn recorded_path(target: &str) -> String {
    let path = target.split(['?', '#']).next().unwrap_or("/");
    let mut out = String::with_capacity(path.len().min(MAX_RECORDED_PATH));
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(segment.split(';').next().unwrap_or_default());
    }
    if out.is_empty() {
        out.push('/');
    }
    let mut end = out.len().min(MAX_RECORDED_PATH);
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    out.truncate(end);
    out
}

#[derive(Default)]
struct MemoryLog {
    sessions: Vec<SessionInfo>,
    closed: Vec<(SessionId, SessionSummary)>,
    requests: Vec<RequestRecord>,
    exchanges: Vec<ExchangeRecord>,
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

    /// Exchange outcomes recorded so far.
    #[must_use]
    pub fn exchanges(&self) -> Vec<ExchangeRecord> {
        self.read(|l| l.exchanges.clone()).unwrap_or_default()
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

    fn record_exchange(&self, record: ExchangeRecord) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            self.log.lock().map_err(poisoned)?.exchanges.push(record);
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

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn recorded_path_drops_query_fragment_and_path_parameters() {
        for (target, path) in [
            ("/ecac/inicio?x=1", "/ecac/inicio"),
            ("/a/b;jsessionid=abc123/c?y=2#frag", "/a/b/c"),
            ("/login;jsessionid=abc", "/login"),
            ("/", "/"),
            ("", "/"),
            ("/a?b=/c", "/a"),
        ] {
            assert_eq!(recorded_path(target), path, "{target}");
        }
    }

    #[test]
    fn recorded_path_is_bounded_on_a_character_boundary() {
        let long = format!("/{}", "é".repeat(MAX_RECORDED_PATH));
        let path = recorded_path(&long);
        assert!(path.len() <= MAX_RECORDED_PATH);
        assert!(path.starts_with("/é"));
    }
}
