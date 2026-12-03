//! Recorded portal sessions (the edge proxy's archive), for replay.
//!
//! Only metadata is readable here. Secrets such as cookies are stored as a
//! hash, never as a value, and request bodies stay encrypted until an
//! auditor's access request is approved.

use time::OffsetDateTime;

use crate::store::{BoxFuture, StoreError};

/// Kind of a timeline marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerKind {
    /// Login with the certificate.
    Login,
    /// A file was sent.
    Upload,
    /// Logout or end of the session.
    Logout,
}

/// A notable moment of the session.
#[derive(Clone, Debug)]
pub struct Marker {
    /// When.
    pub at: OffsetDateTime,
    /// What happened, briefly.
    pub label: String,
    /// Kind.
    pub kind: MarkerKind,
}

/// A recorded header value.
#[derive(Clone, Debug)]
pub enum RecordedValue {
    /// Stored as is.
    Text(String),
    /// Only the hex SHA-256 was stored; the value never was.
    Digest(String),
}

/// A recorded request header.
#[derive(Clone, Debug)]
pub struct RecordedHeader {
    /// Header name.
    pub name: String,
    /// Value or digest.
    pub value: RecordedValue,
}

/// Encrypted content sent with a request.
#[derive(Clone, Debug)]
pub struct EncryptedPayload {
    /// File name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Hex SHA-256 of the plaintext.
    pub sha256: String,
}

/// One request of a recorded session.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    /// Id within the session.
    pub id: String,
    /// When it was sent.
    pub at: OffsetDateTime,
    /// HTTP method.
    pub method: String,
    /// Path and query.
    pub path: String,
    /// Response status.
    pub status: u16,
    /// Response time in milliseconds.
    pub duration_ms: u32,
    /// Request headers as recorded.
    pub headers: Vec<RecordedHeader>,
    /// Encrypted body, if one was recorded.
    pub payload: Option<EncryptedPayload>,
}

/// A recorded session.
#[derive(Clone, Debug)]
pub struct RecordedSession {
    /// Session id, such as `s_8c1e`.
    pub id: String,
    /// Person.
    pub user: String,
    /// Application, such as "e-CAC".
    pub app: String,
    /// Certificate used.
    pub certificate: String,
    /// Device name.
    pub device: String,
    /// Start.
    pub started_at: OffsetDateTime,
    /// End, if finished.
    pub ended_at: Option<OffsetDateTime>,
    /// Total requests (the list may hold only the notable ones).
    pub request_count: u32,
    /// Files sent.
    pub files_sent: u32,
    /// Timeline markers.
    pub markers: Vec<Marker>,
    /// Requests, oldest first.
    pub requests: Vec<RecordedRequest>,
}

impl RecordedSession {
    /// Position of `at` in the session, 0.0-100.0.
    #[must_use]
    pub fn position(&self, at: OffsetDateTime) -> f64 {
        let end = self
            .ended_at
            .or_else(|| self.requests.last().map(|r| r.at))
            .unwrap_or(self.started_at);
        let total = (end - self.started_at).as_seconds_f64();
        if total <= 0.0 {
            return 0.0;
        }
        ((at - self.started_at).as_seconds_f64() / total * 100.0).clamp(0.0, 100.0)
    }
}

/// Reads recorded sessions. Implemented by `sinete-db` (metadata) and S3
/// (encrypted bodies).
pub trait SessionArchive: Send + Sync {
    /// Most recent sessions, newest first.
    fn recent(&self) -> BoxFuture<'_, Result<Vec<RecordedSession>, StoreError>>;

    /// One session by id.
    fn get<'a>(&'a self, id: &'a str)
    -> BoxFuture<'a, Result<Option<RecordedSession>, StoreError>>;
}

/// Fixed [`SessionArchive`] for tests and the demo.
#[derive(Clone, Debug, Default)]
pub struct InMemoryArchive {
    sessions: Vec<RecordedSession>,
}

impl InMemoryArchive {
    /// An archive with these sessions.
    #[must_use]
    pub fn new(sessions: Vec<RecordedSession>) -> Self {
        Self { sessions }
    }
}

impl SessionArchive for InMemoryArchive {
    fn recent(&self) -> BoxFuture<'_, Result<Vec<RecordedSession>, StoreError>> {
        let mut sessions = self.sessions.clone();
        sessions.sort_by_key(|s| std::cmp::Reverse(s.started_at));
        Box::pin(async move { Ok(sessions) })
    }

    fn get<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<RecordedSession>, StoreError>> {
        let found = self.sessions.iter().find(|s| s.id == id).cloned();
        Box::pin(async move { Ok(found) })
    }
}
