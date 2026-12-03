//! Audit events.
//!
//! An [`AuditEvent`] is evidence: it must reach the ledger and nothing else.
//! The type deliberately implements neither `Debug`, `Display` nor
//! `Serialize`, so it cannot be passed to `tracing`, `format!` or a JSON
//! logger by mistake. The only way out is [`crate::ledger`].
//!
//! ```compile_fail
//! use sinete_core::{audit::{AuditEvent, EventKind}, id::ActorId};
//! let event = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("user:ana"));
//! let leaked = format!("{event:?}"); // does not compile: no Debug
//! ```
//!
//! ```compile_fail
//! use sinete_core::{audit::{AuditEvent, EventKind}, id::ActorId};
//! let event = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("user:ana"));
//! let leaked = format!("{event}"); // does not compile: no Display
//! ```

pub mod decode;

use crate::id::{ActorId, EventId};

/// What happened. The kind itself is not sensitive and can be logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventKind {
    /// A certificate signed something (TLS handshake, token or document).
    CertificateUsed,
    /// A policy denied a use of a certificate.
    PolicyDenied,
    /// A proxied session to a portal was opened.
    SessionOpened,
    /// One request inside a proxied session was forwarded.
    RequestForwarded,
    /// A rule, grant, import or revocation was applied.
    RuleChanged,
    /// Someone logged in to the console (or failed to).
    ConsoleLogin,
    /// Someone searched the history in the console.
    HistorySearched,
    /// Someone opened recorded session content.
    ContentRead,
    /// A report was exported.
    ReportExported,
    /// A Sinete process started.
    ProcessStarted,
    /// A proxied session to a portal was closed.
    SessionClosed,
    /// A portal response inside a proxied session was recorded.
    ResponseRecorded,
}

impl EventKind {
    /// Stable name used as the OpenTelemetry `event.name` when exported.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CertificateUsed => "sinete.certificate.used",
            Self::PolicyDenied => "sinete.policy.denied",
            Self::SessionOpened => "sinete.session.opened",
            Self::RequestForwarded => "sinete.request.forwarded",
            Self::RuleChanged => "sinete.rule.changed",
            Self::ConsoleLogin => "sinete.console.login",
            Self::HistorySearched => "sinete.history.searched",
            Self::ContentRead => "sinete.content.read",
            Self::ReportExported => "sinete.report.exported",
            Self::ProcessStarted => "sinete.process.started",
            Self::SessionClosed => "sinete.session.closed",
            Self::ResponseRecorded => "sinete.response.recorded",
        }
    }

    /// The kind whose [`name`](Self::name) is `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::CertificateUsed,
            Self::PolicyDenied,
            Self::SessionOpened,
            Self::RequestForwarded,
            Self::RuleChanged,
            Self::ConsoleLogin,
            Self::HistorySearched,
            Self::ContentRead,
            Self::ReportExported,
            Self::ProcessStarted,
        ]
        .into_iter()
        .find(|k| k.name() == name)
    }
}

/// One audit event, before it is written to the ledger.
///
/// Attributes are kept sorted by key so the canonical encoding is
/// deterministic regardless of insertion order.
pub struct AuditEvent {
    id: EventId,
    kind: EventKind,
    actor: ActorId,
    attributes: Vec<(&'static str, String)>,
}

impl AuditEvent {
    /// Starts an event of `kind` performed by `actor`.
    #[must_use]
    pub fn new(kind: EventKind, actor: ActorId) -> Self {
        Self {
            id: EventId::new(),
            kind,
            actor,
            attributes: Vec::new(),
        }
    }

    /// Adds an attribute. A repeated key replaces the previous value.
    #[must_use]
    pub fn with(mut self, key: &'static str, value: impl Into<String>) -> Self {
        let value = value.into();
        match self.attributes.binary_search_by_key(&key, |(k, _)| k) {
            Ok(i) => self.attributes[i].1 = value,
            Err(i) => self.attributes.insert(i, (key, value)),
        }
        self
    }

    /// The event id.
    #[must_use]
    pub fn id(&self) -> EventId {
        self.id
    }

    /// The event kind.
    #[must_use]
    pub fn kind(&self) -> EventKind {
        self.kind
    }

    /// Deterministic byte encoding hashed into the ledger chain.
    ///
    /// Every field is length-prefixed, so no two different events can encode
    /// to the same bytes.
    pub(crate) fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(self.id.as_bytes());
        put(&mut out, self.kind.name().as_bytes());
        put(&mut out, self.actor.as_str().as_bytes());
        out.extend_from_slice(&(self.attributes.len() as u64).to_be_bytes());
        for (key, value) in &self.attributes {
            put(&mut out, key.as_bytes());
            put(&mut out, value.as_bytes());
        }
        out
    }
}

/// An audit event read back from a ledger payload, for display only.
///
/// Like [`AuditEvent`] it implements neither `Debug`, `Display` nor
/// `Serialize`: it is evidence, shown to authorized viewers and nothing
/// else.
pub struct DecodedEvent {
    /// The event id.
    pub id: EventId,
    /// The kind, if this version knows its name.
    pub kind: Option<EventKind>,
    /// The kind's stable name as stored.
    pub kind_name: String,
    /// Who performed the action.
    pub actor: ActorId,
    /// Attributes, sorted by key.
    pub attributes: Vec<(String, String)>,
}

impl DecodedEvent {
    /// The value of attribute `key`, if present.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// A ledger payload is not a canonical event encoding.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed audit event payload")]
pub struct DecodeError;

/// Decodes a ledger payload (the canonical bytes of an [`AuditEvent`]).
///
/// The inverse of the encoding hashed into the chain: decoding never
/// changes what was verified, it only makes it readable. Truncated fields,
/// trailing bytes and invalid UTF-8 are rejected.
///
/// # Errors
///
/// [`DecodeError`] if `payload` is not a canonical encoding.
pub fn decode(payload: &[u8]) -> Result<DecodedEvent, DecodeError> {
    let mut r = Reader(payload);
    let id: [u8; 16] = r.take(16)?.try_into().map_err(|_| DecodeError)?;
    let kind_name = r.string()?;
    let actor = r.string()?;
    let count = r.u64()?;
    let mut attributes = Vec::new();
    for _ in 0..count {
        let key = r.string()?;
        let value = r.string()?;
        attributes.push((key, value));
    }
    if !r.0.is_empty() {
        return Err(DecodeError);
    }
    Ok(DecodedEvent {
        id: EventId::from_uuid(uuid::Uuid::from_bytes(id)),
        kind: EventKind::from_name(&kind_name),
        kind_name,
        actor: ActorId::new(actor),
        attributes,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.0.len() < n {
            return Err(DecodeError);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| DecodeError)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        let len = usize::try_from(self.u64()?).map_err(|_| DecodeError)?;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| DecodeError)
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_order_independent() {
        let actor = ActorId::new("user:maria");
        let a = AuditEvent::new(EventKind::CertificateUsed, actor.clone())
            .with("app", "br/ecac")
            .with("decision", "allow");
        let mut b = AuditEvent::new(EventKind::CertificateUsed, actor)
            .with("decision", "allow")
            .with("app", "br/ecac");
        b.id = a.id;
        assert_eq!(a.canonical_bytes(), b.canonical_bytes());
    }

    #[test]
    fn decode_round_trips_and_rejects_garbage() {
        let e = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("user:ana"))
            .with("outcome", "success")
            .with("method", "passkey");
        let bytes = e.canonical_bytes();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.id, e.id());
        assert_eq!(d.kind, Some(EventKind::ConsoleLogin));
        assert_eq!(d.actor.as_str(), "user:ana");
        assert_eq!(d.get("method"), Some("passkey"));
        assert_eq!(d.get("nope"), None);
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(decode(&long).is_err());
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn length_prefix_prevents_ambiguity() {
        let actor = ActorId::new("x");
        let a = AuditEvent::new(EventKind::RuleChanged, actor.clone()).with("k", "ab");
        let mut b = AuditEvent::new(EventKind::RuleChanged, actor).with("k", "a");
        b.id = a.id;
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }
}
