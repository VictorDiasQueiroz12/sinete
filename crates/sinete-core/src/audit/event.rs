use crate::audit::EventKind;
use crate::id::{ActorId, EventId};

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
    fn length_prefix_prevents_ambiguity() {
        let actor = ActorId::new("x");
        let a = AuditEvent::new(EventKind::RuleChanged, actor.clone()).with("k", "ab");
        let mut b = AuditEvent::new(EventKind::RuleChanged, actor).with("k", "a");
        b.id = a.id;
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }
}
