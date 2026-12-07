use crate::audit::EventKind;
use crate::id::{ActorId, EventId};

/// An audit event read back from a ledger payload, for display only.
///
/// Like [`AuditEvent`](super::AuditEvent) it implements neither `Debug`,
/// `Display` nor `Serialize`: it is evidence, shown to authorized viewers and
/// nothing else.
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

/// Decodes a ledger payload (the canonical bytes of an
/// [`AuditEvent`](super::AuditEvent)).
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditEvent;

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
}
