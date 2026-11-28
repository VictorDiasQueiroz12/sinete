//! Decoder for the canonical event payload stored in the ledger.
//!
//! `AuditEvent::canonical_bytes` (the bytes hashed into the ledger) writes:
//!
//! ```text
//! id         16 bytes (UUID)
//! kind       u64 BE length || UTF-8 name (EventKind::name)
//! actor      u64 BE length || UTF-8
//! count      u64 BE
//! count × (u64 BE length || UTF-8 key, u64 BE length || UTF-8 value)
//! ```
//!
//! [`decode`] reverses it, strictly: trailing bytes, truncated fields,
//! invalid UTF-8, unsorted or repeated keys and absurd lengths are all
//! rejected, so for any accepted payload re-encoding gives the same bytes.
//! It exists for the console's exporter and history views; the ledger hash
//! is always computed from the stored bytes, never from a decoded value.
//!
//! [`DecodedEvent`] holds audit data, so like [`super::AuditEvent`] it
//! implements neither `Debug`, `Display` nor `Serialize`.

use crate::id::{ActorId, EventId};

/// A payload decoded back into its fields.
pub struct DecodedEvent {
    /// The event id.
    pub id: EventId,
    /// The event kind's stable name (`EventKind::name`), for example
    /// `sinete.certificate.used`. Kept as text so that kinds added by newer
    /// versions still decode.
    pub kind: String,
    /// Who performed the action.
    pub actor: ActorId,
    /// Attributes, sorted by key, keys unique.
    pub attributes: Vec<(String, String)>,
}

/// Why a payload could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The payload ended in the middle of a field.
    #[error("payload truncated")]
    Truncated,
    /// Bytes are left after the last attribute.
    #[error("trailing bytes after payload")]
    Trailing,
    /// A text field is not valid UTF-8.
    #[error("payload field is not UTF-8")]
    Utf8,
    /// Attribute keys are not strictly increasing.
    #[error("attributes not in canonical order")]
    Order,
}

/// Decodes a canonical payload. See the [module docs](self).
///
/// # Errors
///
/// A [`DecodeError`] if `payload` is not exactly a canonical encoding.
pub fn decode(payload: &[u8]) -> Result<DecodedEvent, DecodeError> {
    let mut r = Reader(payload);
    let id_bytes: [u8; 16] = r.take(16)?.try_into().map_err(|_| DecodeError::Truncated)?;
    let id = EventId::from_uuid(uuid::Uuid::from_bytes(id_bytes));
    let kind = r.text()?;
    let actor = ActorId::new(r.text()?);
    let count = r.u64()?;
    // Each attribute takes at least 16 bytes, which bounds the allocation.
    if count > (r.0.len() / 16) as u64 {
        return Err(DecodeError::Truncated);
    }
    let mut attributes: Vec<(String, String)> = Vec::new();
    for _ in 0..count {
        let key = r.text()?;
        let value = r.text()?;
        if let Some((prev, _)) = attributes.last()
            && *prev >= key
        {
            return Err(DecodeError::Order);
        }
        attributes.push((key, value));
    }
    if !r.0.is_empty() {
        return Err(DecodeError::Trailing);
    }
    Ok(DecodedEvent {
        id,
        kind,
        actor,
        attributes,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.0.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn text(&mut self) -> Result<String, DecodeError> {
        let len = usize::try_from(self.u64()?).map_err(|_| DecodeError::Truncated)?;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| DecodeError::Utf8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEvent, EventKind};

    fn event() -> AuditEvent {
        AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:maria"))
            .with("decision", "allow")
            .with("app", "br/ecac")
    }

    #[test]
    fn round_trips_the_canonical_encoding() {
        let e = event();
        let bytes = e.canonical_bytes();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.id, e.id());
        assert_eq!(d.kind, "sinete.certificate.used");
        assert_eq!(d.actor.as_str(), "user:maria");
        assert_eq!(
            d.attributes,
            vec![
                ("app".to_owned(), "br/ecac".to_owned()),
                ("decision".to_owned(), "allow".to_owned())
            ]
        );
    }

    #[test]
    fn rejects_malformed_payloads() {
        let bytes = event().canonical_bytes();
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n]).is_err(), "prefix {n}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode(&longer).err(), Some(DecodeError::Trailing));

        // Swap the two attributes: no longer canonical.
        let a = AuditEvent::new(EventKind::RuleChanged, ActorId::new("x")).with("b", "1");
        let mut raw = a.canonical_bytes();
        let tail_start = raw.len() - (8 + 1 + 8 + 1);
        raw.truncate(tail_start);
        let count_at = raw.len() - 8;
        raw[count_at..].copy_from_slice(&2u64.to_be_bytes());
        for k in ["b", "a"] {
            raw.extend_from_slice(&1u64.to_be_bytes());
            raw.extend_from_slice(k.as_bytes());
            raw.extend_from_slice(&1u64.to_be_bytes());
            raw.extend_from_slice(b"v");
        }
        assert_eq!(decode(&raw).err(), Some(DecodeError::Order));
    }

    #[test]
    fn huge_counts_do_not_allocate() {
        let a = AuditEvent::new(EventKind::RuleChanged, ActorId::new("x"));
        let mut raw = a.canonical_bytes();
        let at = raw.len() - 8;
        raw[at..].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(decode(&raw).err(), Some(DecodeError::Truncated));
    }
}
