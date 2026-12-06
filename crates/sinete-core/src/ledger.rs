//! The ledger hash chain.
//!
//! Every entry commits to the previous one: `hash = SHA-256(domain, seq,
//! prev, event)`. Editing, removing or reordering any entry changes every
//! hash after it, which [`verify`] detects. Storage (Postgres tables with
//! insert-only roles) and anchoring (Merkle checkpoints stamped by a TSA)
//! build on top of this.

use aws_lc_rs::digest;

use crate::audit::AuditEvent;
use crate::id::EventId;

// Fixed hash and AAD inputs of stored data, not versions: renaming them would stop existing data from verifying or opening.
const DOMAIN: &[u8] = b"sinete.ledger.v1";

/// A SHA-256 hash in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// The `prev` value of the first entry.
    pub const GENESIS: Self = Self([0; 32]);

    /// Lowercase hex, for display and export.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push(HEX[usize::from(b >> 4)] as char);
            s.push(HEX[usize::from(b & 0x0f)] as char);
        }
        s
    }
}

/// The last entry of the chain: what the next entry must link to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// Sequence number of the last entry (0 for an empty chain).
    pub seq: u64,
    /// Hash of the last entry ([`Hash::GENESIS`] for an empty chain).
    pub hash: Hash,
}

impl Head {
    /// The head of an empty chain.
    pub const EMPTY: Self = Self {
        seq: 0,
        hash: Hash::GENESIS,
    };
}

/// An event linked into the chain, ready to be stored.
///
/// Like [`AuditEvent`], it has no `Debug`: it carries the event payload.
pub struct Entry {
    /// Position in the chain, starting at 1.
    pub seq: u64,
    /// The event id.
    pub id: EventId,
    /// Hash of the previous entry.
    pub prev: Hash,
    /// Hash of this entry.
    pub hash: Hash,
    payload: Vec<u8>,
}

impl Entry {
    /// Rebuilds an entry from stored columns so that [`verify`] can check it.
    ///
    /// Nothing is trusted: `verify` recomputes the hash from `seq`, `prev`
    /// and `payload` and compares it with `hash`, so a forged or edited row
    /// is still detected.
    #[must_use]
    pub fn from_stored(seq: u64, id: EventId, prev: Hash, hash: Hash, payload: Vec<u8>) -> Self {
        Self {
            seq,
            id,
            prev,
            hash,
            payload,
        }
    }

    /// The canonical event bytes that were hashed.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The head after this entry.
    #[must_use]
    pub fn head(&self) -> Head {
        Head {
            seq: self.seq,
            hash: self.hash,
        }
    }
}

/// Links `event` after `head`. The caller stores the entry and the new head
/// in the same transaction, holding the lock on the head row.
#[must_use]
pub fn link(head: Head, event: &AuditEvent) -> Entry {
    let seq = head.seq + 1;
    let payload = event.canonical_bytes();
    Entry {
        seq,
        id: event.id(),
        prev: head.hash,
        hash: entry_hash(seq, &head.hash, &payload),
        payload,
    }
}

fn entry_hash(seq: u64, prev: &Hash, payload: &[u8]) -> Hash {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(DOMAIN);
    ctx.update(&seq.to_be_bytes());
    ctx.update(&prev.0);
    ctx.update(&(payload.len() as u64).to_be_bytes());
    ctx.update(payload);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Hash(out)
}

/// Why a chain failed verification.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// No sequence number can follow the previous entry.
    #[error("the ledger sequence cannot advance")]
    SequenceExhausted,
    /// An entry's sequence number is not the previous one plus one.
    #[error("entry {found} found where {expected} was expected")]
    Gap {
        /// Sequence number that should have come next.
        expected: u64,
        /// Sequence number that was found.
        found: u64,
    },
    /// An entry does not point at the previous entry's hash.
    #[error("entry {seq} does not link to the previous entry")]
    BrokenLink {
        /// Sequence number of the offending entry.
        seq: u64,
    },
    /// The event id is invalid or does not match the id in the payload.
    #[error("entry {seq} has an invalid event id")]
    InvalidEventId {
        /// Sequence number of the offending entry.
        seq: u64,
    },
    /// An entry's stored hash does not match its contents.
    #[error("entry {seq} was modified")]
    Tampered {
        /// Sequence number of the offending entry.
        seq: u64,
    },
}

/// Verifies entries in order, starting after `from`, and returns the final
/// head.
///
/// # Errors
///
/// Returns the first entry that fails verification.
pub fn verify<'a>(
    from: Head,
    entries: impl IntoIterator<Item = &'a Entry>,
) -> Result<Head, VerifyError> {
    let mut head = from;
    for e in entries {
        head = verify_entry(head, e.head(), e.prev, e.id.as_bytes(), e.payload())?;
    }
    Ok(head)
}

/// Verifies one stored entry from its metadata and canonical payload.
///
/// # Errors
///
/// Returns an error if the sequence, previous hash, event id or hash is invalid.
pub fn verify_entry(
    from: Head,
    stored: Head,
    prev: Hash,
    event_id: &[u8; 16],
    payload: &[u8],
) -> Result<Head, VerifyError> {
    let seq = stored.seq;
    let expected = from
        .seq
        .checked_add(1)
        .ok_or(VerifyError::SequenceExhausted)?;
    if seq != expected {
        return Err(VerifyError::Gap {
            expected,
            found: seq,
        });
    }
    if prev != from.hash {
        return Err(VerifyError::BrokenLink { seq });
    }
    if entry_hash(seq, &prev, payload) != stored.hash {
        return Err(VerifyError::Tampered { seq });
    }
    // The id, two length prefixes and attribute count occupy 40 bytes.
    if payload.len() < 40
        || !payload.starts_with(event_id)
        || event_id[6] >> 4 != 7
        || event_id[8] >> 6 != 2
    {
        return Err(VerifyError::InvalidEventId { seq });
    }
    Ok(stored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::EventKind;
    use crate::id::ActorId;

    fn chain(n: usize) -> Vec<Entry> {
        let mut head = Head::EMPTY;
        (0..n)
            .map(|i| {
                let event = AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:maria"))
                    .with("n", i.to_string());
                let entry = link(head, &event);
                head = entry.head();
                entry
            })
            .collect()
    }

    #[test]
    fn changed_event_id_is_detected() {
        let mut entries = chain(1);
        entries[0].id = EventId::new();
        assert_eq!(
            verify(Head::EMPTY, &entries),
            Err(VerifyError::InvalidEventId { seq: 1 })
        );
    }

    #[test]
    fn valid_chain_verifies() {
        let entries = chain(5);
        let head = verify(Head::EMPTY, &entries);
        assert_eq!(head.map(|h| h.seq), Ok(5));
    }

    #[test]
    fn modified_payload_is_detected() {
        let mut entries = chain(3);
        entries[1].payload.push(0);
        assert_eq!(
            verify(Head::EMPTY, &entries),
            Err(VerifyError::Tampered { seq: 2 })
        );
    }

    #[test]
    fn removed_entry_is_detected() {
        let mut entries = chain(3);
        entries.remove(1);
        assert_eq!(
            verify(Head::EMPTY, &entries),
            Err(VerifyError::Gap {
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn rehashed_entry_breaks_the_next_link() {
        let mut entries = chain(3);
        entries[1].payload.push(0);
        entries[1].hash = entry_hash(2, &entries[1].prev, &entries[1].payload);
        assert_eq!(
            verify(Head::EMPTY, &entries),
            Err(VerifyError::BrokenLink { seq: 3 })
        );
    }

    #[test]
    fn stored_entries_are_checked_like_linked_ones() {
        let entries = chain(2);
        let rebuilt =
            |e: &Entry, payload: Vec<u8>| Entry::from_stored(e.seq, e.id, e.prev, e.hash, payload);
        let same: Vec<Entry> = entries
            .iter()
            .map(|e| rebuilt(e, e.payload.clone()))
            .collect();
        assert_eq!(verify(Head::EMPTY, &same).map(|h| h.seq), Ok(2));

        let mut edited: Vec<Entry> = same.iter().map(|e| rebuilt(e, e.payload.clone())).collect();
        edited[0].payload[0] ^= 1;
        assert_eq!(
            verify(Head::EMPTY, &edited),
            Err(VerifyError::Tampered { seq: 1 })
        );
    }

    #[test]
    fn hex_is_lowercase_and_full_length() {
        let h = Hash([0xab; 32]);
        assert_eq!(h.to_hex().len(), 64);
        assert!(h.to_hex().starts_with("abab"));
    }
}
