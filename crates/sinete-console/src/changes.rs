//! Canonical encoding of the changes administrators approve.
//!
//! The bytes are what the quorum signs (the `WebAuthn` challenge is their
//! SHA-256) and what `ApplySignedChange.change` carries, so the encoding
//! must be deterministic and unambiguous:
//!
//! ```text
//! "sinete.change.v1" || 0x00
//! put(kind)
//! u64be(field count)
//! (put(name) || put(value))*   sorted by name, names unique
//! put(x) = u64be(len(x)) || x
//! ```
//!
//! Every change carries the proposal id and the proposer, so two identical
//! edits proposed twice never share a signature.
//!
//! Kinds: `rule.set` (`rule_id`, `cedar`, `base_version`),
//! `certificate.import` (`pfx`, `password`, `file_name`), and
//! `content.access` (`grantee`, `target`, `valid_secs`, applied by the
//! console itself).
//!
//! The vault decodes the same format; keep both sides in step.

use zeroize::Zeroizing;

/// Domain separator at the start of every change.
pub const DOMAIN: &[u8] = b"sinete.change.v1\0";

/// `rule.set`: create or replace a Cedar rule.
pub const RULE_SET: &str = "rule.set";
/// `certificate.import`: import a PKCS#12 file into the vault.
pub const CERTIFICATE_IMPORT: &str = "certificate.import";
/// `content.access`: let a person open recorded content for a while.
pub const CONTENT_ACCESS: &str = "content.access";

/// A change being built.
pub struct Change {
    kind: &'static str,
    fields: Vec<(&'static str, Zeroizing<Vec<u8>>)>,
}

impl Change {
    /// A change of `kind` for proposal `proposal_id`, proposed by
    /// `proposed_by`.
    #[must_use]
    pub fn new(kind: &'static str, proposal_id: &str, proposed_by: &str) -> Self {
        Self {
            kind,
            fields: Vec::new(),
        }
        .with("proposal_id", proposal_id.as_bytes())
        .with("proposed_by", proposed_by.as_bytes())
    }

    /// Adds (or replaces) a field.
    #[must_use]
    pub fn with(mut self, name: &'static str, value: &[u8]) -> Self {
        let value = Zeroizing::new(value.to_vec());
        match self.fields.binary_search_by_key(&name, |(n, _)| n) {
            Ok(i) => self.fields[i].1 = value,
            Err(i) => self.fields.insert(i, (name, value)),
        }
        self
    }

    /// The canonical bytes. Zeroized on drop, since a change may carry a
    /// `.pfx` password.
    #[must_use]
    pub fn canonical_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(256));
        out.extend_from_slice(DOMAIN);
        put(&mut out, self.kind.as_bytes());
        out.extend_from_slice(&(self.fields.len() as u64).to_be_bytes());
        for (name, value) in &self.fields {
            put(&mut out, name.as_bytes());
            put(&mut out, value);
        }
        out
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A decoded change (for the console's own `content.access`).
pub struct Decoded {
    /// Kind.
    pub kind: String,
    /// Fields, sorted by name.
    pub fields: Vec<(String, Zeroizing<Vec<u8>>)>,
}

impl Decoded {
    /// Field `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }
}

/// Decodes canonical bytes. `None` for anything that is not exactly the
/// encoding above.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<Decoded> {
    struct Reader<'a>(&'a [u8]);
    impl Reader<'_> {
        fn take(&mut self, n: usize) -> Option<Vec<u8>> {
            if self.0.len() < n {
                return None;
            }
            let (h, t) = self.0.split_at(n);
            self.0 = t;
            Some(h.to_vec())
        }
        fn u64(&mut self) -> Option<u64> {
            Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
        }
        fn field(&mut self) -> Option<Vec<u8>> {
            let len = usize::try_from(self.u64()?).ok()?;
            self.take(len)
        }
    }
    let mut r = Reader(bytes.strip_prefix(DOMAIN)?);
    let kind = String::from_utf8(r.field()?).ok()?;
    let count = r.u64()?;
    let mut fields: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    for _ in 0..count {
        let name = String::from_utf8(r.field()?).ok()?;
        let value = Zeroizing::new(r.field()?);
        if fields.last().is_some_and(|(prev, _)| *prev >= name) {
            return None;
        }
        fields.push((name, value));
    }
    r.0.is_empty().then_some(Decoded { kind, fields })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_canonical_and_round_trips() {
        let a = Change::new(RULE_SET, "p1", "user:ana")
            .with("rule_id", b"r")
            .with("cedar", b"permit(principal, action, resource);");
        let b = Change::new(RULE_SET, "p1", "user:ana")
            .with("cedar", b"permit(principal, action, resource);")
            .with("rule_id", b"r");
        assert_eq!(*a.canonical_bytes(), *b.canonical_bytes());
        let other = Change::new(RULE_SET, "p2", "user:ana").with("rule_id", b"r");
        assert_ne!(*a.canonical_bytes(), *other.canonical_bytes());

        let d = decode(&a.canonical_bytes()).unwrap();
        assert_eq!(d.kind, RULE_SET);
        assert_eq!(d.get("rule_id"), Some(&b"r"[..]));
        assert_eq!(d.get("proposed_by"), Some(&b"user:ana"[..]));
        let mut bytes = a.canonical_bytes().to_vec();
        bytes.push(0);
        assert!(decode(&bytes).is_none());
        assert!(decode(b"nope").is_none());
    }
}
