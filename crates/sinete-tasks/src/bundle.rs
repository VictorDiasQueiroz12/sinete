//! Ledger bundles: a self-contained export of entries and checkpoints that
//! can be verified offline, without database access
//! (`sinete ledger verify --bundle FILE`).
//!
//! # Format (`sinete.ledger-bundle/1`)
//!
//! JSON Lines, UTF-8, one object per line:
//!
//! ```text
//! {"header":{"format":"sinete.ledger-bundle/1","chain":"main","from_seq":1,"through":120}}
//! {"checkpoint":{ ...CheckpointRecord... }}
//! {"entry":{"seq":1,"event_id":"0193...","prev_hash":"00..","hash":"ab..","payload":"<base64>"}}
//! ...
//! ```
//!
//! - The header comes first. `from_seq` is 1 or the first entry of a
//!   checkpoint; in the latter case that checkpoint is the line right after
//!   the header, and its signed `prev_hash` anchors the start.
//! - Every checkpoint appears before the first entry it covers.
//! - Entries are in order and cover `from_seq..=through`.
//!
//! Hashes are lowercase hex, binary fields standard base64. The payload is
//! the canonical event encoding exactly as stored, so a bundle contains
//! audit data and must be handled like the ledger itself.

use std::io::{BufRead, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sinete_core::id::EventId;
use sinete_core::ledger::{Entry, Head};
use sinete_db::checkpoint::CheckpointStore;
use sqlx::PgConnection;

use crate::TaskError;
use crate::checkpoint::{self, CheckpointRecord};
use crate::verify::{self, Report, Verifier, VerifyConfig, VerifyRange};

/// Format marker of the header line.
pub const FORMAT: &str = "sinete.ledger-bundle/1";

/// Longest accepted line (an entry with a large payload, base64).
pub const MAX_LINE: usize = 16 << 20;

/// The first line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// [`FORMAT`].
    pub format: String,
    /// The chain.
    pub chain: String,
    /// First entry.
    pub from_seq: u64,
    /// Last entry.
    pub through: u64,
}

/// An entry line. Holds an event payload: no `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryLine {
    /// Position.
    pub seq: u64,
    /// Event id (UUID).
    pub event_id: String,
    /// Previous hash, hex.
    pub prev_hash: String,
    /// Hash, hex.
    pub hash: String,
    /// Canonical payload, base64.
    pub payload: String,
}

/// One line of a bundle. No `Debug`: entries carry payloads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Line {
    /// The header.
    Header(Header),
    /// A checkpoint.
    Checkpoint(CheckpointRecord),
    /// An entry.
    Entry(EntryLine),
}

impl EntryLine {
    fn from_entry(e: &Entry) -> Self {
        Self {
            seq: e.seq,
            event_id: e.id.as_uuid().to_string(),
            prev_hash: e.prev.to_hex(),
            hash: e.hash.to_hex(),
            payload: B64.encode(e.payload()),
        }
    }

    fn to_entry(&self) -> Result<Entry, TaskError> {
        let id =
            uuid::Uuid::parse_str(&self.event_id).map_err(|_| TaskError::Format("event_id"))?;
        Ok(Entry::from_stored(
            self.seq,
            EventId::from_uuid(id),
            checkpoint::parse_hash(&self.prev_hash)?,
            checkpoint::parse_hash(&self.hash)?,
            B64.decode(&self.payload)
                .map_err(|_| TaskError::Format("payload"))?,
        ))
    }
}

/// What was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BundleSummary {
    /// First entry.
    pub from_seq: u64,
    /// Last entry.
    pub through: u64,
    /// Entries written.
    pub entries: u64,
    /// Checkpoints written.
    pub checkpoints: u64,
}

fn write_line(out: &mut impl Write, line: &Line) -> Result<(), TaskError> {
    serde_json::to_writer(&mut *out, line).map_err(|_| TaskError::Format("bundle JSON"))?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Writes a bundle of `range` from the database to `out`. Needs the
/// console role. Entries are streamed in pages.
///
/// # Errors
///
/// Database and I/O failures, or an invalid range.
pub async fn write_bundle(
    conn: &mut PgConnection,
    range: &VerifyRange,
    out: &mut impl Write,
) -> Result<BundleSummary, TaskError> {
    let store = CheckpointStore::for_chain(&range.chain);
    let (start, through) = verify::resolve_range(conn, range).await?;
    write_line(
        out,
        &Line::Header(Header {
            format: FORMAT.to_owned(),
            chain: range.chain.clone(),
            from_seq: start.seq + 1,
            through,
        }),
    )?;
    let mut summary = BundleSummary {
        from_seq: start.seq + 1,
        through,
        ..BundleSummary::default()
    };
    let mut cps = std::collections::VecDeque::new();
    let mut cp_cursor = start.seq + 1;
    let mut at = start.seq;
    while at < through {
        let entries = store.entries(conn, at, through, 1000).await?;
        let Some(last) = entries.last().map(|e| e.seq) else {
            break;
        };
        // Fetch checkpoints that start within this page.
        'load: loop {
            let page = store.list(conn, cp_cursor, 100).await?;
            let full = page.len() == 100;
            for cp in page {
                if cp.from_seq > last {
                    break 'load;
                }
                cp_cursor = cp.to_seq + 1;
                cps.push_back(cp);
            }
            if !full {
                break;
            }
        }
        for e in &entries {
            while cps.front().is_some_and(|c| c.from_seq <= e.seq) {
                if let Some(cp) = cps.pop_front() {
                    write_line(out, &Line::Checkpoint(CheckpointRecord::from_stored(&cp)))?;
                    summary.checkpoints += 1;
                }
            }
            write_line(out, &Line::Entry(EntryLine::from_entry(e)))?;
            summary.entries += 1;
        }
        at = last;
    }
    out.flush()?;
    Ok(summary)
}

/// Verifies a bundle read from `input`, offline.
///
/// # Errors
///
/// [`TaskError::Format`] or I/O failures for a file that is not a valid
/// bundle; problems with the ledger data are in the [`Report`].
pub fn verify_bundle(input: impl BufRead, config: &VerifyConfig) -> Result<Report, TaskError> {
    let mut lines = BoundedLines {
        input,
        buf: Vec::new(),
    };
    let header = match lines.next_line()? {
        Some(Line::Header(h)) if h.format == FORMAT => h,
        _ => return Err(TaskError::Format("bundle must start with a header")),
    };
    let mut pending = None;
    let start = if header.from_seq <= 1 {
        Head::EMPTY
    } else {
        match lines.next_line()? {
            Some(Line::Checkpoint(rec)) => {
                let cp = rec.decode()?;
                if cp.from_seq != header.from_seq {
                    return Err(TaskError::Format("first checkpoint must start at from_seq"));
                }
                let head = Head {
                    seq: cp.from_seq - 1,
                    hash: cp.prev_hash,
                };
                pending = Some(cp);
                head
            }
            _ => {
                return Err(TaskError::Format(
                    "bundle starting after 1 needs its checkpoint first",
                ));
            }
        }
    };
    let mut v = Verifier::new(config, &header.chain, start);
    if let Some(cp) = pending {
        v.push_checkpoint(cp);
    }
    let mut last = start.seq;
    while let Some(line) = lines.next_line()? {
        match line {
            Line::Header(_) => return Err(TaskError::Format("second header")),
            Line::Checkpoint(rec) => v.push_checkpoint(rec.decode()?),
            Line::Entry(e) => {
                let entry = e.to_entry()?;
                last = entry.seq;
                v.push_entry(&entry);
            }
        }
    }
    if last < header.through {
        v.truncated(header.through);
    }
    Ok(v.finish())
}

struct BoundedLines<R> {
    input: R,
    buf: Vec<u8>,
}

impl<R: BufRead> BoundedLines<R> {
    fn next_line(&mut self) -> Result<Option<Line>, TaskError> {
        loop {
            self.buf.clear();
            let mut limited = std::io::Read::take(&mut self.input, MAX_LINE as u64 + 1);
            let n = limited.read_until(b'\n', &mut self.buf)?;
            if n == 0 {
                return Ok(None);
            }
            if self.buf.len() > MAX_LINE {
                return Err(TaskError::Format("bundle line too long"));
            }
            if self.buf.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            return serde_json::from_slice(&self.buf)
                .map(Some)
                .map_err(|_| TaskError::Format("invalid bundle line"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::Problem;
    use crate::verify::tests::fixture;
    use sinete_db::checkpoint::StoredCheckpoint;
    use time::OffsetDateTime;

    fn stored(cp: &crate::checkpoint::Checkpoint) -> StoredCheckpoint {
        StoredCheckpoint {
            chain: cp.chain.clone(),
            from_seq: cp.from_seq,
            to_seq: cp.to_seq,
            prev_hash: cp.prev_hash,
            head_hash: cp.head_hash,
            merkle_root: cp.merkle_root,
            key_id: cp.key_id.clone(),
            signature: cp.signature.clone(),
            tsa_token: cp.tsa_token.clone(),
            tsa_time: OffsetDateTime::UNIX_EPOCH,
            created_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn bundle(
        from: u64,
        entries: &[Entry],
        cps: &[crate::checkpoint::Checkpoint],
        through: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        write_line(
            &mut out,
            &Line::Header(Header {
                format: FORMAT.into(),
                chain: "main".into(),
                from_seq: from,
                through,
            }),
        )
        .unwrap();
        let mut cps: Vec<_> = cps.iter().filter(|c| c.to_seq >= from).collect();
        for e in entries.iter().filter(|e| e.seq >= from) {
            while cps.first().is_some_and(|c| c.from_seq <= e.seq) {
                let cp = cps.remove(0);
                write_line(
                    &mut out,
                    &Line::Checkpoint(CheckpointRecord::from_stored(&stored(cp))),
                )
                .unwrap();
            }
            write_line(&mut out, &Line::Entry(EntryLine::from_entry(e))).unwrap();
        }
        out
    }

    #[test]
    fn valid_bundle_verifies_offline() {
        let f = fixture();
        let b = bundle(1, &f.entries, &f.checkpoints, 10);
        let r = verify_bundle(b.as_slice(), &f.config).unwrap();
        assert!(r.is_ok(), "{:?}", r.problems);
        assert_eq!((r.entries, r.checkpoints, r.anchored_through), (10, 2, 8));

        let b = bundle(5, &f.entries, &f.checkpoints, 10);
        let r = verify_bundle(b.as_slice(), &f.config).unwrap();
        assert!(r.is_ok(), "{:?}", r.problems);
        assert_eq!((r.from_seq, r.entries, r.checkpoints), (5, 6, 1));
    }

    #[test]
    fn edited_bundle_is_reported() {
        let f = fixture();
        let b = String::from_utf8(bundle(1, &f.entries, &f.checkpoints, 10)).unwrap();
        // Drop the line of entry 3.
        let lines: Vec<&str> = b.lines().filter(|l| !l.contains("\"seq\":3,")).collect();
        let r = verify_bundle(lines.join("\n").as_bytes(), &f.config).unwrap();
        assert!(r.problems.iter().any(|p| matches!(p, Problem::Chain(_))));
        // Truncated at the end.
        let b = bundle(1, &f.entries[..9], &f.checkpoints, 10);
        let r = verify_bundle(b.as_slice(), &f.config).unwrap();
        assert!(r.problems.contains(&Problem::Truncated {
            expected: 10,
            found: 9
        }));
    }

    #[test]
    fn malformed_bundles_are_errors() {
        let f = fixture();
        for bad in ["", "{}", "{\"entry\":{}}\n", "not json\n"] {
            assert!(verify_bundle(bad.as_bytes(), &f.config).is_err(), "{bad}");
        }
        // Starting after 1 without the anchoring checkpoint.
        let b = String::from_utf8(bundle(5, &f.entries, &f.checkpoints, 10)).unwrap();
        let without: Vec<&str> = b
            .lines()
            .filter(|l| !l.starts_with("{\"checkpoint\""))
            .collect();
        assert!(verify_bundle(without.join("\n").as_bytes(), &f.config).is_err());
    }
}
