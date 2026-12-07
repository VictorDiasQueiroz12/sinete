//! Re-verification of the ledger: chain, checkpoints and TSA tokens
//! (backs `sinete ledger verify`).
//!
//! For every entry in the range the verifier checks the chain link and hash
//! ([`sinete_core::ledger::verify`]) and that the payload decodes. For every
//! checkpoint it checks that:
//!
//! - checkpoints are contiguous (each starts right after the previous one);
//! - its `prev_hash` is the chain hash before its range and its
//!   `head_hash` the hash of its last entry;
//! - the Merkle root recomputed from the entries matches;
//! - the signature over the statement verifies with a configured key;
//! - the RFC 3161 token verifies against the configured TSA trust and
//!   stamps `SHA-256(statement)`;
//! - no checkpoint claims entries that are missing.
//!
//! It does not stop at the first problem: after a broken link it resyncs on
//! the stored hash and keeps going, so the [`Report`] lists every problem
//! in the range. Entries after the last valid checkpoint are reported as
//! not yet anchored ([`Report::anchored_through`]), which is normal for the
//! last few minutes.
//!
//! [`verify_db`] reads from Postgres (console role); [`crate::bundle`]
//! verifies an exported file offline with the same engine.

use std::collections::VecDeque;
use std::fmt;

use sinete_core::audit::decode;
use sinete_core::ledger::{self, Entry, Hash, Head, VerifyError};
use sinete_core::merkle;
use sinete_core::tsa::{self, TsaError, TsaTrust};
use sinete_db::checkpoint::CheckpointStore;
use sinete_db::ledger::LedgerStore;
use sqlx::PgConnection;

use crate::TaskError;
use crate::checkpoint::{self, Checkpoint};
use crate::signer::CheckpointKeys;

/// What verification trusts.
#[derive(Clone, Debug)]
pub struct VerifyConfig {
    /// Public keys accepted for checkpoint signatures.
    pub keys: CheckpointKeys,
    /// TSA certificates accepted for checkpoint tokens.
    pub tsa_trust: TsaTrust,
}

/// Which part of a chain to verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyRange {
    /// The chain.
    pub chain: String,
    /// First entry: 1, or the first entry of a checkpoint (whose signed
    /// `prev_hash` then anchors the start).
    pub from_seq: u64,
    /// Last entry; `None` for the current head. Extended to the end of the
    /// checkpoint it falls in.
    pub through: Option<u64>,
}

impl VerifyRange {
    /// The whole chain.
    #[must_use]
    pub fn all(chain: impl Into<String>) -> Self {
        Self {
            chain: chain.into(),
            from_seq: 1,
            through: None,
        }
    }
}

/// One problem found.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// A gap, broken link or modified entry.
    Chain(VerifyError),
    /// Entries are missing at the end of the range.
    Truncated {
        /// Last entry expected.
        expected: u64,
        /// Last entry found.
        found: u64,
    },
    /// An entry's payload is not a canonical event encoding.
    InvalidPayload {
        /// The entry.
        seq: u64,
    },
    /// A checkpoint does not start right after the previous one.
    CheckpointGap {
        /// Where it should start.
        expected_from: u64,
        /// Where it starts.
        found_from: u64,
    },
    /// A checkpoint belongs to another chain.
    CheckpointWrongChain {
        /// Its last entry.
        to_seq: u64,
    },
    /// The checkpoint's `prev_hash` is not the chain hash before it.
    CheckpointPrevMismatch {
        /// Its last entry.
        to_seq: u64,
    },
    /// The checkpoint's `head_hash` is not the hash of its last entry.
    CheckpointHeadMismatch {
        /// Its last entry.
        to_seq: u64,
    },
    /// The recomputed Merkle root differs.
    CheckpointRootMismatch {
        /// Its last entry.
        to_seq: u64,
    },
    /// The signature does not verify with any configured key.
    CheckpointSignature {
        /// Its last entry.
        to_seq: u64,
    },
    /// The TSA token does not verify.
    CheckpointTimestamp {
        /// Its last entry.
        to_seq: u64,
        /// Why.
        error: TsaError,
    },
    /// A checkpoint covers entries that are not there.
    CheckpointBeyondEntries {
        /// Its last entry.
        to_seq: u64,
    },
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(e) => write!(f, "chain: {e}"),
            Self::Truncated { expected, found } => {
                write!(f, "entries end at {found}, expected {expected}")
            }
            Self::InvalidPayload { seq } => write!(f, "entry {seq}: payload does not decode"),
            Self::CheckpointGap {
                expected_from,
                found_from,
            } => write!(
                f,
                "checkpoint starts at {found_from}, expected {expected_from}"
            ),
            Self::CheckpointWrongChain { to_seq } => {
                write!(f, "checkpoint ending at {to_seq} is for another chain")
            }
            Self::CheckpointPrevMismatch { to_seq } => {
                write!(
                    f,
                    "checkpoint ending at {to_seq} does not link to the entry before it"
                )
            }
            Self::CheckpointHeadMismatch { to_seq } => {
                write!(
                    f,
                    "checkpoint ending at {to_seq} does not match its last entry"
                )
            }
            Self::CheckpointRootMismatch { to_seq } => {
                write!(f, "checkpoint ending at {to_seq}: Merkle root mismatch")
            }
            Self::CheckpointSignature { to_seq } => {
                write!(
                    f,
                    "checkpoint ending at {to_seq}: signature does not verify"
                )
            }
            Self::CheckpointTimestamp { to_seq, error } => {
                write!(
                    f,
                    "checkpoint ending at {to_seq}: timestamp invalid ({error})"
                )
            }
            Self::CheckpointBeyondEntries { to_seq } => {
                write!(f, "checkpoint ending at {to_seq} covers missing entries")
            }
        }
    }
}

/// The outcome of a verification.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The chain.
    pub chain: String,
    /// First entry checked.
    pub from_seq: u64,
    /// Last entry checked (`from_seq - 1` if none).
    pub through: u64,
    /// Entries checked.
    pub entries: u64,
    /// Checkpoints that passed every check.
    pub checkpoints: u64,
    /// Last entry covered by a valid checkpoint (0 if none).
    pub anchored_through: u64,
    /// Everything that failed, in order of discovery.
    pub problems: Vec<Problem>,
}

impl Report {
    /// Whether no problem was found.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// A checkpoint whose range is being read.
struct Open {
    cp: Checkpoint,
    leaves: Vec<Hash>,
    before: Head,
    clean: bool,
}

/// The push-based engine shared by the database and bundle drivers.
pub(crate) struct Verifier<'a> {
    config: &'a VerifyConfig,
    head: Head,
    next_cp_from: u64,
    queue: VecDeque<Checkpoint>,
    current: Option<Open>,
    report: Report,
}

impl<'a> Verifier<'a> {
    /// Starts after `start` (trusted: genesis, or a checkpoint's signed
    /// `prev_hash`, which is checked when that checkpoint completes).
    pub(crate) fn new(config: &'a VerifyConfig, chain: &str, start: Head) -> Self {
        Self {
            config,
            head: start,
            next_cp_from: start.seq + 1,
            queue: VecDeque::new(),
            current: None,
            report: Report {
                chain: chain.to_owned(),
                from_seq: start.seq + 1,
                through: start.seq,
                anchored_through: start.seq,
                ..Report::default()
            },
        }
    }

    /// Adds the next checkpoint, in order. Checkpoints that end before the
    /// start are ignored.
    pub(crate) fn push_checkpoint(&mut self, cp: Checkpoint) {
        if cp.chain != self.report.chain {
            self.report
                .problems
                .push(Problem::CheckpointWrongChain { to_seq: cp.to_seq });
            return;
        }
        if cp.to_seq < self.report.from_seq {
            return;
        }
        if cp.from_seq != self.next_cp_from || cp.to_seq < cp.from_seq {
            self.report.problems.push(Problem::CheckpointGap {
                expected_from: self.next_cp_from,
                found_from: cp.from_seq,
            });
        }
        self.next_cp_from = cp.to_seq.saturating_add(1).max(self.next_cp_from);
        self.queue.push_back(cp);
    }

    /// The last entry covered by queued or in-progress checkpoints.
    pub(crate) fn checkpoints_known_through(&self) -> u64 {
        self.next_cp_from.saturating_sub(1)
    }

    /// Checks the next entry.
    pub(crate) fn push_entry(&mut self, e: &Entry) {
        let before = self.head;
        let problems = self.report.problems.len();
        match ledger::verify(self.head, std::slice::from_ref(e)) {
            Ok(h) => self.head = h,
            Err(err) => {
                self.report.problems.push(Problem::Chain(err));
                self.head = e.head();
            }
        }
        if decode::decode(e.payload()).is_err() {
            self.report
                .problems
                .push(Problem::InvalidPayload { seq: e.seq });
        }
        let entry_ok = self.report.problems.len() == problems;
        self.report.entries += 1;
        self.report.through = e.seq;

        if self.current.is_none() {
            while let Some(front) = self.queue.front() {
                if front.to_seq < e.seq {
                    // Started inside a gap of entries: its range was never
                    // seen in full.
                    let to_seq = front.to_seq;
                    self.queue.pop_front();
                    self.report
                        .problems
                        .push(Problem::CheckpointBeyondEntries { to_seq });
                } else {
                    break;
                }
            }
            if self.queue.front().is_some_and(|c| c.from_seq == e.seq)
                && let Some(cp) = self.queue.pop_front()
            {
                self.current = Some(Open {
                    cp,
                    leaves: Vec::new(),
                    before,
                    clean: true,
                });
            }
        }
        if let Some(open) = self.current.as_mut() {
            open.leaves.push(merkle::leaf_hash(&e.hash));
            open.clean &= entry_ok;
            if e.seq >= open.cp.to_seq
                && let Some(open) = self.current.take()
            {
                self.close(&open, e);
            }
        }
    }

    fn close(&mut self, open: &Open, last: &Entry) {
        let Open {
            cp,
            leaves,
            before,
            clean,
        } = open;
        let to_seq = cp.to_seq;
        let start = self.report.problems.len();
        if cp.prev_hash != before.hash {
            self.report
                .problems
                .push(Problem::CheckpointPrevMismatch { to_seq });
        }
        if last.seq != to_seq || cp.head_hash != last.hash {
            self.report
                .problems
                .push(Problem::CheckpointHeadMismatch { to_seq });
        }
        if merkle::root(leaves) != cp.merkle_root {
            self.report
                .problems
                .push(Problem::CheckpointRootMismatch { to_seq });
        }
        let st = cp.statement();
        if !self
            .config
            .keys
            .verify(&cp.key_id, &checkpoint::statement(&st), &cp.signature)
        {
            self.report
                .problems
                .push(Problem::CheckpointSignature { to_seq });
        }
        if let Err(error) = tsa::verify_token(
            &cp.tsa_token,
            &checkpoint::statement_digest(&st),
            &self.config.tsa_trust,
        ) {
            self.report
                .problems
                .push(Problem::CheckpointTimestamp { to_seq, error });
        }
        // A checkpoint over entries that failed their own checks anchors
        // nothing, even if its stored hashes still match.
        if self.report.problems.len() == start && *clean {
            self.report.checkpoints += 1;
            if self.report.anchored_through + 1 == cp.from_seq {
                self.report.anchored_through = to_seq;
            }
        }
    }

    /// Records entries missing before `expected`.
    pub(crate) fn truncated(&mut self, expected: u64) {
        self.report.problems.push(Problem::Truncated {
            expected,
            found: self.head.seq,
        });
    }

    /// Ends verification.
    pub(crate) fn finish(mut self) -> Report {
        if let Some(open) = self.current.take() {
            self.report.problems.push(Problem::CheckpointBeyondEntries {
                to_seq: open.cp.to_seq,
            });
        }
        for cp in self.queue.drain(..) {
            self.report
                .problems
                .push(Problem::CheckpointBeyondEntries { to_seq: cp.to_seq });
        }
        self.report
    }
}

/// Resolves where verification starts and ends. Returns the trusted start
/// head and the (possibly extended) last entry.
pub(crate) async fn resolve_range(
    conn: &mut PgConnection,
    range: &VerifyRange,
) -> Result<(Head, u64), TaskError> {
    let store = CheckpointStore::for_chain(&range.chain);
    let head = LedgerStore::for_chain(&range.chain).head(conn).await?;
    let start = if range.from_seq <= 1 {
        Head::EMPTY
    } else {
        let cp = store
            .starting_at(conn, range.from_seq)
            .await?
            .ok_or(TaskError::Format(
                "from_seq must be 1 or the first entry of a checkpoint",
            ))?;
        Head {
            seq: cp.from_seq - 1,
            hash: cp.prev_hash,
        }
    };
    let mut through = range.through.unwrap_or(head.seq).min(head.seq);
    if let Some(cp) = store.list(conn, through, 1).await?.into_iter().next()
        && cp.from_seq <= through
    {
        through = cp.to_seq.min(head.seq).max(through);
    }
    Ok((start, through))
}

/// Verifies `range` from the database. Needs the console role.
///
/// # Errors
///
/// Database failures and an invalid range; problems in the data are in the
/// [`Report`], not errors.
pub async fn verify_db(
    conn: &mut PgConnection,
    config: &VerifyConfig,
    range: &VerifyRange,
) -> Result<Report, TaskError> {
    const PAGE: u32 = 1000;
    const CP_PAGE: u32 = 100;
    let store = CheckpointStore::for_chain(&range.chain);
    let (start, through) = resolve_range(conn, range).await?;
    let mut v = Verifier::new(config, &range.chain, start);

    let mut cp_cursor = start.seq + 1;
    let mut cp_done = false;
    let mut at = start.seq;
    while at < through {
        let entries = store.entries(conn, at, through, PAGE).await?;
        let Some(last) = entries.last().map(|e| e.seq) else {
            v.truncated(through);
            break;
        };
        // Load the checkpoints covering this page before feeding it.
        while !cp_done && v.checkpoints_known_through() < last {
            let cps = store.list(conn, cp_cursor, CP_PAGE).await?;
            if cps.len() < CP_PAGE as usize {
                cp_done = true;
            }
            for cp in cps {
                if cp.from_seq > through {
                    cp_done = true;
                    break;
                }
                cp_cursor = cp.to_seq + 1;
                v.push_checkpoint(cp.into());
            }
        }
        for e in &entries {
            v.push_entry(e);
        }
        at = last;
    }
    let head = LedgerStore::for_chain(&range.chain).head(conn).await?;
    if through == head.seq {
        // Checkpoints past the head mean entries were removed at the end.
        for cp in store.list(conn, head.seq + 1, CP_PAGE).await? {
            v.push_checkpoint(cp.into());
        }
    }
    Ok(v.finish())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::checkpoint::{Statement, statement, statement_digest};
    use crate::signer::{CheckpointSigner, LocalP256Signer};
    use sinete_core::audit::{AuditEvent, EventKind};
    use sinete_core::id::ActorId;
    use sinete_core::tsa::TimeStampRequest;

    /// A local TSA for tests: a P-256 key and a time-stamping certificate.
    pub(crate) struct TestTsa {
        key: aws_lc_rs::signature::EcdsaKeyPair,
        cert: Vec<u8>,
    }

    impl TestTsa {
        pub(crate) fn new() -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::TimeStamping];
            let cert = params.self_signed(&key).unwrap();
            Self {
                key: aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
                    &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    &key.serialize_der(),
                )
                .unwrap(),
                cert: cert.der().to_vec(),
            }
        }

        pub(crate) fn trust(&self) -> TsaTrust {
            TsaTrust::pinned([self.cert.as_slice()]).unwrap()
        }

        /// A DER `TimeStampResp` for a DER `TimeStampReq`.
        pub(crate) fn respond(&self, req_der: &[u8]) -> Vec<u8> {
            crate::testing::timestamp_response(&self.key, &self.cert, req_der)
        }
    }

    pub(crate) fn chain(n: u64) -> Vec<Entry> {
        let mut head = Head::EMPTY;
        (0..n)
            .map(|i| {
                let e = ledger::link(
                    head,
                    &AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:a"))
                        .with("n", i.to_string()),
                );
                head = e.head();
                e
            })
            .collect()
    }

    pub(crate) fn make_checkpoint(
        entries: &[Entry],
        from: u64,
        to: u64,
        signer: &LocalP256Signer,
        tsa: &TestTsa,
    ) -> Checkpoint {
        let range = &entries[usize::try_from(from - 1).unwrap()..usize::try_from(to).unwrap()];
        let leaves: Vec<Hash> = range.iter().map(|e| merkle::leaf_hash(&e.hash)).collect();
        let prev = if from == 1 {
            Hash::GENESIS
        } else {
            entries[usize::try_from(from - 2).unwrap()].hash
        };
        let root = merkle::root(&leaves);
        let head = range.last().unwrap().hash;
        let st = Statement {
            chain: "main",
            from_seq: from,
            to_seq: to,
            prev_hash: &prev,
            head_hash: &head,
            merkle_root: &root,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let signature = rt.block_on(signer.sign(&statement(&st))).unwrap();
        let req = TimeStampRequest::new(statement_digest(&st)).unwrap();
        let resp = tsa.respond(&req.to_der().unwrap());
        let token = tsa::verify_response(&resp, &req, &tsa.trust())
            .unwrap()
            .token;
        Checkpoint {
            chain: "main".into(),
            from_seq: from,
            to_seq: to,
            prev_hash: prev,
            head_hash: head,
            merkle_root: root,
            key_id: signer.key_id().into(),
            signature,
            tsa_token: token,
        }
    }

    pub(crate) struct Fixture {
        pub(crate) entries: Vec<Entry>,
        pub(crate) checkpoints: Vec<Checkpoint>,
        pub(crate) config: VerifyConfig,
    }

    pub(crate) fn fixture() -> Fixture {
        let (signer, _) = LocalP256Signer::generate("k1").unwrap();
        let tsa = TestTsa::new();
        let entries = chain(10);
        let checkpoints = vec![
            make_checkpoint(&entries, 1, 4, &signer, &tsa),
            make_checkpoint(&entries, 5, 8, &signer, &tsa),
        ];
        Fixture {
            entries,
            checkpoints,
            config: VerifyConfig {
                keys: CheckpointKeys::new().with("k1", signer.public_key()),
                tsa_trust: tsa.trust(),
            },
        }
    }

    fn run(f: &Fixture, entries: &[Entry], cps: &[Checkpoint]) -> Report {
        let mut v = Verifier::new(&f.config, "main", Head::EMPTY);
        for cp in cps {
            v.push_checkpoint(cp.clone());
        }
        for e in entries {
            v.push_entry(e);
        }
        v.finish()
    }

    fn rebuilt(e: &Entry) -> Entry {
        Entry::from_stored(e.seq, e.id, e.prev, e.hash, e.payload().to_vec())
    }

    #[test]
    fn valid_ledger_verifies_with_unanchored_tail() {
        let f = fixture();
        let r = run(&f, &f.entries, &f.checkpoints);
        assert!(r.is_ok(), "{:?}", r.problems);
        assert_eq!(
            (r.entries, r.checkpoints, r.anchored_through, r.through),
            (10, 2, 8, 10)
        );
    }

    #[test]
    fn tampered_entry_breaks_chain_and_checkpoint() {
        let f = fixture();
        let mut entries: Vec<Entry> = f.entries.iter().map(rebuilt).collect();
        let mut payload = entries[5].payload().to_vec();
        payload.push(0);
        entries[5] =
            Entry::from_stored(6, entries[5].id, entries[5].prev, entries[5].hash, payload);
        let r = run(&f, &entries, &f.checkpoints);
        assert!(
            r.problems
                .contains(&Problem::Chain(VerifyError::Tampered { seq: 6 }))
        );
        assert!(r.problems.contains(&Problem::InvalidPayload { seq: 6 }));
        assert_eq!(r.anchored_through, 4);
    }

    #[test]
    fn rehashed_history_is_caught_by_the_checkpoint() {
        // Rewrite entry 6 and rehash everything after it: the chain verifies
        // again, but the signed root does not match.
        let f = fixture();
        let mut head = f.entries[4].head();
        let mut rewritten: Vec<Entry> = f.entries[..5].iter().map(rebuilt).collect();
        for i in 5..10 {
            let e = ledger::link(
                head,
                &AuditEvent::new(EventKind::CertificateUsed, ActorId::new("user:forged"))
                    .with("n", i.to_string()),
            );
            head = e.head();
            rewritten.push(e);
        }
        let r = run(&f, &rewritten, &f.checkpoints);
        assert!(!r.problems.iter().any(|p| matches!(p, Problem::Chain(_))));
        assert!(
            r.problems
                .contains(&Problem::CheckpointRootMismatch { to_seq: 8 })
        );
        assert!(
            r.problems
                .contains(&Problem::CheckpointHeadMismatch { to_seq: 8 })
        );
    }

    #[test]
    fn forged_signature_and_token_are_reported() {
        let f = fixture();
        let mut cps = f.checkpoints.clone();
        let last = cps[0].signature.len() - 1;
        cps[0].signature[last] ^= 1;
        cps[1].tsa_token = cps[0].tsa_token.clone();
        let r = run(&f, &f.entries, &cps);
        assert!(
            r.problems
                .contains(&Problem::CheckpointSignature { to_seq: 4 })
        );
        assert!(r.problems.iter().any(|p| matches!(
            p,
            Problem::CheckpointTimestamp {
                to_seq: 8,
                error: TsaError::ImprintMismatch
            }
        )));
        assert_eq!(r.anchored_through, 0);
    }

    #[test]
    fn missing_entries_and_gaps_are_reported() {
        let f = fixture();
        // Entries 7..=10 deleted.
        let r = run(&f, &f.entries[..6], &f.checkpoints);
        assert!(
            r.problems
                .contains(&Problem::CheckpointBeyondEntries { to_seq: 8 })
        );
        // A checkpoint dropped from the middle.
        let r = run(&f, &f.entries, &f.checkpoints[1..]);
        assert!(r.problems.contains(&Problem::CheckpointGap {
            expected_from: 1,
            found_from: 5
        }));
        // An unknown signing key.
        let mut config = f.config.clone();
        config.keys = CheckpointKeys::new();
        let mut v = Verifier::new(&config, "main", Head::EMPTY);
        for cp in &f.checkpoints {
            v.push_checkpoint(cp.clone());
        }
        for e in &f.entries {
            v.push_entry(e);
        }
        assert_eq!(
            v.finish()
                .problems
                .iter()
                .filter(|p| matches!(p, Problem::CheckpointSignature { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn starting_at_a_checkpoint_uses_its_signed_prev_hash() {
        let f = fixture();
        let start = Head {
            seq: 4,
            hash: f.checkpoints[1].prev_hash,
        };
        let mut v = Verifier::new(&f.config, "main", start);
        for cp in &f.checkpoints {
            v.push_checkpoint(cp.clone());
        }
        for e in &f.entries[4..] {
            v.push_entry(e);
        }
        let r = v.finish();
        assert!(r.is_ok(), "{:?}", r.problems);
        assert_eq!((r.from_seq, r.checkpoints, r.anchored_through), (5, 1, 8));
    }
}
