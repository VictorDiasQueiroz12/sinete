//! Quorum approvals: sensitive changes wait for administrators' passkeys.
//!
//! A proposal holds the canonical bytes of a change ([`crate::changes`]).
//! Each approver signs a `WebAuthn` assertion whose challenge is SHA-256 of
//! those bytes; the console verifies it, stores it and, once the quorum is
//! met, sends the bytes and every assertion to the vault
//! (`ApplySignedChange`), which verifies them again before applying the
//! change. Access to recorded content is the one kind the console applies
//! itself, after the same quorum (a second person).

use std::sync::Mutex;

use sinete_core::audit::{AuditEvent, EventKind};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::auth::UserId;
use crate::auth::webauthn::Assertion;
use crate::store::{BoxFuture, StoreError, sha256};
use crate::text;

/// What a proposal changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalKind {
    /// A rule is changed.
    RuleChange,
    /// Someone gets new access.
    AccessGrant,
    /// A certificate is imported or renewed.
    Certificate,
}

impl ProposalKind {
    /// Label shown on the card.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::RuleChange => text::PROPOSAL_RULE,
            Self::AccessGrant => text::PROPOSAL_ACCESS,
            Self::Certificate => text::PROPOSAL_CERTIFICATE,
        }
    }

    /// Stable name, stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuleChange => "rule-change",
            Self::AccessGrant => "access-grant",
            Self::Certificate => "certificate",
        }
    }

    /// Parses [`as_str`](Self::as_str).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "rule-change" => Some(Self::RuleChange),
            "access-grant" => Some(Self::AccessGrant),
            "certificate" => Some(Self::Certificate),
            _ => None,
        }
    }

    /// Whether the vault applies it (everything but access grants).
    #[must_use]
    pub const fn applied_by_vault(self) -> bool {
        !matches!(self, Self::AccessGrant)
    }
}

/// Where a proposal is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalStatus {
    /// Collecting approvals.
    Pending,
    /// Quorum met; being (or waiting to be) applied.
    Quorum,
    /// Applied.
    Applied,
    /// Refused.
    Refused,
}

impl ProposalStatus {
    /// Parses the stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "quorum" => Some(Self::Quorum),
            "applied" => Some(Self::Applied),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }
}

/// Kind of a line in a diff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    /// Unchanged context.
    Context,
    /// Added.
    Added,
    /// Removed.
    Removed,
}

/// One line of a diff, without the `+`/`-` marker.
#[derive(Clone, Debug)]
pub struct DiffLine {
    /// Added, removed or context.
    pub kind: DiffKind,
    /// The line.
    pub text: String,
}

impl DiffLine {
    /// Parses lines prefixed with `+`, `-` or a space (as stored).
    #[must_use]
    pub fn parse_all(s: &str) -> Vec<Self> {
        s.lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let (kind, rest) = match l.as_bytes()[0] {
                    b'+' => (DiffKind::Added, &l[1..]),
                    b'-' => (DiffKind::Removed, &l[1..]),
                    b' ' => (DiffKind::Context, &l[1..]),
                    _ => (DiffKind::Context, l),
                };
                Self {
                    kind,
                    text: rest.to_owned(),
                }
            })
            .collect()
    }

    /// The stored form of `lines`.
    #[must_use]
    pub fn format_all(lines: &[Self]) -> String {
        let mut out = String::new();
        for l in lines {
            out.push(match l.kind {
                DiffKind::Added => '+',
                DiffKind::Removed => '-',
                DiffKind::Context => ' ',
            });
            out.push_str(&l.text);
            out.push('\n');
        }
        out
    }
}

/// One approval already given.
#[derive(Clone, Debug)]
pub struct Approval {
    /// Approver.
    pub by: UserId,
    /// Approver's name.
    pub by_name: String,
    /// When.
    pub at: OffsetDateTime,
}

/// A change waiting for its quorum.
#[derive(Clone, Debug)]
pub struct Proposal {
    /// Stable id, used in the approve/refuse URLs.
    pub id: String,
    /// What it changes.
    pub kind: ProposalKind,
    /// Title, such as "Fiscal também no login do gov.br".
    pub title: String,
    /// Proposer.
    pub proposed_by: UserId,
    /// Proposer's name.
    pub proposed_by_name: String,
    /// When it was proposed.
    pub proposed_at: OffsetDateTime,
    /// Object and versions, such as "fiscal-carteira-a v6 → v7".
    pub target: Option<String>,
    /// Person the change is about, if any (shown as the avatar).
    pub subject: Option<String>,
    /// The change.
    pub diff: Vec<DiffLine>,
    /// Effects in words: (label, value).
    pub impact: Vec<(String, String)>,
    /// Approvals needed.
    pub required: u8,
    /// Approvals given.
    pub approvals: Vec<Approval>,
    /// Where it is in its life.
    pub status: ProposalStatus,
    /// SHA-256 of the canonical change: the `WebAuthn` challenge approvers
    /// sign.
    pub change_sha256: [u8; 32],
    /// Why applying it failed last time, if it did.
    pub last_error: Option<String>,
}

impl Proposal {
    /// Whether `user` may still approve it.
    #[must_use]
    pub fn can_approve(&self, user: &UserId) -> bool {
        self.status == ProposalStatus::Pending
            && self.proposed_by != *user
            && !self.approved_by(user)
    }

    /// Whether `user` already approved it.
    #[must_use]
    pub fn approved_by(&self, user: &UserId) -> bool {
        self.approvals.iter().any(|a| a.by == *user)
    }
}

/// A proposal to store.
pub struct NewProposal {
    /// Id.
    pub id: String,
    /// Kind.
    pub kind: ProposalKind,
    /// Title.
    pub title: String,
    /// Object and versions.
    pub target: Option<String>,
    /// Person concerned.
    pub subject: Option<String>,
    /// Diff.
    pub diff: Vec<DiffLine>,
    /// Effects in words.
    pub impact: Vec<(String, String)>,
    /// Proposer.
    pub proposed_by: UserId,
    /// Approvals needed.
    pub required: u8,
    /// Canonical change bytes.
    pub change: Zeroizing<Vec<u8>>,
    /// Whether the change carries a secret (a `.pfx` and its password): it
    /// is then stored only sealed with the KEK.
    pub secret: bool,
    /// For access grants: who gets access to what.
    pub grant: Option<(UserId, String)>,
}

/// An approver's signature over a change.
#[derive(Clone)]
pub struct SignedApproval {
    /// Approver.
    pub approver: UserId,
    /// The verified assertion.
    pub assertion: Assertion,
}

/// What [`ApprovalQueue::approve`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApproveOutcome {
    /// Recorded; more approvals are needed.
    Recorded,
    /// Recorded, and the quorum is now met.
    QuorumMet,
    /// Not open, or not allowed for this user (own proposal, already
    /// approved).
    Refused,
}

/// The newest access grant of a user to some content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantStatus {
    /// The proposal that carries it.
    pub id: String,
    /// Its status.
    pub status: ProposalStatus,
    /// Applied and not expired.
    pub active: bool,
}

/// Proposals and their approvals. Implemented on Postgres by
/// [`crate::postgres`]. Methods that take an [`AuditEvent`] record it in the
/// same transaction as the change.
pub trait ApprovalQueue: Send + Sync {
    /// Proposals still pending or waiting to be applied, oldest first.
    fn pending(&self) -> BoxFuture<'_, Result<Vec<Proposal>, StoreError>>;

    /// One proposal.
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Proposal>, StoreError>> {
        Box::pin(async move { Ok(self.pending().await?.into_iter().find(|p| p.id == id)) })
    }

    /// Stores a proposal.
    fn propose(
        &self,
        proposal: NewProposal,
        event: AuditEvent,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let _ = (proposal, event);
        Box::pin(async { Err(StoreError::new("proposals are read-only here")) })
    }

    /// The canonical change bytes (unsealed if needed).
    fn change<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Zeroizing<Vec<u8>>>, StoreError>> {
        let _ = id;
        Box::pin(async { Ok(None) })
    }

    /// Stores a verified approval.
    fn approve<'a>(
        &'a self,
        id: &'a str,
        approval: SignedApproval,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<ApproveOutcome, StoreError>> {
        let _ = (id, approval, event);
        Box::pin(async { Ok(ApproveOutcome::Refused) })
    }

    /// The approvals' signatures, for the vault.
    fn signatures<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<SignedApproval>, StoreError>> {
        let _ = id;
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Refuses an open proposal. `false` if it was not open.
    fn refuse<'a>(
        &'a self,
        id: &'a str,
        by: &'a UserId,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let _ = (id, by, event);
        Box::pin(async { Ok(false) })
    }

    /// Marks a proposal in `Quorum` as applied (by the vault, with its
    /// policy version and ledger position, or by the console with a grant
    /// valid until `grant_until`). `false` if it was not in `Quorum`.
    fn mark_applied<'a>(
        &'a self,
        id: &'a str,
        vault: Option<(u64, u64)>,
        grant_until: Option<OffsetDateTime>,
        event: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let _ = (id, vault, grant_until, event);
        Box::pin(async { Ok(false) })
    }

    /// Notes why applying failed (no secrets).
    fn mark_failed<'a>(
        &'a self,
        id: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let _ = (id, error);
        Box::pin(async { Ok(()) })
    }

    /// The newest grant of `user` to `target` that was not refused.
    fn grant<'a>(
        &'a self,
        user: &'a UserId,
        target: &'a str,
    ) -> BoxFuture<'a, Result<Option<GrantStatus>, StoreError>> {
        let _ = (user, target);
        Box::pin(async { Ok(None) })
    }

    /// Records that `user` opened the content of active grant `id`, in the
    /// transaction that checks it. `false` (nothing recorded) if the grant
    /// is not active for `user`.
    fn open_grant<'a>(
        &'a self,
        id: &'a str,
        user: &'a UserId,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let _ = (id, user, event);
        Box::pin(async { Ok(false) })
    }
}

struct Stored {
    proposal: Proposal,
    change: Zeroizing<Vec<u8>>,
    signatures: Vec<SignedApproval>,
    grant: Option<(UserId, String)>,
    grant_until: Option<OffsetDateTime>,
}

/// In-memory [`ApprovalQueue`] for tests and the demo.
#[derive(Default)]
pub struct InMemoryApprovals {
    items: Mutex<Vec<Stored>>,
    recorded: Mutex<Vec<EventKind>>,
    /// Display names of approvers, by user id.
    names: Mutex<Vec<(UserId, String)>>,
}

impl InMemoryApprovals {
    /// A queue with these proposals (their change is empty).
    #[must_use]
    pub fn new(items: Vec<Proposal>) -> Self {
        Self {
            items: Mutex::new(
                items
                    .into_iter()
                    .map(|proposal| Stored {
                        proposal,
                        change: Zeroizing::new(Vec::new()),
                        signatures: Vec::new(),
                        grant: None,
                        grant_until: None,
                    })
                    .collect(),
            ),
            recorded: Mutex::new(Vec::new()),
            names: Mutex::new(Vec::new()),
        }
    }

    /// Sets the name shown for a user's approvals and proposals.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn set_name(&self, user: UserId, name: impl Into<String>) -> Result<(), StoreError> {
        self.names
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .push((user, name.into()));
        Ok(())
    }

    /// Kinds of the events recorded so far.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn recorded(&self) -> Result<Vec<EventKind>, StoreError> {
        Ok(self
            .recorded
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .clone())
    }

    fn name_of(&self, user: &UserId) -> String {
        self.names
            .lock()
            .ok()
            .and_then(|n| n.iter().find(|(u, _)| u == user).map(|(_, n)| n.clone()))
            .unwrap_or_else(|| user.as_str().to_owned())
    }

    fn with<T>(&self, f: impl FnOnce(&mut Vec<Stored>) -> T) -> Result<T, StoreError> {
        let mut items = self.items.lock().map_err(|_| StoreError::poisoned())?;
        Ok(f(&mut items))
    }

    fn note(&self, event: Option<AuditEvent>) -> Result<(), StoreError> {
        if let Some(e) = event {
            self.recorded
                .lock()
                .map_err(|_| StoreError::poisoned())?
                .push(e.kind());
        }
        Ok(())
    }
}

fn ready<T: Send + 'static>(r: Result<T, StoreError>) -> BoxFuture<'static, Result<T, StoreError>> {
    Box::pin(async move { r })
}

impl ApprovalQueue for InMemoryApprovals {
    fn pending(&self) -> BoxFuture<'_, Result<Vec<Proposal>, StoreError>> {
        ready(self.with(|v| {
            v.iter()
                .filter(|s| {
                    matches!(
                        s.proposal.status,
                        ProposalStatus::Pending | ProposalStatus::Quorum
                    )
                })
                .map(|s| s.proposal.clone())
                .collect()
        }))
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Proposal>, StoreError>> {
        ready(self.with(|v| {
            v.iter()
                .find(|s| s.proposal.id == id)
                .map(|s| s.proposal.clone())
        }))
    }

    fn propose(&self, p: NewProposal, event: AuditEvent) -> BoxFuture<'_, Result<(), StoreError>> {
        let proposal = Proposal {
            id: p.id,
            kind: p.kind,
            title: p.title,
            proposed_by_name: self.name_of(&p.proposed_by),
            proposed_by: p.proposed_by,
            proposed_at: OffsetDateTime::now_utc(),
            target: p.target,
            subject: p.subject,
            diff: p.diff,
            impact: p.impact,
            required: p.required,
            approvals: Vec::new(),
            status: ProposalStatus::Pending,
            change_sha256: sha256(&p.change),
            last_error: None,
        };
        let r = self
            .with(|v| {
                v.push(Stored {
                    proposal,
                    change: p.change,
                    signatures: Vec::new(),
                    grant: p.grant,
                    grant_until: None,
                });
            })
            .and_then(|()| self.note(Some(event)));
        ready(r)
    }

    fn change<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Zeroizing<Vec<u8>>>, StoreError>> {
        ready(self.with(|v| {
            v.iter()
                .find(|s| s.proposal.id == id)
                .map(|s| s.change.clone())
        }))
    }

    fn approve<'a>(
        &'a self,
        id: &'a str,
        approval: SignedApproval,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<ApproveOutcome, StoreError>> {
        let name = self.name_of(&approval.approver);
        let r = self
            .with(|v| {
                let Some(s) = v.iter_mut().find(|s| s.proposal.id == id) else {
                    return ApproveOutcome::Refused;
                };
                if !s.proposal.can_approve(&approval.approver) {
                    return ApproveOutcome::Refused;
                }
                s.proposal.approvals.push(Approval {
                    by: approval.approver.clone(),
                    by_name: name,
                    at: OffsetDateTime::now_utc(),
                });
                s.signatures.push(approval);
                if s.proposal.approvals.len() >= usize::from(s.proposal.required) {
                    s.proposal.status = ProposalStatus::Quorum;
                    ApproveOutcome::QuorumMet
                } else {
                    ApproveOutcome::Recorded
                }
            })
            .and_then(|o| {
                if o != ApproveOutcome::Refused {
                    self.note(Some(event))?;
                }
                Ok(o)
            });
        ready(r)
    }

    fn signatures<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<SignedApproval>, StoreError>> {
        ready(self.with(|v| {
            v.iter()
                .find(|s| s.proposal.id == id)
                .map(|s| s.signatures.clone())
                .unwrap_or_default()
        }))
    }

    fn refuse<'a>(
        &'a self,
        id: &'a str,
        _by: &'a UserId,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let r = self
            .with(|v| match v.iter_mut().find(|s| s.proposal.id == id) {
                Some(s)
                    if matches!(
                        s.proposal.status,
                        ProposalStatus::Pending | ProposalStatus::Quorum
                    ) =>
                {
                    s.proposal.status = ProposalStatus::Refused;
                    true
                }
                _ => false,
            })
            .and_then(|done| {
                if done {
                    self.note(Some(event))?;
                }
                Ok(done)
            });
        ready(r)
    }

    fn mark_applied<'a>(
        &'a self,
        id: &'a str,
        _vault: Option<(u64, u64)>,
        grant_until: Option<OffsetDateTime>,
        event: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let r = self
            .with(|v| match v.iter_mut().find(|s| s.proposal.id == id) {
                Some(s) if s.proposal.status == ProposalStatus::Quorum => {
                    s.proposal.status = ProposalStatus::Applied;
                    s.proposal.last_error = None;
                    s.grant_until = grant_until;
                    true
                }
                _ => false,
            })
            .and_then(|done| {
                if done {
                    self.note(event)?;
                }
                Ok(done)
            });
        ready(r)
    }

    fn mark_failed<'a>(
        &'a self,
        id: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        ready(self.with(|v| {
            if let Some(s) = v.iter_mut().find(|s| s.proposal.id == id) {
                s.proposal.last_error = Some(error.chars().take(500).collect());
            }
        }))
    }

    fn grant<'a>(
        &'a self,
        user: &'a UserId,
        target: &'a str,
    ) -> BoxFuture<'a, Result<Option<GrantStatus>, StoreError>> {
        let now = OffsetDateTime::now_utc();
        ready(self.with(|v| {
            v.iter()
                .rev()
                .filter(|s| s.proposal.status != ProposalStatus::Refused)
                .find(|s| {
                    s.grant
                        .as_ref()
                        .is_some_and(|(u, t)| u == user && t == target)
                })
                .map(|s| GrantStatus {
                    id: s.proposal.id.clone(),
                    status: s.proposal.status,
                    active: s.proposal.status == ProposalStatus::Applied
                        && s.grant_until.is_some_and(|t| t > now),
                })
        }))
    }

    fn open_grant<'a>(
        &'a self,
        id: &'a str,
        user: &'a UserId,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let now = OffsetDateTime::now_utc();
        let r = self
            .with(|v| {
                v.iter().any(|s| {
                    s.proposal.id == id
                        && s.proposal.status == ProposalStatus::Applied
                        && s.grant.as_ref().is_some_and(|(u, _)| u == user)
                        && s.grant_until.is_some_and(|t| t > now)
                })
            })
            .and_then(|ok| {
                if ok {
                    self.note(Some(event))?;
                }
                Ok(ok)
            });
        ready(r)
    }
}
