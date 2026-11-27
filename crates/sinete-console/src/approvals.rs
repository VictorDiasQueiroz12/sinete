//! Quorum approvals: sensitive changes wait for administrators' passkeys.
//!
//! The vault verifies the signatures; the console only lists proposals and
//! collects approvals.

use time::OffsetDateTime;

use crate::auth::UserId;
use crate::store::{BoxFuture, StoreError};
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
}

impl Proposal {
    /// Whether `user` may still approve it.
    #[must_use]
    pub fn can_approve(&self, user: &UserId) -> bool {
        self.proposed_by != *user && !self.approved_by(user)
    }

    /// Whether `user` already approved it.
    #[must_use]
    pub fn approved_by(&self, user: &UserId) -> bool {
        self.approvals.iter().any(|a| a.by == *user)
    }
}

/// Pending proposals. Implemented by `sinete-db`.
pub trait ApprovalQueue: Send + Sync {
    /// Proposals still waiting, oldest first.
    fn pending(&self) -> BoxFuture<'_, Result<Vec<Proposal>, StoreError>>;
}

/// Fixed [`ApprovalQueue`] for tests and the demo.
#[derive(Clone, Debug, Default)]
pub struct InMemoryApprovals {
    items: Vec<Proposal>,
}

impl InMemoryApprovals {
    /// A queue with these proposals.
    #[must_use]
    pub fn new(items: Vec<Proposal>) -> Self {
        Self { items }
    }
}

impl ApprovalQueue for InMemoryApprovals {
    fn pending(&self) -> BoxFuture<'_, Result<Vec<Proposal>, StoreError>> {
        let items = self.items.clone();
        Box::pin(async move { Ok(items) })
    }
}
