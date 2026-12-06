//! Where the vault finds admin passkeys and applies approved changes.
//!
//! `ApplySignedChange` (in [`crate::service`]) parses the canonical change
//! ([`sinete_core::change::ApprovedChange`]), verifies every `WebAuthn`
//! approval against [`ChangeStore::credentials`] and the quorum, and only
//! then calls [`ChangeStore::apply`], which performs the effect and records
//! it in the ledger in one transaction. The Postgres implementation is
//! [`crate::pg::PostgresChangeStore`], over the console's passkeys.

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};

use sinete_core::change::{ApprovedChange, ChangeKind};
use sinete_core::webauthn::{AdminCredential, RelyingParty, VerifiedApproval};
pub use sinete_db::changes::AppliedChange;

use sinete_keys::kek::KekSlot;

/// How approvals are checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalSettings {
    /// The organization this vault serves.
    pub org: String,
    /// The relying party passkeys were registered for (the console's).
    pub rp: RelyingParty,
    /// Distinct administrators, other than the proposer, required (at
    /// least 1).
    pub required: usize,
}

/// Why the store refused or failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChangeStoreError {
    /// The change was already applied.
    #[error("change already applied")]
    AlreadyApplied,
    /// The change cannot apply to the current state (stale rule version,
    /// invalid rule, bad or duplicate certificate, a kind the vault does
    /// not apply). Nothing was changed.
    #[error("change rejected: {0}")]
    Rejected(&'static str),
    /// The vault is sealed (an import needs the KEK). Nothing was changed.
    #[error("vault is sealed")]
    Sealed,
    /// The store or the ledger is unavailable. Nothing was changed.
    #[error("change store unavailable")]
    Unavailable,
}

/// Admin passkeys and the transactional application of changes.
pub trait ChangeStore: Send + Sync + 'static {
    /// Passkeys whose approvals count for `org`.
    fn credentials(
        &self,
        org: &str,
    ) -> impl Future<Output = Result<Vec<AdminCredential>, ChangeStoreError>> + Send;

    /// Applies a verified change and records it in the ledger, atomically.
    /// `hash` is the SHA-256 of the signed bytes; `required` is the number of
    /// approvals the organization requires.
    fn apply(
        &self,
        kek: Arc<KekSlot>,
        change: ApprovedChange,
        hash: [u8; 32],
        approvals: Vec<VerifiedApproval>,
        required: usize,
    ) -> impl Future<Output = Result<AppliedChange, ChangeStoreError>> + Send;
}

impl<T: ChangeStore> ChangeStore for Arc<T> {
    fn credentials(
        &self,
        org: &str,
    ) -> impl Future<Output = Result<Vec<AdminCredential>, ChangeStoreError>> + Send {
        T::credentials(self, org)
    }

    fn apply(
        &self,
        kek: Arc<KekSlot>,
        change: ApprovedChange,
        hash: [u8; 32],
        approvals: Vec<VerifiedApproval>,
        required: usize,
    ) -> impl Future<Output = Result<AppliedChange, ChangeStoreError>> + Send {
        T::apply(self, kek, change, hash, approvals, required)
    }
}

/// **Tests and development only.** Credentials and applied changes in
/// memory; a `rule.set` only bumps versions, an import only records an id.
#[derive(Debug, Default)]
pub struct InMemoryChangeStore {
    state: Mutex<MemState>,
}

#[derive(Debug, Default)]
struct MemState {
    credentials: Vec<(String, AdminCredential)>,
    applied: HashSet<[u8; 32]>,
    rules: Vec<(String, u64)>,
    policy_version: u64,
    seq: u64,
    kinds: Vec<&'static str>,
}

impl InMemoryChangeStore {
    /// No credentials.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a credential for `org`.
    pub fn add_credential(&self, org: &str, credential: AdminCredential) {
        if let Ok(mut s) = self.state.lock() {
            s.credentials.push((org.to_owned(), credential));
        }
    }

    /// Kinds of the applied changes, in order.
    #[must_use]
    pub fn applied_kinds(&self) -> Vec<&'static str> {
        self.state
            .lock()
            .map(|s| s.kinds.clone())
            .unwrap_or_default()
    }
}

impl ChangeStore for InMemoryChangeStore {
    fn credentials(
        &self,
        org: &str,
    ) -> impl Future<Output = Result<Vec<AdminCredential>, ChangeStoreError>> + Send {
        let result = self
            .state
            .lock()
            .map(|s| {
                s.credentials
                    .iter()
                    .filter(|(o, _)| o == org)
                    .map(|(_, c)| c.clone())
                    .collect()
            })
            .map_err(|_| ChangeStoreError::Unavailable);
        std::future::ready(result)
    }

    fn apply(
        &self,
        kek: Arc<KekSlot>,
        change: ApprovedChange,
        hash: [u8; 32],
        _approvals: Vec<VerifiedApproval>,
        _required: usize,
    ) -> impl Future<Output = Result<AppliedChange, ChangeStoreError>> + Send {
        let result = (|| {
            let mut s = self
                .state
                .lock()
                .map_err(|_| ChangeStoreError::Unavailable)?;
            if s.applied.contains(&hash) {
                return Err(ChangeStoreError::AlreadyApplied);
            }
            let mut applied = AppliedChange {
                policy_version: None,
                certificate_id: None,
                ledger_seq: 0,
            };
            match &change.kind {
                ChangeKind::RuleSet {
                    rule_id,
                    cedar,
                    base_version,
                } => {
                    sinete_core::policy::validate_rule(rule_id, cedar)
                        .map_err(|_| ChangeStoreError::Rejected("invalid rule"))?;
                    let current = s
                        .rules
                        .iter()
                        .find(|(r, _)| r == rule_id)
                        .map_or(0, |(_, v)| *v);
                    if current != *base_version {
                        return Err(ChangeStoreError::Rejected("stale rule version"));
                    }
                    s.rules.retain(|(r, _)| r != rule_id);
                    s.rules.push((rule_id.clone(), current + 1));
                    s.policy_version += 1;
                    applied.policy_version = Some(s.policy_version);
                }
                ChangeKind::CertificateImport { .. } => {
                    if kek.is_sealed() {
                        return Err(ChangeStoreError::Sealed);
                    }
                    applied.certificate_id = Some(format!("memory-{}", s.seq + 1));
                }
                ChangeKind::ContentAccess { .. } => {
                    return Err(ChangeStoreError::Rejected("applied by the console"));
                }
                ChangeKind::CustodyA1Usage(_) => {
                    return Err(ChangeStoreError::Rejected(
                        "custody usage requires a database",
                    ));
                }
                ChangeKind::PasskeyEnrol(_) | ChangeKind::PasskeyRemove(_) => {
                    return Err(ChangeStoreError::Rejected(
                        "passkey changes require a database",
                    ));
                }
            }
            s.applied.insert(hash);
            s.kinds.push(change.kind.name());
            s.seq += 1;
            applied.ledger_seq = s.seq;
            Ok(applied)
        })();
        std::future::ready(result)
    }
}
