//! The history view: who did what with which certificate.
//!
//! [`HistoryEntry`] is a read model projected from the ledger by
//! `sinete-db`; it never holds a `sinete_core::audit::AuditEvent`. Fields
//! such as the actor and certificate names come from users and are always
//! rendered escaped.

use std::sync::{Mutex, RwLock};

use serde::Deserialize;
use sinete_core::audit::{AuditEvent, EventKind};
use time::{Duration, OffsetDateTime};

use crate::store::{BoxFuture, StoreError};
use crate::text;

/// Longest free-text query accepted, in characters.
pub const MAX_QUERY_LEN: usize = 200;
/// Most rows returned by one search.
pub const MAX_ROWS: usize = 200;

/// Kind of action shown in the history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryAction {
    /// A signature made with a certificate.
    Sign,
    /// A portal session through the edge proxy.
    Proxy,
    /// A policy change.
    Policy,
    /// A console sign-in.
    Login,
    /// An auditor looked at recorded content.
    Audit,
}

impl HistoryAction {
    /// Every action, in display order.
    pub const ALL: [Self; 5] = [
        Self::Sign,
        Self::Proxy,
        Self::Policy,
        Self::Login,
        Self::Audit,
    ];

    /// Value used in URLs and forms.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Proxy => "proxy",
            Self::Policy => "policy",
            Self::Login => "login",
            Self::Audit => "audit",
        }
    }

    /// Label shown to people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Sign => text::ACTION_SIGN,
            Self::Proxy => text::ACTION_PROXY,
            Self::Policy => text::ACTION_POLICY,
            Self::Login => text::ACTION_LOGIN,
            Self::Audit => text::ACTION_AUDIT,
        }
    }

    /// Parses a [`slug`](Self::slug).
    #[must_use]
    pub fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.slug() == s)
    }
}

/// Why a use was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// Outside the hours a rule allows.
    OutsideHours,
    /// The site or application is not allowed for this certificate.
    AppNotAllowed,
    /// The device is not enrolled or not attested.
    DeviceNotAllowed,
    /// An explicit `forbid` rule matched.
    Forbidden,
}

impl BlockReason {
    /// Label shown to people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OutsideHours => text::BLOCK_OUTSIDE_HOURS,
            Self::AppNotAllowed => text::BLOCK_APP,
            Self::DeviceNotAllowed => text::BLOCK_DEVICE,
            Self::Forbidden => text::BLOCK_RULE,
        }
    }
}

/// How an event ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The vault allowed it.
    Allowed,
    /// The vault refused it.
    Blocked(BlockReason),
    /// Not a certificate use: an audit or administrative event.
    Audit,
}

impl Outcome {
    /// Coarse kind used by the filter.
    #[must_use]
    pub fn kind(self) -> OutcomeKind {
        match self {
            Self::Allowed => OutcomeKind::Allowed,
            Self::Blocked(_) => OutcomeKind::Blocked,
            Self::Audit => OutcomeKind::Audit,
        }
    }
}

/// Outcome without the reason, for filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeKind {
    /// Allowed uses.
    Allowed,
    /// Refused uses.
    Blocked,
    /// Audit events.
    Audit,
}

impl OutcomeKind {
    /// Every kind, in display order.
    pub const ALL: [Self; 3] = [Self::Allowed, Self::Blocked, Self::Audit];

    /// Value used in URLs and forms.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::Audit => "audit",
        }
    }

    /// Label shown to people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Allowed => text::OUTCOME_ALLOWED,
            Self::Blocked => text::OUTCOME_BLOCKED,
            Self::Audit => text::OUTCOME_AUDIT,
        }
    }

    fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.slug() == s)
    }
}

/// One row of the history.
#[derive(Clone, Debug)]
pub struct HistoryEntry {
    /// Event id, used in `/history/{id}`.
    pub id: String,
    /// When it happened, in the organization's offset.
    pub at: OffsetDateTime,
    /// Who did it (display name or id).
    pub actor: String,
    /// Certificate involved, empty if none.
    pub certificate: String,
    /// What was done.
    pub action: HistoryAction,
    /// What happened, in words. Text between backticks is shown in the
    /// monospace font (paths, hosts, file names).
    pub detail: String,
    /// Allowed, refused or audit.
    pub outcome: Outcome,
}

/// Proof that an event is in the ledger chain.
#[derive(Clone, Debug)]
pub struct ChainProof {
    /// Position in the chain.
    pub seq: u64,
    /// Hex hash of the entry.
    pub hash: String,
    /// Time of the timestamped checkpoint that covers it, if any yet.
    pub checkpoint: Option<OffsetDateTime>,
}

/// Content recorded with an event (a file sent to a portal), stored
/// encrypted.
#[derive(Clone, Debug)]
pub struct RecordedFile {
    /// Size in bytes.
    pub size: u64,
    /// Hex SHA-256 of the plaintext.
    pub sha256: String,
}

/// Everything the detail panel shows about one event.
#[derive(Clone, Debug)]
pub struct EventDetail {
    /// The row itself.
    pub entry: HistoryEntry,
    /// One-line summary, such as "Maria enviou DCTFWeb.xml".
    pub summary: String,
    /// Where and how, such as "e-CAC · Padaria Pão Bom LTDA · modo proxy".
    pub context: String,
    /// Id of the rule that decided.
    pub rule: Option<String>,
    /// How the person had signed in.
    pub login: Option<String>,
    /// Device name and attestation.
    pub device: Option<String>,
    /// Network origin.
    pub origin: Option<String>,
    /// Encrypted content recorded with the event.
    pub file: Option<RecordedFile>,
    /// Ledger proof.
    pub chain: ChainProof,
    /// Portal session the event belongs to.
    pub session: Option<String>,
}

/// Period of the history filter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Period {
    /// The last 24 hours.
    Today,
    /// The last 7 days.
    Week,
    /// The last 30 days.
    Month,
    /// No time limit.
    #[default]
    All,
}

impl Period {
    /// Every period, in display order.
    pub const ALL: [Self; 4] = [Self::Today, Self::Week, Self::Month, Self::All];

    /// Value used in URLs and forms.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Today => "today",
            Self::Week => "7d",
            Self::Month => "30d",
            Self::All => "all",
        }
    }

    /// Label shown to people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Today => text::PERIOD_TODAY,
            Self::Week => text::PERIOD_WEEK,
            Self::Month => text::PERIOD_MONTH,
            Self::All => text::PERIOD_ALL,
        }
    }

    fn length(self) -> Option<Duration> {
        match self {
            Self::Today => Some(Duration::days(1)),
            Self::Week => Some(Duration::days(7)),
            Self::Month => Some(Duration::days(30)),
            Self::All => None,
        }
    }

    fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.slug() == s)
    }
}

/// Raw query string of `GET /history`. Unknown or empty values mean "no
/// filter" instead of an error, so a hand-edited URL still renders.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct HistoryQuery {
    #[serde(default)]
    pub(crate) q: Option<String>,
    #[serde(default)]
    pub(crate) action: Option<String>,
    #[serde(default)]
    pub(crate) outcome: Option<String>,
    #[serde(default)]
    pub(crate) period: Option<String>,
}

/// A validated history filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    /// Case-insensitive text matched against actor, certificate and detail.
    pub text: String,
    /// Only this action, if set.
    pub action: Option<HistoryAction>,
    /// Only this outcome, if set.
    pub outcome: Option<OutcomeKind>,
    /// Period the filter was built from (for the form).
    pub period: Period,
    /// Only events at or after this time.
    pub since: Option<OffsetDateTime>,
}

impl HistoryFilter {
    /// Builds a filter from the query string, with periods counted back from
    /// `now`.
    pub(crate) fn from_query(q: HistoryQuery, now: OffsetDateTime) -> Self {
        let text: String =
            q.q.unwrap_or_default()
                .trim()
                .chars()
                .take(MAX_QUERY_LEN)
                .collect();
        let action = q.action.as_deref().and_then(HistoryAction::from_slug);
        let outcome = q.outcome.as_deref().and_then(OutcomeKind::from_slug);
        let period = q
            .period
            .as_deref()
            .and_then(Period::from_slug)
            .unwrap_or_default();
        Self {
            text,
            action,
            outcome,
            period,
            since: period.length().map(|d| now - d),
        }
    }

    /// Whether `entry` passes the filter.
    #[must_use]
    pub fn matches(&self, entry: &HistoryEntry) -> bool {
        if self.action.is_some_and(|a| a != entry.action)
            || self.outcome.is_some_and(|o| o != entry.outcome.kind())
            || self.since.is_some_and(|s| entry.at < s)
        {
            return false;
        }
        if self.text.is_empty() {
            return true;
        }
        let needle = self.text.to_lowercase();
        [&entry.actor, &entry.certificate, &entry.detail]
            .iter()
            .any(|f| f.to_lowercase().contains(&needle))
    }
}

impl From<HistoryQuery> for HistoryFilter {
    fn from(q: HistoryQuery) -> Self {
        Self::from_query(q, OffsetDateTime::now_utc())
    }
}

/// Searches the history. Implemented on Postgres by [`crate::postgres`].
///
/// When `audit` is given, the read is recorded in the ledger in the same
/// transaction as the query, and no result is returned unless that record
/// commits (fail closed). The overview's "recent" list passes `None`.
pub trait HistoryLog: Send + Sync {
    /// Entries matching `filter`, newest first, at most [`MAX_ROWS`].
    fn search<'a>(
        &'a self,
        filter: &'a HistoryFilter,
        audit: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<Vec<HistoryEntry>, StoreError>>;

    /// Details of one event, if it exists.
    fn event<'a>(
        &'a self,
        id: &'a str,
        audit: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<Option<EventDetail>, StoreError>> {
        let _ = (id, audit);
        Box::pin(async { Ok(None) })
    }
}

/// In-memory [`HistoryLog`] for tests and development.
#[derive(Default)]
pub struct InMemoryHistory {
    entries: RwLock<Vec<HistoryEntry>>,
    details: RwLock<Vec<EventDetail>>,
    recorded: Mutex<Vec<EventKind>>,
}

impl InMemoryHistory {
    /// Creates an empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an entry.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn push(&self, entry: HistoryEntry) -> Result<(), StoreError> {
        self.entries
            .write()
            .map_err(|_| StoreError::poisoned())?
            .push(entry);
        Ok(())
    }

    /// Appends an entry with its details.
    ///
    /// # Errors
    ///
    /// Fails if a lock was poisoned.
    pub fn push_detail(&self, detail: EventDetail) -> Result<(), StoreError> {
        self.push(detail.entry.clone())?;
        self.details
            .write()
            .map_err(|_| StoreError::poisoned())?
            .push(detail);
        Ok(())
    }
}

impl HistoryLog for InMemoryHistory {
    fn search<'a>(
        &'a self,
        filter: &'a HistoryFilter,
        audit: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<Vec<HistoryEntry>, StoreError>> {
        if let Err(e) = self.record(audit) {
            return Box::pin(async move { Err(e) });
        }
        let result = self
            .entries
            .read()
            .map_err(|_| StoreError::poisoned())
            .map(|entries| {
                let mut rows: Vec<HistoryEntry> = entries
                    .iter()
                    .filter(|e| filter.matches(e))
                    .cloned()
                    .collect();
                rows.sort_by_key(|e| std::cmp::Reverse(e.at));
                rows.truncate(MAX_ROWS);
                rows
            });
        Box::pin(async move { result })
    }

    fn event<'a>(
        &'a self,
        id: &'a str,
        audit: Option<AuditEvent>,
    ) -> BoxFuture<'a, Result<Option<EventDetail>, StoreError>> {
        let result = self.record(audit).and_then(|()| self.find_event(id));
        Box::pin(async move { result })
    }
}

impl InMemoryHistory {
    /// Kinds of the events recorded by searches (there is no ledger in
    /// memory).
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

    fn record(&self, audit: Option<AuditEvent>) -> Result<(), StoreError> {
        if let Some(event) = audit {
            self.recorded
                .lock()
                .map_err(|_| StoreError::poisoned())?
                .push(event.kind());
        }
        Ok(())
    }

    fn find_event(&self, id: &str) -> Result<Option<EventDetail>, StoreError> {
        let details = self.details.read().map_err(|_| StoreError::poisoned())?;
        if let Some(found) = details.iter().find(|d| d.entry.id == id) {
            return Ok(Some(found.clone()));
        }
        let entries = self.entries.read().map_err(|_| StoreError::poisoned())?;
        Ok(entries.iter().find(|e| e.id == id).map(bare_detail))
    }
}

/// Detail of an entry recorded without one: the row and an unknown proof.
fn bare_detail(entry: &HistoryEntry) -> EventDetail {
    EventDetail {
        summary: entry.detail.replace('`', ""),
        context: entry.certificate.clone(),
        rule: None,
        login: None,
        device: None,
        origin: None,
        file: None,
        chain: ChainProof {
            seq: 0,
            hash: String::new(),
            checkpoint: None,
        },
        session: None,
        entry: entry.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(actor: &str, action: HistoryAction) -> HistoryEntry {
        HistoryEntry {
            id: format!("ev-{actor}"),
            at: OffsetDateTime::UNIX_EPOCH,
            actor: actor.to_owned(),
            certificate: "ACME LTDA".to_owned(),
            action,
            detail: String::new(),
            outcome: Outcome::Allowed,
        }
    }

    #[test]
    fn filter_from_query_tolerates_junk() {
        let f = HistoryFilter::from(HistoryQuery {
            q: Some(format!("  {}  ", "x".repeat(500))),
            action: Some("bogus".to_owned()),
            outcome: Some("<b>".to_owned()),
            period: Some("forever".to_owned()),
        });
        assert_eq!(f.text.chars().count(), MAX_QUERY_LEN);
        assert_eq!(f.action, None);
        assert_eq!(f.outcome, None);
        assert_eq!(f.period, Period::All);
        assert_eq!(f.since, None);
    }

    #[test]
    fn filter_matches_text_action_outcome_and_period() {
        let f = HistoryFilter {
            text: "MARIA".to_owned(),
            action: Some(HistoryAction::Sign),
            ..HistoryFilter::default()
        };
        assert!(f.matches(&entry("maria", HistoryAction::Sign)));
        assert!(!f.matches(&entry("maria", HistoryAction::Proxy)));
        assert!(!f.matches(&entry("joao", HistoryAction::Sign)));

        let blocked = HistoryFilter {
            outcome: Some(OutcomeKind::Blocked),
            ..HistoryFilter::default()
        };
        assert!(!blocked.matches(&entry("maria", HistoryAction::Sign)));

        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(3);
        let today = HistoryFilter::from_query(
            HistoryQuery {
                period: Some("today".to_owned()),
                ..HistoryQuery::default()
            },
            now,
        );
        assert!(!today.matches(&entry("maria", HistoryAction::Sign)));
        let week = HistoryFilter::from_query(
            HistoryQuery {
                period: Some("7d".to_owned()),
                ..HistoryQuery::default()
            },
            now,
        );
        assert!(week.matches(&entry("maria", HistoryAction::Sign)));
    }

    #[tokio::test]
    async fn event_without_detail_still_resolves() {
        let h = InMemoryHistory::new();
        h.push(entry("maria", HistoryAction::Sign)).unwrap();
        let d = h.event("ev-maria", None).await.unwrap().unwrap();
        assert_eq!(d.entry.actor, "maria");
        assert!(h.event("nope", None).await.unwrap().is_none());
    }
}
