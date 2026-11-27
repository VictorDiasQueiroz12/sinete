//! The history view: who did what with which certificate.
//!
//! [`HistoryEntry`] is a read model projected from the ledger by
//! `sinete-db`; it never holds a `sinete_core::audit::AuditEvent`. Fields
//! such as the actor and certificate names come from users and are always
//! rendered escaped.

use std::sync::RwLock;

use serde::Deserialize;
use time::OffsetDateTime;

use crate::store::{BoxFuture, StoreError};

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
}

impl HistoryAction {
    /// Every action, in display order.
    pub const ALL: [Self; 4] = [Self::Sign, Self::Proxy, Self::Policy, Self::Login];

    /// Value used in URLs and forms.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Proxy => "proxy",
            Self::Policy => "policy",
            Self::Login => "login",
        }
    }

    /// Label shown to people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Sign => "Signature",
            Self::Proxy => "Portal access",
            Self::Policy => "Policy change",
            Self::Login => "Sign-in",
        }
    }

    /// Parses a [`slug`](Self::slug).
    #[must_use]
    pub fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.slug() == s)
    }
}

/// One row of the history.
#[derive(Clone)]
pub struct HistoryEntry {
    /// When it happened.
    pub at: OffsetDateTime,
    /// Who did it (display name or id).
    pub actor: String,
    /// Certificate involved.
    pub certificate: String,
    /// What was done.
    pub action: HistoryAction,
    /// Free-form detail, such as the portal host or document name.
    pub detail: String,
}

/// Raw query string of `GET /history`. Unknown or empty values mean "no
/// filter" instead of an error, so a hand-edited URL still renders.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct HistoryQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

/// A validated history filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    /// Case-insensitive text matched against actor, certificate and detail.
    pub text: String,
    /// Only this action, if set.
    pub action: Option<HistoryAction>,
}

impl From<HistoryQuery> for HistoryFilter {
    fn from(q: HistoryQuery) -> Self {
        let text: String =
            q.q.unwrap_or_default()
                .trim()
                .chars()
                .take(MAX_QUERY_LEN)
                .collect();
        let action = q.action.as_deref().and_then(HistoryAction::from_slug);
        Self { text, action }
    }
}

impl HistoryFilter {
    /// Whether `entry` passes the filter.
    #[must_use]
    pub fn matches(&self, entry: &HistoryEntry) -> bool {
        if self.action.is_some_and(|a| a != entry.action) {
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

/// Searches the history. Implemented on Postgres by `sinete-db`.
pub trait HistoryLog: Send + Sync {
    /// Entries matching `filter`, newest first, at most [`MAX_ROWS`].
    fn search<'a>(
        &'a self,
        filter: &'a HistoryFilter,
    ) -> BoxFuture<'a, Result<Vec<HistoryEntry>, StoreError>>;
}

/// In-memory [`HistoryLog`] for tests and development.
#[derive(Default)]
pub struct InMemoryHistory {
    entries: RwLock<Vec<HistoryEntry>>,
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
}

impl HistoryLog for InMemoryHistory {
    fn search<'a>(
        &'a self,
        filter: &'a HistoryFilter,
    ) -> BoxFuture<'a, Result<Vec<HistoryEntry>, StoreError>> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(actor: &str, action: HistoryAction) -> HistoryEntry {
        HistoryEntry {
            at: OffsetDateTime::UNIX_EPOCH,
            actor: actor.to_owned(),
            certificate: "ACME LTDA".to_owned(),
            action,
            detail: String::new(),
        }
    }

    #[test]
    fn filter_from_query_tolerates_junk() {
        let f = HistoryFilter::from(HistoryQuery {
            q: Some(format!("  {}  ", "x".repeat(500))),
            action: Some("bogus".to_owned()),
        });
        assert_eq!(f.text.chars().count(), MAX_QUERY_LEN);
        assert_eq!(f.action, None);
    }

    #[test]
    fn filter_matches_text_and_action() {
        let f = HistoryFilter {
            text: "MARIA".to_owned(),
            action: Some(HistoryAction::Sign),
        };
        assert!(f.matches(&entry("maria", HistoryAction::Sign)));
        assert!(!f.matches(&entry("maria", HistoryAction::Proxy)));
        assert!(!f.matches(&entry("joao", HistoryAction::Sign)));
    }
}
