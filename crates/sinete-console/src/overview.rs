//! Numbers for the overview page and the sidebar.
//!
//! [`OverviewStats`] is a read model computed by `sinete-db` from the ledger
//! and the session tables. [`InMemoryOverview`] returns fixed values for
//! tests and the demo.

use time::OffsetDateTime;

use crate::history::BlockReason;
use crate::store::{BoxFuture, StoreError};

/// State of the ledger chain, shown at the bottom of the sidebar.
#[derive(Clone, Debug)]
pub struct LedgerStatus {
    /// Whether the last verification found the chain intact.
    pub intact: bool,
    /// Last sequence number.
    pub seq: u64,
    /// Time of the last timestamped checkpoint.
    pub checkpoint: OffsetDateTime,
}

/// What every console page shows around its content.
#[derive(Clone, Debug, Default)]
pub struct Shell {
    /// Name of the organization.
    pub organization: Option<String>,
    /// Ledger status, if known.
    pub ledger: Option<LedgerStatus>,
}

/// Uses in one hour of the day.
#[derive(Clone, Copy, Debug)]
pub struct HourCount {
    /// Local hour (0-23).
    pub hour: u8,
    /// Certificate uses in that hour.
    pub count: u32,
}

/// Something the overview asks an administrator to look at.
#[derive(Clone, Debug)]
pub enum Attention {
    /// Changes waiting for approval.
    PendingApprovals {
        /// How many.
        count: usize,
        /// Their titles, briefly.
        summary: String,
    },
    /// A certificate about to expire.
    CertificateExpiring {
        /// Certificate id (for the link).
        certificate: String,
        /// Kind, such as "e-CNPJ".
        kind: String,
        /// Holder name.
        holder: String,
        /// Days left.
        days: i64,
    },
    /// The ledger was verified.
    LedgerVerified {
        /// When the verification ran.
        at: OffsetDateTime,
        /// Events covered.
        events: u64,
        /// Last TSA timestamp.
        last_timestamp: OffsetDateTime,
    },
}

/// Today's numbers.
#[derive(Clone, Debug)]
pub struct Overview {
    /// Current time in the organization's offset (greeting and date).
    pub now: OffsetDateTime,
    /// Certificate uses today.
    pub uses_today: u64,
    /// Distinct certificates used today.
    pub certificates_used: u32,
    /// Distinct people (and systems) who used them.
    pub people: u32,
    /// Uses refused today, by reason.
    pub blocked: Vec<(BlockReason, u32)>,
    /// Portal sessions open now, by application.
    pub open_sessions: Vec<(String, u32)>,
    /// Certificates expiring in the next 30 days.
    pub expiring_30d: u32,
    /// Days until the first of them expires.
    pub first_expiry_days: Option<i64>,
    /// Uses per hour today.
    pub hourly: Vec<HourCount>,
    /// Items that need attention.
    pub attention: Vec<Attention>,
}

impl Overview {
    /// An overview with nothing in it, at `now`.
    #[must_use]
    pub fn empty(now: OffsetDateTime) -> Self {
        Self {
            now,
            uses_today: 0,
            certificates_used: 0,
            people: 0,
            blocked: Vec::new(),
            open_sessions: Vec::new(),
            expiring_30d: 0,
            first_expiry_days: None,
            hourly: Vec::new(),
            attention: Vec::new(),
        }
    }
}

/// Source of the overview numbers. Implemented by `sinete-db`.
pub trait OverviewStats: Send + Sync {
    /// Today's overview.
    fn overview(&self) -> BoxFuture<'_, Result<Overview, StoreError>>;

    /// Organization name and ledger status for the page chrome.
    fn shell(&self) -> BoxFuture<'_, Result<Shell, StoreError>>;
}

/// Fixed [`OverviewStats`] for tests and the demo. The default is empty.
#[derive(Clone, Debug, Default)]
pub struct InMemoryOverview {
    overview: Option<Overview>,
    shell: Shell,
}

impl InMemoryOverview {
    /// Serves `overview` and `shell` on every call.
    #[must_use]
    pub fn new(overview: Overview, shell: Shell) -> Self {
        Self {
            overview: Some(overview),
            shell,
        }
    }
}

impl OverviewStats for InMemoryOverview {
    fn overview(&self) -> BoxFuture<'_, Result<Overview, StoreError>> {
        let overview = self
            .overview
            .clone()
            .unwrap_or_else(|| Overview::empty(OffsetDateTime::now_utc()));
        Box::pin(async move { Ok(overview) })
    }

    fn shell(&self) -> BoxFuture<'_, Result<Shell, StoreError>> {
        let shell = self.shell.clone();
        Box::pin(async move { Ok(shell) })
    }
}
