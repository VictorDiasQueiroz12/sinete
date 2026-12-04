//! Postgres access for Sinete: migrations, per-process roles, and the ledger
//! store that links audit events into the chain inside the caller's
//! transaction.
//!
//! - [`Db`] opens a pool with secure defaults (verified TLS, statement
//!   timeouts, one `application_name` per process) and runs [`MIGRATOR`].
//! - [`console_store::ConsoleStore`] is the console's storage (users,
//!   second factors, sessions, proposals), recording audit events in the
//!   same transaction as each write.
//! - [`ledger::LedgerStore`] appends audit events to the chain and verifies
//!   stored ranges.
//! - [`checkpoint::CheckpointStore`] stores signed, time-stamped Merkle
//!   checkpoints and reads entry pages for the checkpointer and verifier.
//! - [`export::ExportStore`] reads the export outbox per destination cursor.
//! - [`content::ContentStore`] claims staged content for upload to S3.
//! - [`lock`] gives each background task one owner (advisory locks).
//! - [`certificates::CertificateRepo`] imports, reads, revokes and rewraps
//!   sealed certificates.
//! - [`policies::PolicyStore`] keeps versioned Cedar policy sets and
//!   [`policies::PolicyListener`] follows their changes.
//! - [`changes`] reads the console's administrator passkeys and applies quorum-approved
//!   changes.
//!
//! The schema and the role privileges live in `migrations/`; each file
//! explains what it protects and from whom.

pub mod certificates;
pub mod changes;
pub mod checkpoint;
pub mod console_store;
pub mod content;
pub mod custody_ledger;
pub mod custody_quorum;
pub mod custody_sso;
mod db;
mod error;
pub mod export;
pub mod history;
pub mod ledger;
pub mod lock;
pub mod policies;
mod upgrade;

pub use db::{Db, DbConfig, Process, Tls};
pub use error::Error;
pub use upgrade::migrate_with_custody;

/// The migrations in `crates/sinete-db/migrations`, embedded at build time.
///
/// Run them with the owner role, never with a process role.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
