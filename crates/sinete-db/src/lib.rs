//! Postgres access for Sinete: migrations, per-process roles, and the ledger
//! store that links audit events into the chain inside the caller's
//! transaction.
//!
//! - [`Db`] opens a pool with secure defaults (verified TLS, statement
//!   timeouts, one `application_name` per process) and runs [`MIGRATOR`].
//! - [`ledger::LedgerStore`] appends audit events to the chain and verifies
//!   stored ranges.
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
mod db;
mod error;
pub mod ledger;
pub mod policies;

pub use db::{Db, DbConfig, Process, Tls};
pub use error::Error;

/// The migrations in `crates/sinete-db/migrations`, embedded at build time.
///
/// Run them with the owner role, never with a process role.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
