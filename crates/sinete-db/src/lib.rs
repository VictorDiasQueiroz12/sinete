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
//!
//! The schema and the role privileges live in `migrations/`; each file
//! explains what it protects and from whom.

pub mod console_store;
mod db;
mod error;
pub mod ledger;

pub use db::{Db, DbConfig, Process, Tls};
pub use error::Error;

/// The migrations in `crates/sinete-db/migrations`, embedded at build time.
///
/// Run them with the owner role, never with a process role.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
