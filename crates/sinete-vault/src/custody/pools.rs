//! The custody database pool and the permits sized from it.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

use super::CustodyConfig;

/// How many browser login requests may hold a database connection at once:
/// half the pool, at least one, so the console's session lookups always find
/// connections left.
pub(super) fn browser_permits(max_connections: u32) -> usize {
    usize::try_from(max_connections / 2).map_or(1, |half| half.max(1))
}

/// How many approval verifications from the console may hold a database
/// connection at once: a quarter of the pool, at least one, so the browser
/// routes (half the pool) and the console's session lookups keep connections.
pub(super) fn approval_permits(max_connections: u32) -> usize {
    usize::try_from(max_connections / 4).map_or(1, |quarter| quarter.max(1))
}

/// The custody database pool's settings.
pub(super) fn pool_options(config: &CustodyConfig) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .acquire_timeout(Duration::from_secs(3))
}
