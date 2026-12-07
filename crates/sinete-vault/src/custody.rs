pub(crate) mod agent;
mod config;
mod health;
mod http;
mod intake;
mod login_admin_http;
mod login_http;
mod login_pairing_http;
mod login_passkeys_http;
mod native;
mod pools;
mod state;
mod storage;
mod store;
mod tls;

pub use self::config::CustodyConfig;
pub(crate) use self::config::{MAX_DATABASE_MAX_CONNECTIONS, parse_origin};
pub(super) use self::intake::{serve, serve_with_storage};
use self::pools::{approval_permits, browser_permits, pool_options};
use self::state::Custody;
pub(super) use self::storage::Storage;

#[cfg(test)]
mod tests;

#[cfg(all(test, sinete_db_tests))]
mod login_tests;

#[cfg(test)]
mod login_passkeys_tests;

#[cfg(test)]
mod gateway_routes_tests;
