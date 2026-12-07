//! Review Workspace proposals and sign Custody A1 and passkey proposals at the
//! same origin.

mod actions;
mod apply;
mod holder_facts;
mod proposal;
mod routes;
mod view;

pub(crate) use self::routes::{PATH, can_read, routes};
