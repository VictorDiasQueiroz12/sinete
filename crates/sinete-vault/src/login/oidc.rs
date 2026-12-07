//! Explicitly configured `OpenID` Connect relying party for sign-in, in the Vault.
//!
//! A port of `sinete-site`'s `oidc.rs` (plan 0003, slice L2). The site keeps its
//! own copy until its login code is deleted; the two must stay equal, which the
//! registration and ID-token vectors in both test modules enforce. What differs:
//! the pending login is sealed with a key derived from the mounted wrapping key
//! ([`LoginPendingKey`](sinete_keys::a1::LoginPendingKey)) instead of a per-process key, and every outbound request
//! goes through the [`fetch`](super::fetch) guard.
//!
//! After [`OidcClient::begin`], store the pending login in trusted server-side
//! session storage before redirecting. At the callback, parse the query with
//! [`Callback::parse`], select the provider recorded at initiation, and atomically
//! take the pending login by (browser session, state), before calling
//! [`OidcClient::complete`]. Never restore it on error. Expire stored entries using
//! [`PendingLogin::expires_at`]. Keep callback queries and redirect locations out
//! of logs. The application maps the verified (issuer, subject) to an explicitly
//! linked local identity and applies its own access and second-factor policies.

mod authorization;
mod endpoints;
mod error;
mod identity;
mod jwks;
mod origin;
mod pending;
mod provider;
mod relying_party;
mod rules;
mod settings;
#[cfg(test)]
mod tests;
mod token;

use self::endpoints::{fetch_json, fetch_url, guarded_client};
use self::jwks::MAX_JWKS_BYTES;
use self::provider::{ClientAuthentication, MAX_ISSUER_BYTES, PRIVILEGED_TTL, ProviderConfig};
use self::rules::{MAX_CONFIG_BYTES, valid_code};
use super::fetch::{FetchGuard, GuardedClient};

pub(crate) use self::authorization::Callback;
pub(crate) use self::error::OidcError;
pub(crate) use self::identity::{
    AdminPolicy, FederatedIdentity, FederatedRole, PrivilegedLease, VerifiedObservation,
};
pub(crate) use self::origin::{CALLBACK_PATH, Origin};
pub(crate) use self::pending::{Flow, LOGIN_TTL, PendingLogin};
pub(crate) use self::provider::{OidcFiles, configured, preflight};
pub(crate) use self::relying_party::{OidcClient, PolicySummary};

#[cfg(test)]
use self::authorization::random_value;
#[cfg(test)]
use self::endpoints::https_url;
#[cfg(test)]
use self::provider::registration;
