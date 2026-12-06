//! Login inside the Vault (plan 0003). Nothing here is routed yet.
//!
//! - [`oidc`]: the `OpenID` Connect client, policy settings and ID-token checks.
//! - [`fetch`]: the guard on every outbound request to an identity provider.

pub mod fetch;
pub mod oidc;
