//! The verified identity: the claims of an ID token, the mapping of the role
//! claim to privileges and the leases an admitted identity gets.

use std::collections::BTreeMap;
use std::fmt;

use secrecy::SecretString;
use serde::Deserialize;

use super::settings::{self, AssurancePolicy};
use super::{OidcError, rules};

const AUTH_CLOCK_SKEW: u64 = 5;

/// Mapping from the provider's role claim to the privileges of one installation.
pub(crate) struct AdminPolicy {
    pub(super) role_claim: String,
    pub(super) admin_roles: Vec<String>,
    pub(super) auditor_roles: Vec<String>,
    /// The local organization label used at setup.
    pub(crate) organization: String,
}

impl AdminPolicy {
    pub(super) fn validate(&self) -> Result<(), OidcError> {
        if !settings::valid_claim_name(&self.role_claim)
            || !settings::valid_claim_values(&self.admin_roles)
            || (!self.auditor_roles.is_empty()
                && !settings::valid_claim_values(&self.auditor_roles))
            || self
                .auditor_roles
                .iter()
                .any(|role| self.admin_roles.contains(role))
            || !rules::valid_name(&self.organization)
        {
            return Err(OidcError::InvalidConfig);
        }
        Ok(())
    }

    pub(super) fn role(
        &self,
        extra: &BTreeMap<String, serde_json::Value>,
    ) -> Result<FederatedRole, OidcError> {
        let Some(value) = extra.get(&self.role_claim) else {
            return Ok(FederatedRole::Member);
        };
        let roles = value.as_array().ok_or(OidcError::InvalidIdToken)?;
        let mut admin = false;
        let mut auditor = false;
        for role in roles {
            let role = role.as_str().ok_or(OidcError::InvalidIdToken)?;
            admin |= self.admin_roles.iter().any(|expected| expected == role);
            auditor |= self.auditor_roles.iter().any(|expected| expected == role);
        }
        Ok(match (admin, auditor) {
            (true, _) => FederatedRole::Administrator,
            (false, true) => FederatedRole::Auditor,
            (false, false) => FederatedRole::Member,
        })
    }
}

/// The delegated role in a verified federated identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FederatedRole {
    /// Admitted, without a delegated role.
    Member,
    /// May read the audit trail.
    Auditor,
    /// May administer the installation.
    Administrator,
}

/// Lifetime of an admitted identity's administrator or auditor access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivilegedLease {
    /// Access lasts through the locally authenticated session.
    ProviderSession,
    /// Access ends when fresh MFA evidence expires, within the local session.
    VerifiedUntil(i64),
}

/// Verified federated identity and its optional confirmation leases.
pub(crate) struct FederatedIdentity {
    /// Exact, verified issuer identifier.
    pub(crate) issuer: String,
    /// Verified case-sensitive subject within the issuer.
    pub(crate) subject: String,
    /// A display name from the token, if it passes the local name rules.
    pub(crate) display_name: Option<String>,
    /// The ID token's issuance time, in seconds since the Unix epoch.
    pub(crate) issued_at: i64,
    /// The role the token's claims map to.
    pub(crate) role: FederatedRole,
    /// Assurance verified for this identity's administrator or auditor role.
    pub(crate) privilege: Option<PrivilegedLease>,
    /// V1 confirmation for certificate use, available independently of role.
    pub(crate) use_confirmed_until: Option<i64>,
}

impl FederatedIdentity {
    /// Returns a role observation only when the verified token is recent enough
    /// for this browser-bound request.
    #[must_use]
    pub(crate) fn recent_observation(&self, requested_at: u64) -> Option<VerifiedObservation> {
        let issued_at = u64::try_from(self.issued_at).ok()?;
        if !recent_issuance(issued_at, requested_at) {
            return None;
        }
        Some(VerifiedObservation {
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            issued_at: self.issued_at,
        })
    }
}

/// Evidence of a recently verified token for one exact federated identity.
pub(crate) struct VerifiedObservation {
    /// The verified OIDC issuer.
    pub(crate) issuer: String,
    /// The verified stable subject.
    pub(crate) subject: String,
    /// The signed ID token's issuance timestamp.
    pub(crate) issued_at: i64,
}

impl fmt::Debug for VerifiedObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedObservation")
            .finish_non_exhaustive()
    }
}

impl VerifiedObservation {
    pub(super) fn from_claims(claims: &IdClaims, requested_at: u64) -> Result<Self, OidcError> {
        // A stale token can fail the current operation without changing the
        // existing account's admission or roles.
        if !recent_issuance(claims.iat, requested_at) {
            return Err(OidcError::InvalidIdToken);
        }
        Ok(Self {
            issuer: claims.iss.clone(),
            subject: claims.sub.clone(),
            issued_at: i64::try_from(claims.iat).map_err(|_| OidcError::InvalidIdToken)?,
        })
    }
}

pub(super) fn recent_issuance(issued_at: u64, requested_at: u64) -> bool {
    issued_at >= requested_at.saturating_sub(AUTH_CLOCK_SKEW)
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
pub(super) struct IdClaims {
    pub(super) iss: String,
    pub(super) sub: String,
    pub(super) aud: Audience,
    pub(super) azp: Option<String>,
    pub(super) exp: u64,
    pub(super) iat: u64,
    pub(super) nonce: SecretString,
    pub(super) acr: Option<String>,
    pub(super) auth_time: Option<u64>,
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, serde_json::Value>,
}

pub(super) fn confirmation_lease(
    claims: &IdClaims,
    policy: &AssurancePolicy,
    role: FederatedRole,
    now: u64,
    requested_at: u64,
    require_fresh_auth: bool,
) -> Result<Option<i64>, OidcError> {
    let proof_error = || match VerifiedObservation::from_claims(claims, requested_at) {
        Ok(observation) => OidcError::AssuranceRequired { observation, role },
        Err(error) => error,
    };
    let privileged_role = matches!(role, FederatedRole::Administrator | FederatedRole::Auditor);
    // An admitted identity may have lost its privileged role since its earlier
    // login. Return that observation so the caller can demote the basic session.
    let requires_fresh_proof = require_fresh_auth && privileged_role;
    let requires_proof = policy.login_requires_mfa() || requires_fresh_proof;
    let accepted_acr = claims
        .acr
        .as_ref()
        .is_some_and(|acr| policy.accepted_acr().contains(acr));
    if requires_proof && !accepted_acr {
        return Err(proof_error());
    }

    // Explicit elevate/bootstrap requests bind the evidence to this login.
    let authenticated_at = claims.auth_time.filter(|authenticated_at| {
        *authenticated_at >= requested_at.saturating_sub(5)
            && *authenticated_at <= claims.iat
            && *authenticated_at <= now.saturating_add(5)
    });
    if requires_fresh_proof && authenticated_at.is_none() {
        return Err(proof_error());
    }
    if !accepted_acr || !require_fresh_auth {
        return Ok(None);
    }
    let Some(authenticated_at) = authenticated_at else {
        return Ok(None);
    };
    let expires_at = claims
        .exp
        .min(now.min(authenticated_at).saturating_add(policy.max_age()));
    if expires_at <= now {
        if !privileged_role {
            return Ok(None);
        }
        return Err(proof_error());
    }
    Ok(Some(
        i64::try_from(expires_at).map_err(|_| OidcError::InvalidIdToken)?,
    ))
}
