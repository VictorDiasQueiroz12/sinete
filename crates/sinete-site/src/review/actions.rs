//! Store a Custody administrator's assertion over exact proposal bytes after
//! the Vault verified it and advanced the passkey's counter. The Vault
//! independently verifies it again before applying.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use sinete_core::audit::EventKind;
use sinete_core::change::{self, A1UsageChange, ApprovedChange, ChangeKind, PasskeyChange};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::approval_keys::{self, Approver};
use crate::auth::AuthError;
use crate::http::{self, ConsoleState};
use crate::store::{self, Session};
use crate::webauthn::Assertion;

use super::apply;

pub(super) const APPROVE: &str = "/approvals/{id}/approve";
pub(super) const APPLY: &str = "/approvals/{id}/apply";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Response {
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
    user_handle: Option<String>,
}

impl Response {
    fn decode(self) -> Result<Assertion, AuthError> {
        Ok(Assertion {
            credential_id: approval_keys::decode_field(&self.credential_id, 1023)?,
            authenticator_data: approval_keys::decode_field(&self.authenticator_data, 4096)?,
            client_data_json: approval_keys::decode_field(&self.client_data_json, 4096)?,
            signature: approval_keys::decode_field(&self.signature, 512)?,
            user_handle: self
                .user_handle
                .as_ref()
                .map(|v| approval_keys::decode_field(v, 64))
                .transpose()?,
        })
    }
}

#[derive(sqlx::FromRow)]
struct Candidate {
    proposed_by: String,
    required: i16,
    change_plain: Vec<u8>,
    change_sha256: Vec<u8>,
}

async fn open_proposal(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    proposal: Uuid,
) -> Result<Candidate, AuthError> {
    sqlx::query_as(
        "SELECT p.proposed_by, p.required, p.change_plain, p.change_sha256
         FROM public.console_proposals AS p
         LEFT JOIN custody.a1_usage_proposals AS a1 ON a1.proposal_id = p.id
         LEFT JOIN custody.passkey_proposals AS pk ON pk.proposal_id = p.id
         JOIN public.console_users AS proposer ON proposer.id = p.proposed_by
         WHERE p.id = $1 AND proposer.org_id = $2 AND p.status = 'pending'
           AND (a1.proposal_id IS NOT NULL OR pk.proposal_id IS NOT NULL)
           AND p.kind = 'rule-change' AND p.applies_in = 'vault' AND p.change_plain IS NOT NULL
         FOR UPDATE OF p",
    )
    .bind(proposal)
    .bind(org)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Conflict)
}

/// What a stored proposal asks the quorum to approve, checked against the
/// bytes the approvals sign.
pub(super) enum Reviewed {
    /// Publish or withdraw an A1 usage grant.
    Usage(A1UsageChange),
    /// Let one passkey count toward the quorum, or stop it counting.
    Passkey {
        /// True to enrol, false to remove.
        enrol: bool,
        /// The exact passkey.
        change: PasskeyChange,
    },
}

/// The change in `canonical`, if it is exactly what proposal `proposal` by
/// `proposed_by` was stored with (same hash) and belongs to `organization`.
pub(super) fn reviewed(
    canonical: &[u8],
    digest: &[u8],
    proposed_by: &str,
    proposal: Uuid,
    organization: Uuid,
) -> Option<Reviewed> {
    let approved = ApprovedChange::parse(canonical).ok()?;
    if approved.proposal_id != proposal.to_string()
        || approved.proposed_by != proposed_by
        || change::challenge_of(canonical).as_slice() != digest
    {
        return None;
    }
    match approved.kind {
        ChangeKind::CustodyA1Usage(usage) if usage.organization_id == organization => {
            Some(Reviewed::Usage(usage))
        }
        ChangeKind::PasskeyEnrol(change) if change.organization_id == organization => {
            Some(Reviewed::Passkey {
                enrol: true,
                change,
            })
        }
        ChangeKind::PasskeyRemove(change) if change.organization_id == organization => {
            Some(Reviewed::Passkey {
                enrol: false,
                change,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn scope_matches(
    canonical: &[u8],
    digest: &[u8],
    proposed_by: &str,
    proposal: Uuid,
    organization: Uuid,
) -> Option<A1UsageChange> {
    match reviewed(canonical, digest, proposed_by, proposal, organization)? {
        Reviewed::Usage(usage) => Some(usage),
        Reviewed::Passkey { .. } => None,
    }
}

async fn record(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    approver: &Approver,
    id: Uuid,
    required: i16,
    assertion: &Assertion,
) -> Result<bool, AuthError> {
    let accepted = sqlx::query(
        "INSERT INTO public.console_proposal_approvals
         (proposal_id, approver, credential_id, authenticator_data, client_data_json, signature)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(&approver.primary_id)
    .bind(&assertion.credential_id)
    .bind(&assertion.authenticator_data)
    .bind(&assertion.client_data_json)
    .bind(&assertion.signature)
    .execute(&mut **tx)
    .await?;
    if accepted.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.console_proposal_approvals WHERE proposal_id = $1",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    let quorum = total >= i64::from(required);
    if quorum {
        sqlx::query("UPDATE public.console_proposals SET status = 'quorum' WHERE id = $1")
            .bind(id)
            .execute(&mut **tx)
            .await?;
    }
    store::audit(
        tx,
        &store::user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approval.signed")
        .with("proposal_id", id.to_string()),
    )
    .await?;
    Ok(quorum)
}

pub(super) async fn approve(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(form): Json<Response>,
) -> Result<StatusCode, AuthError> {
    let assertion = form.decode()?;
    let mut tx = state.pool.begin().await?;
    let (session, actor) = approval_keys::scope(&state, &headers, &mut tx).await?;
    let candidate = open_proposal(&mut tx, &actor.org_id, id).await?;
    if candidate.proposed_by == actor.primary_id {
        return Err(AuthError::Forbidden);
    }
    if reviewed(
        &candidate.change_plain,
        &candidate.change_sha256,
        &candidate.proposed_by,
        id,
        session.organization_id,
    )
    .is_none()
    {
        return Err(AuthError::Data);
    }
    let challenge = change::challenge_of(&candidate.change_plain);
    // The Vault verifies the assertion against the stored counter and commits
    // the counter before this transaction records the approval. If the insert
    // below fails, the counter has moved and the same assertion cannot be
    // replayed; the approver signs again.
    //
    // This transaction holds the proposal row (`open_proposal`, FOR UPDATE)
    // across the call, because the challenge is computed from that row and the
    // approval must be recorded against the same bytes. The hold is bounded by
    // the Vault client's 2-second total timeout (`VAULT_TIMEOUT`, no retry); a
    // timeout answers 503 and the transaction rolls back with the lock.
    let proof = http::required_cookie(&state.origin, &headers)?;
    state
        .sessions
        .approve(&proof, &challenge, &assertion, &actor.primary_id)
        .await?;
    let quorum = record(
        &mut tx,
        &session,
        &actor,
        id,
        candidate.required,
        &assertion,
    )
    .await?;
    tx.commit().await?;
    if quorum {
        apply::ready_proposal(&state, id, &actor.org_id, &session).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn retry(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AuthError> {
    let session = http::require_admin(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let actor = approval_keys::approver(&session, &mut tx).await?;
    tx.commit().await?;
    apply::ready_proposal(&state, id, &actor.org_id, &session).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use sinete_core::change::{A1UsageChange, A1UsageConfirmation, challenge_of};

    use super::*;

    #[test]
    fn signing_target_matches_the_exact_published_bytes_and_custody_organization() {
        let grant = A1UsageChange {
            organization_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            certificate_id: Uuid::now_v7(),
            version_id: Uuid::now_v7(),
            application_id: "br-icp/ecac".into(),
            confirmation: A1UsageConfirmation::VerifiedMfa,
            active: true,
            base_revision: 1,
        };
        let proposal = Uuid::now_v7();
        let proposer = "user:test-proposer";
        let bytes = grant
            .proposal(&proposal.to_string(), proposer)
            .canonical_bytes();
        let hash = challenge_of(&bytes);
        assert_eq!(
            scope_matches(&bytes, &hash, proposer, proposal, grant.organization_id),
            Some(grant.clone())
        );
        assert!(scope_matches(&bytes, &hash, proposer, proposal, Uuid::now_v7()).is_none());
        assert!(scope_matches(&bytes, &hash, "other", proposal, grant.organization_id).is_none());
        assert!(
            scope_matches(
                &bytes,
                &hash,
                proposer,
                Uuid::now_v7(),
                grant.organization_id
            )
            .is_none()
        );
        assert!(
            scope_matches(&bytes, &[0; 32], proposer, proposal, grant.organization_id).is_none()
        );
    }
}
