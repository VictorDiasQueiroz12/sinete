//! Applies a reviewed Custody proposal (an A1 usage grant or a passkey change)
//! over the Console's private Vault channel.

use sinete_core::{
    audit::EventKind,
    change::{ApprovedChange, ChangeKind, challenge_of},
};
use sinete_db::{Db, console_store::ConsoleStore};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    approvals::SignedApproval,
    auth::AuthError,
    http::Console,
    store::{Session, user_event},
    user_id::UserId,
    vault::Applied,
    webauthn::Assertion,
};

#[derive(sqlx::FromRow)]
struct Queued {
    change: Vec<u8>,
    hash: Vec<u8>,
    required: i16,
    status: String,
}

#[allow(
    clippy::too_many_lines,
    reason = "one linear sequence of checks and writes, clearer unsplit"
)]
pub(super) async fn ready_proposal(
    state: &Console,
    id: Uuid,
    organization: &str,
    actor: &Session,
) -> Result<(), AuthError> {
    let vault = state.approval_vault.as_ref().ok_or(AuthError::Forbidden)?;
    let queued: Queued = sqlx::query_as(
        "SELECT p.change_plain AS change, p.change_sha256 AS hash, p.required, p.status
         FROM public.console_proposals AS p
         LEFT JOIN custody.a1_usage_proposals AS a1 ON a1.proposal_id = p.id
         LEFT JOIN custody.passkey_proposals AS pk ON pk.proposal_id = p.id
         JOIN public.console_users AS proposer ON proposer.id = p.proposed_by
         WHERE p.id = $1 AND proposer.org_id = $2 AND p.kind = 'rule-change'
           AND (a1.proposal_id IS NOT NULL OR pk.proposal_id IS NOT NULL)
           AND p.applies_in = 'vault' AND p.change_plain IS NOT NULL",
    )
    .bind(id)
    .bind(organization)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::Forbidden)?;
    if queued.status == "applied" {
        return Ok(());
    }
    let hash = challenge_of(&queued.change);
    if queued.status != "quorum" || hash.as_slice() != queued.hash.as_slice() {
        return Err(AuthError::Conflict);
    }
    let approved = ApprovedChange::parse(&queued.change).map_err(|_| AuthError::Data)?;
    if approved.proposal_id != id.to_string() {
        return Err(AuthError::Forbidden);
    }
    let kind = approved.kind.name();
    // A grant moves its revision forward by one; a passkey change has no
    // revision, and the Vault reports 0.
    let (organization_id, next_revision) = match &approved.kind {
        ChangeKind::CustodyA1Usage(grant) => (
            grant.organization_id,
            grant.base_revision.checked_add(1).ok_or(AuthError::Data)?,
        ),
        ChangeKind::PasskeyEnrol(change) | ChangeKind::PasskeyRemove(change) => {
            (change.organization_id, 0)
        }
        _ => return Err(AuthError::Data),
    };
    if organization_id != actor.organization_id {
        return Err(AuthError::Forbidden);
    }
    let passkey = next_revision == 0;
    let store = ConsoleStore::new(Db::from_pool(state.pool.clone()));
    let receipt = if let Some(receipt) =
        applied(&state.pool, id, organization, &hash, kind, next_revision).await?
    {
        receipt
    } else {
        let approvals = store
            .approvals(&[id])
            .await
            .map_err(|_| AuthError::Storage)?;
        if approvals.len() < usize::try_from(queued.required).map_err(|_| AuthError::Data)? {
            return Err(AuthError::Conflict);
        }
        let signatures = approvals
            .into_iter()
            .map(|row| SignedApproval {
                approver: UserId::new(row.approver),
                assertion: Assertion {
                    credential_id: row.credential_id,
                    authenticator_data: row.authenticator_data,
                    client_data_json: row.client_data_json,
                    signature: row.signature,
                    user_handle: None,
                },
            })
            .collect();
        if let Ok(receipt) = vault.apply_signed_change(queued.change, signatures).await {
            receipt
        } else {
            // A timeout may follow a committed Vault application. Reconcile
            // from its immutable receipt before reporting a failure.
            let Some(receipt) =
                applied(&state.pool, id, organization, &hash, kind, next_revision).await?
            else {
                store
                    .mark_apply_failed(id, "Vault has not recorded an applied grant")
                    .await
                    .map_err(|_| AuthError::Storage)?;
                return Err(AuthError::Conflict);
            };
            receipt
        }
    };
    if receipt.policy_version != next_revision || receipt.ledger_seq == 0 {
        return Err(AuthError::Data);
    }
    let revision = (!passkey)
        .then(|| i64::try_from(receipt.policy_version))
        .transpose()
        .map_err(|_| AuthError::Data)?;
    let sequence = i64::try_from(receipt.ledger_seq).map_err(|_| AuthError::Data)?;
    let action = if passkey {
        "console.passkey.change_recorded"
    } else {
        "console.a1_usage.application_recorded"
    };
    let event = user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
        .with("action", action)
        .with("proposal_id", id.to_string())
        .with("vault_seq", sequence.to_string());
    store
        .mark_applied(id, revision, Some(sequence), None, Some(&event))
        .await
        .map_err(|_| AuthError::Storage)?;
    Ok(())
}

async fn applied(
    pool: &PgPool,
    id: Uuid,
    organization: &str,
    hash: &[u8; 32],
    kind: &str,
    revision: u64,
) -> Result<Option<Applied>, AuthError> {
    let sequence: Option<i64> = sqlx::query_scalar(
        "SELECT ledger_seq FROM public.applied_changes
         WHERE change_sha256 = $1 AND org = $2 AND proposal_id = $3 AND kind = $4",
    )
    .bind(hash.as_slice())
    .bind(organization)
    .bind(id.to_string())
    .bind(kind)
    .fetch_optional(pool)
    .await?;
    sequence
        .map(|sequence| {
            Ok(Applied {
                policy_version: revision,
                ledger_seq: u64::try_from(sequence).map_err(|_| AuthError::Data)?,
            })
        })
        .transpose()
}
