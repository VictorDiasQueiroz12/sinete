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

#[expect(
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
    let ChangeScope {
        kind,
        next_revision,
        passkey,
    } = change_scope(&approved, actor.organization_id)?;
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

/// What applying a reviewed change reports back, by kind.
struct ChangeScope {
    /// The kind's wire name, as `applied_changes` records it.
    kind: &'static str,
    /// The revision the Vault reports: a grant moves forward by one, a passkey
    /// change has none and the Vault reports 0.
    next_revision: u64,
    /// A passkey change rather than a grant.
    passkey: bool,
}

/// The kind of `approved`, if it is one the review pages apply and belongs to
/// `organization`. `Forbidden` for another organization, `Data` for any other
/// kind or an overflowing revision.
fn change_scope(approved: &ApprovedChange, organization: Uuid) -> Result<ChangeScope, AuthError> {
    let (organization_id, next_revision, passkey) = match &approved.kind {
        ChangeKind::CustodyA1Usage(grant) => (
            grant.organization_id,
            grant.base_revision.checked_add(1).ok_or(AuthError::Data)?,
            false,
        ),
        ChangeKind::PasskeyEnrol(change) | ChangeKind::PasskeyRemove(change) => {
            (change.organization_id, 0, true)
        }
        _ => return Err(AuthError::Data),
    };
    if organization_id != organization {
        return Err(AuthError::Forbidden);
    }
    Ok(ChangeScope {
        kind: approved.kind.name(),
        next_revision,
        passkey,
    })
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

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failed fixture must fail its test")]
mod tests {
    use sinete_core::change::{
        A1UsageChange, A1UsageConfirmation, CUSTODY_A1_USAGE_SET, CUSTODY_PASSKEY_ENROL,
        CUSTODY_PASSKEY_REMOVE, Change, PasskeyChange,
    };

    use super::*;

    fn passkey(organization: Uuid) -> PasskeyChange {
        PasskeyChange {
            organization_id: organization,
            user_id: Uuid::now_v7(),
            credential_id: vec![3; 16],
            public_key_sha256: [4; 32],
        }
    }

    fn parse(change: &Change) -> ApprovedChange {
        ApprovedChange::parse(&change.canonical_bytes()).unwrap()
    }

    #[test]
    fn a_passkey_change_is_applied_by_kind_with_no_revision() {
        let organization = Uuid::now_v7();
        let change = passkey(organization);
        for (change, kind) in [
            (change.enrol("p", "user:a"), CUSTODY_PASSKEY_ENROL),
            (change.remove("p", "user:a"), CUSTODY_PASSKEY_REMOVE),
        ] {
            let scope = change_scope(&parse(&change), organization).unwrap();
            assert_eq!(
                (scope.kind, scope.next_revision, scope.passkey),
                (kind, 0, true)
            );
            assert!(matches!(
                change_scope(&parse(&change), Uuid::now_v7()),
                Err(AuthError::Forbidden)
            ));
        }
    }

    #[test]
    fn a_grant_moves_its_revision_forward_and_other_kinds_are_not_applied() {
        let organization = Uuid::now_v7();
        let grant = A1UsageChange {
            organization_id: organization,
            user_id: Uuid::now_v7(),
            certificate_id: Uuid::now_v7(),
            version_id: Uuid::now_v7(),
            application_id: "br/ecac".into(),
            confirmation: A1UsageConfirmation::ProviderSession,
            active: true,
            base_revision: 0,
        };
        let scope = change_scope(&parse(&grant.proposal("p", "user:a")), organization).unwrap();
        assert_eq!(
            (scope.kind, scope.next_revision, scope.passkey),
            (CUSTODY_A1_USAGE_SET, 1, false)
        );
        let content = Change::new("content.access", "p", "user:a")
            .with("grantee", b"user:b")
            .with("target", b"t")
            .with("valid_secs", b"1");
        assert!(matches!(
            change_scope(&parse(&content), organization),
            Err(AuthError::Data)
        ));
    }
}

#[cfg(all(test, sinete_db_tests))]
#[allow(
    clippy::unwrap_used,
    reason = "a failed fixture must fail its database test"
)]
mod database_tests {
    use sqlx::PgPool;

    use super::*;

    /// The reconciliation after a timed-out call finds the Vault's receipt of a
    /// passkey change by its kind, with revision 0.
    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn the_receipt_of_a_passkey_change_is_found_by_kind(pool: PgPool) {
        let hash = [9u8; 32];
        let proposal = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO public.applied_changes
             (change_sha256, org, kind, proposal_id, proposed_by, approved_by, ledger_seq)
             VALUES ($1, 'org', 'custody.passkey.enrol', $2, 'user:a', ARRAY['user:b'], 7)",
        )
        .bind(hash.as_slice())
        .bind(proposal.to_string())
        .execute(&pool)
        .await
        .unwrap();
        let found = applied(&pool, proposal, "org", &hash, "custody.passkey.enrol", 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((found.policy_version, found.ledger_seq), (0, 7));
        // Another kind, another organization or another proposal is not it.
        assert!(
            applied(&pool, proposal, "org", &hash, "custody.a1_usage.set", 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            applied(&pool, proposal, "other", &hash, "custody.passkey.enrol", 0)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            applied(
                &pool,
                Uuid::now_v7(),
                "org",
                &hash,
                "custody.passkey.enrol",
                0
            )
            .await
            .unwrap()
            .is_none()
        );
    }
}
