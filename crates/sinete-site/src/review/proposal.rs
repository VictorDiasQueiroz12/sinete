use sqlx::{Postgres, Transaction};
use uuid::Uuid;

const LIMIT: i64 = 50;

#[derive(sqlx::FromRow)]
pub(super) struct Proposal {
    pub(super) id: Uuid,
    pub(super) title: String,
    pub(super) kind: String,
    pub(super) status: String,
    pub(super) proposed_by: String,
    pub(super) signed: bool,
    pub(super) required: i16,
    pub(super) received: i64,
    pub(super) change_plain: Option<Vec<u8>>,
    pub(super) change_sha256: Vec<u8>,
}

pub(super) async fn open_proposals(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    current_user: &str,
) -> Result<Vec<Proposal>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.id, p.title, p.kind, p.status, p.proposed_by, p.required, p.change_sha256,
                CASE WHEN mapped.proposal_id IS NOT NULL OR passkey.proposal_id IS NOT NULL
                     THEN p.change_plain END AS change_plain,
                EXISTS (SELECT 1 FROM public.console_proposal_approvals signed
                        WHERE signed.proposal_id = p.id AND signed.approver = $3) AS signed,
                (SELECT count(*) FROM public.console_proposal_approvals a
                 WHERE a.proposal_id = p.id) AS received
         FROM public.console_proposals p
         JOIN public.console_users proposer ON p.proposed_by = proposer.id
         LEFT JOIN custody.a1_usage_proposals mapped ON mapped.proposal_id = p.id
         LEFT JOIN custody.passkey_proposals passkey ON passkey.proposal_id = p.id
         WHERE proposer.org_id = $1 AND p.status IN ('pending', 'quorum')
         ORDER BY p.proposed_at DESC, p.id DESC LIMIT $2",
    )
    .bind(organization)
    .bind(LIMIT)
    .bind(current_user)
    .fetch_all(&mut **tx)
    .await
}
