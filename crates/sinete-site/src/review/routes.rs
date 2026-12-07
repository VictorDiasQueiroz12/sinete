use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use sinete_core::audit::EventKind;

use crate::approval_keys;
use crate::auth::AuthError;
use crate::http::{self, Console, ConsoleState};
use crate::review::{actions, holder_facts, proposal, view};
use crate::store::{self, Session};
use crate::ui::{self, WorkspacePage};

pub(crate) const PATH: &str = "/approvals";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(PATH, get(index))
        .route(actions::APPROVE, post(actions::approve))
        .route(actions::APPLY, post(actions::retry))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

/// Whether the session belongs to an administrator of a Workspace organization
/// with a live lease.
pub(crate) async fn can_read(state: &Console, session: &Session) -> Result<bool, AuthError> {
    if !session.is_admin {
        return Ok(false);
    }
    let organization: Option<String> =
        sqlx::query_scalar("SELECT custody.primary_admin_org($1, $2, $3, $4)")
            .bind(session.user_id)
            .bind(session.organization_id)
            .bind(session.id)
            .bind(&session.issuer)
            .fetch_one(&state.pool)
            .await?;
    Ok(organization.is_some())
}

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    // Reject anonymous requests without acquiring a database connection.
    let _ = http::required_cookie(&state.origin, &headers)?;
    let session = http::require_admin(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let actor = approval_keys::approver(&session, &mut tx).await?;
    let proposals = proposal::open_proposals(&mut tx, &actor.org_id, &actor.primary_id).await?;
    let mut facts = HashMap::new();
    for proposal in &proposals {
        let reviewed = proposal.change_plain.as_deref().and_then(|canonical| {
            actions::reviewed(
                canonical,
                &proposal.change_sha256,
                &proposal.proposed_by,
                proposal.id,
                session.organization_id,
            )
        });
        if let Some(actions::Reviewed::Passkey { change, .. }) = reviewed
            && let Some(found) = holder_facts::holder_facts(&mut tx, &change).await?
        {
            facts.insert(proposal.id, found);
        }
    }
    let credentials = approval_keys::approving_credential_ids(&mut tx, &actor).await?;
    let credentials_json = serde_json::to_string(&credentials).map_err(|_| AuthError::Data)?;
    store::audit(
        &mut tx,
        &store::user_event(
            EventKind::HistorySearched,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approvals.reviewed"),
    )
    .await?;
    tx.commit().await?;
    Ok(ui::workspace(
        &session,
        WorkspacePage::Approvals,
        &view::list(
            &proposals,
            session.organization_id,
            &actor.primary_id,
            &state.origin.rp_id,
            &credentials_json,
            &facts,
        ),
    )
    .into_response())
}
