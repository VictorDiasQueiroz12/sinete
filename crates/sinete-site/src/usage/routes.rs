use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::http::{self, Console, ConsoleState};
use crate::ui::{self, WorkspacePage};
use crate::usage::change::Change;
use crate::usage::scope::Scope;
use crate::usage::{store, view};

pub(crate) const CERTIFICATE_PATH: &str = "/certificates/{id}/usage";
pub(crate) const USER_PATH: &str = "/admin/users/{id}/certificate-usage";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(CERTIFICATE_PATH, get(certificate).post(change_certificate))
        .route(USER_PATH, get(user).post(change_user))
        .route("/assets/usage.css", get(stylesheet))
}

async fn certificate(
    State(state): ConsoleState,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    index(&state, &headers, Scope::Certificate(id)).await
}

async fn user(
    State(state): ConsoleState,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    index(&state, &headers, Scope::User(id)).await
}

async fn index(state: &Console, headers: &HeaderMap, scope: Scope) -> Result<Response, AuthError> {
    let admin = http::require_admin(state, headers).await?;
    let mut tx = state.pool.begin().await?;
    let page = store::load(&mut tx, admin.organization_id, scope).await?;
    let can_submit = if state.usage_approval_quorum.is_some() {
        store::proposer(&mut tx, &admin, &admin.issuer)
            .await?
            .is_some()
    } else {
        false
    };
    tx.commit().await?;
    let workspace_page = match scope {
        Scope::Certificate(_) => WorkspacePage::CertificateUsage,
        Scope::User(_) => WorkspacePage::UserCertificateUsage,
    };
    let panel = view::panel(scope, &page, &state.applications, can_submit);
    Ok(ui::workspace(&admin, workspace_page, &panel).into_response())
}

async fn change_certificate(
    State(state): ConsoleState,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<StatusCode, AuthError> {
    save(&state, &headers, Scope::Certificate(id), change).await
}

async fn change_user(
    State(state): ConsoleState,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<StatusCode, AuthError> {
    save(&state, &headers, Scope::User(id), change).await
}

async fn save(
    state: &Console,
    headers: &HeaderMap,
    scope: Scope,
    change: Change,
) -> Result<StatusCode, AuthError> {
    let admin = http::require_admin(state, headers).await?;
    let mut tx = state.pool.begin().await?;
    match change {
        Change::Add {
            version_id,
            user_id,
            application_id,
            confirmation,
        } => {
            if !state
                .applications
                .iter()
                .any(|app| app.id == application_id)
            {
                return Err(AuthError::Input);
            }
            store::add(
                &mut tx,
                &admin,
                scope,
                version_id,
                user_id,
                &application_id,
                confirmation,
            )
            .await?;
        }
        Change::SetConfirmation {
            draft_id,
            current_confirmation,
            confirmation,
        } => {
            store::set_confirmation(
                &mut tx,
                &admin,
                scope,
                draft_id,
                current_confirmation,
                confirmation,
            )
            .await?;
        }
        Change::Remove { draft_id } => store::remove(&mut tx, &admin, scope, draft_id).await?,
        Change::Publish { draft_id } | Change::Withdraw { draft_id } => {
            let publish = matches!(change, Change::Publish { .. });
            let quorum = state.usage_approval_quorum.ok_or(AuthError::Forbidden)?;
            let author = store::proposer(&mut tx, &admin, &admin.issuer)
                .await?
                .ok_or(AuthError::Forbidden)?;
            store::submit(
                &mut tx,
                &admin,
                scope,
                draft_id,
                publish,
                store::Submission {
                    issuer: &admin.issuer,
                    author: &author,
                    quorum,
                    applications: &state.applications,
                },
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../usage.css"),
    )
}
