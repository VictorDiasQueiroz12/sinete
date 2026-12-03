//! Administrative drafts for A1 portal access.

mod store;
mod view;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    auth::AuthError,
    http::{Console, ConsoleState, require_admin},
    ui::{WorkspacePage, workspace},
};

pub(crate) const CERTIFICATE_PATH: &str = "/certificates/{id}/usage";
pub(crate) const USER_PATH: &str = "/admin/users/{id}/certificate-usage";

#[derive(Clone, Copy)]
enum Scope {
    Certificate(Uuid),
    User(Uuid),
}

#[derive(Deserialize)]
struct Application {
    id: String,
    name: String,
    status: String,
}

#[derive(Deserialize)]
struct Pack {
    #[serde(rename = "application")]
    applications: Vec<Application>,
}

fn applications() -> Result<Vec<Application>, AuthError> {
    let pack: Pack = toml::from_str(include_str!("../../../packs/br-icp/pack.toml"))
        .map_err(|_| AuthError::Data)?;
    Ok(pack.applications)
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Add {
        version_id: Uuid,
        user_id: Uuid,
        application_id: String,
    },
    Remove {
        draft_id: Uuid,
    },
}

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
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(state, headers, &mut tx).await?;
    let page = store::load(&mut tx, admin.organization_id, scope).await?;
    tx.commit().await?;
    let workspace_page = match scope {
        Scope::Certificate(_) => WorkspacePage::CertificateUsage,
        Scope::User(_) => WorkspacePage::UserCertificateUsage,
    };
    let panel = view::panel(scope, &page, &applications()?);
    Ok(workspace(&admin, workspace_page, &panel).into_response())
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
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(state, headers, &mut tx).await?;
    match change {
        Change::Add {
            version_id,
            user_id,
            application_id,
        } => {
            if !applications()?.iter().any(|app| app.id == application_id) {
                return Err(AuthError::Input);
            }
            store::add(&mut tx, &admin, scope, version_id, user_id, &application_id).await?;
        }
        Change::Remove { draft_id } => store::remove(&mut tx, &admin, scope, draft_id).await?,
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("usage.css"),
    )
}
