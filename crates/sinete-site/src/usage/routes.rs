use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::http::{self, Console, ConsoleState};
use crate::store::Session;
use crate::ui::{self, WorkspacePage};
use crate::usage::change::Change;
use crate::usage::native;
use crate::usage::scope::Scope;
use crate::usage::{store, view};

pub(crate) const CERTIFICATE_PATH: &str = "/certificates/{id}/usage";
pub(crate) const USER_PATH: &str = "/admin/users/{id}/certificate-usage";
/// The `user_id` of a rule for everyone admitted to the organization.
pub(super) const ORGANIZATION: &str = "organization";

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
    let can_submit = store::proposer(&mut tx, &admin).await?.is_some();
    let native = match scope {
        Scope::Certificate(id) => Some(native::load(&mut tx, admin.organization_id, id).await?),
        Scope::User(_) => None,
    };
    tx.commit().await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    let publisher = native::publisher(can_submit, &admin, now);
    let workspace_page = match scope {
        Scope::Certificate(_) => WorkspacePage::CertificateUsage,
        Scope::User(_) => WorkspacePage::UserCertificateUsage,
    };
    let panel = view::panel(
        scope,
        &page,
        &state.applications,
        publisher,
        native.as_ref(),
    );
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
            certificate_id,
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
            let user_id = native::subject(&user_id)?;
            store::add(
                &mut tx,
                &admin,
                scope,
                certificate_id,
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
        change @ (Change::SetNativeUse { .. }
        | Change::GrantNative { .. }
        | Change::WithdrawNative { .. }
        | Change::ConvertToNative { .. }) => {
            save_native(&mut tx, &admin, scope, change).await?;
        }
        Change::Remove { draft_id } => store::remove(&mut tx, &admin, scope, draft_id).await?,
        Change::Publish { draft_id } | Change::Withdraw { draft_id } => {
            let publish = matches!(change, Change::Publish { .. });
            store::publish(
                &mut tx,
                &admin,
                scope,
                draft_id,
                publish,
                &state.applications,
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Native use: the organization's switch, the grants, and the conversion of a
/// portal rule. Only from a certificate's page.
async fn save_native(
    tx: &mut Transaction<'_, Postgres>,
    admin: &Session,
    scope: Scope,
    change: Change,
) -> Result<(), AuthError> {
    match change {
        Change::SetNativeUse {
            enabled,
            base_revision,
        } => {
            scope_certificate(scope, None)?;
            let enabled = match enabled.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(AuthError::Input),
            };
            let base_revision = base_revision.parse().map_err(|_| AuthError::Input)?;
            native::set(tx, admin, enabled, base_revision).await?;
        }
        Change::GrantNative {
            certificate_id,
            user_id,
            confirmation,
        } => {
            let certificate = scope_certificate(scope, Some(certificate_id))?;
            native::publish(
                tx,
                admin,
                certificate,
                native::subject(&user_id)?,
                native::Step::Grant(confirmation),
                None,
            )
            .await?;
        }
        Change::WithdrawNative {
            certificate_id,
            user_id,
        } => {
            let certificate = scope_certificate(scope, Some(certificate_id))?;
            native::publish(
                tx,
                admin,
                certificate,
                native::subject(&user_id)?,
                native::Step::Withdraw,
                None,
            )
            .await?;
        }
        Change::ConvertToNative { draft_id } => {
            let certificate = scope_certificate(scope, None)?;
            native::convert(tx, admin, certificate, draft_id).await?;
        }
        _ => return Err(AuthError::Input),
    }
    Ok(())
}

/// The certificate of a certificate's page. Native use is changed only from
/// there, and only for the certificate of the page.
fn scope_certificate(scope: Scope, named: Option<Uuid>) -> Result<Uuid, AuthError> {
    match scope {
        Scope::Certificate(id) if named.is_none_or(|named| named == id) => Ok(id),
        _ => Err(AuthError::Conflict),
    }
}

async fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../usage.css"),
    )
}
