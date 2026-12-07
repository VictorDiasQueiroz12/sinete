//! `POST /admin/users/{id}/disable` on the custody listener (plan 0003, L7).
//!
//! The route belongs to the gateway peer group of [`super::login_http`]: it is
//! mounted inside that group's routes, so it has the same guards (exact origin,
//! fetch site, body limit, a permit before a transaction) and the same response
//! headers. The gateway does not route browsers here yet; the console's own
//! route stays until the slice that deletes its login code.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use uuid::Uuid;

use super::Custody;
use super::login_http::{self, Failure};
use crate::login;
use crate::login::admin::{self, AdminError};
use crate::login::session::{self, CookieKind};

/// Path of the route, with the user as a segment.
const DISABLE_PATH: &str = "/admin/users/{id}/disable";
/// The page the form's `POST` returns to. The console renders it.
const USERS_PAGE: &str = "/admin/users";

/// The route, for the caller to merge into the gateway peer group before it
/// adds the guards.
pub(super) fn routes() -> Router<Arc<Custody>> {
    Router::new().route(DISABLE_PATH, post(disable))
}

impl From<AdminError> for Failure {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Unauthorized => Self::Unauthorized,
            AdminError::Forbidden => Self::Forbidden,
            AdminError::AssuranceRequired => Self::AssuranceRequired,
            AdminError::Conflict => Self::Conflict,
            // This Vault's registration is no longer the active one: it cannot
            // serve login, whoever asks.
            AdminError::InactivePolicy => Self::Unavailable,
            AdminError::Audit | AdminError::Storage => {
                // The variants carry no data: nothing of a row or a token.
                tracing::error!(error = %error, "vault user disable failed");
                Self::Internal
            }
        }
    }
}

/// Disables the user `id` for the administrator whose session cookie the
/// request carries, and answers `303` back to the users page.
///
/// The administrator check, the disablement, the deletion of the user's
/// sessions and the ledger event are one transaction.
async fn disable(
    State(state): State<Arc<Custody>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let login = login_http::login_state(&state).ok_or(Failure::Unavailable)?;
    let token =
        session::cookie_token(&headers, CookieKind::Session).ok_or(Failure::Unauthorized)?;
    let hash = login::proof_hash(&token)?;
    let origin = state.origin.to_str().map_err(|_| Failure::Internal)?;
    let mut tx = state.db.begin().await?;
    let actor = admin::require_admin(&mut tx, &login.client, origin, &hash).await?;
    admin::disable_user(&mut tx, &actor, id).await?;
    tx.commit().await?;
    let mut response = StatusCode::SEE_OTHER.into_response();
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(USERS_PAGE));
    Ok(response)
}
