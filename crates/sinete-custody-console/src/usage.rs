//! Administrative rules for A1 portal access and their approval queue.

mod store;
mod view;

use std::{collections::HashSet, sync::Arc};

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

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Confirmation {
    #[default]
    ProviderSession,
    VerifiedMfa,
}

impl Confirmation {
    fn value(self) -> &'static str {
        match self {
            Self::ProviderSession => "provider_session",
            Self::VerifiedMfa => "verified_mfa",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ProviderSession => "Sessão SSO ativa",
            Self::VerifiedMfa => "MFA recente do próprio usuário",
        }
    }
}

impl TryFrom<String> for Confirmation {
    type Error = AuthError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "provider_session" => Ok(Self::ProviderSession),
            "verified_mfa" => Ok(Self::VerifiedMfa),
            _ => Err(AuthError::Data),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct Application {
    id: String,
    name: String,
    status: ReleaseStatus,
    hosts: Vec<String>,
    #[serde(skip)]
    available: bool,
}

/// The catalog name of the application `id`, if the catalog lists it.
pub(crate) fn application_name<'a>(applications: &'a [Application], id: &str) -> Option<&'a str> {
    applications
        .iter()
        .find(|application| application.id == id)
        .map(|application| application.name.as_str())
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ReleaseStatus {
    Confirmed,
    Active,
    Draft,
}

#[derive(Deserialize)]
struct Pack {
    #[serde(rename = "application")]
    applications: Vec<Application>,
}

pub(crate) fn applications(
    path: Option<&std::path::Path>,
    application_ids: Option<&[String]>,
) -> Result<Vec<Application>, AuthError> {
    use std::io::Read;
    let mut text = String::new();
    if let Some(path) = path {
        const LIMIT: u32 = 256 * 1024;
        let file = std::fs::File::open(path).map_err(|_| AuthError::ApplicationPack)?;
        file.take(u64::from(LIMIT) + 1)
            .read_to_string(&mut text)
            .map_err(|_| AuthError::ApplicationPack)?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > u64::from(LIMIT) {
            return Err(AuthError::ApplicationPack);
        }
    }
    let input = if path.is_some() {
        &text
    } else {
        include_str!("../../../packs/br-icp/pack.toml")
    };
    parse_applications(input, application_ids)
}

fn parse_applications(
    input: &str,
    application_ids: Option<&[String]>,
) -> Result<Vec<Application>, AuthError> {
    let Pack { mut applications } =
        toml::from_str(input).map_err(|_| AuthError::ApplicationPack)?;
    let mut ids = HashSet::new();
    if applications.iter().any(|application| {
        application.name.trim().is_empty()
            || application.hosts.is_empty()
            || !ids.insert(application.id.as_str())
    }) {
        return Err(AuthError::ApplicationPack);
    }
    let mut requested = application_ids.map(|_| HashSet::new());
    if let (Some(application_ids), Some(requested)) = (application_ids, &mut requested)
        && application_ids
            .iter()
            .any(|id| !requested.insert(id.as_str()))
    {
        return Err(AuthError::ApplicationPack);
    }
    for application in &mut applications {
        if application.status != ReleaseStatus::Draft {
            application.available = requested
                .as_mut()
                .is_none_or(|requested| requested.remove(application.id.as_str()));
        }
    }
    if requested.is_some_and(|remaining| !remaining.is_empty()) {
        return Err(AuthError::ApplicationPack);
    }
    Ok(applications)
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Add {
        version_id: Uuid,
        user_id: Uuid,
        application_id: String,
        #[serde(default)]
        confirmation: Confirmation,
    },
    SetConfirmation {
        draft_id: Uuid,
        current_confirmation: Confirmation,
        confirmation: Confirmation,
    },
    Remove {
        draft_id: Uuid,
    },
    Publish {
        draft_id: Uuid,
    },
    Withdraw {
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
    let can_submit = if let (Some(_), Some(client)) = (state.usage_approval_quorum, &state.oidc) {
        store::proposer(&mut tx, &admin, client.issuer())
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
            let issuer = state.oidc.as_ref().ok_or(AuthError::Forbidden)?.issuer();
            let author = store::proposer(&mut tx, &admin, issuer)
                .await?
                .ok_or(AuthError::Forbidden)?;
            store::submit(
                &mut tx,
                &admin,
                scope,
                draft_id,
                publish,
                store::Submission {
                    issuer,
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
        include_str!("usage.css"),
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "invalid fixture data fails the catalog test"
)]
mod tests {
    use super::*;

    #[test]
    fn application_selection_marks_drafts_and_unexposed_portals_unavailable() {
        let default = applications(None, None).unwrap();
        assert!(
            default
                .iter()
                .any(|app| app.id == "br/ecac" && app.available)
        );
        assert!(
            default
                .iter()
                .any(|app| { app.id == "br/govbr-certificado" && !app.available })
        );

        let selection = ["br/ecac".to_owned()];
        let catalog = applications(None, Some(&selection)).unwrap();
        let enabled: Vec<_> = catalog.iter().filter(|app| app.available).collect();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].id, "br/ecac");
        assert_eq!(catalog.len(), default.len());
        assert!(
            applications(None, Some(&[]))
                .unwrap()
                .iter()
                .all(|app| !app.available)
        );
    }

    #[test]
    fn application_selection_rejects_duplicates_unknown_ids_and_explicit_drafts() {
        for invalid in [
            vec!["br/ecac".into(), "br/ecac".into()],
            vec!["br/missing".into()],
            vec!["br/govbr-certificado".into()],
        ] {
            assert!(matches!(
                applications(None, Some(&invalid)),
                Err(AuthError::ApplicationPack)
            ));
        }
    }
}
