//! Application state, router and the session middleware.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use secrecy::SecretString;

use crate::approvals::{ApprovalQueue, InMemoryApprovals};
use crate::auth::{
    InMemoryRateLimiter, InMemoryUserDirectory, LoginRateLimiter, NoSecondFactor, PasswordHash,
    PasswordHasher, SecondFactor, UserDirectory,
};
use crate::certificates::{CertificateCatalog, InMemoryCertificates};
use crate::history::{HistoryLog, InMemoryHistory};
use crate::overview::{InMemoryOverview, OverviewStats};
use crate::replay::{InMemoryArchive, SessionArchive};
use crate::rules::{InMemoryRules, RuleBook};
use crate::session::{
    InMemorySessionStore, Session, SessionId, SessionPolicy, SessionStore, clear_cookie,
};
use crate::store::{RandomError, StoreError, fill_random, hex};
use crate::{Config, Error, assets, html, pages, routes, security, text};

/// The backends the console depends on. `sinete-db` provides Postgres
/// implementations; [`Services::in_memory`] wires the in-memory ones.
pub struct Services {
    /// Session storage.
    pub sessions: Arc<dyn SessionStore>,
    /// Console users.
    pub users: Arc<dyn UserDirectory>,
    /// Second-factor verification.
    pub second_factor: Arc<dyn SecondFactor>,
    /// Login rate limiting.
    pub rate_limiter: Arc<dyn LoginRateLimiter>,
    /// History search.
    pub history: Arc<dyn HistoryLog>,
    /// Overview numbers and page chrome.
    pub overview: Arc<dyn OverviewStats>,
    /// Certificates in the vault.
    pub certificates: Arc<dyn CertificateCatalog>,
    /// Rules.
    pub rules: Arc<dyn RuleBook>,
    /// Proposals waiting for approval.
    pub approvals: Arc<dyn ApprovalQueue>,
    /// Recorded portal sessions.
    pub archive: Arc<dyn SessionArchive>,
    /// Password hashing parameters.
    pub password_hasher: PasswordHasher,
}

impl Services {
    /// Empty in-memory backends with no users and [`NoSecondFactor`], so
    /// nobody can sign in until real backends are wired. The demo data is in
    /// [`crate::demo`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            sessions: Arc::new(InMemorySessionStore::new()),
            users: Arc::new(InMemoryUserDirectory::new()),
            second_factor: Arc::new(NoSecondFactor),
            rate_limiter: Arc::new(InMemoryRateLimiter::default()),
            history: Arc::new(InMemoryHistory::new()),
            overview: Arc::new(InMemoryOverview::default()),
            certificates: Arc::new(InMemoryCertificates::default()),
            rules: Arc::new(InMemoryRules::default()),
            approvals: Arc::new(InMemoryApprovals::default()),
            archive: Arc::new(InMemoryArchive::default()),
            password_hasher: PasswordHasher::recommended(),
        }
    }
}

pub(crate) struct Inner {
    pub(crate) services: Services,
    pub(crate) policy: SessionPolicy,
    pub(crate) public_origin: String,
    /// Hash verified when the e-mail is unknown, so both paths cost the same.
    pub(crate) dummy_hash: PasswordHash,
}

/// Shared state of the console's HTTP handlers.
#[derive(Clone)]
pub struct AppState(pub(crate) Arc<Inner>);

impl AppState {
    /// Builds the state from configuration and backends.
    ///
    /// # Errors
    ///
    /// Fails if `public_origin` is not a bare `https://host[:port]` origin,
    /// or if the dummy password hash cannot be computed.
    pub fn new(config: &Config, services: Services) -> Result<Self, Error> {
        let public_origin = validate_origin(&config.public_origin)?;
        let mut random = [0u8; 32];
        fill_random(&mut random)?;
        let dummy_hash = services
            .password_hasher
            .hash(&SecretString::from(hex(&random)))?;
        Ok(Self(Arc::new(Inner {
            services,
            policy: config.session_policy(),
            public_origin,
            dummy_hash,
        })))
    }

    pub(crate) fn public_origin(&self) -> &str {
        &self.0.public_origin
    }

    pub(crate) fn services(&self) -> &Services {
        &self.0.services
    }

    pub(crate) fn policy(&self) -> &SessionPolicy {
        &self.0.policy
    }

    /// Creates and stores a new session, returning the id for the cookie.
    pub(crate) async fn start_session(
        &self,
        state: crate::session::AuthState,
    ) -> Result<(SessionId, Session), AppError> {
        let (id, session) = Session::create(state, SystemTime::now())?;
        self.services().sessions.insert(session.clone()).await?;
        Ok((id, session))
    }
}

fn validate_origin(origin: &str) -> Result<String, Error> {
    let rest = origin.strip_prefix("https://").ok_or(Error::PublicOrigin)?;
    let valid = !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    if valid {
        Ok(origin.to_ascii_lowercase())
    } else {
        Err(Error::PublicOrigin)
    }
}

/// HTTP routes of the process.
pub fn router(state: AppState) -> Router {
    let pages = Router::new()
        .route("/", get(pages::overview))
        .route("/login", get(routes::login_form).post(routes::login))
        .route(
            "/login/second-factor",
            get(routes::second_factor_form).post(routes::second_factor),
        )
        .route("/logout", post(routes::logout))
        .route("/history", get(pages::history))
        .route("/history/{event}", get(pages::history_event))
        .route("/history/{event}/content", post(pages::stub_history))
        .route("/sessions", get(pages::sessions))
        .route("/sessions/{id}", get(pages::session_replay))
        .route(
            "/sessions/{id}/requests/{request}/access",
            post(pages::stub_sessions),
        )
        .route("/certificates", get(pages::certificates))
        .route("/certificates/import", post(pages::stub_certificates))
        .route("/certificates/{id}/renew", post(pages::stub_certificates))
        .route("/certificates/{id}/notify", post(pages::stub_certificates))
        .route("/rules", get(pages::rules))
        .route("/rules/new", post(pages::stub_rules))
        .route("/rules/{id}", get(pages::rule))
        .route("/rules/{id}/proposals", post(pages::stub_rules))
        .route("/approvals", get(pages::approvals))
        .route("/approvals/{id}/approve", post(pages::stub_approvals))
        .route("/approvals/{id}/refuse", post(pages::stub_approvals))
        .route("/history/export", post(pages::stub_history))
        // Layers run bottom-up: the session is loaded before CSRF is checked.
        .layer(from_fn_with_state(state.clone(), security::csrf))
        .layer(from_fn_with_state(state.clone(), load_session));

    Router::new()
        .merge(pages)
        .route("/assets/{file}", get(assets::serve))
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                html::error(text::NOT_FOUND_TITLE, text::NOT_FOUND_TEXT),
            )
        })
        .layer(from_fn(security::headers))
        .with_state(state)
}

/// Loads the session named by the cookie into the request extensions,
/// enforcing the idle and absolute timeouts and refreshing the last-use
/// time. Unknown or expired ids are dropped and the cookie is cleared.
async fn load_session(State(app): State<AppState>, mut req: Request, next: Next) -> Response {
    let mut stale = false;
    if let Some(id) = SessionId::from_headers(req.headers()) {
        match find_session(&app, &id).await {
            Ok(Some(session)) => {
                req.extensions_mut().insert(session);
            }
            Ok(None) => stale = true,
            Err(e) => return e.into_response(),
        }
    }
    let mut res = next.run(req).await;
    if stale && !res.headers().contains_key(header::SET_COOKIE) {
        res.headers_mut().insert(header::SET_COOKIE, clear_cookie());
    }
    res
}

async fn find_session(app: &AppState, id: &SessionId) -> Result<Option<Session>, AppError> {
    let store = &app.services().sessions;
    let Some(mut session) = store.get(id.key()).await? else {
        return Ok(None);
    };
    let now = SystemTime::now();
    if app.policy().is_expired(&session, now) {
        store.remove(session.key).await?;
        return Ok(None);
    }
    session.last_seen_at = now;
    store.update(session.clone()).await?;
    Ok(Some(session))
}

/// Internal failure while handling a request. Answers 500 with a generic
/// page; the cause is logged without request data.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AppError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Random(#[from] RandomError),
    #[error("blocking task failed")]
    Join(#[from] tokio::task::JoinError),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!(error = %self, "request failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            html::error(text::ERROR_TITLE, text::ERROR_TEXT),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_must_be_bare_https() {
        assert!(validate_origin("https://console.example:8443").is_ok());
        assert!(validate_origin("http://console.example").is_err());
        assert!(validate_origin("https://console.example/").is_err());
        assert!(validate_origin("https://").is_err());
    }
}
