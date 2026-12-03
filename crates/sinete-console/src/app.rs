//! Application state, router and the session middleware.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use secrecy::SecretString;

use crate::approvals::{ApprovalQueue, InMemoryApprovals};
use crate::auth::oidc::OidcClient;
use crate::auth::webauthn::RelyingParty;
use crate::auth::{
    InMemoryPasskeys, InMemoryRateLimiter, InMemoryUserDirectory, LoginRateLimiter, NoSecondFactor,
    PasskeyStore, PasswordHash, PasswordHasher, SecondFactor, UserDirectory,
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
use crate::vault::{NoVault, VaultClient};
use crate::{Config, Error, actions, assets, html, login, pages, routes, security, text};

/// The backends the console depends on. [`crate::postgres`] provides the
/// production implementations; [`Services::in_memory`] wires in-memory
/// ones.
pub struct Services {
    /// Session storage.
    pub sessions: Arc<dyn SessionStore>,
    /// Console users.
    pub users: Arc<dyn UserDirectory>,
    /// One-time codes (TOTP).
    pub second_factor: Arc<dyn SecondFactor>,
    /// Registered passkeys.
    pub passkeys: Arc<dyn PasskeyStore>,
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
    /// The vault, for `ApplySignedChange`.
    pub vault: Arc<dyn VaultClient>,
    /// OIDC single sign-on, if configured.
    pub oidc: Option<Arc<OidcClient>>,
    /// Password hashing parameters.
    pub password_hasher: PasswordHasher,
}

impl Services {
    /// Empty in-memory backends with no users, [`NoSecondFactor`], no vault
    /// and no SSO, so nobody can sign in until real backends are wired. The
    /// demo data is in [`crate::demo`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            sessions: Arc::new(InMemorySessionStore::new()),
            users: Arc::new(InMemoryUserDirectory::new()),
            second_factor: Arc::new(NoSecondFactor),
            passkeys: Arc::new(InMemoryPasskeys::new()),
            rate_limiter: Arc::new(InMemoryRateLimiter::default()),
            history: Arc::new(InMemoryHistory::new()),
            overview: Arc::new(InMemoryOverview::default()),
            certificates: Arc::new(InMemoryCertificates::default()),
            rules: Arc::new(InMemoryRules::default()),
            approvals: Arc::new(InMemoryApprovals::default()),
            archive: Arc::new(InMemoryArchive::default()),
            vault: Arc::new(NoVault),
            oidc: None,
            password_hasher: PasswordHasher::recommended(),
        }
    }
}

/// Quorum and limits taken from the configuration.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) approval_quorum: u8,
    pub(crate) content_access_quorum: u8,
    pub(crate) content_access_secs: u64,
    pub(crate) max_pfx_bytes: usize,
}

pub(crate) struct Inner {
    pub(crate) services: Services,
    pub(crate) policy: SessionPolicy,
    pub(crate) public_origin: String,
    pub(crate) rp: RelyingParty,
    pub(crate) limits: Limits,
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
    /// the RP ID does not fit it, a quorum is zero, or the dummy password
    /// hash cannot be computed.
    pub fn new(config: &Config, services: Services) -> Result<Self, Error> {
        let public_origin = validate_origin(&config.public_origin)?;
        let rp = relying_party(config, &public_origin)?;
        if config.approval_quorum == 0 || config.approval_quorum > 10 {
            return Err(Error::Config("approval_quorum must be 1 to 10"));
        }
        if config.content_access_quorum == 0 || config.content_access_quorum > 10 {
            return Err(Error::Config("content_access_quorum must be 1 to 10"));
        }
        let mut random = [0u8; 32];
        fill_random(&mut random)?;
        let dummy_hash = services
            .password_hasher
            .hash(&SecretString::from(hex(&random)))?;
        Ok(Self(Arc::new(Inner {
            services,
            policy: config.session_policy(),
            public_origin,
            rp,
            limits: Limits {
                approval_quorum: config.approval_quorum,
                content_access_quorum: config.content_access_quorum,
                content_access_secs: config.content_access_secs,
                max_pfx_bytes: config.max_pfx_bytes,
            },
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

    pub(crate) fn rp(&self) -> &RelyingParty {
        &self.0.rp
    }

    pub(crate) fn limits(&self) -> Limits {
        self.0.limits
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

    /// Replaces `old` by a new session in `state` and records `event` with
    /// it, atomically (fail closed: no record, no session).
    pub(crate) async fn rotate_session(
        &self,
        old: Option<&Session>,
        state: crate::session::AuthState,
        event: Option<sinete_core::audit::AuditEvent>,
    ) -> Result<(SessionId, Session), AppError> {
        let (id, session) = Session::create(state, SystemTime::now())?;
        self.services()
            .sessions
            .rotate(old.map(|s| s.key), session.clone(), event)
            .await?;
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

/// The relying party: the RP ID must be the origin's host or a registrable
/// suffix of it (`WebAuthn` §5.1.4.1); browsers refuse anything else.
fn relying_party(config: &Config, origin: &str) -> Result<RelyingParty, Error> {
    let authority = origin.trim_start_matches("https://");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default().to_owned()
    };
    let id = config
        .rp_id
        .as_deref()
        .map_or_else(|| host.clone(), str::to_ascii_lowercase);
    let fits = id == host || (host.ends_with(&format!(".{id}")) && id.contains('.'));
    if id.is_empty() || !fits {
        return Err(Error::Config(
            "rp_id must be the public origin's host or a parent domain of it",
        ));
    }
    Ok(RelyingParty {
        id,
        name: config.rp_name.clone(),
        origin: origin.to_owned(),
    })
}

/// HTTP routes of the process.
pub fn router(state: AppState) -> Router {
    let upload_limit = state.limits().max_pfx_bytes.saturating_add(16 * 1024);
    let pages = Router::new()
        .route("/", get(pages::overview))
        .route("/login", get(routes::login_form).post(routes::login))
        .route("/login/passkey", post(login::passkey_login))
        .route(
            "/login/second-factor",
            get(routes::second_factor_form).post(routes::second_factor),
        )
        .route("/login/second-factor/passkey", post(login::second_factor_passkey))
        .route("/logout", post(routes::logout))
        .route("/account", get(actions::account))
        .route("/account/passkeys", post(actions::register_passkey))
        .route("/account/totp", post(actions::start_totp))
        .route("/account/totp/confirm", post(actions::confirm_totp))
        .route("/account/sessions/revoke", post(actions::revoke_sessions))
        .route("/history", get(pages::history))
        .route("/history/{event}", get(pages::history_event))
        .route("/history/{event}/content", post(actions::history_content))
        .route("/sessions", get(pages::sessions))
        .route("/sessions/{id}", get(pages::session_replay))
        .route(
            "/sessions/{id}/requests/{request}/access",
            post(actions::request_content),
        )
        .route("/certificates", get(pages::certificates))
        .route(
            "/certificates/import",
            post(actions::import_certificate).layer(DefaultBodyLimit::max(upload_limit)),
        )
        .route("/certificates/{id}/renew", post(pages::stub_certificates))
        .route("/certificates/{id}/notify", post(pages::stub_certificates))
        .route("/rules", get(pages::rules))
        .route("/rules/new", post(actions::propose_rule))
        .route("/rules/{id}", get(pages::rule))
        .route("/rules/{id}/proposals", post(actions::propose_rule_change))
        .route("/approvals", get(pages::approvals))
        .route("/approvals/{id}/approve", post(actions::approve))
        .route("/approvals/{id}/refuse", post(actions::refuse))
        .route("/approvals/{id}/apply", post(actions::apply))
        .route("/history/export", post(pages::stub_history))
        // Layers run bottom-up: the session is loaded before CSRF is checked.
        .layer(from_fn_with_state(state.clone(), security::csrf))
        .layer(from_fn_with_state(state.clone(), load_session));

    // The OIDC callback is a cross-site top-level GET from the provider: the
    // SameSite=Strict session cookie is not sent, so it relies on its own
    // pre-auth cookie instead and runs outside the session layer.
    Router::new()
        .merge(pages)
        .route("/login/oidc", get(login::oidc_start))
        .route("/login/oidc/callback", get(login::oidc_callback))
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

    #[test]
    fn rp_id_must_fit_the_origin() {
        let mut c = Config::default();
        let rp = relying_party(&c, "https://console.example.com:8443").unwrap();
        assert_eq!(rp.id, "console.example.com");
        c.rp_id = Some("example.com".into());
        assert!(relying_party(&c, "https://console.example.com").is_ok());
        c.rp_id = Some("evil.com".into());
        assert!(relying_party(&c, "https://console.example.com").is_err());
        c.rp_id = Some("com".into());
        assert!(relying_party(&c, "https://console.example.com").is_err());
        c.rp_id = Some("ample.com".into());
        assert!(relying_party(&c, "https://console.example.com").is_err());
    }
}
