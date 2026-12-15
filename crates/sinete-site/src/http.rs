use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router, middleware};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::{AuthError, Origin};
use crate::custody_gateway::CustodyGateway;
use crate::session_source::{self, VaultSessions};
use crate::store::Session;
use crate::{Config, approval_keys, device_pair, downloads, review, ui};

pub(crate) use crate::session_source::{can_step_up, read_session, require_admin};

pub(crate) struct Publication {
    vault: Option<Arc<dyn crate::vault::VaultClient>>,
    quorum: Option<u8>,
    applications: Vec<crate::usage::Application>,
}

pub(crate) struct Console {
    pub(crate) applications: Vec<crate::usage::Application>,
    pub(crate) pool: sqlx::PgPool,
    pub(crate) origin: Origin,
    pub(crate) vault_origin: Option<String>,
    pub(crate) custody_gateway: Option<CustodyGateway>,
    pub(crate) sessions: VaultSessions,
    pub(crate) release_cache: Option<PathBuf>,
    pub(crate) approval_vault: Option<Arc<dyn crate::vault::VaultClient>>,
    pub(crate) usage_approval_quorum: Option<u8>,
}

pub(crate) type ConsoleState = State<Arc<Console>>;

pub(crate) fn router(
    pool: sqlx::PgPool,
    origin: Origin,
    config: &Config,
    approval_vault: Option<Arc<dyn crate::vault::VaultClient>>,
) -> Result<Router, AuthError> {
    crate::validate_approval_quorum(config)?;
    crate::validate_application_ids(config)?;
    crate::validate_release_cache_dir(config)?;
    let custody_gateway = config
        .custody_gateway
        .as_deref()
        .map(|gateway| CustodyGateway::new(gateway, &origin))
        .transpose()?;
    let sessions = VaultSessions::from_gateway(custody_gateway.as_ref(), &origin)?;
    Ok(console_router(new_console(
        pool,
        origin,
        custody_gateway,
        sessions,
        config.release_cache_dir.clone(),
        Some(Publication {
            quorum: config.usage_approval_quorum,
            vault: approval_vault,
            applications: crate::usage::applications(
                config.application_pack.as_deref(),
                config.application_ids.as_deref(),
            )?,
        }),
    )?))
}

pub(crate) fn new_console(
    pool: sqlx::PgPool,
    origin: Origin,
    custody_gateway: Option<CustodyGateway>,
    sessions: VaultSessions,
    release_cache: Option<PathBuf>,
    publication: Option<Publication>,
) -> Result<Arc<Console>, AuthError> {
    // The Vault serves the A1 upload page and the login routes on the console's
    // own origin, behind the gateway; without the gateway there is no Vault.
    let vault_origin = custody_gateway.as_ref().map(|_| origin.value.clone());
    let publication = match publication {
        Some(publication) => publication,
        None => Publication {
            vault: None,
            quorum: None,
            applications: crate::usage::applications(None, None)?,
        },
    };
    Ok(Arc::new(Console {
        pool,
        origin,
        vault_origin,
        custody_gateway,
        sessions,
        release_cache,
        usage_approval_quorum: publication.quorum,
        approval_vault: publication.vault,
        applications: publication.applications,
    }))
}

/// The pages and writes the console serves. Sign-in, sign-out, step-up, user
/// disabling, passkey registration and device pairing are served by the Vault
/// and are not routes of this router.
pub(crate) fn console_router(state: Arc<Console>) -> Router {
    let strict_transport = true;
    let auth = Router::new()
        .route("/", get(home))
        .route("/login", get(home))
        .route("/assets/console.js", get(|| async { ui::script() }))
        .route("/assets/console.css", get(|| async { ui::stylesheet() }))
        .route("/auth/session-status", get(session_status))
        .route("/auth/reauth", get(reauth_page))
        .route("/admin/users", get(admin_users))
        .route("/admin/sso", get(crate::policy_admin::index))
        .route("/history", get(crate::history::index))
        .merge(review::routes())
        .merge(approval_keys::routes())
        .route("/downloads", get(downloads::index))
        .route(downloads::ASSET_ROUTE, get(downloads::asset))
        .merge(device_pair::routes())
        .merge(crate::inventory::routes())
        .merge(crate::usage::routes());
    let auth = auth
        .layer(DefaultBodyLimit::max(32 * 1024))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), protect));

    hardened(
        auth.route("/livez", get(|| async { StatusCode::OK }))
            .route("/readyz", get(readyz))
            .with_state(state),
        strict_transport,
    )
}

const STRICT_TRANSPORT_SECURITY: &str = "max-age=63072000; includeSubDomains";

/// Powerful features off, except `WebAuthn` for this origin (approval keys):
/// the value the retired workspace console sends.
const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), \
     display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), \
     midi=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), \
     publickey-credentials-create=(self), publickey-credentials-get=(self)";

/// Adds the headers every console response carries, whichever route, fallback
/// or middleware produced it: `Permissions-Policy`, `Cross-Origin-Resource-Policy`
/// and, when the public origin is HTTPS, `Strict-Transport-Security`.
///
/// `Cross-Origin-Opener-Policy` is deliberately absent. The A1 import opens the
/// Vault upload page in a popup and drives it through `window.open`,
/// `popup.closed` and `postMessage`; `same-origin` on this page would sever
/// that relationship (`same-origin-allow-popups` would keep it; that is a
/// different value from the retired console's and needs its own review).
pub(crate) fn harden_response(response: &mut Response, strict_transport: bool) {
    let headers = response.headers_mut();
    if strict_transport {
        // Browsers ignore HSTS over plain HTTP; keep it off the loopback
        // development listener rather than rely on that.
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(STRICT_TRANSPORT_SECURITY),
        );
    }
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
}

/// Wraps `router` so that [`harden_response`] runs on every response.
pub(crate) fn hardened(router: Router, strict_transport: bool) -> Router {
    router.layer(middleware::from_fn(
        move |request: Request, next: Next| async move {
            let mut response = next.run(request).await;
            harden_response(&mut response, strict_transport);
            response
        },
    ))
}

async fn protect(State(state): ConsoleState, request: Request, next: Next) -> Response {
    // The pages whose forms post to the Vault keep the origin on same-origin
    // submissions, so the Vault can check it.
    let form_page = matches!(
        request.uri().path(),
        "/" | "/login" | "/auth/reauth" | device_pair::PATH
    );
    let protected_page = request.method() == Method::GET
        && request
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|path| {
                matches!(
                    path.as_str(),
                    "/admin/users"
                        | "/admin/sso"
                        | "/certificates"
                        | "/history"
                        | "/downloads"
                        | device_pair::PATH
                        | approval_keys::PATH
                        | review::PATH
                        | downloads::ASSET_ROUTE
                        | crate::usage::CERTIFICATE_PATH
                        | crate::usage::USER_PATH
                )
            });
    let accepts_html = protected_page && explicitly_accepts_html(request.headers());
    let allowed_origin = crate::auth::fetch_site_allows(request.headers())
        && state.origin.accepts(request.headers());
    let mut response = if request.method() != Method::POST {
        next.run(request).await
    } else if !allowed_origin {
        AuthError::Forbidden.into_response()
    } else {
        next.run(request).await
    };
    let status = response.status();
    if accepts_html && matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        let page = response
            .extensions()
            .get::<ui::AccessPage>()
            .copied()
            .map_or_else(|| ui::access_notice(status), ui::AccessPage::render);
        *response.body_mut() = page.into_response().into_body();
        response.headers_mut().remove(header::CONTENT_LENGTH);
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    page_headers(&mut response, protected_page, form_page);
    response
}

fn page_headers(response: &mut Response, protected_page: bool, form_page: bool) {
    let headers = response.headers_mut();
    if protected_page {
        headers.append(header::VARY, HeaderValue::from_static("Accept"));
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Preserve the origin on same-origin form submissions for the CSRF check.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static(if form_page {
            "same-origin"
        } else {
            "no-referrer"
        }),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let policy = if form_page {
        concat!(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; ",
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
    } else {
        concat!(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; ",
            "base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )
    };
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(policy),
    );
}

fn explicitly_accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|range| {
            let mut parts = range.split(';');
            parts
                .next()
                .filter(|kind| kind.trim().eq_ignore_ascii_case("text/html"))?;
            Some(parts)
        })
        .any(|parameters| {
            parameters
                .filter_map(|parameter| parameter.split_once('='))
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                .all(|(_, weight)| weight.trim().parse::<f32>().is_ok_and(|q| q > 0.0))
        })
}

async fn readyz(State(state): ConsoleState) -> StatusCode {
    // Resolve the schema the console reads without scanning the session tables.
    let ready = sqlx::query_scalar::<_, bool>(
        "WITH expected_oidc_schema AS (
            SELECT s.oidc_admin_issued_at, s.oidc_auditor_issued_at, s.oidc_privileged_until,
                   l.last_oidc_issued_at, l.last_oidc_admin, l.last_oidc_auditor,
                   a1.id AS a1_id, a3.id AS a3_id, usage_draft.confirmation,
                   s.oidc_use_confirmed_until, l.last_oidc_admitted
            FROM custody.console_sessions s, custody.console_oidc_links l, custody.vault_a1_inventory a1,
                 custody.console_a3_inventory a3, custody.console_a1_usage_drafts usage_draft
            WHERE FALSE
         )
         SELECT (o.origin IS NULL OR o.origin = $1)
         FROM custody.console_installation i
         LEFT JOIN custody.console_organizations o ON o.id = i.organization_id WHERE i.singleton",
    )
    .bind(&state.origin.value)
    .fetch_one(&state.pool)
    .await;
    if matches!(ready, Ok(true)) && state.sessions.ready().await {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn home(State(state): ConsoleState, headers: HeaderMap) -> Result<Response, AuthError> {
    let session = session_source::read_session(&state, &headers).await?;
    let can_review = match &session {
        Some(session) => review::can_read(&state, session).await?,
        None => false,
    };
    Ok(ui::home(session.as_ref(), can_review).into_response())
}

async fn reauth_page(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let page = if session_source::read_session(&state, &headers)
        .await?
        .is_some()
    {
        ui::reauth()
    } else {
        ui::home(None, false)
    };
    Ok(page.into_response())
}

#[derive(Serialize)]
struct SessionStatus {
    expires_at: i64,
    privileged_until: Option<i64>,
    role: &'static str,
    context: String,
    can_reauth: bool,
    may_elevate: bool,
    can_review_approvals: bool,
    server_now: i64,
}

fn workspace_context(session: &Session) -> String {
    format!("{}:{}", session.organization_id, session.user_id)
}

pub(crate) fn check_workspace_context(
    headers: &HeaderMap,
    session: &Session,
) -> Result<(), AuthError> {
    // A page left open in another tab can outlive its original login cookie.
    // Compare its context with the authenticated request before accepting edits.
    if let Some(context) = headers.get("x-sinete-workspace")
        && context.as_bytes() != workspace_context(session).as_bytes()
    {
        return Err(AuthError::Forbidden);
    }
    Ok(())
}

async fn session_status(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Json<SessionStatus>, AuthError> {
    let lookup = crate::session_source::lookup(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let session = &lookup.session;
    let role = match (session.is_admin, session.is_auditor) {
        (true, _) => "admin",
        (false, true) => "auditor",
        (false, false) => "member",
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Data)?;
    Ok(Json(SessionStatus {
        expires_at: session.expires_at,
        privileged_until: session.oidc_privileged_until,
        role,
        context: workspace_context(session),
        can_reauth: true,
        can_review_approvals: review::can_read(&state, session).await?,
        may_elevate: crate::session_source::may_elevate(&lookup),
        server_now: i64::try_from(now.as_secs()).map_err(|_| AuthError::Data)?,
    }))
}

#[derive(sqlx::FromRow)]
struct ListedUser {
    id: Uuid,
    username: String,
    display_name: String,
    is_admin: bool,
    is_auditor: bool,
    disabled: bool,
}

async fn admin_users(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let admin = session_source::require_admin(&state, &headers).await?;
    let users = sqlx::query_as::<_, ListedUser>(
        "SELECT u.id, u.username, u.display_name,
                COALESCE(l.last_oidc_admin, FALSE) AS is_admin,
                COALESCE(l.last_oidc_auditor, FALSE) AS is_auditor,
                u.disabled_at IS NOT NULL AS disabled
         FROM custody.console_users u
         LEFT JOIN custody.console_oidc_links l ON l.user_id = u.id AND l.issuer = $2
         WHERE u.organization_id = $1 ORDER BY u.username",
    )
    .bind(admin.organization_id)
    .bind(&admin.issuer)
    .fetch_all(&state.pool)
    .await?;
    Ok(ui::admin_users(
        &admin,
        users.into_iter().map(|u| {
            (
                u.id,
                u.username,
                u.display_name,
                u.is_admin,
                u.is_auditor,
                u.disabled,
            )
        }),
    )
    .into_response())
}

pub(crate) fn required_cookie(origin: &Origin, headers: &HeaderMap) -> Result<Vec<u8>, AuthError> {
    origin.cookie_hash(headers).ok_or(AuthError::Unauthorized)
}

#[cfg(test)]
mod protection_tests {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    use super::*;
    use crate::session_source::test_support::{lazy_pool, router_with, unreachable_sessions};
    #[cfg(sinete_db_tests)]
    use crate::{
        auth::{new_proof, proof_hash},
        downloads::tests::{PREVIEW_SHA256, SAMPLE_ZIP_BYTES, SampleCache, preview_asset},
        session_source::test_support::database_backed,
    };
    #[cfg(sinete_db_tests)]
    use secrecy::ExposeSecret;
    #[cfg(sinete_db_tests)]
    use sinete_core::{
        audit::{AuditEvent, EventKind},
        id::ActorId,
    };
    #[cfg(sinete_db_tests)]
    use sqlx::PgPool;

    /// The issuer of the fixture identities.
    #[cfg(sinete_db_tests)]
    const ISSUER: &str = "https://sso.example.test";
    /// The registration of the fixture sessions.
    #[cfg(sinete_db_tests)]
    const REGISTRATION: [u8; 32] = [7; 32];

    pub(super) fn sso_router() -> Router {
        router_with(lazy_pool(), unreachable_sessions())
    }

    /// Every path and method the Vault, or nobody, serves after L11. The
    /// console's router has no route for any of them: a request that passes the
    /// origin checks reaches no handler and answers 404 (or 405 where the same
    /// path is a page the console serves with another method). This is the
    /// threat model's `local_login_disabled_when_sso_only`: no such route exists.
    #[tokio::test]
    async fn the_moved_and_removed_paths_have_no_route_in_the_console() {
        let app = sso_router();
        let uuid = "00000000-0000-0000-0000-000000000001";
        let moved = [
            (Method::POST, "/auth/oidc/login".to_owned()),
            (Method::GET, "/auth/oidc/callback".to_owned()),
            (Method::POST, "/auth/oidc/reauth".to_owned()),
            (Method::POST, "/auth/oidc/link".to_owned()),
            (Method::POST, "/auth/logout".to_owned()),
            (Method::POST, format!("/admin/users/{uuid}/disable")),
            (Method::POST, "/account/passkeys/start".to_owned()),
            (Method::POST, "/account/passkeys".to_owned()),
            (Method::POST, "/agent/pair/start".to_owned()),
            (Method::POST, "/agent/pair/token".to_owned()),
            (Method::POST, "/devices".to_owned()),
            (Method::GET, "/claim".to_owned()),
            (Method::POST, "/auth/enroll/start".to_owned()),
            (Method::POST, "/auth/enroll/finish".to_owned()),
            (Method::POST, "/auth/login/start".to_owned()),
            (Method::POST, "/auth/login/finish".to_owned()),
            (Method::POST, "/admin/invites".to_owned()),
            (Method::POST, format!("/admin/invites/{uuid}/revoke")),
        ];
        for (case, (method, path)) in moved.into_iter().enumerate() {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(&path)
                        .header(header::ORIGIN, "https://console.example.test")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                ),
                "route case {case}: {}",
                response.status()
            );
        }
        // The pages that stay are routes.
        for path in ["/", "/login", "/auth/reauth", "/devices", "/account"] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_ne!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn a1_delete_rejects_missing_wrong_and_duplicate_origins() {
        let app = sso_router();
        let console_origin = "https://console.example.test";
        for origins in [
            vec![],
            vec!["https://vault.example.test"],
            vec![console_origin, console_origin],
        ] {
            let mut request = Request::post("/certificates/a1/grant")
                .header(header::CONTENT_TYPE, "application/json");
            for origin in origins {
                request = request.header(header::ORIGIN, origin);
            }
            let response = app
                .clone()
                .oneshot(
                    request
                        .body(Body::from(r#"{"operation":"delete","id":"00000000-0000-0000-0000-000000000001","version_id":"00000000-0000-0000-0000-000000000002"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn sso_login_route_serves_only_oidc_and_downloads_requires_a_session() {
        let app = sso_router();
        let login = app
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        assert_eq!(login.headers()[header::REFERRER_POLICY], "same-origin");
        assert!(
            login.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("form-action 'self'")
        );
        let body = to_bytes(login.into_body(), 64 * 1024).await.unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("action=\"/auth/oidc/login\""));
        assert!(!html.contains("passkey"));
        assert!(!html.contains("type=\"password\""));

        for (method, path, expected) in [
            (Method::GET, "/claim", StatusCode::NOT_FOUND),
            (Method::POST, "/login", StatusCode::METHOD_NOT_ALLOWED),
            (Method::POST, "/auth/login/start", StatusCode::NOT_FOUND),
            (Method::POST, "/auth/login/finish", StatusCode::NOT_FOUND),
            (Method::POST, "/auth/enroll/start", StatusCode::NOT_FOUND),
            (Method::POST, "/auth/oidc/link", StatusCode::NOT_FOUND),
            (Method::GET, "/downloads", StatusCode::UNAUTHORIZED),
            (Method::GET, review::PATH, StatusCode::UNAUTHORIZED),
            (
                Method::GET,
                "/downloads/macos-arm64/0123456789abcdef",
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::ORIGIN, "https://console.example.test")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path}");
        }
    }

    #[cfg(sinete_db_tests)]
    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn sso_member_downloads_only_the_verified_current_github_asset(pool: PgPool) {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let organization = Uuid::now_v7();
        let user = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, 'Test', $2)",
        )
        .bind(organization)
        .bind(&origin.value)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'member', 'Member', false)",
        )
        .bind(user)
        .bind(organization)
        .execute(&pool)
        .await
        .unwrap();
        let proof = new_proof().unwrap();
        sqlx::query(
            "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at, oidc_registration)
             VALUES ($1, $2, $3, clock_timestamp() + interval '5 minutes', $4)",
        )
        .bind(proof_hash(proof.expose_secret()).unwrap())
        .bind(Uuid::now_v7())
        .bind(user)
        .bind(REGISTRATION.as_slice())
        .execute(&pool)
        .await
        .unwrap();

        let cache = SampleCache::new();
        let sessions = database_backed(pool.clone()).await;
        let app = console_router(
            new_console(pool, origin, None, sessions, Some(cache.0.clone()), None).unwrap(),
        );
        let cookie = format!("__Host-sinete-session={}", proof.expose_secret());
        let path = format!("/downloads/macos-arm64/{PREVIEW_SHA256}");
        cache.write_preview(SAMPLE_ZIP_BYTES);
        let mut next_release = preview_asset();
        next_release["tag"] = serde_json::json!("v1.2.4");
        next_release["sha256"] = serde_json::json!("b".repeat(64));
        for (assets, expected) in [
            (vec![], StatusCode::NOT_FOUND),
            (vec![preview_asset()], StatusCode::OK),
            (vec![next_release], StatusCode::NOT_FOUND),
        ] {
            cache.publish(&assets);
            let response = app
                .clone()
                .oneshot(
                    Request::get(path.as_str())
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            if expected == StatusCode::OK {
                assert_eq!(
                    response.headers()[header::CONTENT_TYPE],
                    "application/octet-stream"
                );
                assert_eq!(
                    response.headers()[header::CONTENT_DISPOSITION],
                    "attachment; filename=\"sinete-macos-arm64-preview.zip\"",
                );
                let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
                assert_eq!(bytes.as_ref(), SAMPLE_ZIP_BYTES);
            } else {
                assert!(!response.headers().contains_key(header::CONTENT_DISPOSITION));
            }
        }
    }

    #[cfg(sinete_db_tests)]
    async fn review_data(pool: &PgPool, origin: &Origin) -> (Uuid, String) {
        let org = Uuid::now_v7();
        let user = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, 'Test', $2)",
        )
        .bind(org)
        .bind(&origin.value)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'reviewer', 'Reviewer', FALSE)",
        )
        .bind(user)
        .bind(org)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin)
             VALUES ($1, 'reviewer', $2, 1, TRUE)",
        )
        .bind(ISSUER)
        .bind(user)
        .execute(pool)
        .await
        .unwrap();
        let proof = new_proof().unwrap();
        let session = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_sessions
             (proof_hash, id, user_id, expires_at, oidc_registration, oidc_admin_issued_at, oidc_privileged_until)
             VALUES ($1, $2, $3, clock_timestamp() + interval '6 minutes', $4, 1,
                     clock_timestamp() + interval '5 minutes')",
        )
        .bind(proof_hash(proof.expose_secret()).unwrap())
        .bind(session)
        .bind(user)
        .bind(REGISTRATION.as_slice())
        .execute(pool)
        .await
        .unwrap();

        let (primary, primary_org): (String, String) = sqlx::query_as(
            "SELECT u.primary_id, o.primary_id
             FROM custody.primary_users u, custody.primary_organizations o
             WHERE u.custody_id = $1 AND o.custody_id = $2",
        )
        .bind(user)
        .bind(org)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO public.console_groups (id, org_id, name, admin) VALUES ('reviewers', $1, 'Reviewers', TRUE)")
            .bind(primary_org)
            .execute(pool)
            .await
            .unwrap();
        sqlx::raw_sql(
            "INSERT INTO public.console_organizations (id, name)
             VALUES ('other-organization', 'Other organization');
             INSERT INTO public.console_users (id, org_id, email, display_name, origin, webauthn_user_handle)
             VALUES ('user:outside', 'other-organization', 'outside@example.test', 'Outside', 'sso', decode(repeat('11', 32), 'hex'));",
        )
        .execute(pool)
        .await
        .unwrap();
        for (owner, title) in [
            (&*primary, "Proposal <inside>"),
            ("user:outside", "Private foreign proposal"),
        ] {
            sqlx::query(
                "INSERT INTO public.console_proposals
                 (id, kind, applies_in, title, proposed_by, required, change_plain, change_sha256)
                 VALUES ($1, 'rule-change', 'vault', $2, $3, 2, decode('00', 'hex'), decode(repeat('22', 32), 'hex'))",
            )
            .bind(Uuid::now_v7())
            .bind(title)
            .bind(owner)
            .execute(pool)
            .await
            .unwrap();
        }
        (
            session,
            format!("__Host-sinete-session={}", proof.expose_secret()),
        )
    }

    #[cfg(sinete_db_tests)]
    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn one_sso_session_can_review_only_its_primary_organizations_proposals(pool: PgPool) {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let (session, cookie) = review_data(&pool, &origin).await;
        let sessions = database_backed(pool.clone()).await;
        let app =
            console_router(new_console(pool.clone(), origin, None, sessions, None, None).unwrap());
        let get = |path| {
            app.clone().oneshot(
                Request::get(path)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        assert_eq!(
            get(review::PATH).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let home = to_bytes(get("/").await.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(
            !std::str::from_utf8(&home)
                .unwrap()
                .contains("href=\"/approvals\"")
        );

        sqlx::query(
            "INSERT INTO public.console_group_members (group_id, user_id, source)
             SELECT 'reviewers', u.primary_id, 'local' FROM custody.primary_users u
             JOIN custody.console_sessions s ON s.user_id = u.custody_id WHERE s.id = $1",
        )
        .bind(session)
        .execute(&pool)
        .await
        .unwrap();
        let page = get(review::PATH).await.unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let content = to_bytes(page.into_body(), 64 * 1024).await.unwrap();
        let markup = std::str::from_utf8(&content).unwrap();
        assert!(markup.contains("Proposal &lt;inside&gt;"));
        assert!(!markup.contains("Private foreign proposal"));
        assert!(!markup.contains("/approve"));
        let home = to_bytes(get("/").await.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(
            std::str::from_utf8(&home)
                .unwrap()
                .contains("href=\"/approvals\"")
        );

        sqlx::query("UPDATE custody.console_sessions SET oidc_privileged_until = clock_timestamp() WHERE id = $1")
            .bind(session)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            get(review::PATH).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(get("/downloads").await.unwrap().status(), StatusCode::OK);
    }

    /// A person with a second link row for another issuer, with the same
    /// timestamp as the first, gets the answers they get without it: every query
    /// binds the issuer the Vault named for the session, never one the console
    /// picks from the rows (the old pick fell back to the alphabetically first
    /// issuer on a tie, which is the extra row here).
    #[cfg(sinete_db_tests)]
    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_second_link_row_for_another_issuer_changes_no_answer(pool: PgPool) {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let (session, cookie) = review_data(&pool, &origin).await;
        sqlx::query(
            "INSERT INTO public.console_group_members (group_id, user_id, source)
             SELECT 'reviewers', u.primary_id, 'local' FROM custody.primary_users u
             JOIN custody.console_sessions s ON s.user_id = u.custody_id WHERE s.id = $1",
        )
        .bind(session)
        .execute(&pool)
        .await
        .unwrap();
        let user: Uuid =
            sqlx::query_scalar("SELECT user_id FROM custody.console_sessions WHERE id = $1")
                .bind(session)
                .fetch_one(&pool)
                .await
                .unwrap();
        let sessions = database_backed(pool.clone()).await;
        let mut console = new_console(
            pool.clone(),
            origin.clone(),
            None,
            sessions,
            None,
            Some(Publication {
                vault: None,
                quorum: Some(1),
                applications: crate::usage::applications(None, None).unwrap(),
            }),
        )
        .unwrap();
        // The grant route needs the Vault's origin, which the gateway profile
        // derives from the console's; set it as that profile does.
        Arc::get_mut(&mut console).unwrap().vault_origin = Some(origin.value.clone());
        let app = console_router(console);
        let get = |path: String| {
            let app = app.clone();
            let cookie = cookie.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::get(path)
                            .header(header::COOKIE, cookie)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let usage = format!("/admin/users/{user}/certificate-usage");
        // Each page, with something only a correct issuer lets it show.
        let check = || async {
            let (status, home) = get("/".to_owned()).await;
            assert_eq!(status, StatusCode::OK);
            assert!(home.contains("href=\"/approvals\""), "can_read");
            let (status, approvals) = get(review::PATH.to_owned()).await;
            assert_eq!(status, StatusCode::OK, "approval_keys::approver, review");
            assert!(approvals.contains("Proposal &lt;inside&gt;"));
            let (status, _) = get(approval_keys::PATH.to_owned()).await;
            assert_eq!(status, StatusCode::OK, "approval_keys::approver, account");
            let (status, users) = get("/admin/users".to_owned()).await;
            assert_eq!(status, StatusCode::OK);
            assert!(users.contains("Reviewer"), "admin_users");
            let (status, page) = get(usage.clone()).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                !page.contains("Somente um administrador com a confirmação recente"),
                "usage::index finds the proposer"
            );
        };
        check().await;

        // The extra link: another issuer that sorts first, same timestamp.
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin)
             VALUES ('https://a-other.example.test', 'reviewer-elsewhere', $1, 1, TRUE)",
        )
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
        check().await;

        // The grant records the issuer of the answer, too.
        let response = app
            .clone()
            .oneshot(
                Request::post("/certificates/a1/grant")
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, origin.value.as_str())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"operation":"create","label":"Fiscal"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let issuers: Vec<String> =
            sqlx::query_scalar("SELECT actor_issuer FROM custody.vault_a1_grants")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(issuers, [ISSUER]);
    }

    /// A certificate use event with the attributes the Vault records for a
    /// portal TLS client authentication.
    #[cfg(sinete_db_tests)]
    fn vault_use(
        kind: EventKind,
        organization: Uuid,
        user: Uuid,
        [certificate, version]: [Uuid; 2],
        [application, host, device]: [&str; 3],
    ) -> AuditEvent {
        AuditEvent::new(kind, ActorId::new(format!("user:{user}")))
            .with("action", "tls_client_auth")
            .with("organization_id", organization.to_string())
            .with("session_id", Uuid::now_v7().to_string())
            .with("certificate_id", certificate.to_string())
            .with("version_id", version.to_string())
            .with("usage_revision", "2")
            .with("application_id", application.to_owned())
            .with("host", host.to_owned())
            .with("device", device.to_owned())
    }

    #[cfg(sinete_db_tests)]
    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn history_names_the_certificate_version_portal_and_computer_of_own_uses(pool: PgPool) {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        })
        .unwrap();
        let [organization, other, admin, outsider] = [(); 4].map(|()| Uuid::now_v7());
        let [certificate, version, old_version, removed] = [(); 4].map(|()| Uuid::now_v7());
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin)
             VALUES ($1, 'Test', $2), ($3, 'Other', 'https://other.example.test')",
        )
        .bind(organization)
        .bind(&origin.value)
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'admin', 'Admin', TRUE), ($3, $4, 'outsider', 'Outsider', TRUE)",
        )
        .bind(admin)
        .bind(organization)
        .bind(outsider)
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.vault_a1_inventory
                (id, organization_id, label, version_id, certificate_der, envelope, fingerprint)
             VALUES ($1, $2, 'Fiscal <A1>', $3, decode('01', 'hex'), decode('02', 'hex'), repeat('ab', 32))",
        )
        .bind(certificate)
        .bind(organization)
        .bind(version)
        .execute(&pool)
        .await
        .unwrap();
        let proof = new_proof().unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin)
             VALUES ($1, 'admin', $2, 1, TRUE)",
        )
        .bind(ISSUER)
        .bind(admin)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_sessions
             (proof_hash, id, user_id, expires_at, oidc_registration, oidc_admin_issued_at,
              oidc_privileged_until)
             VALUES ($1, $2, $3, clock_timestamp() + interval '6 minutes', $4, 1,
                     clock_timestamp() + interval '5 minutes')",
        )
        .bind(proof_hash(proof.expose_secret()).unwrap())
        .bind(Uuid::now_v7())
        .bind(admin)
        .bind(REGISTRATION.as_slice())
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        for event in [
            vault_use(
                EventKind::CertificateUsed,
                organization,
                admin,
                [certificate, version],
                ["br/ecac", "cav.receita.fazenda.gov.br", "pc-financeiro-01"],
            ),
            vault_use(
                EventKind::PolicyDenied,
                organization,
                admin,
                [removed, old_version],
                [
                    "br/unlisted<i>",
                    "portal.example.test<script>alert(1)</script>",
                    "<script>device()</script>",
                ],
            )
            .with("reason", "certificate_version"),
            vault_use(
                EventKind::CertificateUsed,
                other,
                outsider,
                [certificate, version],
                [
                    "br/ecac",
                    "other-organization.example.test",
                    "pc-other-organization",
                ],
            ),
        ] {
            sinete_db::custody_ledger::append(&mut tx, &event)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();

        // Serve the page as the console's database role.
        let console_pool = console_role_pool(&pool).await;
        let sessions = database_backed(pool.clone()).await;
        let app = console_router(
            new_console(console_pool.clone(), origin, None, sessions, None, None).unwrap(),
        );
        let response = app
            .oneshot(
                Request::get("/history")
                    .header(
                        header::COOKIE,
                        format!("__Host-sinete-session={}", proof.expose_secret()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        console_pool.close().await;

        let short = |id: Uuid| format!("{:08x}", id.as_u128() & 0xffff_ffff);
        // The use names the inventory label, the A1 version, the portal and the computer.
        assert!(html.contains("Certificado utilizado"));
        assert!(html.contains("Fiscal &lt;A1&gt;"));
        assert!(html.contains(&format!(
            "<code title=\"{version}\">{}</code>",
            short(version)
        )));
        assert!(html.contains("versão atual, SHA-256 abababababab…abababab"));
        assert!(html.contains("e-CAC (Receita Federal) · cav.receita.fazenda.gov.br"));
        assert!(html.contains("<code>pc-financeiro-01</code>"));
        // A denial for a removed certificate keeps short identifiers and escapes event text.
        assert!(html.contains("Solicitação de uso de certificado"));
        assert!(html.contains(&format!(
            "<code title=\"{removed}\">{}</code>",
            short(removed)
        )));
        assert!(html.contains(&format!(
            "<code title=\"{old_version}\">{}</code>",
            short(old_version)
        )));
        assert!(html.contains("br/unlisted&lt;i&gt;"));
        assert!(html.contains("portal.example.test&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;script&gt;device()&lt;/script&gt;"));
        assert!(
            !html.contains("<script>alert")
                && !html.contains("<script>device")
                && !html.contains("<i>")
        );
        // Another organization's use stays out.
        assert!(!html.contains("other-organization"));
        assert_eq!(html.matches("Certificado utilizado").count(), 1);
    }

    #[cfg(sinete_db_tests)]
    async fn console_role_pool(pool: &PgPool) -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE sinete_console").execute(conn).await?;
                    Ok(())
                })
            })
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap()
    }

    #[cfg(sinete_db_tests)]
    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn history_shows_native_use_only_to_its_organization_auditor(pool: PgPool) {
        use std::time::Duration;

        use serde_json::json;

        use crate::custody_gateway::SESSION_PATH;
        use crate::session_source::test_support::{ORIGIN, active, cookie, serve, sessions_at};

        let [organization, other, signer, certificate, version, session] =
            [(); 6].map(|()| Uuid::now_v7());
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin)
             VALUES ($1, 'Test', $2), ($3, 'Other', 'https://other.example.test')",
        )
        .bind(organization)
        .bind(ORIGIN)
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'signer', 'Signing member', FALSE)",
        )
        .bind(signer)
        .bind(organization)
        .execute(&pool)
        .await
        .unwrap();
        let digest_hash = "f1".repeat(32);
        let event = AuditEvent::new(
            EventKind::CertificateUsedNative,
            ActorId::new(format!("user:{signer}")),
        )
        .with("action", "native_sign")
        .with("organization_id", organization.to_string())
        .with("certificate_id", certificate.to_string())
        .with("version_id", version.to_string())
        .with("device", "native-pc<01>")
        .with("session_id", session.to_string())
        .with("digest_sha256", digest_hash.as_str())
        .with("program_claim_path", "/private/native-program.exe");
        let mut tx = pool.begin().await.unwrap();
        sinete_db::custody_ledger::append(&mut tx, &event)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let console_pool = console_role_pool(&pool).await;
        for org in [organization, other] {
            // The Vault vouches for a non-admin auditor, not the signing member.
            let mut reply = active(&REGISTRATION, false, false);
            reply["session"]["is_auditor"] = json!(true);
            reply["session"]["organization_id"] = json!(org);
            let vault = Router::new().route(
                SESSION_PATH,
                axum::routing::post(move || async { axum::Json(reply) }),
            );
            let address = serve(vault).await;
            let app = router_with(
                console_pool.clone(),
                sessions_at(address, Duration::from_secs(5)),
            );
            let response = app
                .oneshot(
                    Request::get("/history")
                        .header(header::COOKIE, cookie().1)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            let label = "Certificado utilizado em aplicativo nativo";
            if org == organization {
                let row = html
                    .split("<li class=\"history-event\">")
                    .filter_map(|part| part.split_once("</li>").map(|(row, _)| row))
                    .find(|row| row.contains(label))
                    .expect("native use history row");
                assert!(row.contains("Por Signing member"));
                assert!(row.contains(r#"data-outcome="completed""#));
                assert!(row.contains(&format!("title=\"{certificate}\"")));
                assert!(row.contains(&format!("title=\"{version}\"")));
                assert!(row.contains("<code>native-pc&lt;01&gt;</code>"));
                assert!(!row.contains("<dt>Portal</dt>"));
                let (_, datetime) = row.split_once("datetime=\"").unwrap();
                assert!(datetime.split_once('"').unwrap().0.ends_with('Z'));
                assert!(html.contains("Horário registrado no evento em UTC."));
            } else {
                assert!(!html.contains(label));
                assert!(!html.contains("Signing member"));
                assert!(!html.contains("native-pc"));
                assert!(!html.contains(&certificate.to_string()));
                assert!(!html.contains(&version.to_string()));
            }
            assert!(!html.contains("/private/native-program.exe"));
            assert!(!html.contains(&digest_hash));
            assert!(!html.contains(&session.to_string()));
        }
        console_pool.close().await;
    }

    #[tokio::test]
    async fn unauthenticated_history_navigation_renders_an_html_recovery_link() {
        let app = sso_router();

        for (accept, expected_type) in [
            (
                "text/html,application/xhtml+xml",
                "text/html; charset=utf-8",
            ),
            ("application/json", "text/plain; charset=utf-8"),
            ("text/plain, text/html;q=0", "text/plain; charset=utf-8"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get("/history?before=42")
                        .header(header::ACCEPT, accept)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()[header::CONTENT_TYPE], expected_type);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::VARY], "Accept");
            if accept.starts_with("text/html") {
                let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
                let html = std::str::from_utf8(&body).unwrap();
                assert!(html.contains("href=\"/\""));
                assert!(!html.contains("before=42"));
            }
        }
    }

    #[tokio::test]
    async fn usage_proposals_reject_posts_without_the_configured_origin() {
        let app = sso_router();

        for path in [
            "/certificates/00000000-0000-0000-0000-000000000001/usage",
            "/admin/users/00000000-0000-0000-0000-000000000001/certificate-usage",
        ] {
            let response = app
                .clone()
                .oneshot(Request::post(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    use super::protection_tests::sso_router;
    use super::*;
    use crate::{
        Config,
        session_source::test_support::{lazy_pool, unreachable_sessions},
    };

    const ORIGIN: &str = "https://console.example.test";

    fn router_for(origin: &str) -> Router {
        let config = Config {
            origin: Some(origin.to_owned()),
            ..Config::default()
        };
        let origin = Origin::from_config(&config).unwrap();
        console_router(
            new_console(
                lazy_pool(),
                origin,
                None,
                unreachable_sessions(),
                None,
                None,
            )
            .unwrap(),
        )
    }

    async fn send(app: &Router, request: Request<Body>) -> Response {
        app.clone().oneshot(request).await.unwrap()
    }

    fn get(path: &str) -> Request<Body> {
        Request::get(path).body(Body::empty()).unwrap()
    }

    /// A write the console still serves: an approval whose fields are not valid
    /// base64url. A request that passes the origin checks reaches the handler,
    /// which answers 400 before it touches the database.
    fn write(origin: Option<&str>, fetch_site: Option<&str>) -> Request<Body> {
        let mut request = Request::post("/approvals/00000000-0000-0000-0000-000000000001/approve")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(fetch_site) = fetch_site {
            request = request.header("sec-fetch-site", fetch_site);
        }
        request
            .body(Body::from(
                r#"{"credential_id":"!","authenticator_data":"!","client_data_json":"!","signature":"!","user_handle":null}"#,
            ))
            .unwrap()
    }

    /// Names of responses produced outside the `protect` layer, which sets the
    /// page headers (`Cache-Control`, `Content-Security-Policy`, ...).
    const OUTSIDE_PROTECT: [&str; 2] = ["liveness", "unknown path"];

    /// One request per kind of response the console can produce.
    fn every_kind_of_response() -> Vec<(&'static str, Request<Body>)> {
        vec![
            ("login page", get("/login")),
            ("script asset", get("/assets/console.js")),
            ("stylesheet asset", get("/assets/console.css")),
            ("liveness", get("/livez")),
            ("unauthorized page", get("/downloads")),
            (
                "unauthorized release asset",
                get("/downloads/macos-arm64/0123456789abcdef"),
            ),
            ("unknown path", get("/no-such-page")),
            (
                "method not allowed",
                Request::post("/login")
                    .header(header::ORIGIN, ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            ),
            ("origin refusal", write(Some("https://evil.example"), None)),
            (
                "fetch metadata refusal",
                write(Some(ORIGIN), Some("cross-site")),
            ),
        ]
    }

    fn assert_hardened(response: &Response, strict_transport: bool, what: &str) {
        let headers = response.headers();
        assert_eq!(
            headers["permissions-policy"],
            "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), \
             gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), \
             serial=(), hid=(), bluetooth=(), publickey-credentials-create=(self), \
             publickey-credentials-get=(self)",
            "{what}"
        );
        assert_eq!(
            headers.get_all("permissions-policy").iter().count(),
            1,
            "{what}"
        );
        assert_eq!(
            headers["cross-origin-resource-policy"], "same-origin",
            "{what}"
        );
        assert_eq!(
            headers.get(header::STRICT_TRANSPORT_SECURITY),
            strict_transport
                .then(|| HeaderValue::from_static("max-age=63072000; includeSubDomains"))
                .as_ref(),
            "{what}"
        );
        // The A1 import drives a Vault popup; see `harden_response`.
        assert!(
            !headers.contains_key("cross-origin-opener-policy"),
            "{what}: same-origin would sever the A1 upload popup"
        );
    }

    #[tokio::test]
    async fn hardening_headers_are_on_every_response_of_an_https_console() {
        let app = sso_router();
        for (what, request) in every_kind_of_response() {
            assert_hardened(&send(&app, request).await, true, what);
        }
    }

    #[tokio::test]
    async fn the_health_only_process_sends_the_hardening_headers_without_hsts() {
        for path in ["/livez", "/readyz", "/missing"] {
            let response = crate::router().oneshot(get(path)).await.unwrap();
            assert_hardened(&response, false, path);
        }
    }

    #[tokio::test]
    async fn existing_page_headers_survive_the_hardening_layer() {
        let app = sso_router();
        for (what, request) in every_kind_of_response() {
            if OUTSIDE_PROTECT.contains(&what) {
                continue;
            }
            let response = send(&app, request).await;
            let headers = response.headers();
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{what}");
            assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{what}");
            assert!(headers.contains_key(header::REFERRER_POLICY), "{what}");
            assert!(
                headers[header::CONTENT_SECURITY_POLICY]
                    .to_str()
                    .unwrap()
                    .contains("frame-ancestors 'none'"),
                "{what}"
            );
        }
    }

    #[tokio::test]
    async fn the_content_policy_never_allows_inline_or_eval_code() {
        let app = router_for(ORIGIN);
        let mut responses = Vec::new();
        for (what, request) in every_kind_of_response() {
            if !OUTSIDE_PROTECT.contains(&what) {
                responses.push((what, send(&app, request).await));
            }
        }
        // The inventory page has the same policy as every other page: the Vault
        // is on the console's own origin, so `connect-src 'self'` reaches it.
        responses.push(("inventory", send(&app, get("/certificates")).await));
        for (what, response) in &responses {
            let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(!policy.contains("unsafe-inline"), "{what}: {policy}");
            assert!(!policy.contains("unsafe-eval"), "{what}: {policy}");
            assert!(!policy.contains('*'), "{what}: {policy}");
            assert!(policy.contains("default-src 'none'"), "{what}: {policy}");
            assert!(policy.contains("script-src 'self';"), "{what}: {policy}");
            assert!(policy.contains("style-src 'self';"), "{what}: {policy}");
        }
        for (what, response) in &responses {
            let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(policy.contains("connect-src 'self';"), "{what}: {policy}");
        }
    }

    #[tokio::test]
    async fn a_cross_origin_post_is_refused_by_the_origin_check() {
        let app = sso_router();
        // No fetch metadata at all: only `Origin` can refuse these.
        for origin in [
            None,
            Some("https://evil.example"),
            Some("https://console.example.test:444"),
            Some("http://console.example.test"),
            Some("null"),
        ] {
            let response = send(&app, write(origin, None)).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin:?}");
        }
        // Even with metadata that claims same-origin.
        let spoofed = write(Some("https://evil.example"), Some("same-origin"));
        assert_eq!(send(&app, spoofed).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_cross_site_post_is_refused_by_fetch_metadata_despite_the_right_origin() {
        let app = sso_router();
        // The `Origin` is exact, so only `Sec-Fetch-Site` can refuse these.
        for fetch_site in ["cross-site", "same-site", "none", ""] {
            let response = send(&app, write(Some(ORIGIN), Some(fetch_site))).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{fetch_site:?}");
        }
        let mut repeated = write(Some(ORIGIN), Some("same-origin"));
        repeated
            .headers_mut()
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert_eq!(send(&app, repeated).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_same_origin_post_passes_with_or_without_fetch_metadata() {
        let app = sso_router();
        // A write that reaches its handler needs no database here and answers 400.
        for fetch_site in [Some("same-origin"), None] {
            let response = send(&app, write(Some(ORIGIN), fetch_site)).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{fetch_site:?}");
        }
    }

    #[tokio::test]
    async fn rendered_login_page_is_static_markup() {
        let response = send(&sso_router(), get("/login")).await;
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        crate::ui::tests::assert_static_markup(std::str::from_utf8(&body).unwrap(), "login");
    }
}
