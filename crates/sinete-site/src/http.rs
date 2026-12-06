use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, MatchedPath, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use passki::{
    AuthenticationCredential, AuthenticationOptions, AuthenticationState, Passki,
    RegistrationCredential, RegistrationOptions, RegistrationState, ResidentKeyRequirement,
    StoredPasskey, UserVerificationRequirement,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sqlx::{PgPool, Postgres, Transaction, types::Json as DbJson};
use url::Url;
use uuid::Uuid;

use crate::{
    Config, approval_keys,
    auth::{AccountName, AuthError, CookieKind, Origin},
    custody_gateway::CustodyGateway,
    device_pair, downloads,
    oidc::{self, OidcClient},
    oidc_routes, review,
    store::{self, Session, audit, user_event},
    ui,
};

struct Publication {
    vault: Option<Arc<dyn crate::vault::VaultClient>>,
    quorum: Option<u8>,
    applications: Vec<crate::usage::Application>,
}

pub(crate) struct Console {
    pub(crate) applications: Vec<crate::usage::Application>,
    pub(crate) pool: PgPool,
    pub(crate) origin: Origin,
    pub(crate) oidc: Option<OidcClient>,
    pub(crate) sso_only: bool,
    pub(crate) vault_origin: Option<String>,
    pub(crate) custody_gateway: Option<CustodyGateway>,
    pub(crate) release_cache: Option<PathBuf>,
    pub(crate) approval_vault: Option<Arc<dyn crate::vault::VaultClient>>,
    pub(crate) usage_approval_quorum: Option<u8>,
    vault_content_policy: Option<HeaderValue>,
    passkeys: Passki,
    enrollment_budget: Mutex<AuthBudget>,
    login_budget: Mutex<AuthBudget>,
    pair_start_budget: Mutex<AuthBudget>,
    pair_token_budget: Mutex<AuthBudget>,
    pair_browser_budget: Mutex<AuthBudget>,
}

const AUTH_WINDOW: Duration = Duration::from_secs(60);
const AUTH_REQUESTS: u16 = 120;

struct AuthBudget {
    started: Instant,
    remaining: u16,
}

impl AuthBudget {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            remaining: AUTH_REQUESTS,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        if now.duration_since(self.started) >= AUTH_WINDOW {
            self.started = now;
            self.remaining = AUTH_REQUESTS;
        }
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}

pub(crate) type ConsoleState = State<Arc<Console>>;

pub(crate) async fn router(
    pool: PgPool,
    origin: Origin,
    config: &Config,
    approval_vault: Option<Arc<dyn crate::vault::VaultClient>>,
) -> Result<Router, AuthError> {
    if config
        .usage_approval_quorum
        .is_some_and(|required| !(1..=10).contains(&required))
    {
        return Err(AuthError::Input);
    }
    let vault_origin = resolve_vault_origin(
        &origin,
        config.vault_origin.as_deref(),
        config.custody_gateway.is_some(),
    )?;
    let custody_gateway = config
        .custody_gateway
        .as_deref()
        .map(|gateway| CustodyGateway::new(gateway, &origin))
        .transpose()?;
    let mut client = crate::configured_client(config).await?;
    let registration = crate::policy_revision::binding(&pool, &client).await?;
    client.bind_registration(registration);
    build_router(
        pool,
        origin,
        true,
        Some(client),
        vault_origin,
        custody_gateway,
        downloads::configured_cache(None),
        Some(Publication {
            quorum: config.usage_approval_quorum,
            vault: approval_vault,
            applications: crate::usage::applications(
                config.application_pack.as_deref(),
                config.application_ids.as_deref(),
            )?,
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_router(
    pool: PgPool,
    origin: Origin,
    sso_only: bool,
    oidc: Option<OidcClient>,
    vault_origin: Option<String>,
    custody_gateway: Option<CustodyGateway>,
    release_cache: Option<PathBuf>,
    publication: Option<Publication>,
) -> Result<Router, AuthError> {
    let strict_transport = origin.is_secure();
    let vault_content_policy = vault_origin
        .as_ref()
        .filter(|_| custody_gateway.is_none())
        .map(|value| {
            HeaderValue::from_str(&format!(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' {value}; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        ))
        .map_err(|_| AuthError::Origin)
        })
        .transpose()?;
    let publication = match publication {
        Some(publication) => publication,
        None => Publication {
            vault: None,
            quorum: None,
            applications: crate::usage::applications(None, None)?,
        },
    };
    let oidc_enabled = oidc.is_some();
    let state = Arc::new(Console {
        pool,
        passkeys: Passki::new(&origin.rp_id, &[&origin.value], "Sinete"),
        origin,
        oidc,
        sso_only,
        vault_origin,
        custody_gateway,
        release_cache,
        usage_approval_quorum: publication.quorum,
        approval_vault: publication.vault,
        applications: publication.applications,
        vault_content_policy,
        enrollment_budget: Mutex::new(AuthBudget::new()),
        login_budget: Mutex::new(AuthBudget::new()),
        pair_start_budget: Mutex::new(AuthBudget::new()),
        pair_token_budget: Mutex::new(AuthBudget::new()),
        pair_browser_budget: Mutex::new(AuthBudget::new()),
    });
    let auth = Router::new()
        .route("/", get(home))
        .route("/login", get(home))
        .route("/assets/console.js", get(|| async { ui::script() }))
        .route("/assets/console.css", get(|| async { ui::stylesheet() }))
        .route("/auth/logout", post(logout))
        .route("/auth/session-status", get(session_status))
        .route("/admin/users", get(admin_users))
        .route("/admin/sso", get(crate::policy_admin::index))
        .route("/admin/users/{id}/disable", post(admin_disable))
        .route("/history", get(crate::history::index))
        .merge(review::routes())
        .merge(approval_keys::routes())
        .route("/downloads", get(downloads::index))
        .route(downloads::ASSET_ROUTE, get(downloads::asset))
        .merge(device_pair::routes())
        .merge(crate::inventory::routes())
        .merge(crate::usage::routes());
    let auth = if sso_only {
        auth.route("/auth/reauth", get(reauth_page))
    } else {
        auth.route("/claim", get(|| async { ui::claim() }))
            .route("/auth/enroll/start", post(enroll_start))
            .route("/auth/enroll/finish", post(enroll_finish))
            .route("/auth/login/start", post(login_start))
            .route("/auth/login/finish", post(login_finish))
            .route("/admin/invites", post(admin_invite))
            .route("/admin/invites/{id}/revoke", post(admin_revoke))
    };
    let auth = if oidc_enabled {
        auth.merge(oidc_routes::routes(sso_only))
    } else {
        auth
    };
    let auth = auth
        .layer(DefaultBodyLimit::max(32 * 1024))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), protect));

    Ok(hardened(
        auth.route("/livez", get(|| async { StatusCode::OK }))
            .route("/readyz", get(readyz))
            .with_state(state),
        strict_transport,
    ))
}

/// Two years, with subdomains: the value the retired workspace console sends.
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

fn resolve_vault_origin(
    console: &Origin,
    value: Option<&str>,
    shared_origin: bool,
) -> Result<Option<String>, AuthError> {
    if shared_origin {
        if !console.is_secure() || value.is_some_and(|value| value != console.value) {
            return Err(AuthError::CustodyGatewayOrigin);
        }
        return Ok(Some(console.value.clone()));
    }
    let Some(value) = value else {
        return Ok(None);
    };
    let parsed = Url::parse(value).map_err(|_| AuthError::Origin)?;
    if !console.is_secure()
        || parsed.scheme() != "https"
        || parsed.host_str() == Some(console.rp_id.as_str())
        || parsed.origin().ascii_serialization() != value
        || parsed.port() == Some(0)
    {
        return Err(AuthError::Origin);
    }
    Ok(Some(value.to_owned()))
}

async fn protect(State(state): ConsoleState, request: Request, next: Next) -> Response {
    let form_page = state.oidc.is_some()
        && matches!(
            request.uri().path(),
            "/" | "/login" | "/auth/reauth" | device_pair::PATH
        );
    let oidc_callback = request.uri().path() == oidc::CALLBACK_PATH;
    let inventory_page = request.uri().path() == "/certificates";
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
                        | oidc::CALLBACK_PATH
                        | crate::usage::CERTIFICATE_PATH
                        | crate::usage::USER_PATH
                )
            });
    let accepts_html = protected_page && explicitly_accepts_html(request.headers());
    let machine_pair = matches!(
        request.uri().path(),
        device_pair::START_PATH | device_pair::TOKEN_PATH
    );
    let allowed_origin = crate::auth::fetch_site_allows(request.headers())
        && if machine_pair {
            !request.headers().contains_key(header::ORIGIN)
                && !request.headers().contains_key(header::COOKIE)
        } else {
            state.origin.accepts(request.headers())
        };
    let mut response = if request.method() != Method::POST {
        next.run(request).await
    } else if !allowed_origin {
        AuthError::Forbidden.into_response()
    } else if !allows_auth_request(&state, request.uri().path()) {
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            "Tente novamente em um minuto.",
        )
            .into_response()
    } else {
        next.run(request).await
    };
    let status = response.status();
    if accepts_html
        && (matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            || (oidc_callback && status == StatusCode::BAD_REQUEST))
    {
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
    page_headers(
        &mut response,
        &state,
        protected_page,
        form_page,
        inventory_page,
    );
    response
}

fn page_headers(
    response: &mut Response,
    state: &Console,
    protected_page: bool,
    form_page: bool,
    inventory_page: bool,
) {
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
        state
            .vault_content_policy
            .as_ref()
            .filter(|_| inventory_page)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static(policy)),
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

fn allows_auth_request(state: &Console, path: &str) -> bool {
    // Limit anonymous writes before allocating a ceremony or appending a
    // failed login to the ledger. Keep enrollment independent of login load.
    let budget = match path {
        device_pair::START_PATH => &state.pair_start_budget,
        device_pair::TOKEN_PATH => &state.pair_token_budget,
        device_pair::PATH => &state.pair_browser_budget,
        "/auth/enroll/start" | "/auth/enroll/finish" => &state.enrollment_budget,
        "/auth/login/start"
        | "/auth/login/finish"
        | oidc_routes::LOGIN_PATH
        | oidc_routes::REAUTH_PATH
        | oidc_routes::LINK_PATH => &state.login_budget,
        _ => return true,
    };
    budget
        .lock()
        .is_ok_and(|mut budget| budget.take(Instant::now()))
}

#[cfg(test)]
mod protection_tests {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tower::ServiceExt;

    use super::*;
    use crate::Config;
    #[cfg(sinete_db_tests)]
    use crate::{
        auth::{new_proof, proof_hash},
        downloads::tests::{PREVIEW_SHA256, SAMPLE_ZIP_BYTES, SampleCache, preview_asset},
    };

    pub(super) fn sso_router() -> Router {
        let config = Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        };
        let origin = Origin::from_config(&config).unwrap();
        let client = oidc::tests::sso_client(&origin);
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1));
        build_router(pool, origin, true, Some(client), None, None, None, None).unwrap()
    }

    #[test]
    fn public_upload_origin_is_shared_only_in_the_explicit_gateway_profile() {
        let origin = Origin::from_config(&Config {
            origin: Some("https://console.example.test:7443".into()),
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            resolve_vault_origin(&origin, None, true)
                .unwrap()
                .as_deref(),
            Some(origin.value.as_str())
        );
        assert!(resolve_vault_origin(&origin, Some(&origin.value), true).is_ok());
        assert!(resolve_vault_origin(&origin, Some(&origin.value), false).is_err());
        assert!(resolve_vault_origin(&origin, Some("https://console.example.test"), true).is_err());
        assert!(
            resolve_vault_origin(&origin, Some("https://console.example.test"), false).is_err()
        );
        for malformed in ["http://vault.example.test", "https://vault.example.test/"] {
            assert!(resolve_vault_origin(&origin, Some(malformed), false).is_err());
        }
        let legacy = "https://vault.example.test";
        assert_eq!(
            resolve_vault_origin(&origin, Some(legacy), false)
                .unwrap()
                .as_deref(),
            Some(legacy)
        );
        assert!(resolve_vault_origin(&origin, Some(legacy), true).is_err());

        let dev = Origin::from_config(&Config {
            origin: Some("http://localhost:7403".into()),
            allow_insecure_loopback: true,
            ..Config::default()
        })
        .unwrap();
        assert!(resolve_vault_origin(&dev, None, true).is_err());
        assert!(resolve_vault_origin(&dev, None, false).unwrap().is_none());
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
    async fn authenticated_startup_refuses_a_legacy_local_login_configuration() {
        let config = Config {
            sso_only: false,
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        };
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1));
        assert!(matches!(
            crate::authenticated_router(&config, pool).await,
            Err(AuthError::LocalAuthDisabled)
        ));
        assert!(Config::default().sso_only);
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
            (Method::POST, oidc_routes::LINK_PATH, StatusCode::NOT_FOUND),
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
        let client = oidc::tests::sso_client(&origin);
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
        .bind(client.registration())
        .execute(&pool)
        .await
        .unwrap();

        let cache = SampleCache::new();
        let app = build_router(
            pool,
            origin,
            true,
            Some(client),
            None,
            None,
            Some(cache.0.clone()),
            None,
        )
        .unwrap();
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
    async fn review_data(pool: &PgPool, origin: &Origin, client: &OidcClient) -> (Uuid, String) {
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
        .bind(client.issuer())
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
        .bind(client.registration())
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
        let client = oidc::tests::sso_client(&origin);
        let (session, cookie) = review_data(&pool, &origin, &client).await;
        let app = build_router(
            pool.clone(),
            origin,
            true,
            Some(client),
            None,
            None,
            None,
            None,
        )
        .unwrap();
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
            "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at)
             VALUES ($1, $2, $3, clock_timestamp() + interval '5 minutes')",
        )
        .bind(proof_hash(proof.expose_secret()).unwrap())
        .bind(Uuid::now_v7())
        .bind(admin)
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
        let options = pool.connect_options().as_ref().clone();
        let console_pool = sqlx::postgres::PgPoolOptions::new()
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE sinete_console").execute(conn).await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .unwrap();
        let app = build_router(
            console_pool.clone(),
            origin,
            false,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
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

    #[tokio::test]
    async fn oidc_callback_without_login_renders_browser_recovery() {
        let app = sso_router();
        for (accept, content_type) in [
            ("text/html", "text/html; charset=utf-8"),
            ("application/json", "text/plain; charset=utf-8"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(oidc::CALLBACK_PATH)
                        .header(header::ACCEPT, accept)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()[header::CONTENT_TYPE], content_type);
            assert_eq!(response.headers()[header::VARY], "Accept");
            if accept == "text/html" {
                let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
                let html = std::str::from_utf8(&body).unwrap();
                assert!(html.contains("Entrar novamente"));
                assert!(html.contains("href=\"/\""));
            }
        }
    }

    #[test]
    fn auth_budget_stops_writes_until_the_next_window() {
        let mut budget = AuthBudget::new();
        let start = budget.started;
        for _ in 0..AUTH_REQUESTS {
            assert!(budget.take(start));
        }
        assert!(!budget.take(start));
        assert!(budget.take(start + AUTH_WINDOW));
    }

    #[tokio::test]
    async fn login_rejects_browser_writes_without_the_configured_origin() {
        let config = Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        };
        let origin = Origin::from_config(&config).unwrap();
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1));
        let app = build_router(pool, origin, false, None, None, None, None, None).unwrap();

        for origin in [None, Some("https://unrelated.example.test")] {
            let mut request = Request::post("/auth/login/start");
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn unauthenticated_history_navigation_renders_an_html_recovery_link() {
        let config = Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        };
        let origin = Origin::from_config(&config).unwrap();
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1));
        let app = build_router(pool, origin, false, None, None, None, None, None).unwrap();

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
        let config = Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        };
        let origin = Origin::from_config(&config).unwrap();
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1));
        let app = build_router(pool, origin, false, None, None, None, None, None).unwrap();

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

async fn readyz(State(state): ConsoleState) -> StatusCode {
    let organization = state
        .oidc
        .as_ref()
        .and_then(OidcClient::admin_policy)
        .map(|admin| admin.organization.as_str());
    // Resolve the authentication schema without scanning the session tables.
    let ready = sqlx::query_scalar::<_, bool>(
        "WITH expected_oidc_schema AS (
            SELECT s.oidc_admin_issued_at, s.oidc_auditor_issued_at, s.oidc_privileged_until,
                   pending.reauth_session_id, l.last_oidc_issued_at,
                   l.last_oidc_admin, l.last_oidc_auditor, a1.id AS a1_id, a3.id AS a3_id,
                   usage_draft.confirmation, s.oidc_use_confirmed_until, l.last_oidc_admitted
            FROM custody.console_sessions s, custody.console_oidc_links l, custody.vault_a1_inventory a1,
                 custody.console_a3_inventory a3, custody.console_a1_usage_drafts usage_draft,
                 custody.console_oidc_pending pending WHERE FALSE
         )
         SELECT (o.origin IS NULL OR (o.origin = $1 AND ($2::text IS NULL OR o.name = $2)))
             AND (p.revision = 0 OR p.registration = $3)
         FROM custody.console_installation i
         JOIN custody.sso_policy p ON p.singleton
         LEFT JOIN custody.console_organizations o ON o.id = i.organization_id WHERE i.singleton",
    )
    .bind(&state.origin.value)
    .bind(organization)
    .bind(state.oidc.as_ref().map(OidcClient::registration))
    .fetch_one(&state.pool)
    .await;
    if matches!(ready, Ok(true)) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn home(State(state): ConsoleState, headers: HeaderMap) -> Result<Response, AuthError> {
    let session = read_session(&state, &headers).await?;
    let can_review = match &session {
        Some((session, _)) => review::can_read(&state, session).await?,
        None => false,
    };
    Ok(ui::home(
        session.as_ref().map(|(session, _)| session),
        state.oidc.is_some(),
        can_review,
    )
    .into_response())
}

async fn reauth_page(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let page = if read_session(&state, &headers).await?.is_some() {
        ui::reauth()
    } else {
        ui::home(None, true, false)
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

fn check_workspace_context(headers: &HeaderMap, session: &Session) -> Result<(), AuthError> {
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
    let (session, local) = read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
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
        context: workspace_context(&session),
        can_reauth: state.sso_only && !local,
        can_review_approvals: review::can_read(&state, &session).await?,
        may_elevate: can_step_up(&state, &session, false).await?,
        server_now: i64::try_from(now.as_secs()).map_err(|_| AuthError::Data)?,
    }))
}

#[derive(Deserialize)]
struct EnrollStart {
    grant: SecretString,
}

async fn enroll_start(
    State(state): ConsoleState,
    Json(body): Json<EnrollStart>,
) -> Result<Response, AuthError> {
    let pending = store::find_grant(&state.pool, &state.origin, &body.grant).await?;
    let mut options = RegistrationOptions::default();
    options.resident_key = ResidentKeyRequirement::Required;
    options.user_verification = UserVerificationRequirement::Required;
    let (challenge, ceremony) = state
        .passkeys
        .start_passkey_registration(
            pending.provisioned_user_id.as_bytes(),
            &pending.username,
            &pending.display_name,
            options,
        )
        .map_err(|_| AuthError::Data)?;
    let proof =
        store::save_ceremony(&state.pool, &state.origin, Some(pending.id), &ceremony).await?;
    with_cookie(
        Json(challenge),
        &state.origin,
        CookieKind::Ceremony,
        Some(&proof),
    )
}

async fn enroll_finish(
    State(state): ConsoleState,
    headers: HeaderMap,
    Json(credential): Json<RegistrationCredential>,
) -> Result<Response, AuthError> {
    let proof = required_cookie(&state.origin, &headers, CookieKind::Ceremony)?;
    let (grant_id, ceremony) =
        store::take_ceremony::<RegistrationState>(&state.pool, &state.origin, proof, true).await?;
    let passkey = state
        .passkeys
        .finish_passkey_registration(&credential, &ceremony)
        .map_err(|_| AuthError::Unauthorized)?;
    if !(1..=1023).contains(&passkey.credential_id.len()) {
        return Err(AuthError::Unauthorized);
    }
    let response = with_cookie(
        StatusCode::NO_CONTENT,
        &state.origin,
        CookieKind::Ceremony,
        None,
    )?;
    store::claim_grant(
        &state.pool,
        &state.origin,
        grant_id.ok_or(AuthError::Unauthorized)?,
        &passkey.credential_id,
        &passkey,
    )
    .await?;
    Ok(response)
}

async fn login_start(State(state): ConsoleState) -> Result<Response, AuthError> {
    let mut options = AuthenticationOptions::default();
    options.user_verification = UserVerificationRequirement::Required;
    let (challenge, ceremony) = state
        .passkeys
        .start_passkey_authentication(&[], options)
        .map_err(|_| AuthError::Data)?;
    let proof = store::save_ceremony(&state.pool, &state.origin, None, &ceremony).await?;
    with_cookie(
        Json(challenge),
        &state.origin,
        CookieKind::Ceremony,
        Some(&proof),
    )
}

#[derive(sqlx::FromRow)]
struct LoginPasskey {
    user_id: Uuid,
    organization_id: Uuid,
    credential: DbJson<StoredPasskey>,
}

async fn login_finish(
    State(state): ConsoleState,
    headers: HeaderMap,
    Json(assertion): Json<AuthenticationCredential>,
) -> Result<Response, AuthError> {
    let proof = required_cookie(&state.origin, &headers, CookieKind::Ceremony)?;
    let (_, ceremony) =
        store::take_ceremony::<AuthenticationState>(&state.pool, &state.origin, proof, false)
            .await?;
    let mut tx = state.pool.begin().await?;
    let result = verify_login(&state, &mut tx, &ceremony, &assertion).await;
    let (credential_id, mut login, counter) = match result {
        Ok(result) => result,
        Err(AuthError::Unauthorized) => {
            audit(
                &mut tx,
                &AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("anonymous"))
                    .with("outcome", "denied"),
            )
            .await?;
            tx.commit().await?;
            return Err(AuthError::Unauthorized);
        }
        Err(error) => return Err(error),
    };

    // The credential row is locked until the counter, session and event commit.
    login.credential.0.counter = counter;
    sqlx::query("UPDATE custody.console_passkeys SET credential = $1 WHERE credential_id = $2")
        .bind(login.credential)
        .bind(credential_id)
        .execute(&mut *tx)
        .await?;

    let proof = crate::auth::new_proof()?;
    let mut response = with_cookie(
        StatusCode::NO_CONTENT,
        &state.origin,
        CookieKind::Session,
        Some(&proof),
    )?;
    response.headers_mut().append(
        header::SET_COOKIE,
        state.origin.cookie(CookieKind::Ceremony, None)?,
    );

    if let Some(previous) = state.origin.cookie_hash(&headers, CookieKind::Session) {
        sqlx::query(
            "DELETE FROM custody.console_sessions s USING custody.console_users u
             WHERE s.proof_hash = $1 AND s.user_id = u.id AND u.organization_id = $2",
        )
        .bind(previous)
        .bind(login.organization_id)
        .execute(&mut *tx)
        .await?;
    }
    let id = store::create_session(&mut tx, login.user_id, &proof).await?;
    audit(
        &mut tx,
        &user_event(
            EventKind::ConsoleLogin,
            login.user_id,
            login.organization_id,
        )
        .with("outcome", "allowed")
        .with("session_id", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

async fn verify_login(
    state: &Console,
    tx: &mut Transaction<'_, Postgres>,
    ceremony: &AuthenticationState,
    assertion: &AuthenticationCredential,
) -> Result<(Vec<u8>, LoginPasskey, u32), AuthError> {
    let id = Passki::base64_decode(&assertion.raw_id).map_err(|_| AuthError::Unauthorized)?;
    if !(1..=1023).contains(&id.len()) {
        return Err(AuthError::Unauthorized);
    }
    let login: LoginPasskey = sqlx::query_as(
        "SELECT u.id AS user_id, u.organization_id, p.credential
         FROM custody.console_passkeys p JOIN custody.console_users u ON u.id = p.user_id
         JOIN custody.console_organizations o ON o.id = u.organization_id
         WHERE p.credential_id = $1 AND o.origin = $2 AND u.disabled_at IS NULL
         FOR UPDATE OF u, p",
    )
    .bind(&id)
    .bind(&state.origin.value)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Unauthorized)?;
    let result = state
        .passkeys
        .finish_passkey_authentication(assertion, ceremony, &login.credential.0)
        .map_err(|_| AuthError::Unauthorized)?;
    if id != login.credential.0.credential_id
        || result.user_handle.as_deref() != Some(login.user_id.as_bytes().as_slice())
    {
        return Err(AuthError::Unauthorized);
    }
    Ok((id, login, result.counter))
}

async fn logout(State(state): ConsoleState, headers: HeaderMap) -> Result<Response, AuthError> {
    let response = with_cookie(
        StatusCode::NO_CONTENT,
        &state.origin,
        CookieKind::Session,
        None,
    )?;
    let Some(proof) = state.origin.cookie_hash(&headers, CookieKind::Session) else {
        return Ok(response);
    };
    let mut tx = state.pool.begin().await?;
    if let Some(session) = store::session(&mut *tx, &state.origin, proof, true).await? {
        check_workspace_context(&headers, &session)?;
        sqlx::query("DELETE FROM custody.console_sessions WHERE id = $1")
            .bind(session.id)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            &user_event(
                EventKind::ConsoleLogin,
                session.user_id,
                session.organization_id,
            )
            .with("action", "console.logout")
            .with("session_id", session.id.to_string()),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(response)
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

#[derive(sqlx::FromRow)]
struct ListedInvite {
    id: Uuid,
    username: String,
    is_admin: bool,
}

async fn admin_users(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(&state, &headers, &mut tx).await?;
    let issuer = state.oidc.as_ref().map(OidcClient::issuer);
    let users = sqlx::query_as::<_, ListedUser>(
        "SELECT u.id, u.username, u.display_name,
                CASE WHEN $3 THEN COALESCE(l.last_oidc_admin, FALSE) ELSE u.is_admin END AS is_admin,
                COALESCE(l.last_oidc_auditor, FALSE) AS is_auditor,
                u.disabled_at IS NOT NULL AS disabled
         FROM custody.console_users u
         LEFT JOIN custody.console_oidc_links l ON l.user_id = u.id AND l.issuer = $2 AND $3
         WHERE u.organization_id = $1 ORDER BY u.username",
    )
    .bind(admin.organization_id)
    .bind(issuer)
    .bind(state.sso_only)
    .fetch_all(&mut *tx)
    .await?;
    let invites = if state.sso_only {
        Vec::new()
    } else {
        sqlx::query_as::<_, ListedInvite>(
            "SELECT id, username, is_admin FROM custody.console_enrollment_grants
             WHERE organization_id = $1 AND expires_at > clock_timestamp()
               AND consumed_at IS NULL AND revoked_at IS NULL ORDER BY username",
        )
        .bind(admin.organization_id)
        .fetch_all(&mut *tx)
        .await?
    };
    tx.commit().await?;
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
        invites.into_iter().map(|i| (i.id, i.username, i.is_admin)),
        state.sso_only,
    )
    .into_response())
}

#[derive(Deserialize)]
struct InviteRequest {
    #[serde(flatten)]
    account: AccountName,
    is_admin: bool,
}

#[derive(Serialize)]
struct InviteResponse<'a> {
    id: Uuid,
    claim_url: &'a str,
}

async fn admin_invite(
    State(state): ConsoleState,
    headers: HeaderMap,
    Json(body): Json<InviteRequest>,
) -> Result<Response, AuthError> {
    body.account.validate()?;
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(&state, &headers, &mut tx).await?;
    let (id, link) =
        store::issue_invite(&mut tx, &state.origin, &admin, &body.account, body.is_admin).await?;
    let response = (
        StatusCode::CREATED,
        Json(InviteResponse {
            id,
            claim_url: link.expose_secret(),
        }),
    )
        .into_response();
    if response.status() != StatusCode::CREATED {
        return Err(AuthError::Data);
    }
    tx.commit().await?;
    Ok(response)
}

async fn admin_disable(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AuthError> {
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(&state, &headers, &mut tx).await?;
    store::disable_user(&mut tx, &admin, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_revoke(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AuthError> {
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(&state, &headers, &mut tx).await?;
    store::revoke_invite(&mut tx, &admin, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn read_session(
    state: &Console,
    headers: &HeaderMap,
) -> Result<Option<(Session, bool)>, AuthError> {
    if state
        .origin
        .cookie_hash(headers, CookieKind::Session)
        .is_none()
    {
        return Ok(None);
    }
    let mut tx = state.pool.begin().await?;
    let session = read_session_in_tx(state, headers, &mut tx).await?;
    tx.commit().await?;
    Ok(session)
}

async fn lock_registration(
    state: &Console,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), AuthError> {
    if let Some(client) = &state.oidc {
        crate::policy_revision::require_current(tx, client.registration()).await?;
    }
    Ok(())
}

pub(crate) async fn read_session_in_tx(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<(Session, bool)>, AuthError> {
    let Some(proof) = state.origin.cookie_hash(headers, CookieKind::Session) else {
        return Ok(None);
    };
    lock_registration(state, tx).await?;
    let Some(session) = store::session(&mut **tx, &state.origin, proof, false).await? else {
        return Ok(None);
    };
    session_access(state, &mut **tx, session).await
}

pub(crate) async fn can_step_up(
    state: &Console,
    session: &Session,
    admin_only: bool,
) -> Result<bool, AuthError> {
    eligible_role(state, &state.pool, session, admin_only).await
}

async fn eligible_role<'e>(
    state: &Console,
    db: impl sqlx::PgExecutor<'e>,
    session: &Session,
    admin_only: bool,
) -> Result<bool, AuthError> {
    let Some(client) = &state.oidc else {
        return Ok(false);
    };
    if !state.sso_only
        || !client.privileged_requires_mfa()
        || session.oidc_registration.as_deref() != Some(client.registration())
    {
        return Ok(false);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM custody.console_sessions s
            JOIN custody.console_users u ON u.id = s.user_id
            JOIN custody.console_oidc_links l ON l.user_id = s.user_id
            WHERE s.id = $1 AND s.oidc_registration = $2 AND l.issuer = $3
              AND u.disabled_at IS NULL AND s.expires_at > clock_timestamp()
              AND l.last_oidc_admitted AND (l.last_oidc_admin OR (NOT $4 AND l.last_oidc_auditor))
        )",
    )
    .bind(session.id)
    .bind(client.registration())
    .bind(client.issuer())
    .bind(admin_only)
    .fetch_one(db)
    .await?)
}

async fn session_access<'e>(
    state: &Console,
    db: impl sqlx::PgExecutor<'e>,
    mut session: Session,
) -> Result<Option<(Session, bool)>, AuthError> {
    let Some(registration) = session.oidc_registration.as_deref() else {
        return Ok((!state.sso_only).then_some((session, true)));
    };
    let Some(client) = &state.oidc else {
        return Ok(None);
    };
    if registration != client.registration() {
        return Ok(None);
    }
    session.is_admin = false;
    let lease = session
        .oidc_admin_issued_at
        .map(|issued_at| (issued_at, true))
        .or_else(|| {
            session
                .oidc_auditor_issued_at
                .map(|issued_at| (issued_at, false))
        });
    if let Some((issued_at, is_admin)) = lease.filter(|_| state.sso_only) {
        let current =
            store::oidc_role_is_current(db, &session, client.issuer(), issued_at, is_admin).await?;
        if !current {
            session.oidc_privileged_until = None;
        }
        session.is_admin = current && is_admin;
        session.is_auditor = current && !is_admin;
    }
    Ok(Some((session, false)))
}

pub(crate) async fn require_admin(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Session, AuthError> {
    let proof = required_cookie(&state.origin, headers, CookieKind::Session)?;
    lock_registration(state, tx).await?;
    let session = store::session(&mut **tx, &state.origin, proof, true)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    check_workspace_context(headers, &session)?;
    let (session, _) = session_access(state, &mut **tx, session)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if session.is_admin {
        Ok(session)
    } else if eligible_role(state, &mut **tx, &session, true).await? {
        Err(AuthError::AssuranceRequired)
    } else {
        Err(AuthError::Forbidden)
    }
}

pub(crate) fn required_cookie(
    origin: &Origin,
    headers: &HeaderMap,
    kind: CookieKind,
) -> Result<Vec<u8>, AuthError> {
    origin
        .cookie_hash(headers, kind)
        .ok_or(AuthError::Unauthorized)
}

pub(crate) fn with_cookie(
    body: impl IntoResponse,
    origin: &Origin,
    kind: CookieKind,
    proof: Option<&SecretString>,
) -> Result<Response, AuthError> {
    let mut response = body.into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, origin.cookie(kind, proof)?);
    Ok(response)
}

#[cfg(test)]
mod hardening_tests {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tower::ServiceExt;

    use super::protection_tests::sso_router;
    use super::*;
    use crate::Config;

    const ORIGIN: &str = "https://console.example.test";

    fn router_for(origin: &str, vault_origin: Option<&str>) -> Router {
        let config = Config {
            origin: Some(origin.to_owned()),
            allow_insecure_loopback: origin.starts_with("http://"),
            ..Config::default()
        };
        let origin = Origin::from_config(&config).unwrap();
        // The plain HTTP loopback profile is the local-login one, without SSO.
        let sso = origin.is_secure();
        let client = sso.then(|| oidc::tests::sso_client(&origin));
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1));
        build_router(
            pool,
            origin,
            sso,
            client,
            vault_origin.map(str::to_owned),
            None,
            None,
            None,
        )
        .unwrap()
    }

    async fn send(app: &Router, request: Request<Body>) -> Response {
        app.clone().oneshot(request).await.unwrap()
    }

    fn get(path: &str) -> Request<Body> {
        Request::get(path).body(Body::empty()).unwrap()
    }

    fn logout(origin: Option<&str>, fetch_site: Option<&str>) -> Request<Body> {
        let mut request = Request::post("/auth/logout");
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(fetch_site) = fetch_site {
            request = request.header("sec-fetch-site", fetch_site);
        }
        request.body(Body::empty()).unwrap()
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
            ("origin refusal", logout(Some("https://evil.example"), None)),
            (
                "fetch metadata refusal",
                logout(Some(ORIGIN), Some("cross-site")),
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
    async fn hsts_is_not_sent_by_a_plain_http_loopback_console() {
        let app = router_for("http://localhost:7403", None);
        for (what, request) in every_kind_of_response() {
            assert_hardened(&send(&app, request).await, false, what);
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
        let vault = "https://vault.example.test";
        let plain = router_for(ORIGIN, None);
        let split_vault = router_for(ORIGIN, Some(vault));
        let mut responses = Vec::new();
        for (what, request) in every_kind_of_response() {
            if !OUTSIDE_PROTECT.contains(&what) {
                responses.push((what, send(&plain, request).await));
            }
        }
        // The inventory page gets the policy that also lets it reach the Vault.
        responses.push((
            "inventory with a separate Vault origin",
            send(&split_vault, get("/certificates")).await,
        ));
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
        let inventory = responses.last().unwrap().1.headers();
        assert!(
            inventory[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains(&format!("connect-src 'self' {vault};")),
            "the separate Vault origin policy was exercised"
        );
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
            let response = send(&app, logout(origin, None)).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin:?}");
        }
        // Even with metadata that claims same-origin.
        let spoofed = logout(Some("https://evil.example"), Some("same-origin"));
        assert_eq!(send(&app, spoofed).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_cross_site_post_is_refused_by_fetch_metadata_despite_the_right_origin() {
        let app = sso_router();
        // The `Origin` is exact, so only `Sec-Fetch-Site` can refuse these.
        for fetch_site in ["cross-site", "same-site", "none", ""] {
            let response = send(&app, logout(Some(ORIGIN), Some(fetch_site))).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{fetch_site:?}");
        }
        let mut repeated = logout(Some(ORIGIN), Some("same-origin"));
        repeated
            .headers_mut()
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert_eq!(send(&app, repeated).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_same_origin_post_passes_with_or_without_fetch_metadata() {
        let app = sso_router();
        // Logging out without a cookie needs no database and answers 204.
        for fetch_site in [Some("same-origin"), None] {
            let response = send(&app, logout(Some(ORIGIN), fetch_site)).await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{fetch_site:?}");
        }
    }

    #[tokio::test]
    async fn the_desktop_pairing_endpoints_refuse_cross_site_fetch_metadata() {
        let app = sso_router();
        for path in [device_pair::START_PATH, device_pair::TOKEN_PATH] {
            for fetch_site in ["cross-site", "same-site", "none"] {
                let request = Request::post(path)
                    .header("sec-fetch-site", fetch_site)
                    .body(Body::empty())
                    .unwrap();
                let response = send(&app, request).await;
                assert_eq!(
                    response.status(),
                    StatusCode::FORBIDDEN,
                    "{path} {fetch_site}"
                );
            }
        }
    }

    #[tokio::test]
    async fn rendered_login_page_is_static_markup() {
        let response = send(&sso_router(), get("/login")).await;
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        crate::ui::tests::assert_static_markup(std::str::from_utf8(&body).unwrap(), "login");
    }
}
