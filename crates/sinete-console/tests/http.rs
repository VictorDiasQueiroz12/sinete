//! HTTP-level security tests, driven through `tower::ServiceExt::oneshot`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use sinete_console::assets;
use sinete_console::auth::{
    InMemoryRateLimiter, InMemoryUserDirectory, PasswordHasher, PasswordParams, StaticCodes,
    UserId, UserRecord,
};
use sinete_console::history::{HistoryAction, HistoryEntry, InMemoryHistory, Outcome};
use sinete_console::security::CONTENT_SECURITY_POLICY;
use sinete_console::session::{InMemorySessionStore, SESSION_COOKIE};
use sinete_console::{AppState, Config, Services, router};
use time::OffsetDateTime;
use tower::ServiceExt;

const ORIGIN: &str = "https://console.example";
const EMAIL: &str = "maria@example.com";
const PASSWORD: &str = "correct horse battery staple";
const CODE: &str = "123456";
const XSS: &str = "<script>alert(1)</script>";

struct TestApp {
    router: Router,
    sessions: Arc<InMemorySessionStore>,
}

fn app() -> TestApp {
    let hasher = PasswordHasher::with_params(PasswordParams {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    })
    .unwrap();
    let users = InMemoryUserDirectory::new();
    let maria = UserId::new("user:maria");
    users
        .insert(
            UserRecord::local(
                maria.clone(),
                EMAIL,
                format!("Maria {XSS}"),
                Some(hasher.hash(&SecretString::from(PASSWORD)).unwrap()),
            )
            .unwrap(),
        )
        .unwrap();
    let codes = StaticCodes::new();
    codes.set(maria, SecretString::from(CODE)).unwrap();
    let history = InMemoryHistory::new();
    for (i, (actor, cert, action)) in [
        ("maria", "ACME LTDA", HistoryAction::Sign),
        ("joao", "Contabil SA", HistoryAction::Proxy),
        (XSS, "\"><img src=x>", HistoryAction::Policy),
    ]
    .into_iter()
    .enumerate()
    {
        history
            .push(HistoryEntry {
                id: format!("ev-{i}"),
                outcome: Outcome::Allowed,
                at: OffsetDateTime::UNIX_EPOCH,
                actor: actor.to_owned(),
                certificate: cert.to_owned(),
                action,
                detail: "e-CAC".to_owned(),
            })
            .unwrap();
    }
    let sessions = Arc::new(InMemorySessionStore::new());
    let services = Services {
        sessions: sessions.clone(),
        users: Arc::new(users),
        second_factor: Arc::new(codes),
        rate_limiter: Arc::new(InMemoryRateLimiter::default()),
        history: Arc::new(history),
        password_hasher: hasher,
        ..Services::in_memory()
    };
    let config = Config {
        public_origin: ORIGIN.to_owned(),
        ..Config::default()
    };
    TestApp {
        router: router(AppState::new(&config, services).unwrap()),
        sessions,
    }
}

async fn send(app: &TestApp, req: Request<Body>) -> Response<Body> {
    app.router.clone().oneshot(req).await.unwrap()
}

async fn body(res: Response<Body>) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("{SESSION_COOKIE}={c}"));
    }
    b.body(Body::empty()).unwrap()
}

fn post_form(path: &str, cookie: &str, form: &str) -> Request<Body> {
    Request::post(path)
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.to_owned()))
        .unwrap()
}

/// The session id set by a response, if any.
fn session_cookie(res: &Response<Body>) -> Option<String> {
    let v = res.headers().get(header::SET_COOKIE)?.to_str().ok()?;
    let value = v.strip_prefix(&format!("{SESSION_COOKIE}="))?;
    let value = value.split(';').next()?;
    (!value.is_empty()).then(|| value.to_owned())
}

fn csrf_in(html: &str) -> String {
    let marker = "name=\"_csrf\" value=\"";
    let start = html.find(marker).expect("csrf field") + marker.len();
    let len = html[start..].find('"').unwrap();
    html[start..start + len].to_owned()
}

/// Anonymous session: (cookie, csrf).
async fn anonymous(app: &TestApp) -> (String, String) {
    let res = send(app, get("/login", None)).await;
    let cookie = session_cookie(&res).expect("login sets a session cookie");
    let csrf = csrf_in(&body(res).await);
    (cookie, csrf)
}

/// Full login: (cookie, csrf) of the authenticated session.
async fn signed_in(app: &TestApp) -> (String, String) {
    let (cookie, csrf) = anonymous(app).await;
    let res = send(
        app,
        post_form(
            "/login",
            &cookie,
            &format!(
                "_csrf={csrf}&email=maria%40example.com&password=correct+horse+battery+staple"
            ),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let pending = session_cookie(&res).expect("rotated");
    assert_ne!(pending, cookie, "session id rotates after the password");

    let res = send(app, get("/login/second-factor", Some(&pending))).await;
    let csrf2 = csrf_in(&body(res).await);
    assert_ne!(csrf2, csrf, "CSRF token rotates with the session");
    let res = send(
        app,
        post_form(
            "/login/second-factor",
            &pending,
            &format!("_csrf={csrf2}&code={CODE}"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/");
    let full = session_cookie(&res).expect("rotated again");
    assert_ne!(full, pending, "session id rotates after the second factor");

    let res = send(app, get("/", Some(&full))).await;
    assert_eq!(res.status(), StatusCode::OK);
    let csrf3 = csrf_in(&body(res).await);
    (full, csrf3)
}

fn assert_security_headers(res: &Response<Body>, what: &str) {
    let h = res.headers();
    assert_eq!(
        h["content-security-policy"], CONTENT_SECURITY_POLICY,
        "{what}"
    );
    assert!(
        h["strict-transport-security"]
            .to_str()
            .unwrap()
            .starts_with("max-age="),
        "{what}"
    );
    assert_eq!(h["x-content-type-options"], "nosniff", "{what}");
    assert_eq!(h["referrer-policy"], "no-referrer", "{what}");
    assert!(h.contains_key("permissions-policy"), "{what}");
    assert_eq!(h["cross-origin-opener-policy"], "same-origin", "{what}");
    assert!(h.contains_key(header::CACHE_CONTROL), "{what}");
}

#[tokio::test]
async fn health_endpoints_answer_ok() {
    let app = app();
    for path in ["/livez", "/readyz"] {
        let res = send(&app, get(path, None)).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn security_headers_on_every_response() {
    let app = app();
    let (cookie, _) = signed_in(&app).await;
    let requests = vec![
        ("livez", get("/livez", None)),
        ("readyz", get("/readyz", None)),
        ("login", get("/login", None)),
        ("dashboard redirect", get("/", None)),
        ("dashboard", get("/", Some(&cookie))),
        ("history", get("/history", Some(&cookie))),
        ("asset", get(assets::htmx().path(), None)),
        ("missing asset", get("/assets/nope.js", None)),
        ("404", get("/does-not-exist", None)),
        (
            "csrf rejection",
            post_form("/logout", &cookie, "nothing=here"),
        ),
    ];
    for (what, req) in requests {
        let res = send(&app, req).await;
        assert_security_headers(&res, what);
    }
}

#[test]
fn csp_has_no_unsafe_inline_or_eval() {
    assert!(!CONTENT_SECURITY_POLICY.contains("unsafe-inline"));
    assert!(!CONTENT_SECURITY_POLICY.contains("unsafe-eval"));
    for directive in [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "frame-ancestors 'none'",
        "font-src 'self'",
        "base-uri 'none'",
        "form-action 'self'",
    ] {
        assert!(CONTENT_SECURITY_POLICY.contains(directive), "{directive}");
    }
}

#[tokio::test]
async fn post_without_csrf_token_is_rejected() {
    let app = app();
    let (cookie, csrf) = signed_in(&app).await;

    let res = send(&app, post_form("/logout", &cookie, "")).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = send(&app, post_form("/logout", &cookie, "_csrf=deadbeef")).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Wrong token in the htmx header.
    let mut req = post_form("/logout", &cookie, "");
    req.headers_mut()
        .insert("x-csrf-token", "0".repeat(64).parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);

    // The session survived every rejected attempt.
    assert_eq!(
        send(&app, get("/", Some(&cookie))).await.status(),
        StatusCode::OK
    );

    // Right token via header (htmx) works.
    let mut req = post_form("/logout", &cookie, "");
    req.headers_mut()
        .insert("x-csrf-token", csrf.parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn post_without_session_is_rejected() {
    let app = app();
    let req = Request::post("/login")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("email=a%40b.c&password=x"))
        .unwrap();
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cross_origin_post_is_rejected_even_with_token() {
    let app = app();
    let (cookie, csrf) = signed_in(&app).await;
    let form = format!("_csrf={csrf}");

    let mut req = post_form("/logout", &cookie, &form);
    req.headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    req.headers_mut().remove("sec-fetch-site");
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);

    let mut req = post_form("/logout", &cookie, &form);
    req.headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);

    let mut req = post_form("/logout", &cookie, &form);
    req.headers_mut().remove(header::ORIGIN);
    req.headers_mut().remove("sec-fetch-site");
    assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn session_cookie_attributes() {
    let app = app();
    let res = send(&app, get("/login", None)).await;
    let set = res.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set.starts_with("__Host-sinete_session="), "{set}");
    let attrs: Vec<&str> = set.split(';').skip(1).map(str::trim).collect();
    for a in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(attrs.contains(&a), "missing {a} in {set}");
    }
    assert!(
        !attrs
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with("domain")),
        "{set}"
    );
    let id = session_cookie(&res).unwrap();
    assert_eq!(id.len(), 64, "256-bit random id");
}

#[tokio::test]
async fn htmx_history_request_returns_only_rows() {
    let app = app();
    let (cookie, _) = signed_in(&app).await;

    let mut req = get("/history?q=maria&action=sign", Some(&cookie));
    req.headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    let res = send(&app, req).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()[header::VARY]
            .to_str()
            .unwrap()
            .contains("HX-Request")
    );
    let html = body(res).await;
    assert!(html.trim_start().starts_with("<tr>"), "{html}");
    for layout in [
        "<html", "<head", "<body", "<nav", "<footer", "<table", "<form",
    ] {
        assert!(!html.contains(layout), "fragment contains {layout}: {html}");
    }
    assert!(html.contains("ACME LTDA"));
    assert!(!html.contains("Contabil SA"), "filter applied");

    // A history restore wants the whole page.
    let mut req = get("/history?q=maria", Some(&cookie));
    req.headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    req.headers_mut()
        .insert("hx-history-restore-request", "true".parse().unwrap());
    let html = body(send(&app, req).await).await;
    assert!(html.contains("<html"));

    // Without htmx: the full page, with the htmx filter wiring.
    let html = body(send(&app, get("/history?q=maria", Some(&cookie))).await).await;
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("hx-get=\"/history\""));
    assert!(html.contains("hx-target=\"#history-rows\""));
    assert!(html.contains("hx-push-url=\"true\""));
    assert!(html.contains("<tbody id=\"history-rows\""));
}

#[tokio::test]
async fn unknown_session_redirects_to_login() {
    let app = app();
    let bogus = "a".repeat(64);
    for path in ["/", "/history"] {
        let res = send(&app, get(path, Some(&bogus))).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.headers()[header::LOCATION], "/login");
        let set = res.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(set.contains("Max-Age=0"), "stale cookie cleared: {set}");
    }
    // Malformed ids are treated as no session.
    let res = send(&app, get("/", Some("not-a-session"))).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    // htmx requests get HX-Redirect instead of a swapped login page.
    let mut req = get("/history", Some(&bogus));
    req.headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    let res = send(&app, req).await;
    assert_eq!(res.headers()["hx-redirect"], "/login");
}

#[tokio::test]
async fn password_alone_does_not_grant_access() {
    let app = app();
    let (cookie, csrf) = anonymous(&app).await;
    let res = send(
        &app,
        post_form(
            "/login",
            &cookie,
            &format!(
                "_csrf={csrf}&email=maria%40example.com&password=correct+horse+battery+staple"
            ),
        ),
    )
    .await;
    let pending = session_cookie(&res).unwrap();
    for path in ["/", "/history"] {
        let res = send(&app, get(path, Some(&pending))).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.headers()[header::LOCATION], "/login/second-factor");
    }
    // The pre-login session is gone.
    let res = send(&app, get("/login/second-factor", Some(&cookie))).await;
    assert_eq!(res.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn login_errors_are_generic() {
    let app = app();
    let (cookie, csrf) = anonymous(&app).await;
    let wrong_password = send(
        &app,
        post_form(
            "/login",
            &cookie,
            &format!("_csrf={csrf}&email=maria%40example.com&password=nope"),
        ),
    )
    .await;
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let a = body(wrong_password).await;

    let unknown_user = send(
        &app,
        post_form(
            "/login",
            &cookie,
            &format!("_csrf={csrf}&email=nobody%40example.com&password=nope"),
        ),
    )
    .await;
    assert_eq!(unknown_user.status(), StatusCode::UNAUTHORIZED);
    let b = body(unknown_user).await;
    assert!(a.contains(sinete_console::LOGIN_FAILED));
    assert!(b.contains(sinete_console::LOGIN_FAILED));
}

#[tokio::test]
async fn login_is_rate_limited() {
    let app = app();
    let (cookie, csrf) = anonymous(&app).await;
    let form = format!("_csrf={csrf}&email=maria%40example.com&password=nope");
    for _ in 0..5 {
        let res = send(&app, post_form("/login", &cookie, &form)).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    // Even the right password is refused while limited.
    let form =
        format!("_csrf={csrf}&email=maria%40example.com&password=correct+horse+battery+staple");
    let res = send(&app, post_form("/login", &cookie, &form)).await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn wrong_second_factor_codes_end_the_pending_session() {
    let app = app();
    let (cookie, csrf) = anonymous(&app).await;
    let res = send(
        &app,
        post_form(
            "/login",
            &cookie,
            &format!(
                "_csrf={csrf}&email=maria%40example.com&password=correct+horse+battery+staple"
            ),
        ),
    )
    .await;
    let pending = session_cookie(&res).unwrap();
    let csrf = csrf_in(&body(send(&app, get("/login/second-factor", Some(&pending))).await).await);
    for _ in 0..4 {
        let res = send(
            &app,
            post_form(
                "/login/second-factor",
                &pending,
                &format!("_csrf={csrf}&code=000000"),
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(
            body(res)
                .await
                .contains(sinete_console::SECOND_FACTOR_FAILED)
        );
    }
    let res = send(
        &app,
        post_form(
            "/login/second-factor",
            &pending,
            &format!("_csrf={csrf}&code=000000"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/login");
    let res = send(&app, get("/login/second-factor", Some(&pending))).await;
    assert_eq!(res.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn logout_destroys_the_session() {
    let app = app();
    let (cookie, csrf) = signed_in(&app).await;
    let before = app.sessions.len().unwrap();
    let res = send(
        &app,
        post_form("/logout", &cookie, &format!("_csrf={csrf}")),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(app.sessions.len().unwrap(), before - 1);
    let res = send(&app, get("/", Some(&cookie))).await;
    assert_eq!(res.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn user_controlled_strings_are_escaped() {
    let app = app();
    let (cookie, csrf) = signed_in(&app).await;

    // Stored data: history rows and the user's display name.
    let html = body(send(&app, get("/history", Some(&cookie))).await).await;
    assert!(!html.contains(XSS), "{html}");
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("\"><img src=x>"));
    assert!(html.contains("&quot;&gt;&lt;img src=x&gt;"));

    // Reflected data: the search box and the e-mail on a failed login.
    let html = body(
        send(
            &app,
            get(
                "/history?q=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E",
                Some(&cookie),
            ),
        )
        .await,
    )
    .await;
    assert!(!html.contains("\"><script>"), "{html}");
    assert!(html.contains("value=\"&quot;&gt;&lt;script&gt;"));

    let _ = csrf;
    let (anon, anon_csrf) = anonymous(&app).await;
    let html = body(
        send(
            &app,
            post_form(
                "/login",
                &anon,
                &format!("_csrf={anon_csrf}&email=%22%3E%3Cscript%3Ex%3C%2Fscript%3E&password=x"),
            ),
        )
        .await,
    )
    .await;
    assert!(!html.contains("<script>x"), "{html}");
}

/// No inline scripts, styles or event handlers: the CSP would block them.
fn assert_no_inline_code(html: &str, what: &str) {
    assert!(!html.contains("<style"), "{what}: <style>");
    assert!(!html.contains(" style="), "{what}: style attribute");
    for (i, _) in html.match_indices("<script") {
        let tag_end = html[i..].find('>').unwrap() + i;
        let tag = &html[i..tag_end];
        assert!(
            tag.contains(" src=\"/assets/"),
            "{what}: inline script {tag}"
        );
        assert!(
            html[tag_end + 1..].starts_with("</script>"),
            "{what}: script body"
        );
    }
    let bytes = html.as_bytes();
    for (i, _) in html.match_indices(" on") {
        let rest = &bytes[i + 3..];
        let name_len = rest.iter().take_while(|b| b.is_ascii_lowercase()).count();
        assert!(
            !(name_len > 0 && rest.get(name_len) == Some(&b'=')),
            "{what}: inline event handler near {}",
            &html[i..(i + 20).min(html.len())]
        );
    }
    assert!(!html.contains("hx-on"), "{what}: hx-on needs eval");
}

#[tokio::test]
async fn pages_have_no_inline_code_and_configure_htmx() {
    let app = app();
    let (cookie, csrf) = signed_in(&app).await;
    let login = body(send(&app, get("/login", None)).await).await;
    let pages = [
        ("login", login),
        (
            "dashboard",
            body(send(&app, get("/", Some(&cookie))).await).await,
        ),
        (
            "history",
            body(send(&app, get("/history", Some(&cookie))).await).await,
        ),
    ];
    for (what, html) in &pages {
        assert_no_inline_code(html, what);
        assert!(html.contains("name=\"htmx-config\""), "{what}");
        assert!(html.contains("&quot;allowEval&quot;:false"), "{what}");
        assert!(
            html.contains("&quot;includeIndicatorStyles&quot;:false"),
            "{what}"
        );
        assert!(html.contains(assets::htmx().path()), "{what}");
    }
    // The CSRF token reaches htmx through hx-headers on <body>.
    assert!(pages[1].1.contains(&format!(
        "<body hx-headers=\"{{&quot;X-CSRF-Token&quot;:&quot;{csrf}&quot;}}\""
    )));
    // Login page: e-mail/password form and the passkey form, whose script
    // is self-hosted.
    assert!(pages[0].1.contains("name=\"email\""));
    assert!(pages[0].1.contains("type=\"password\""));
    assert!(pages[0].1.contains("data-passkey=\"get\""));
    assert!(pages[0].1.contains(assets::passkey_script().path()));
}

#[tokio::test]
async fn htmx_asset_matches_pinned_sha256_and_is_immutable() {
    assert_eq!(assets::htmx().sha256(), assets::HTMX_SHA256);
    assets::verify_integrity().unwrap();

    let app = app();
    let res = send(&app, get(assets::htmx().path(), None)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], assets::IMMUTABLE);
    assert!(
        res.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], assets::htmx().bytes());

    let res = send(&app, get(assets::stylesheet().path(), None)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], assets::IMMUTABLE);

    // HTML is never cached.
    let res = send(&app, get("/login", None)).await;
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
}
