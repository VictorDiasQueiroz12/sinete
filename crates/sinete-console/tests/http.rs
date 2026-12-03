//! HTTP-level security tests, driven through `tower::ServiceExt::oneshot`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use sinete_console::assets;
use sinete_console::auth::{InMemoryUserDirectory, UserId, UserRecord};
use sinete_console::history::{HistoryAction, HistoryEntry, InMemoryHistory, Outcome};
use sinete_console::security::CONTENT_SECURITY_POLICY;
use sinete_console::session::{AuthState, FirstFactor, InMemorySessionStore, SESSION_COOKIE};
use sinete_console::{AppState, Config, Services, router};
use time::OffsetDateTime;
use tower::ServiceExt;

const ORIGIN: &str = "https://console.example";
const EMAIL: &str = "maria@example.com";
const XSS: &str = "<script>alert(1)</script>";

struct TestApp {
    router: Router,
    sessions: Arc<InMemorySessionStore>,
}

fn app() -> TestApp {
    let users = InMemoryUserDirectory::new();
    let maria = UserId::new("user:maria");
    users
        .insert(UserRecord::local(maria.clone(), EMAIL, format!("Maria {XSS}"), None).unwrap())
        .unwrap();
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
        history: Arc::new(history),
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

async fn signed_in(app: &TestApp) -> (String, String) {
    common::signed_in(app.sessions.as_ref(), UserId::new("user:maria")).await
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
    assert_eq!(h["referrer-policy"], "same-origin", "{what}");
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
    let req = Request::post("/logout")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("_csrf=unbound"))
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
async fn local_login_routes_are_closed() {
    let app = app();
    let (cookie, csrf) = signed_in(&app).await;
    for (path, expected) in [
        ("/login", StatusCode::METHOD_NOT_ALLOWED),
        ("/login/passkey", StatusCode::NOT_FOUND),
        ("/login/second-factor", StatusCode::NOT_FOUND),
        ("/login/second-factor/passkey", StatusCode::NOT_FOUND),
        ("/account/totp", StatusCode::NOT_FOUND),
        ("/account/totp/confirm", StatusCode::NOT_FOUND),
    ] {
        let res = send(&app, post_form(path, &cookie, &format!("_csrf={csrf}"))).await;
        assert_eq!(res.status(), expected, "{path}");
    }
}

#[tokio::test]
async fn local_and_pending_sessions_are_cleared() {
    let app = app();
    let user = UserId::new("user:maria");
    for state in [
        AuthState::Authenticated {
            user: user.clone(),
            method: "password+totp".to_owned(),
        },
        AuthState::Authenticated {
            user: user.clone(),
            method: "passkey".to_owned(),
        },
        AuthState::PendingSecondFactor {
            user,
            first_factor: FirstFactor::Sso,
            started_at: std::time::SystemTime::now(),
            failed_attempts: 0,
        },
    ] {
        let (cookie, _) = common::session(app.sessions.as_ref(), state).await;
        let response = send(&app, get("/downloads", Some(&cookie))).await;
        assert_eq!(response.headers()[header::LOCATION], "/login");
        assert!(
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
    }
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
    let (cookie, _) = signed_in(&app).await;

    // Stored data: history rows and the user's display name.
    let html = body(send(&app, get("/history", Some(&cookie))).await).await;
    assert!(!html.contains(XSS), "{html}");
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("\"><img src=x>"));
    assert!(html.contains("&quot;&gt;&lt;img src=x&gt;"));

    // Reflected data: the search box.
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
    assert!(
        pages[1]
            .1
            .contains("name=\"referrer\" content=\"same-origin\"")
    );
    // The CSRF token reaches htmx through hx-headers on <body>.
    assert!(pages[1].1.contains(&format!(
        "<body hx-headers=\"{{&quot;X-CSRF-Token&quot;:&quot;{csrf}&quot;}}\""
    )));
    // The sign-in page has no local form or sign-in session token.
    assert!(!pages[0].1.contains("type=\"password\""));
    assert!(!pages[0].1.contains("data-passkey=\"get\""));
    assert!(!pages[0].1.contains("hx-headers"));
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
