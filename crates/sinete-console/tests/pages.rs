//! The console screens, driven through `tower::ServiceExt::oneshot` with the
//! demo data and with hostile strings in every backend.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sinete_console::approvals::{
    Approval, ApprovalQueue, DiffKind, DiffLine, InMemoryApprovals, Proposal, ProposalKind,
    ProposalStatus,
};
use sinete_console::assets;
use sinete_console::auth::{InMemoryUserDirectory, PasswordHasher, PasswordParams, UserId};
use sinete_console::certificates::{Certificate, CertificateKind, InMemoryCertificates};
use sinete_console::history::{
    ChainProof, EventDetail, HistoryAction, HistoryEntry, InMemoryHistory, Outcome,
};
use sinete_console::replay::{
    EncryptedPayload, InMemoryArchive, RecordedHeader, RecordedRequest, RecordedSession,
    RecordedValue,
};
use sinete_console::rules::{Effect, InMemoryRules, Rule, Schedule};
use sinete_console::security::CONTENT_SECURITY_POLICY;
use sinete_console::session::{AuthState, SESSION_COOKIE, SessionStore};
use sinete_console::{AppState, Config, Services, demo, router};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ORIGIN: &str = "https://console.example";
const XSS: &str = "<script>alert(1)</script>";
const XSS_ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
const NOT_IMPLEMENTED: &str = "Ainda não implementado";

/// Every page behind sign-in, with the navigation item it highlights.
const PAGES: [(&str, &str); 12] = [
    ("/", "/"),
    ("/history", "/history"),
    ("/history/ev-184102", "/history"),
    ("/sessions", "/sessions"),
    ("/sessions/s_8c1e", "/sessions"),
    ("/sessions/s_8c1e?request=r1", "/sessions"),
    ("/certificates", "/certificates"),
    ("/certificates?filter=expiring", "/certificates"),
    ("/rules", "/rules"),
    ("/rules/fiscal-carteira-a", "/rules"),
    ("/approvals", "/approvals"),
    ("/downloads", "/downloads"),
];

/// Forms whose action does not exist yet: they answer 501.
const STUBS: [&str; 3] = [
    "/history/export",
    "/certificates/cert-mercado/renew",
    "/certificates/cert-mercado/notify",
];

/// Forms that change state, with the status a bare CSRF-only post gets.
const ACTIONS: [(&str, StatusCode); 7] = [
    // Opens the editor / upload form first.
    ("/rules/new", StatusCode::OK),
    ("/rules/fiscal-carteira-a/proposals", StatusCode::OK),
    ("/certificates/import", StatusCode::OK),
    // Without an assertion the approval is refused.
    ("/approvals/p-0042/approve", StatusCode::BAD_REQUEST),
    // A request for content becomes a proposal.
    ("/history/ev-184102/content", StatusCode::ACCEPTED),
    ("/sessions/s_8c1e/requests/r5/access", StatusCode::ACCEPTED),
    ("/approvals/p-0042/refuse", StatusCode::SEE_OTHER),
];

fn hasher() -> PasswordHasher {
    PasswordHasher::with_params(PasswordParams {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    })
    .unwrap()
}

struct TestApp {
    router: Router,
    sessions: Arc<dyn SessionStore>,
}

fn build(services: Services) -> TestApp {
    build_with_cache(services, None)
}

fn build_with_cache(services: Services, cache: Option<&Path>) -> TestApp {
    let config = Config {
        public_origin: ORIGIN.to_owned(),
        release_cache_dir: cache.map(Path::to_path_buf),
        ..Config::default()
    };
    let sessions = services.sessions.clone();
    TestApp {
        router: router(AppState::new(&config, services).unwrap()),
        sessions,
    }
}

fn demo_app() -> TestApp {
    build(demo::services(hasher()).unwrap())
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

fn htmx_get(path: &str, cookie: &str) -> Request<Body> {
    let mut req = get(path, Some(cookie));
    req.headers_mut()
        .insert("hx-request", "true".parse().unwrap());
    req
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
    common::signed_in(app.sessions.as_ref(), UserId::new(demo::USER_ID)).await
}

/// No inline scripts, styles or event handlers: the CSP would block them.
fn assert_no_inline_code(html: &str, what: &str) {
    assert!(!html.contains("<style"), "{what}: <style>");
    assert!(!html.contains(" style="), "{what}: style attribute");
    assert!(!html.contains("javascript:"), "{what}: javascript: URL");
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

/// The `href` of the navigation item marked as current, if exactly one is.
fn current_nav(html: &str) -> Option<String> {
    let marks: Vec<&str> = html
        .split("<a class=\"nav-link\" href=\"")
        .skip(1)
        .filter(|tail| {
            let tag_end = tail.find('>').unwrap();
            tail[..tag_end].contains("aria-current=\"page\"")
        })
        .collect();
    match marks.as_slice() {
        [one] => Some(one[..one.find('"').unwrap()].to_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn every_page_renders_when_signed_in_and_marks_its_nav_item() {
    let app = demo_app();
    let (cookie, csrf) = signed_in(&app).await;
    for (path, nav) in PAGES {
        let res = send(&app, get(path, Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert_eq!(
            res.headers()["content-security-policy"],
            CONTENT_SECURITY_POLICY
        );
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store", "{path}");
        let html = body(res).await;
        assert!(html.starts_with("<!DOCTYPE html>"), "{path}");
        assert!(html.contains("<html lang=\"pt-BR\">"), "{path}");
        assert_eq!(current_nav(&html).as_deref(), Some(nav), "{path}");
        assert!(html.contains("<aside class=\"sidebar\">"), "{path}");
        assert!(html.contains("Ana Lima"), "{path}");
        assert!(html.contains(&format!("&quot;X-CSRF-Token&quot;:&quot;{csrf}&quot;")));
        assert_no_inline_code(&html, path);
    }
}

#[tokio::test]
async fn every_page_redirects_to_login_without_a_full_session() {
    let app = demo_app();
    let (legacy_cookie, _) = common::session(
        app.sessions.as_ref(),
        AuthState::Authenticated {
            user: UserId::new(demo::USER_ID),
            method: "passkey".to_owned(),
        },
    )
    .await;
    for (path, _) in PAGES {
        let res = send(&app, get(path, None)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.headers()[header::LOCATION], "/login", "{path}");

        let res = send(&app, get(path, Some(&legacy_cookie))).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.headers()[header::LOCATION], "/login");

        let res = send(&app, htmx_get(path, &"b".repeat(64))).await;
        assert_eq!(res.headers()["hx-redirect"], "/login", "{path}");
    }
}

const RELEASE_BYTES: &[u8] = b"PK\x03\x04fixture";
const RELEASE_DIGEST: &str = "102855d599837ca8258d565736139b711e301989df39f506468076decfea1dac";

struct ReleaseCache(PathBuf);

impl ReleaseCache {
    fn create() -> Self {
        let path =
            std::env::temp_dir().join(format!("sinete-console-releases-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn publish(&self, assets: &[Value]) {
        let catalog = json!({"schema": 1, "repository": "ryro-hq/sinete", "assets": assets});
        std::fs::write(self.0.join("catalog.json"), catalog.to_string()).unwrap();
    }

    fn write_asset(&self, data: &[u8]) {
        std::fs::write(self.0.join(format!("{RELEASE_DIGEST}.asset")), data).unwrap();
    }
}

impl Drop for ReleaseCache {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn member_downloads_only_the_current_verified_github_release_asset() {
    let mut services = demo::services(hasher()).unwrap();
    let mut member = services
        .users
        .find_by_id(&UserId::new(demo::USER_ID))
        .await
        .unwrap()
        .unwrap();
    member.admin = false;
    let users = InMemoryUserDirectory::new();
    users.insert(member).unwrap();
    services.users = Arc::new(users);

    let cache = ReleaseCache::create();
    let app = build_with_cache(services, Some(&cache.0));
    let (cookie, _) = signed_in(&app).await;
    let path = format!("/downloads/windows-x86_64/{RELEASE_DIGEST}");

    let anonymous = send(&app, get(&path, None)).await;
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(anonymous.headers()[header::LOCATION], "/login");

    let unavailable = body(send(&app, get("/downloads", Some(&cookie))).await).await;
    assert!(unavailable.contains("Catálogo de releases indisponível"));
    assert!(!unavailable.contains(&path));

    cache.publish(&[]);
    let empty = body(send(&app, get("/downloads", Some(&cookie))).await).await;
    assert!(empty.contains("Nenhum cliente publicado nas Releases do GitHub"));
    assert!(empty.contains("https://github.com/ryro-hq/sinete/releases"));
    assert!(!empty.contains(&path));

    let mut release = json!({
        "platform": "windows-x86_64",
        "tag": "v0.1.0-beta.1",
        "name": "sinete-windows-x86_64-preview.zip",
        "sha256": RELEASE_DIGEST,
        "size": RELEASE_BYTES.len(),
        "prerelease": true
    });
    cache.publish(&[release.clone()]);
    cache.write_asset(RELEASE_BYTES);
    let page = body(send(&app, get("/downloads", Some(&cookie))).await).await;
    assert!(page.contains("https://github.com/ryro-hq/sinete/releases/tag/v0.1.0-beta.1"));
    assert!(page.contains("interface de prévia usa dados simulados"));
    assert!(page.contains("comando portal"));
    assert!(page.contains(&path));

    let asset = send(&app, get(&path, Some(&cookie))).await;
    assert_eq!(asset.status(), StatusCode::OK);
    assert_eq!(asset.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        asset.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(
        asset.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"sinete-windows-x86_64-preview.zip\""
    );
    assert_eq!(
        asset
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        RELEASE_BYTES
    );

    cache.write_asset(b"PK\x03\x04tamper!");
    assert_eq!(
        send(&app, get(&path, Some(&cookie))).await.status(),
        StatusCode::NOT_FOUND
    );

    cache.write_asset(RELEASE_BYTES);
    release["sha256"] = json!("a".repeat(64));
    cache.publish(&[release]);
    assert_eq!(
        send(&app, get(&path, Some(&cookie))).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn unknown_ids_are_not_found() {
    let app = demo_app();
    let (cookie, _) = signed_in(&app).await;
    for path in [
        "/history/nope",
        "/sessions/nope",
        "/sessions/s_8c1e?request=nope",
        "/rules/nope",
    ] {
        let res = send(&app, get(path, Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn sign_in_page_without_a_provider_has_no_local_login() {
    let app = demo_app();
    let res = send(&app, get("/login", None)).await;
    let html = body(res).await;
    assert_no_inline_code(&html, "login");
    assert!(html.contains("Silva Contabilidade"), "organization shown");
    assert!(html.contains("O SSO está indisponível"));
    assert!(!html.contains("data-passkey=\"get\""));
    assert!(!html.contains("type=\"password\""));
    assert!(current_nav(&html).is_none());
}

#[tokio::test]
async fn history_filter_and_detail_swap_only_their_fragment() {
    let app = demo_app();
    let (cookie, _) = signed_in(&app).await;

    let res = send(&app, htmx_get("/history?outcome=blocked", &cookie)).await;
    assert!(
        res.headers()[header::VARY]
            .to_str()
            .unwrap()
            .contains("HX-Request")
    );
    let html = body(res).await;
    assert!(html.starts_with("<tr>"), "{html}");
    for layout in [
        "<html", "<body", "<nav", "<aside", "<table", "<form", "<tbody",
    ] {
        assert!(!html.contains(layout), "rows fragment contains {layout}");
    }
    assert!(html.contains("Site não liberado"));
    assert!(html.contains("Fora do horário"));
    assert!(!html.contains("Permitido"), "filter applied");

    let res = send(&app, htmx_get("/history/ev-184102", &cookie)).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(
        html.starts_with("<aside ") && html.contains("id=\"event-detail\""),
        "{html}"
    );
    assert!(!html.contains("<html"));
    assert!(html.contains("Maria enviou DCTFWeb.xml"));
    assert!(html.contains("seq 184.102"));
    assert!(html.contains("href=\"/sessions/s_8c1e\""));

    // The full page wires both swaps.
    let html = body(send(&app, get("/history/ev-184102", Some(&cookie))).await).await;
    assert!(html.contains("hx-target=\"#history-rows\""));
    assert!(html.contains("hx-get=\"/history/ev-184102\" hx-target=\"#event-detail\""));
    assert!(html.contains("<tr class=\"is-selected\">"));
    assert!(html.contains("name=\"period\" value=\"today\""));
}

#[tokio::test]
async fn replay_hides_secrets_and_gates_content() {
    let app = demo_app();
    let (cookie, _) = signed_in(&app).await;
    let html = body(send(&app, get("/sessions/s_8c1e", Some(&cookie))).await).await;
    assert!(html.contains("Maria Souza no e-CAC"));
    assert!(html.contains("sha256 7d1e…a90c"), "cookie shown as a hash");
    assert!(html.contains("valor nunca gravado"));
    assert!(html.contains("action=\"/sessions/s_8c1e/requests/r5/access\""));
    assert!(html.contains("Pedir acesso"));
    assert!(
        html.contains("aria-current=\"true\""),
        "selected request marked"
    );

    let res = send(&app, htmx_get("/sessions/s_8c1e?request=r2", &cookie)).await;
    let html = body(res).await;
    assert!(
        html.starts_with("<div class=\"stack-lg\" id=\"replay-split\""),
        "{html}"
    );
    assert!(!html.contains("<html"));
    assert!(!html.contains("Pedir acesso"), "r2 carried no content");
}

#[tokio::test]
async fn state_changing_forms_are_not_implemented_yet() {
    let app = demo_app();
    let (cookie, csrf) = signed_in(&app).await;
    for path in STUBS {
        let res = send(&app, post_form(path, &cookie, &format!("_csrf={csrf}"))).await;
        assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED, "{path}");
        let html = body(res).await;
        assert!(html.contains(NOT_IMPLEMENTED), "{path}");
        assert!(html.contains("role=\"alert\""), "{path}");
        assert_no_inline_code(&html, path);

        let res = send(&app, post_form(path, &cookie, "")).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path} without CSRF");
    }
}

#[tokio::test]
async fn actions_need_csrf_and_sign_in() {
    let app = demo_app();
    let (cookie, csrf) = signed_in(&app).await;
    for (path, status) in ACTIONS {
        let res = send(&app, post_form(path, &cookie, "")).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path} without CSRF");
        let res = send(&app, post_form(path, &cookie, &format!("_csrf={csrf}"))).await;
        assert_eq!(res.status(), status, "{path}");
        if status != StatusCode::SEE_OTHER {
            assert_no_inline_code(&body(res).await, path);
        }
    }
    let (anon, anon_csrf) = common::session(app.sessions.as_ref(), AuthState::Anonymous).await;
    for (path, _) in ACTIONS {
        let res = send(&app, post_form(path, &anon, &format!("_csrf={anon_csrf}"))).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn pages_link_every_state_change_through_a_csrf_form() {
    let app = demo_app();
    let (cookie, csrf) = signed_in(&app).await;
    for (path, _) in PAGES {
        let html = body(send(&app, get(path, Some(&cookie))).await).await;
        for (i, _) in html.match_indices("<form") {
            let end = html[i..].find("</form>").unwrap() + i;
            let form = &html[i..end];
            if form.contains("method=\"post\"") {
                assert!(
                    form.contains(&format!("name=\"_csrf\" value=\"{csrf}\"")),
                    "{path}: POST form without CSRF: {form}"
                );
            }
        }
    }
}

#[allow(clippy::too_many_lines, reason = "one hostile value per backend field")]
fn hostile_services() -> Services {
    let now = OffsetDateTime::now_utc();
    let mut services = demo::services(hasher()).unwrap();
    let history = InMemoryHistory::new();
    history
        .push_detail(EventDetail {
            entry: HistoryEntry {
                id: "ev-x".to_owned(),
                at: now,
                actor: XSS.to_owned(),
                certificate: XSS.to_owned(),
                action: HistoryAction::Proxy,
                detail: format!("`{XSS}` {XSS}"),
                outcome: Outcome::Allowed,
            },
            summary: XSS.to_owned(),
            context: XSS.to_owned(),
            rule: Some(XSS.to_owned()),
            login: Some(XSS.to_owned()),
            device: Some(XSS.to_owned()),
            origin: Some(XSS.to_owned()),
            file: None,
            chain: ChainProof {
                seq: 1,
                hash: XSS.to_owned(),
                checkpoint: None,
            },
            session: Some("x".to_owned()),
        })
        .unwrap();
    services.history = Arc::new(history);
    services.certificates = Arc::new(InMemoryCertificates::new(vec![Certificate {
        id: XSS.to_owned(),
        kind: CertificateKind::ECnpj,
        holder: XSS.to_owned(),
        document: XSS.to_owned(),
        not_before: now - Duration::days(10),
        not_after: now + Duration::days(5),
        revoked: None,
        uses_30d: 1,
        people_30d: 1,
        services_30d: 0,
        rules: vec![XSS.to_owned()],
    }]));
    let mut rule = Rule {
        id: "x".to_owned(),
        version: 2,
        title: XSS.to_owned(),
        principal: XSS.to_owned(),
        principal_detail: XSS.to_owned(),
        certificates: XSS.to_owned(),
        certificates_detail: XSS.to_owned(),
        apps: vec![XSS.to_owned()],
        schedule: Schedule::always(XSS),
        requires: vec![XSS.to_owned()],
        effect: Effect::Forbid,
        cedar: format!("permit (principal in Group::\"{XSS}\") // {XSS}"),
        valid: false,
        change_note: Some(XSS.to_owned()),
        quorum: 2,
    };
    rule.schedule.hours = Some((8, 18));
    services.rules = Arc::new(InMemoryRules::new(vec![rule]));
    services.approvals = Arc::new(InMemoryApprovals::new(vec![Proposal {
        id: "p".to_owned(),
        kind: ProposalKind::RuleChange,
        title: XSS.to_owned(),
        proposed_by: UserId::new("user:other"),
        proposed_by_name: XSS.to_owned(),
        proposed_at: now,
        target: Some(XSS.to_owned()),
        subject: None,
        diff: vec![DiffLine {
            kind: DiffKind::Added,
            text: XSS.to_owned(),
        }],
        impact: vec![(XSS.to_owned(), XSS.to_owned())],
        required: 2,
        approvals: vec![Approval {
            by: UserId::new("user:other"),
            by_name: XSS.to_owned(),
            at: now,
        }],
        status: ProposalStatus::Pending,
        change_sha256: [0; 32],
        last_error: Some(XSS.to_owned()),
    }]));
    services.archive = Arc::new(InMemoryArchive::new(vec![RecordedSession {
        id: "x".to_owned(),
        user: XSS.to_owned(),
        app: XSS.to_owned(),
        certificate: XSS.to_owned(),
        device: XSS.to_owned(),
        started_at: now - Duration::minutes(5),
        ended_at: Some(now),
        request_count: 1,
        files_sent: 1,
        markers: Vec::new(),
        requests: vec![RecordedRequest {
            id: "r".to_owned(),
            at: now,
            method: XSS.to_owned(),
            path: XSS.to_owned(),
            status: 200,
            duration_ms: 1,
            headers: vec![
                RecordedHeader {
                    name: XSS.to_owned(),
                    value: RecordedValue::Text(XSS.to_owned()),
                },
                RecordedHeader {
                    name: "Cookie".to_owned(),
                    value: RecordedValue::Digest(XSS.to_owned()),
                },
            ],
            payload: Some(EncryptedPayload {
                name: XSS.to_owned(),
                size: 1,
                sha256: XSS.to_owned(),
            }),
        }],
    }]));
    services
}

#[tokio::test]
async fn user_controlled_strings_are_escaped_on_every_page() {
    let app = build(hostile_services());
    let (cookie, _) = signed_in(&app).await;
    for path in [
        "/",
        "/history",
        "/history/ev-x",
        "/sessions",
        "/sessions/x",
        "/certificates",
        "/rules",
        "/rules/x",
        "/approvals",
    ] {
        let res = send(&app, get(path, Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let html = body(res).await;
        assert!(!html.contains(XSS), "{path} leaks raw markup");
        assert!(!html.contains("<script>"), "{path}");
        assert!(html.contains(XSS_ESCAPED), "{path} shows the escaped text");
        assert_no_inline_code(&html, path);
    }
    let html = body(send(&app, htmx_get("/history/ev-x", &cookie)).await).await;
    assert!(!html.contains(XSS) && html.contains(XSS_ESCAPED));
}

#[tokio::test]
async fn fonts_and_favicon_are_self_hosted_and_immutable() {
    let app = demo_app();
    for (asset, kind) in [
        (assets::geist(), "font/woff2"),
        (assets::geist_mono(), "font/woff2"),
        (assets::favicon(), "image/svg+xml"),
        (assets::stylesheet(), "text/css"),
    ] {
        let res = send(&app, get(asset.path(), None)).await;
        assert_eq!(res.status(), StatusCode::OK, "{}", asset.path());
        assert_eq!(res.headers()[header::CACHE_CONTROL], assets::IMMUTABLE);
        assert!(
            res.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with(kind),
            "{}",
            asset.path()
        );
        assert_eq!(res.headers()["x-content-type-options"], "nosniff");
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], asset.bytes());
    }
    assert_eq!(assets::geist().sha256(), assets::GEIST_SHA256);
    assert_eq!(assets::geist_mono().sha256(), assets::GEIST_MONO_SHA256);
    assert!(assets::geist().bytes().starts_with(b"wOF2"));

    let css = String::from_utf8(assets::stylesheet().bytes().to_vec()).unwrap();
    assert!(css.contains(assets::geist().path()));
    assert!(css.contains(assets::geist_mono().path()));
    assert!(!css.contains("http"), "no third-party font or style URLs");

    let html = body(send(&app, get("/login", None)).await).await;
    assert!(html.contains(&format!(
        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"{}\">",
        assets::favicon().path()
    )));
    assert!(!html.contains("fonts.googleapis"), "no font CDN");
}

#[test]
fn csp_only_adds_self_hosted_fonts() {
    assert_eq!(
        CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
         font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; \
         base-uri 'none'"
    );
}

#[tokio::test]
async fn approvals_respect_who_may_approve() {
    let app = demo_app();
    let (cookie, _) = signed_in(&app).await;
    let html = body(send(&app, get("/approvals", Some(&cookie))).await).await;
    // Carlos's proposal is actionable for Ana; Ana's own is not.
    assert!(html.contains("action=\"/approvals/p-0042/approve\""));
    assert!(html.contains("action=\"/approvals/p-0042/refuse\""));
    assert!(!html.contains("/approvals/p-0043/approve"));
    assert!(html.contains("você não pode aprovar a própria proposta"));
    assert!(html.contains("Aprovações · 1 de 2"));

    let queue = InMemoryApprovals::default();
    assert!(queue.pending().await.unwrap().is_empty());
}

#[tokio::test]
async fn production_services_show_no_demo_data() {
    let app = build(Services::in_memory());
    let html = body(send(&app, get("/login", None)).await).await;
    assert!(!html.contains("Silva Contabilidade"));
}
