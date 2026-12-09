//! The route table: what it matches, what it must not match, and the case file
//! that the gateway's test replays against NGINX.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use sinete_core::routes::{self, Class, Cookie, Media, Method, ROUTES, Route, Segment, Upstream};

const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";
const OCTET: &str = "application/octet-stream";
const CASES: &str = "deploy/custody-gateway/route-cases.json";
const EXCEPTIONS: &str = "deploy/custody-gateway/route-exceptions.json";
const HOST: &str = "gateway.test";
const UPDATE: &str = "SINETE_UPDATE_ROUTE_CASES";
const UUID: &str = "0198f2c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b";

fn id(method: &str, target: &str) -> Option<&'static str> {
    routes::find(method, target.as_bytes()).map(|route| route.id)
}

#[test]
fn discovery_is_get_only_without_a_query() {
    assert_eq!(id("GET", "/.well-known/sinete"), Some("discovery"));
    for (method, target) in [
        ("HEAD", "/.well-known/sinete"),
        ("POST", "/.well-known/sinete"),
        ("GET", "/.well-known/sinete?"),
        ("GET", "/.well-known/sinete?x=1"),
        ("GET", "/.well-known/sinete/"),
        ("GET", "/.well-known/Sinete"),
        ("GET", "/%2ewell-known/sinete"),
        ("GET", "//.well-known/sinete"),
        ("GET", "/.well-known/"),
        ("GET", ".well-known/sinete"),
    ] {
        assert_eq!(id(method, target), None, "{method} {target}");
    }
}

#[test]
fn the_vault_routes_are_in_the_table() {
    for (method, target, name) in [
        ("GET", "/a1/upload", "a1-upload"),
        ("GET", "/a1/upload.css", "a1-upload-css"),
        ("GET", "/a1/upload.js", "a1-upload-js"),
        ("POST", "/a1", "a1-submit"),
        ("POST", "/auth/oidc/login", "oidc-login"),
        ("GET", "/auth/oidc/callback", "oidc-callback"),
        ("GET", "/auth/oidc/callback?code=a&state=b", "oidc-callback"),
        ("POST", "/auth/oidc/reauth", "oidc-reauth"),
        ("POST", "/auth/logout", "logout"),
        (
            "POST",
            "/admin/users/0198f2c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b/disable",
            "user-disable",
        ),
        ("POST", "/account/passkeys/start", "passkey-start"),
        ("POST", "/account/passkeys", "passkey-finish"),
        ("POST", "/devices", "devices-write"),
        ("POST", "/agent/pair/start", "pair-start"),
        ("POST", "/agent/pair/token", "pair-token"),
        ("POST", "/agent/native/certificates", "native-certificates"),
        ("POST", "/agent/native/sign", "native-sign"),
    ] {
        assert_eq!(id(method, target), Some(name), "{method} {target}");
        let found = routes::find(method, target.as_bytes());
        assert!(found.is_some_and(|route| route.class.upstream() == Upstream::Vault));
    }
}

#[test]
fn near_misses_match_nothing() {
    for (method, target) in [
        ("GET", "/a1"),
        ("HEAD", "/a1/upload"),
        ("OPTIONS", "/a1"),
        ("GET", "/a1/../login"),
        ("POST", "/a1/delete"),
        ("GET", "/auth/oidc/login"),
        ("post", "/auth/oidc/login"),
        ("HEAD", "/auth/oidc/callback"),
        ("POST", "/auth/oidc/login?x=1"),
        ("POST", "/auth/oidc%2Flogin"),
        ("POST", "/admin/users//disable"),
        ("POST", "/admin/users/zz/disable"),
        ("POST", "/agent/pair/unknown"),
        ("GET", "/agent/pair/token"),
        ("GET", "/livez"),
        ("GET", "/readyz"),
        ("POST", "/internal/login/session"),
        ("POST", "/sinete.Vault/Sign"),
        ("GET", "/vault/"),
        ("GET", ""),
    ] {
        assert_eq!(id(method, target), None, "{method} {target}");
    }
}

/// `GET` and `HEAD` of the target are the route, and no other method is.
fn assert_page(target: &str, name: &str) {
    assert_eq!(id("GET", target), Some(name), "GET {target}");
    assert_eq!(id("HEAD", target), Some(name), "HEAD {target}");
}

#[test]
fn the_console_pages_take_any_query() {
    for (target, name) in [
        ("/", "home"),
        ("/login", "login"),
        ("/account", "account"),
        ("/auth/session-status", "session-status"),
        ("/auth/reauth", "reauth"),
        ("/admin/users", "admin-users"),
        ("/admin/sso", "admin-sso"),
        ("/history", "history"),
        ("/approvals", "approvals"),
        ("/downloads", "downloads"),
        ("/certificates", "certificates"),
    ] {
        assert_page(target, name);
        assert_page(&format!("{target}?x=1&y=%2F"), name);
        assert_eq!(id("POST", target), None, "POST {target}");
    }
}

#[test]
fn six_assets_are_in_the_table() {
    let assets = [
        "console.js",
        "console.css",
        "inventory.js",
        "inventory.css",
        "custody-passkeys.js",
        "usage.css",
    ];
    for asset in assets {
        assert!(id("GET", &format!("/assets/{asset}")).is_some(), "{asset}");
        assert!(
            id("HEAD", &format!("/assets/{asset}?v=1")).is_some(),
            "{asset}"
        );
    }
    let listed = ROUTES
        .iter()
        .filter(|route| route.path.first() == Some(&Segment::Lit("assets")));
    assert_eq!(listed.count(), assets.len());
    assert_eq!(id("GET", "/assets/usage.js"), None);
}

#[test]
fn usage_routes_take_any_query() {
    for (target, name) in [
        (format!("/certificates/{UUID}/usage"), "certificate-usage"),
        (
            format!("/admin/users/{UUID}/certificate-usage"),
            "user-usage",
        ),
    ] {
        for target in [target.clone(), format!("{target}?x=1")] {
            assert_page(&target, name);
            assert_eq!(id("POST", &target), Some(name), "POST {target}");
        }
    }
}

#[test]
fn devices_takes_only_the_five_notices() {
    assert_page("/devices", "devices");
    for notice in ["approved", "revoked", "revoked_own", "released", "invalid"] {
        assert_page(&format!("/devices?notice={notice}"), "devices");
    }
    for query in [
        "",
        "notice=",
        "notice=other",
        "notice=Approved",
        "notice=approved&x=1",
        "x=1&notice=approved",
        "code=ABCDE-FGHJK",
    ] {
        assert_eq!(id("GET", &format!("/devices?{query}")), None, "{query}");
    }
}

#[test]
fn hex_uuid_matches_hex_and_hyphens_only() {
    let usage = |text: &str| id("GET", &format!("/certificates/{text}/usage"));
    for text in [UUID, &UUID.to_uppercase(), "a", "-", "a3"] {
        assert_eq!(usage(text), Some("certificate-usage"), "{text}");
    }
    for text in ["", "g", "a_b", "a.b", "a%2d", "a b"] {
        assert_eq!(usage(text), None, "{text}");
    }
}

#[test]
fn uuid_token_digest_and_platform_are_exact() {
    let approve = |text: &str| id("POST", &format!("/approvals/{text}/approve"));
    assert_eq!(approve(UUID), Some("approval-approve"));
    assert_eq!(approve(&UUID.to_uppercase()), Some("approval-approve"));
    assert_eq!(
        id("POST", &format!("/approvals/{UUID}/apply")),
        Some("approval-apply")
    );
    for text in [
        "1-2-3",
        &UUID[1..],
        &UUID.replace('-', "0"),
        &UUID.replace('a', "g"),
    ] {
        assert_eq!(approve(text), None, "{text}");
    }

    let propose = |text: &str| id("POST", &format!("/account/passkey-proposals/{text}"));
    for length in [22, 1400] {
        assert_eq!(
            propose(&"_".repeat(length)),
            Some("passkey-proposal"),
            "{length}"
        );
    }
    for text in [
        "A".repeat(21),
        "A".repeat(1401),
        format!("{}+", "A".repeat(30)),
    ] {
        assert_eq!(propose(&text), None, "{text}");
    }

    let digest = "0f".repeat(32);
    let download =
        |platform: &str, digest: &str| id("GET", &format!("/downloads/{platform}/{digest}"));
    assert_eq!(download("macos_arm-64", &digest), Some("download"));
    for (platform, digest) in [
        ("", digest.clone()),
        ("MacOS", digest.clone()),
        ("a.b", digest.clone()),
        ("macos", digest.to_uppercase()),
        ("macos", digest[1..].to_owned()),
    ] {
        assert_eq!(download(platform, &digest), None, "{platform} {digest}");
    }
}

#[test]
fn the_console_writes_take_no_query() {
    for (target, name) in [
        (String::from("/certificates/a1/grant"), "a1-grant"),
        (String::from("/certificates/a3"), "a3-create"),
        (format!("/certificates/a3/{UUID}/update"), "a3-update"),
        (format!("/certificates/a3/{UUID}/delete"), "a3-delete"),
    ] {
        assert_eq!(id("POST", &target), Some(name), "{target}");
        assert_eq!(id("POST", &format!("{target}?x=1")), None, "{target}");
        assert_eq!(id("GET", &target), None, "{target}");
    }
}

#[test]
fn raw_path_is_not_normalized() {
    for target in [
        "//login",
        "/./login",
        "/x/../login",
        "/login/",
        "/%6cogin",
        "/Login",
        "login",
    ] {
        assert_eq!(id("GET", target), None, "{target}");
    }
}

#[test]
fn the_table_names_no_route_twice() {
    let ids: BTreeSet<&str> = ROUTES.iter().map(|route| route.id).collect();
    assert_eq!(ids.len(), ROUTES.len(), "two routes have one id");
    for route in ROUTES {
        assert!(!route.methods.is_empty(), "{}", route.id);
        let writes = route.methods.contains(&Method::Post);
        assert_eq!(writes, route.media != Media::None, "{}", route.id);
        // `find` gives the first match, so a route that another one covers is
        // never found under its own id.
        for method in route.methods {
            assert_eq!(id(method.as_str(), &sample(route)), Some(route.id));
        }
    }
}

/// A path the route accepts.
fn sample(route: &Route) -> String {
    let mut path = String::new();
    for segment in route.path {
        path.push('/');
        match segment {
            Segment::Lit(literal) => path.push_str(literal),
            Segment::HexUuid | Segment::Uuid => path.push_str(UUID),
            Segment::Token { min, .. } => path.push_str(&"A".repeat(*min)),
            Segment::Digest64 => path.push_str(&"a".repeat(64)),
            Segment::Platform => path.push_str("linux_x86-64"),
        }
    }
    if path.is_empty() {
        String::from("/")
    } else {
        path
    }
}

/// Targets close to `path`. Some are routes of their own; the table decides.
fn near_targets(path: &str) -> Vec<(&'static str, String)> {
    let swap = |from: usize, to: &str| format!("{}{to}{}", &path[..from], &path[from + 1..]);
    let mut near = vec![
        (
            "extra segment",
            format!("{}/extra", path.trim_end_matches('/')),
        ),
        ("double slash", format!("/{path}")),
        ("dot segment", format!("/.{path}")),
        ("parent segment", format!("/x/..{path}")),
        ("empty query", format!("{path}?")),
        ("query", format!("{path}?x=1")),
        ("repeated query", format!("{path}?x=1&x=1")),
    ];
    if path != "/" {
        near.push(("trailing slash", format!("{path}/")));
    }
    if let Some(slash) = path.rfind('/').filter(|slash| *slash > 0) {
        near.push(("escaped slash", swap(slash, "%2F")));
    }
    if let Some(letter) = path.find(|letter: char| letter.is_ascii_lowercase()) {
        let byte = path.as_bytes()[letter];
        near.push(("escaped letter", swap(letter, &format!("%{byte:02x}"))));
        near.push((
            "upper case",
            swap(letter, &char::from(byte).to_ascii_uppercase().to_string()),
        ));
    }
    near
}

/// The media types a `POST` to the route may carry, and whether it may be empty.
fn accepted(media: Media) -> (&'static [&'static str], bool) {
    match media {
        Media::None => (&[], false),
        Media::Octet => (&[OCTET], false),
        Media::Json => (&[JSON], false),
        Media::JsonOrEmpty => (&[JSON], true),
        Media::FormOrEmpty => (&[FORM], true),
        Media::JsonOrFormOrEmpty => (&[JSON, FORM], true),
    }
}

/// The generated cases, one request each. Most break at most one rule; the ones
/// that break two pin which status wins.
struct Cases {
    list: Vec<Value>,
    names: BTreeSet<String>,
    sent: BTreeSet<(String, String)>,
}

/// The variable parts of a request.
#[derive(Default)]
struct Sent<'a> {
    media: Option<&'a str>,
    length: usize,
    chunked: bool,
    cookie: Option<&'a str>,
    host: Option<&'a str>,
}

impl Cases {
    fn add(&mut self, name: &str, method: &str, target: &str, sent: &Sent<'_>, expect: Value) {
        assert!(
            self.names.insert(name.to_owned()),
            "two cases are called {name}"
        );
        let mut case = json!({ "name": name, "method": method, "target": target });
        case["expect"] = expect;
        if let Some(media) = sent.media {
            case["media"] = json!(media);
        }
        if method == "POST" || sent.length > 0 {
            case["length"] = json!(sent.length);
        }
        if sent.chunked {
            case["chunked"] = json!(true);
        }
        if let Some(cookie) = sent.cookie {
            case["cookie"] = json!(cookie);
        }
        if let Some(host) = sent.host {
            case["host"] = json!(host);
        }
        self.list.push(case);
    }

    /// A request that is in order except, perhaps, for its method and target.
    fn add_target(&mut self, name: &str, method: &str, target: &str) {
        if !self.sent.insert((method.to_owned(), target.to_owned())) {
            return;
        }
        let found = routes::find(method, target.as_bytes());
        let media = (method == "POST").then(|| {
            found
                .and_then(|route| accepted(route.media).0.first().copied())
                .unwrap_or(JSON)
        });
        // Where a cookie is dropped or forwarded, one is sent to see which.
        let cookie = found
            .is_some_and(|route| route.class.cookie() != Cookie::Refuse)
            .then_some("a=b");
        let length = if method == "POST" { 2 } else { 0 };
        let sent = Sent {
            media,
            length,
            cookie,
            ..Sent::default()
        };
        self.add(
            name,
            method,
            target,
            &sent,
            found.map_or_else(|| json!(404), reached),
        );
    }
}

/// The expectation that a request reaches the route's upstream.
fn reached(route: &Route) -> Value {
    json!(route.class.as_str())
}

/// What a `POST` to `route` may carry: every media type, and no body at all.
fn add_media_cases(cases: &mut Cases, route: &Route) {
    let target = sample(route);
    let (allowed, empty) = accepted(route.media);
    let mut add = |what: &str, media: Option<&str>, length: usize, chunked: bool, pass: bool| {
        let sent = Sent {
            media,
            length,
            chunked,
            ..Sent::default()
        };
        let expect = if pass { reached(route) } else { json!(415) };
        cases.add(
            &format!("{}: {what}", route.id),
            "POST",
            &target,
            &sent,
            expect,
        );
    };
    for media in [JSON, FORM, OCTET, "text/plain"] {
        let pass = allowed.contains(&media);
        add(media, Some(media), 2, false, pass);
        add(
            &format!("{media} in upper case"),
            Some(&media.to_uppercase()),
            2,
            false,
            pass,
        );
        let parameter = format!("{media}; charset=utf-8");
        add(
            &parameter,
            Some(&parameter),
            2,
            false,
            pass && media != OCTET,
        );
    }
    add("no body and no media type", None, 0, false, empty);
    add("a body without a media type", None, 2, false, false);
    add("a chunked body without a media type", None, 2, true, false);
}

/// The rules of a class that do not depend on the route, on one of its writes.
fn add_class_cases(cases: &mut Cases, route: &Route) {
    let target = sample(route);
    let media = accepted(route.media).0.first().copied();
    let class = route.class.as_str();
    let max = usize::try_from(route.class.body_max()).expect("a body limit fits");
    let mut add = |what: &str, sent: &Sent<'_>, expect: Value| {
        cases.add(&format!("{class}: {what}"), "POST", &target, sent, expect);
    };
    let body = |length, chunked| Sent {
        media,
        length,
        chunked,
        ..Sent::default()
    };
    add("the largest body", &body(max, false), reached(route));
    add("one byte too many", &body(max + 1, false), json!(413));
    add("the largest chunked body", &body(max, true), reached(route));
    if route.class != Class::Upload {
        // NGINX streams: it may answer with the upstream's reply to a large
        // upload before it has counted the last chunk.
        add(
            "one byte too many, chunked",
            &body(max + 1, true),
            json!(413),
        );
    }
    if media != Some(OCTET) {
        let colon = media.map(|media| format!("{media}; note=a:b"));
        let sent = Sent {
            media: colon.as_deref(),
            length: 2,
            ..Sent::default()
        };
        add("a media type parameter with a colon", &sent, reached(route));
    }
    if route.class.cookie() == Cookie::Refuse {
        let cookie = |cookie, media| Sent {
            media,
            length: 2,
            cookie,
            ..Sent::default()
        };
        add("a cookie", &cookie(Some("a=b"), media), json!(403));
        add("an empty cookie", &cookie(Some(""), media), json!(403));
        add(
            "a cookie and a wrong media type",
            &cookie(Some("a=b"), Some("text/plain")),
            json!(403),
        );
        let sent = Sent {
            length: 40_000,
            ..cookie(Some("a=b"), media)
        };
        add("a cookie and a body over every limit", &sent, json!(403));
    }
}

/// Rules that come before the route: the method, the target's form, the body of
/// a read and `Host`. `HOST` is the public authority of the gateway's test.
fn add_request_cases(cases: &mut Cases) {
    const READ: &str = "/.well-known/sinete";
    let mut add = |name: &str, method: &str, target: &str, sent: &Sent<'_>, expect: Value| {
        cases.add(&format!("request: {name}"), method, target, sent, expect);
    };
    let plain = Sent::default();
    let host = |host| Sent {
        host: Some(host),
        ..Sent::default()
    };
    add("a lower-case method", "get", READ, &plain, json!(400));
    add(
        "a method with a hyphen",
        "M-SEARCH",
        READ,
        &plain,
        json!(400),
    );
    add(
        "an absolute target",
        "GET",
        &format!("https://{HOST}{READ}"),
        &plain,
        json!(400),
    );
    let body = Sent {
        length: 1,
        ..Sent::default()
    };
    add("a read with a body", "GET", READ, &body, json!(400));
    let chunked = Sent {
        length: 1,
        chunked: true,
        ..Sent::default()
    };
    add(
        "a read with a chunked body",
        "GET",
        READ,
        &chunked,
        json!(400),
    );
    add(
        "the host in upper case",
        "GET",
        READ,
        &host("GATEWAY.TEST"),
        json!("discovery"),
    );
    add(
        "the host with a trailing dot",
        "GET",
        READ,
        &host("gateway.test."),
        json!(421),
    );
    add(
        "the host with the default port",
        "GET",
        READ,
        &host("gateway.test:443"),
        json!(421),
    );
    add(
        "another host",
        "GET",
        READ,
        &host("evil.example.test"),
        json!(421),
    );
    let both = Sent {
        length: 1,
        ..host("evil.example.test")
    };
    add(
        "another host and a read with a body",
        "GET",
        READ,
        &both,
        json!(400),
    );
    let large = Sent {
        media: Some(JSON),
        length: 40_000,
        ..Sent::default()
    };
    add(
        "an unknown route and a body over every limit",
        "POST",
        "/unknown",
        &large,
        json!(404),
    );
    let large = Sent {
        media: Some("text/plain"),
        length: 2_000_000,
        ..Sent::default()
    };
    add(
        "an upload of a wrong media type over the limit",
        "POST",
        "/a1",
        &large,
        json!(415),
    );
}

fn route_cases() -> Value {
    let mut cases = Cases {
        list: Vec::new(),
        names: BTreeSet::new(),
        sent: BTreeSet::new(),
    };
    for route in ROUTES {
        let path = sample(route);
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            cases.add_target(&format!("{}: {method}", route.id), method, &path);
        }
        for method in route.methods {
            let method = method.as_str();
            for (what, target) in near_targets(&path) {
                cases.add_target(&format!("{}: {method}, {what}", route.id), method, &target);
            }
        }
    }
    let writes = || {
        ROUTES
            .iter()
            .filter(|route| route.methods.contains(&Method::Post))
    };
    for route in writes() {
        add_media_cases(&mut cases, route);
    }
    let mut classes = Vec::new();
    for route in writes() {
        if !classes.contains(&route.class) {
            classes.push(route.class);
            add_class_cases(&mut cases, route);
        }
    }
    add_request_cases(&mut cases);
    let classes: serde_json::Map<String, Value> = ROUTES
        .iter()
        .map(|route| {
            let class = route.class;
            let upstream = match class.upstream() {
                Upstream::Vault => "vault",
                Upstream::Console => "console",
            };
            let rules = json!({
                "upstream": upstream,
                "headers": class.headers(),
                "set_cookie": class.passes_set_cookie(),
            });
            (class.as_str().to_owned(), rules)
        })
        .collect();
    json!({ "classes": classes, "cases": cases.list })
}

fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The case file's text: one class or case per line, so a change is readable.
fn case_file() -> String {
    let cases = route_cases();
    let classes: Vec<String> = cases["classes"]
        .as_object()
        .expect("classes are an object")
        .iter()
        .map(|(name, rules)| format!("    {}: {rules}", json!(name)))
        .collect();
    let list: Vec<String> = cases["cases"]
        .as_array()
        .expect("cases are a list")
        .iter()
        .map(|case| format!("    {case}"))
        .collect();
    format!(
        "{{\n  \"classes\": {{\n{}\n  }},\n  \"cases\": [\n{}\n  ]\n}}\n",
        classes.join(",\n"),
        list.join(",\n"),
    )
}

#[test]
fn route_case_file_is_current() {
    let path = repository().join(CASES);
    let current = case_file();
    if std::env::var_os(UPDATE).is_some() {
        fs::write(&path, &current).expect("write the case file");
    }
    assert!(
        fs::read_to_string(&path).is_ok_and(|committed| committed == current),
        "{CASES} is not what the table generates; run \
         `{UPDATE}=1 cargo test -p sinete-core --test routes` and commit it",
    );
}

/// The gateway's test checks that NGINX answers as each exception says. This one
/// checks that each is a real case, a real difference and explained.
#[test]
fn exceptions_are_current_and_have_reasons() {
    let text = fs::read_to_string(repository().join(EXCEPTIONS)).expect("read the exceptions");
    let exceptions: Value = serde_json::from_str(&text).expect("the exceptions are JSON");
    let cases = route_cases();
    let expected = |name: &str| {
        cases["cases"]
            .as_array()
            .and_then(|list| list.iter().find(|case| case["name"] == name))
            .map(|case| case["expect"].clone())
    };
    let mut seen = BTreeSet::new();
    for (id, exception) in exceptions.as_object().expect("exceptions are an object") {
        assert!(id.starts_with("E-"), "{id} is not the name of an exception");
        let reason = exception["reason"].as_str().unwrap_or_default();
        assert!(reason.len() > 20, "{id} has no reason");
        let nginx = exception["nginx"].as_object().expect("nginx is an object");
        assert!(!nginx.is_empty(), "{id} names no case");
        for (case, outcome) in nginx {
            assert!(seen.insert(case.clone()), "{case} is in two exceptions");
            let expect = expected(case);
            assert!(expect.is_some(), "{id}: no case is called {case:?}");
            assert_ne!(
                expect.as_ref(),
                Some(outcome),
                "{id}: {case} is no difference"
            );
        }
    }
}
