//! The route table: what it matches, what it must not match, and the case file
//! that the gateway's test replays against NGINX.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use sinete_core::routes::{self, Cookie, Media, ROUTES, Route, Segment, Upstream};

const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";
const OCTET: &str = "application/octet-stream";
const CASES: &str = "deploy/custody-gateway/route-cases.json";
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

/// The generated cases. Every case is one request that breaks at most one rule.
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
        let mut case =
            json!({ "name": name, "method": method, "target": target, "expect": expect });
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
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(CASES);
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
