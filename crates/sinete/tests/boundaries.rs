//! Pins the dependency rules between the workspace crates.
//!
//! Three rules are checked. The first two against `cargo metadata`:
//!
//! 1. An Apache-2.0 crate never depends on an AGPL-3.0-only crate.
//! 2. Every edge between workspace crates is on [`ALLOWED_EDGES`], which is
//!    today's graph. A new edge fails the test until the list is edited in the
//!    same pull request, so the change is visible to the reviewer.
//!
//! 3. A source scan: in non-test code, certificate private-key types appear
//!    only in `sinete-keys` and `sinete-core` (see [`scan_source`]).
//! 4. A second source scan: the login code of the vault never names the KEK
//!    slot or the KEK provider trait (see [`scan_login_source`]).
//! 5. A third source scan: only `login/fetch.rs` builds an HTTP client in the
//!    vault (see [`scan_vault_client_source`]).
//! 6. A fourth source scan: the server crates read exactly three environment
//!    variables, `SINETE_CONFIG`, `SINETE_LOG_FORMAT` and `RUST_LOG` (see
//!    [`environment_reads`]).
//! 7. The routes the vault and the console register are the routes of
//!    `sinete_core::routes`, in both directions (see [`route_disagreements`]).
//! 8. The vault and the console read only the request headers the gateway
//!    forwards to them, class by class (see [`header_problems`]).
//!
//! All dependency kinds count the same: normal, build and dev. Today no
//! workspace crate has a build or dev dependency on another workspace crate,
//! so treating them alike matches the current graph and needs no exceptions.
//! If a dev edge is ever needed, it is listed like any other edge.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use sinete_core::routes::{Class, Method, ROUTES, Route, Segment, Upstream};

const APACHE: &str = "Apache-2.0";
const AGPL: &str = "AGPL-3.0-only";

/// The workspace-internal dependency edges allowed today, as
/// `(dependent, dependency)`. Keep sorted by dependent, then dependency.
///
/// Not listed on purpose: `sinete-vault -> sinete-tasks`. The re-modularization
/// plan allows it, but nothing uses it yet; the slice that wires the tasks into
/// the vault adds the dependency and this line together.
const ALLOWED_EDGES: &[(&str, &str)] = &[
    ("sinete", "sinete-core"),
    ("sinete", "sinete-db"),
    ("sinete", "sinete-portal"),
    ("sinete", "sinete-site"),
    ("sinete", "sinete-vault"),
    ("sinete-agent", "sinete-agent-testkit"),
    // The Windows FFI crate: store installer, named pipe, peer lookup.
    ("sinete-agent", "sinete-ksp"),
    ("sinete-agent-ui", "sinete-agent"),
    ("sinete-agent-ui", "sinete-agent-testkit"),
    ("sinete-db", "sinete-core"),
    ("sinete-keys", "sinete-core"),
    ("sinete-keys", "sinete-rc2-ffi"),
    ("sinete-portal", "sinete-core"),
    ("sinete-portal", "sinete-db"),
    ("sinete-portal", "sinete-packs"),
    ("sinete-portal", "sinete-proto"),
    // The renegotiating upstream connector (TLS 1.2 client over AWS-LC's
    // libssl) is the only unsafe code of the Edge, kept in its own crate.
    ("sinete-portal", "sinete-reneg-ffi"),
    ("sinete-site", "sinete-core"),
    ("sinete-site", "sinete-db"),
    ("sinete-site", "sinete-proto"),
    ("sinete-tasks", "sinete-core"),
    ("sinete-tasks", "sinete-db"),
    ("sinete-vault", "sinete-core"),
    ("sinete-vault", "sinete-db"),
    ("sinete-vault", "sinete-keys"),
    ("sinete-vault", "sinete-packs"),
    ("sinete-vault", "sinete-proto"),
];

/// A workspace crate with its license and its dependencies on other
/// workspace crates.
#[derive(Debug, Clone)]
struct Krate {
    name: String,
    license: String,
    deps: BTreeSet<String>,
}

/// The workspace crates by name.
type Graph = BTreeMap<String, Krate>;

/// Builds a graph from `(name, license, dependencies)` triples. Dependencies
/// that are not in the list (third-party crates) are dropped.
fn graph(crates: &[(&str, &str, &[&str])]) -> Graph {
    let members: BTreeSet<&str> = crates.iter().map(|(name, _, _)| *name).collect();
    crates
        .iter()
        .map(|(name, license, deps)| {
            let krate = Krate {
                name: (*name).to_owned(),
                license: (*license).to_owned(),
                deps: deps
                    .iter()
                    .filter(|dep| members.contains(**dep))
                    .map(|dep| (*dep).to_owned())
                    .collect(),
            };
            ((*name).to_owned(), krate)
        })
        .collect()
}

/// Returns one message per broken rule; empty when the graph is allowed.
fn check(graph: &Graph, allowed: &[(&str, &str)]) -> Vec<String> {
    let allowed: BTreeSet<(&str, &str)> = allowed.iter().copied().collect();
    let mut problems = Vec::new();
    for krate in graph.values() {
        for dep in &krate.deps {
            if let Some(target) = graph.get(dep)
                && krate.license == APACHE
                && target.license == AGPL
            {
                problems.push(format!(
                    "{} ({APACHE}) must not depend on {} ({AGPL})",
                    krate.name, target.name
                ));
            }
            if !allowed.contains(&(krate.name.as_str(), dep.as_str())) {
                problems.push(format!(
                    "{} -> {dep} is not in ALLOWED_EDGES; add it there in the same \
                     pull request if the new edge is intended",
                    krate.name
                ));
            }
        }
    }
    for (from, to) in &allowed {
        let present = graph.get(*from).is_some_and(|k| k.deps.contains(*to));
        if !present {
            problems.push(format!(
                "{from} -> {to} is in ALLOWED_EDGES but not in the workspace; remove it"
            ));
        }
    }
    problems
}

/// Reads the workspace graph from `cargo metadata --no-deps`.
fn load_graph() -> Result<Graph, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .args(["--manifest-path", manifest])
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("bad metadata json: {e}"))?;
    let packages = json["packages"]
        .as_array()
        .ok_or("metadata has no packages array")?;
    let members: BTreeSet<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    let mut out = Graph::new();
    for package in packages {
        let name = package["name"].as_str().ok_or("package without name")?;
        let license = package["license"]
            .as_str()
            .ok_or_else(|| format!("{name} has no license field"))?;
        let deps = package["dependencies"]
            .as_array()
            .ok_or_else(|| format!("{name} has no dependencies array"))?
            .iter()
            .filter_map(|d| d["name"].as_str())
            .filter(|dep| members.contains(dep))
            .map(str::to_owned)
            .collect();
        out.insert(
            name.to_owned(),
            Krate {
                name: name.to_owned(),
                license: license.to_owned(),
                deps,
            },
        );
    }
    Ok(out)
}

#[test]
fn workspace_graph_follows_the_rules() {
    let graph = load_graph().expect("workspace metadata");
    let problems = check(&graph, ALLOWED_EDGES);
    assert!(
        problems.is_empty(),
        "dependency rules broken:\n- {}",
        problems.join("\n- ")
    );
}

/// A small graph shaped like today's workspace, for the unit tests below.
fn sample() -> Graph {
    graph(&[
        ("sinete-core", APACHE, &[]),
        ("sinete-db", AGPL, &["sinete-core", "serde"]),
        ("sinete-agent", APACHE, &[]),
        ("sinete-agent-ui", APACHE, &["sinete-agent"]),
    ])
}

const SAMPLE_ALLOWED: &[(&str, &str)] = &[
    ("sinete-db", "sinete-core"),
    ("sinete-agent-ui", "sinete-agent"),
];

#[test]
fn synthetic_allowed_graph_passes() {
    assert!(check(&sample(), SAMPLE_ALLOWED).is_empty());
}

#[test]
fn apache_to_agpl_edge_fails() {
    let bad = graph(&[
        ("sinete-core", APACHE, &["sinete-db"]),
        ("sinete-db", AGPL, &[]),
    ]);
    let problems = check(&bad, &[("sinete-core", "sinete-db")]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("must not depend on"));
}

#[test]
fn unlisted_edge_fails() {
    let problems = check(&sample(), &[("sinete-db", "sinete-core")]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("sinete-agent-ui -> sinete-agent is not in ALLOWED_EDGES"));
}

#[test]
fn stale_allow_list_entry_fails() {
    let mut allowed = SAMPLE_ALLOWED.to_vec();
    allowed.push(("sinete-db", "sinete-agent"));
    let problems = check(&sample(), &allowed);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("remove it"));
}

#[test]
fn allow_list_is_sorted_and_unique() {
    let mut sorted = ALLOWED_EDGES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, ALLOWED_EDGES);
}

// ---------------------------------------------------------------------------
// Rule 3: where private-key types may appear.
// ---------------------------------------------------------------------------

/// Crates (path prefixes) that may name the private-key types.
const KEY_CRATES: &[&str] = &["crates/sinete-keys/", "crates/sinete-core/"];

/// Whole words that mark a certificate private key.
const KEY_WORDS: &[&str] = &["SigningKey", "ImportedCertificate"];

/// Text fragments that mark a call into the PKCS#12 parser of `sinete-core`.
const PKCS12_MARKERS: &[&str] = &["sinete_core::pkcs12", "pkcs12::import_pkcs12"];

/// Known exceptions, as `(path, what it is)`. Each file is exempt from the
/// whole rule because it only uses the name for something that is not a
/// certificate private key. Adding a line here is a review decision.
const KEY_EXCEPTIONS: &[(&str, &str)] = &[
    // `SigningKey` here is the `rustls::sign::SigningKey` trait, implemented
    // by `RemoteSigningKey`, whose private half stays in the vault.
    (
        "crates/sinete-portal/src/signer.rs",
        "rustls::sign::SigningKey trait, not sinete_core::signing::SigningKey",
    ),
    // Names only the `Pkcs12Error` type of the parser so that the import
    // error can be returned; it does not call the parser. S4 removes it.
    (
        "crates/sinete-db/src/certificates.rs",
        "Pkcs12Error only, no parser call (S4 removes it)",
    ),
];

/// Whether `path` (relative to the repository root, `/` separated) is test
/// code: under a `tests/` directory, named `tests.rs`, or ending in
/// `_tests.rs`.
fn is_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.split('/').any(|part| part == "tests") || name == "tests.rs" || name.ends_with("_tests.rs")
}

/// Whether `word` occurs in `line` as a whole identifier.
fn has_word(line: &str, word: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(word).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// Drops line comments and the bodies of `#[cfg(test)]` items from `contents`.
///
/// Heuristic, line based: a line starting with `#[cfg(test)]` or
/// `#[cfg(all(test` skips the item that follows, up to the matching closing
/// brace (counted per line, so a brace inside a string or comment can fool
/// it) or up to a `;` for a `mod x;` item. Lines whose first characters are
/// `//` are dropped, so doc text may name the types.
fn non_test_lines(contents: &str) -> Vec<&str> {
    let mut kept = Vec::new();
    let mut pending_attr = false;
    let mut depth: usize = 0;
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if depth > 0 {
            depth = (depth + line.matches('{').count()).saturating_sub(line.matches('}').count());
            continue;
        }
        if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test") {
            pending_attr = true;
            continue;
        }
        if pending_attr {
            if trimmed.starts_with("#[") || trimmed.is_empty() {
                continue;
            }
            let opens = line.matches('{').count();
            let closes = line.matches('}').count();
            if opens == 0 {
                if trimmed.ends_with(';') {
                    pending_attr = false;
                }
                continue;
            }
            pending_attr = false;
            depth = opens.saturating_sub(closes);
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        kept.push(line);
    }
    kept
}

/// Returns one message per use of a private-key type in `contents`, the text
/// of the file at `path` (relative to the repository root, `/` separated).
/// Empty when the file is test code, lives in a [`KEY_CRATES`] crate, is a
/// listed exception, or has no such use.
fn scan_source(path: &str, contents: &str) -> Vec<String> {
    if is_test_file(path)
        || KEY_CRATES.iter().any(|prefix| path.starts_with(prefix))
        || KEY_EXCEPTIONS.iter().any(|(exempt, _)| *exempt == path)
    {
        return Vec::new();
    }
    let mut problems = Vec::new();
    for (n, line) in non_test_lines(contents).into_iter().enumerate() {
        let hit = KEY_WORDS
            .iter()
            .find(|w| has_word(line, w))
            .copied()
            .or_else(|| PKCS12_MARKERS.iter().find(|m| line.contains(**m)).copied());
        if let Some(what) = hit {
            problems.push(format!(
                "{path}: `{what}` outside sinete-keys and sinete-core (kept-line {})",
                n + 1
            ));
        }
    }
    problems
}

/// Collects every `.rs` file under `dir`, skipping `target` and hidden
/// directories.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out)?;
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn private_key_types_stay_in_keys_and_core() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files).expect("walk crates/");
    assert!(!files.is_empty(), "no source files found under crates/");
    let mut problems = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let contents = std::fs::read_to_string(&file).expect("read source");
        problems.extend(scan_source(&rel, &contents));
    }
    assert!(
        problems.is_empty(),
        "private-key types outside sinete-keys/sinete-core:\n- {}",
        problems.join("\n- ")
    );
}

#[test]
fn key_type_in_another_crate_fails() {
    let src = "use sinete_core::signing::SigningKey;\nfn f(_: SigningKey) {}\n";
    let problems = scan_source("crates/sinete-db/src/x.rs", src);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems[0].contains("crates/sinete-db/src/x.rs"));
}

#[test]
fn key_type_in_keys_or_core_passes() {
    let src = "use sinete_core::signing::SigningKey;\nfn f(_: SigningKey) {}\n";
    assert!(scan_source("crates/sinete-keys/src/x.rs", src).is_empty());
    assert!(scan_source("crates/sinete-core/src/x.rs", src).is_empty());
}

#[test]
fn imported_certificate_and_parser_calls_fail() {
    let a = scan_source(
        "crates/sinete-vault/src/x.rs",
        "fn f(_: &ImportedCertificate) {}\n",
    );
    assert_eq!(a.len(), 1, "{a:?}");
    let b = scan_source(
        "crates/sinete-vault/src/x.rs",
        "let c = sinete_core::pkcs12::import_pkcs12(a, b);\n",
    );
    assert_eq!(b.len(), 1, "{b:?}");
}

#[test]
fn test_files_comments_and_cfg_test_modules_are_skipped() {
    let src = "use sinete_core::signing::SigningKey;\n";
    assert!(scan_source("crates/sinete-db/tests/x.rs", src).is_empty());
    assert!(scan_source("crates/sinete-db/src/tests.rs", src).is_empty());
    assert!(scan_source("crates/sinete-db/src/x_tests.rs", src).is_empty());
    assert!(scan_source("crates/sinete-db/src/x.rs", "/// A `SigningKey` note.\n").is_empty());

    let module = "fn real() {}\n\n#[cfg(test)]\nmod tests {\n    use sinete_core::signing::SigningKey;\n    fn t() {\n        let _ = SigningKey::detect;\n    }\n}\n";
    assert!(scan_source("crates/sinete-db/src/x.rs", module).is_empty());
    let declared = "#[cfg(test)]\nmod tests;\nfn f(_: SigningKey) {}\n";
    assert_eq!(scan_source("crates/sinete-db/src/x.rs", declared).len(), 1);
}

#[test]
fn names_that_merely_contain_a_key_word_pass() {
    let src = "struct RemoteSigningKey;\nfn f(_: SigningKeyId) {}\n";
    assert!(scan_source("crates/sinete-db/src/x.rs", src).is_empty());
}

#[test]
fn listed_exceptions_pass() {
    let src = "use rustls::sign::SigningKey;\n";
    assert!(scan_source("crates/sinete-portal/src/signer.rs", src).is_empty());
    assert_eq!(
        scan_source("crates/sinete-portal/src/other.rs", src).len(),
        1
    );
}

// ---------------------------------------------------------------------------
// Rule 4: what the login code of the vault may not name.
// ---------------------------------------------------------------------------

/// The directory of the vault's login code.
const LOGIN_DIR: &str = "crates/sinete-vault/src/login/";

/// Whole words the login code must not use: the KEK slot and the provider
/// trait. It receives a `LoginPendingKey` from `sinete-keys` and nothing else.
const LOGIN_FORBIDDEN_WORDS: &[&str] = &["LocalA1Vault", "KekProvider"];

/// Returns one message per use of a [`LOGIN_FORBIDDEN_WORDS`] word in
/// `contents`, the text of the file at `path` (relative to the repository
/// root, `/` separated). Empty when the file is outside [`LOGIN_DIR`], is test
/// code, or has no such use. Comments and `#[cfg(test)]` items are skipped as
/// in [`scan_source`].
fn scan_login_source(path: &str, contents: &str) -> Vec<String> {
    if !path.starts_with(LOGIN_DIR) || is_test_file(path) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    for (n, line) in non_test_lines(contents).into_iter().enumerate() {
        if let Some(word) = LOGIN_FORBIDDEN_WORDS.iter().find(|w| has_word(line, w)) {
            problems.push(format!(
                "{path}: `{word}` in the login code (kept-line {})",
                n + 1
            ));
        }
    }
    problems
}

#[test]
fn login_code_never_names_the_kek_slot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root");
    let mut files = Vec::new();
    rust_files(&root.join(LOGIN_DIR), &mut files).expect("walk the login directory");
    assert!(!files.is_empty(), "no source files found under {LOGIN_DIR}");
    let mut problems = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let contents = std::fs::read_to_string(&file).expect("read source");
        problems.extend(scan_login_source(&rel, &contents));
    }
    assert!(
        problems.is_empty(),
        "the login code names the KEK slot:\n- {}",
        problems.join("\n- ")
    );
}

#[test]
fn kek_slot_and_provider_in_the_login_code_fail() {
    let src = "use sinete_keys::a1::LocalA1Vault;\nfn f(_: &dyn KekProvider) {}\n";
    let problems = scan_login_source("crates/sinete-vault/src/login/oidc.rs", src);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems[0].contains("LocalA1Vault"));
    assert!(problems[1].contains("KekProvider"));
    let nested = scan_login_source("crates/sinete-vault/src/login/oidc/settings.rs", src);
    assert_eq!(nested.len(), 2, "{nested:?}");
}

#[test]
fn kek_slot_outside_the_login_code_or_in_tests_and_comments_passes() {
    let src = "use sinete_keys::a1::LocalA1Vault;\n";
    assert!(scan_login_source("crates/sinete-vault/src/custody.rs", src).is_empty());
    assert!(scan_login_source("crates/sinete-vault/src/loginx/a.rs", src).is_empty());
    assert!(scan_login_source("crates/sinete-vault/src/login/tests.rs", src).is_empty());
    assert!(scan_login_source("crates/sinete-vault/tests/login.rs", src).is_empty());
    let comment = "/// Never holds a `LocalA1Vault`.\n//! Nor a KekProvider.\n";
    assert!(scan_login_source("crates/sinete-vault/src/login/mod.rs", comment).is_empty());
    let module =
        "fn real() {}\n\n#[cfg(test)]\nmod tests {\n    use sinete_keys::a1::LocalA1Vault;\n}\n";
    assert!(scan_login_source("crates/sinete-vault/src/login/oidc.rs", module).is_empty());
    let after = "#[cfg(test)]\nmod tests {\n}\nfn f(_: LocalA1Vault) {}\n";
    assert_eq!(
        scan_login_source("crates/sinete-vault/src/login/oidc.rs", after).len(),
        1
    );
}

#[test]
fn names_that_merely_contain_a_login_word_pass() {
    let src = "struct MyLocalA1Vault;\nfn f(_: KekProviderId) {}\n";
    assert!(scan_login_source("crates/sinete-vault/src/login/oidc.rs", src).is_empty());
}

// ---------------------------------------------------------------------------
// Rule 5: one place builds an HTTP client in the vault.
// ---------------------------------------------------------------------------

/// The vault's source tree.
const VAULT_SRC: &str = "crates/sinete-vault/src/";

/// The only file of the vault that may build a `reqwest` client: it applies the
/// outbound-fetch guard to every client it builds.
const VAULT_CLIENT_FILE: &str = "crates/sinete-vault/src/login/fetch.rs";

/// Text fragments that mark building a `reqwest` client.
const CLIENT_MARKERS: &[&str] = &["reqwest::Client", "Client::builder", "ClientBuilder"];

/// Returns one message per line of non-test code that builds a `reqwest`
/// client in a vault file other than [`VAULT_CLIENT_FILE`]. A line that names
/// `reqwest` and the whole word `Client` (for example `use reqwest::{Client}`)
/// counts too.
fn scan_vault_client_source(path: &str, contents: &str) -> Vec<String> {
    if !path.starts_with(VAULT_SRC) || path == VAULT_CLIENT_FILE || is_test_file(path) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    for (n, line) in non_test_lines(contents).into_iter().enumerate() {
        let hit = CLIENT_MARKERS.iter().find(|m| line.contains(**m)).copied();
        let hit = hit
            .or_else(|| (line.contains("reqwest") && has_word(line, "Client")).then_some("Client"));
        if let Some(what) = hit {
            problems.push(format!(
                "{path}: `{what}` outside {VAULT_CLIENT_FILE} (kept-line {})",
                n + 1
            ));
        }
    }
    problems
}

#[test]
fn only_the_fetch_guard_builds_an_http_client_in_the_vault() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root");
    let mut files = Vec::new();
    rust_files(&root.join(VAULT_SRC), &mut files).expect("walk the vault sources");
    assert!(!files.is_empty(), "no source files found under {VAULT_SRC}");
    let mut problems = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let contents = std::fs::read_to_string(&file).expect("read source");
        problems.extend(scan_vault_client_source(&rel, &contents));
    }
    assert!(
        problems.is_empty(),
        "an HTTP client is built outside the fetch guard:\n- {}",
        problems.join("\n- ")
    );
}

#[test]
fn building_a_reqwest_client_outside_the_fetch_guard_fails() {
    for src in [
        "let c = reqwest::Client::new();\n",
        "let c = Client::builder().build();\n",
        "fn f(_: ClientBuilder) {}\n",
        "use reqwest::{Client, Url};\n",
    ] {
        let problems = scan_vault_client_source("crates/sinete-vault/src/login/oidc.rs", src);
        assert_eq!(problems.len(), 1, "{src}: {problems:?}");
    }
    let elsewhere = scan_vault_client_source(
        "crates/sinete-vault/src/custody/http.rs",
        "let c = reqwest::Client::new();\n",
    );
    assert_eq!(elsewhere.len(), 1, "{elsewhere:?}");
}

#[test]
fn the_fetch_guard_tests_comments_and_other_clients_pass() {
    let src = "let c = reqwest::Client::builder();\n";
    assert!(scan_vault_client_source(VAULT_CLIENT_FILE, src).is_empty());
    assert!(scan_vault_client_source("crates/sinete-vault/tests/x.rs", src).is_empty());
    assert!(scan_vault_client_source("crates/sinete-portal/src/x.rs", src).is_empty());
    let comment = "/// A reqwest::Client note.\n";
    assert!(scan_vault_client_source("crates/sinete-vault/src/login/oidc.rs", comment).is_empty());
    let module = "#[cfg(test)]\nmod tests {\n    use reqwest::Client;\n}\n";
    assert!(scan_vault_client_source("crates/sinete-vault/src/login/oidc.rs", module).is_empty());
    // The gRPC client and a guarded client are not reqwest clients.
    let other = "use crate::client::VaultClient;\nfn f(_: GuardedClient) {}\n";
    assert!(scan_vault_client_source("crates/sinete-vault/src/login/oidc.rs", other).is_empty());
}

// ---------------------------------------------------------------------------
// Rule 6: the console holds no login code (plan 0003, slice L11).
// ---------------------------------------------------------------------------

/// The console's source tree.
const SITE_SRC: &str = "crates/sinete-site/src/";

/// Whole words the console's non-test code must not use: the JWT library, the
/// OIDC client and the provider's discovery document. The Vault is the only
/// process that reads the policy file and talks to the identity provider.
const SITE_FORBIDDEN_WORDS: &[&str] = &["jsonwebtoken", "OidcClient", "openid-configuration"];

/// Returns one message per use of a [`SITE_FORBIDDEN_WORDS`] word in
/// `contents`, the text of the file at `path` (relative to the repository root,
/// `/` separated). Empty when the file is outside [`SITE_SRC`], is test code,
/// or has no such use.
fn scan_site_source(path: &str, contents: &str) -> Vec<String> {
    if !path.starts_with(SITE_SRC) || is_test_file(path) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    for (n, line) in non_test_lines(contents).into_iter().enumerate() {
        if let Some(word) = SITE_FORBIDDEN_WORDS.iter().find(|w| has_word(line, w)) {
            problems.push(format!(
                "{path}: `{word}` in the console (kept-line {})",
                n + 1
            ));
        }
    }
    problems
}

#[allow(
    clippy::expect_used,
    reason = "a test helper: a missing repository root must fail the test"
)]
fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

#[test]
fn the_console_names_no_jwt_library_and_builds_no_oidc_client() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join(SITE_SRC), &mut files).expect("walk the console directory");
    assert!(!files.is_empty(), "the scan found no console source");
    let mut problems = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        let contents = std::fs::read_to_string(&file).expect("readable source");
        problems.extend(scan_site_source(&relative, &contents));
    }
    assert!(
        problems.is_empty(),
        "login code is back in the console:\n- {}",
        problems.join("\n- ")
    );
    let manifest =
        std::fs::read_to_string(root.join("crates/sinete-site/Cargo.toml")).expect("manifest");
    for name in ["jsonwebtoken", "passki"] {
        assert!(
            !manifest.contains(name),
            "crates/sinete-site/Cargo.toml depends on {name}"
        );
    }
}

#[test]
fn a_jwt_library_or_an_oidc_client_in_the_console_fails() {
    for src in [
        "use jsonwebtoken::decode;\n",
        "fn f(_: &OidcClient) {}\n",
        "let url = \"/.well-known/openid-configuration\";\n",
    ] {
        let problems = scan_site_source("crates/sinete-site/src/http.rs", src);
        assert_eq!(problems.len(), 1, "{src}: {problems:?}");
    }
    assert!(
        scan_site_source(
            "crates/sinete-vault/src/login/oidc.rs",
            "use jsonwebtoken::decode;\n"
        )
        .is_empty()
    );
    assert!(
        scan_site_source(
            "crates/sinete-site/tests/x.rs",
            "use jsonwebtoken::decode;\n"
        )
        .is_empty()
    );
    assert!(
        scan_site_source(
            "crates/sinete-site/src/http.rs",
            "/// An OidcClient note.\n"
        )
        .is_empty()
    );
    let module = "#[cfg(test)]\nmod tests {\n    use jsonwebtoken::decode;\n}\n";
    assert!(scan_site_source("crates/sinete-site/src/http.rs", module).is_empty());
}

// ---------------------------------------------------------------------------
// Rule 6: the environment the server processes read.
// ---------------------------------------------------------------------------

/// The PC-side crates and their test support. They read the desktop's
/// environment (`XDG_RUNTIME_DIR`, `TMPDIR`, browser profile locations, the
/// `CARGO` of the build that runs the tests) and are not server processes.
const PC_CRATES: &[&str] = &[
    "crates/sinete-agent/",
    "crates/sinete-agent-testkit/",
    "crates/sinete-agent-ui/",
    "crates/sinete-ksp/",
    "crates/sinete-pkcs11/",
];

/// The environment variables non-test code of the server crates may read, and
/// the only ones. No variable carries a path or switches a behaviour: the file
/// is named by `SINETE_CONFIG`, the log format is `SINETE_LOG_FORMAT`
/// (`text` or `json`, validated) and `RUST_LOG` filters the logs. Adding a name
/// here is a review decision; everything else belongs in `sinete.toml`.
const ALLOWED_ENVIRONMENT: &[&str] = &["RUST_LOG", "SINETE_CONFIG", "SINETE_LOG_FORMAT"];

/// The name a string literal at the start of `text` holds.
fn literal_at_start(text: &str) -> Option<String> {
    let rest = text.trim_start().strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// The functions of `std::env` that read the process's environment.
const ENV_FUNCTIONS: &[&str] = &["var", "var_os", "vars", "vars_os"];

/// The ways non-test code can name the environment functions: the names the
/// `std::env` module has in the file (`env`, or an alias such as `e` from
/// `use std::env as e`) and the functions imported by name (`var` from `use
/// std::env::{var, var_os}`, or an alias such as `read` from `use std::env::var
/// as read`).
struct EnvNames {
    modules: Vec<String>,
    functions: Vec<String>,
}

/// Reads the `use std::...` statements of `lines` for the names of
/// [`EnvNames`].
fn env_names(lines: &[&str]) -> EnvNames {
    let mut names = EnvNames {
        modules: vec!["env".to_owned()],
        functions: Vec::new(),
    };
    for statement in lines.join("\n").split(';') {
        let statement = statement.trim_start();
        if !statement.starts_with("use std::") && !statement.starts_with("pub use std::") {
            continue;
        }
        let tokens: Vec<&str> = statement
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|token| !token.is_empty())
            .collect();
        let Some(env) = tokens.iter().position(|token| *token == "env") else {
            continue;
        };
        if tokens.get(env + 1) == Some(&"as")
            && let Some(alias) = tokens.get(env + 2)
        {
            names.modules.push((*alias).to_owned());
        }
        for (at, token) in tokens.iter().enumerate().skip(env + 1) {
            if !ENV_FUNCTIONS.contains(token) || tokens[at - 1] == "as" {
                continue;
            }
            let name = match (tokens.get(at + 1), tokens.get(at + 2)) {
                (Some(&"as"), Some(alias)) => alias,
                _ => token,
            };
            names.functions.push((*name).to_owned());
        }
    }
    names
}

/// The positions just after the `(` of each call of the bare function `name`
/// in `line`: not a path segment, a method or a definition.
fn bare_calls(line: &str, name: &str) -> Vec<usize> {
    let call = format!("{name}(");
    line.match_indices(&call)
        .filter(|(at, _)| {
            let before = &line[..*at];
            let last = before.chars().next_back();
            !last.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '.'))
                && !before.trim_end().ends_with("fn")
        })
        .map(|(at, _)| at + call.len())
        .collect()
}

/// The environment variable names that non-test code in `contents`, the text
/// of the file at `path` (relative to the repository root, `/` separated),
/// reads at run time: calls of `env::var`, `env::var_os`, `env::vars` and
/// `env::vars_os` (through the module, through an alias of the module, or as a
/// function imported by name), clap's `env = "NAME"`, and the tracing filter's
/// `try_from_default_env`, `from_env_lossy` (which read `RUST_LOG`),
/// `EnvFilter::from_env("NAME")`, `EnvFilter::try_from_env("NAME")` and
/// `with_env_var("NAME")`. The compile-time `env!` and `option_env!` read the
/// build, not the process, and are not scanned. A call whose argument is not a
/// string literal reports `<not a literal>`, so a name built at run time
/// cannot hide. Empty for test code, build scripts, integration tests and the
/// PC-side crates.
fn environment_reads(path: &str, contents: &str) -> Vec<String> {
    const FILTER_CALLS: &[&str] = &[
        "EnvFilter::from_env(",
        "EnvFilter::try_from_env(",
        ".with_env_var(",
    ];
    if !path.contains("/src/")
        || is_test_file(path)
        || PC_CRATES.iter().any(|prefix| path.starts_with(prefix))
    {
        return Vec::new();
    }
    let lines = non_test_lines(contents);
    let env = env_names(&lines);
    let literal =
        |text: &str| literal_at_start(text).unwrap_or_else(|| "<not a literal>".to_owned());
    let mut names = Vec::new();
    for line in &lines {
        for module in &env.modules {
            for function in ENV_FUNCTIONS {
                let call = format!("{module}::{function}(");
                for (at, _) in line.match_indices(&call) {
                    names.push(literal(&line[at + call.len()..]));
                }
            }
        }
        for function in &env.functions {
            for after in bare_calls(line, function) {
                names.push(literal(&line[after..]));
            }
        }
        for call in FILTER_CALLS {
            for (at, _) in line.match_indices(call) {
                names.push(literal(&line[at + call.len()..]));
            }
        }
        for (at, marker) in line.match_indices("env = \"") {
            names.push(literal(&line[at + marker.len() - 1..]));
        }
        if line.contains("from_default_env") || line.contains("from_env_lossy") {
            names.push("RUST_LOG".to_owned());
        }
    }
    names
}

#[test]
fn the_server_crates_read_exactly_the_allowed_environment() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files).expect("walk crates/");
    assert!(!files.is_empty(), "no source files found under crates/");
    let mut read = std::collections::BTreeSet::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let contents = std::fs::read_to_string(&file).expect("read source");
        for name in environment_reads(&rel, &contents) {
            read.insert((name, rel.clone()));
        }
    }
    let unexpected: Vec<String> = read
        .iter()
        .filter(|(name, _)| !ALLOWED_ENVIRONMENT.contains(&name.as_str()))
        .map(|(name, file)| format!("{file}: {name}"))
        .collect();
    assert!(
        unexpected.is_empty(),
        "the server crates may read only {ALLOWED_ENVIRONMENT:?}; configuration belongs in sinete.toml:\n- {}",
        unexpected.join("\n- ")
    );
    let names: Vec<&str> = read.iter().map(|(name, _)| name.as_str()).collect();
    for allowed in ALLOWED_ENVIRONMENT {
        assert!(
            names.contains(allowed),
            "{allowed} is on the allowed list but nothing reads it; remove it"
        );
    }
}

#[test]
fn the_environment_scan_finds_every_way_to_read_a_variable() {
    let reads = |source: &str| environment_reads("crates/sinete-vault/src/x.rs", source);
    assert_eq!(reads("let a = std::env::var(\"A\");\n"), ["A"]);
    assert_eq!(reads("let a = env::var_os(\"B\");\n"), ["B"]);
    assert_eq!(reads("for v in std::env::vars() {}\n"), ["<not a literal>"]);
    assert_eq!(reads("let a = env::var(NAME);\n"), ["<not a literal>"]);
    // Compile-time macros read the build, not the process.
    assert!(reads("let a = env!(\"CARGO_PKG_VERSION\");\n").is_empty());
    assert!(reads("let a = option_env!(\"OUT_DIR\");\n").is_empty());
    assert_eq!(reads("#[arg(long, env = \"E\", global = true)]\n"), ["E"]);
    assert_eq!(
        reads("EnvFilter::try_from_default_env().unwrap();\n"),
        ["RUST_LOG"]
    );
    // A function imported by name, alone, in a group, aliased or over lines.
    assert_eq!(
        reads("use std::env::var;\nfn f() { let _ = var(\"C\"); }\n"),
        ["C"]
    );
    assert_eq!(
        reads("use std::env::{var, var_os};\nfn f() { var_os(\"D\"); var(\"E\"); }\n"),
        ["E", "D"]
    );
    assert_eq!(
        reads("use std::env::var as read;\nfn f() { read(\"F\"); }\n"),
        ["F"]
    );
    assert_eq!(
        reads(
            "use std::{\n    env::{\n        var_os,\n    },\n    io,\n};\nfn f() { var_os(NAME); }\n"
        ),
        ["<not a literal>"]
    );
    // A module alias.
    assert_eq!(
        reads("use std::env as e;\nfn f() { e::var(\"G\"); e::vars(); }\n"),
        ["G", "<not a literal>"]
    );
    assert_eq!(
        reads("use std::{env as e, io};\nfn f() { e::var_os(\"H\"); }\n"),
        ["H"]
    );
    // The tracing filter, by name and by default.
    assert_eq!(reads("let f = EnvFilter::from_env(\"I\");\n"), ["I"]);
    assert_eq!(reads("let f = EnvFilter::try_from_env(\"J\");\n"), ["J"]);
    assert_eq!(
        reads("let f = EnvFilter::builder().with_env_var(\"K\").from_env_lossy();\n"),
        ["K", "RUST_LOG"]
    );
    // Names that only look like the functions are not reads.
    assert!(
        reads("fn var(name: &str) {}\nfn f() { other::var(\"A\"); x.var(\"B\"); }\n").is_empty()
    );
    assert!(reads("use std::env::var;\nfn f() { module::var(\"A\"); x.var(\"B\"); }\n").is_empty());
}

#[test]
fn the_environment_scan_skips_tests_comments_build_scripts_and_the_pc_side() {
    let source = "let a = std::env::var(\"A\");\n";
    assert!(environment_reads("crates/sinete-vault/tests/x.rs", source).is_empty());
    assert!(environment_reads("crates/sinete-vault/src/tests.rs", source).is_empty());
    assert!(environment_reads("crates/sinete-db/build.rs", source).is_empty());
    assert!(environment_reads("crates/sinete-agent/src/x.rs", source).is_empty());
    assert!(
        environment_reads("crates/sinete-vault/src/x.rs", "// std::env::var(\"A\")\n").is_empty()
    );
    let module = "#[cfg(test)]\nmod tests {\n    fn t() { std::env::var(\"A\"); }\n}\n";
    assert!(environment_reads("crates/sinete-vault/src/x.rs", module).is_empty());
    assert_eq!(
        environment_reads("crates/sinete-vault/src/x.rs", source),
        ["A"]
    );
}

// ---------------------------------------------------------------------------
// Rule 7: the routes the vault and the console register.
// ---------------------------------------------------------------------------

/// Paths only the platform's probes and the other process call. The gateway
/// does not route them, so they are not in the table.
const INTERNAL_PATHS: &[(&str, Upstream)] = &[
    ("/livez", Upstream::Vault),
    ("/readyz", Upstream::Vault),
    ("/a1/delete", Upstream::Vault),
    ("/internal/login/approval", Upstream::Vault),
    ("/internal/login/devices", Upstream::Vault),
    ("/internal/login/policy", Upstream::Vault),
    ("/internal/login/ready", Upstream::Vault),
    ("/internal/login/session", Upstream::Vault),
    ("/livez", Upstream::Console),
    ("/readyz", Upstream::Console),
];

/// Ways to add routes that the scan does not follow.
const UNREADABLE_ROUTERS: &[&str] = &[
    ".nest(",
    ".nest_service(",
    ".route_service(",
    ".fallback(",
    ".fallback_service(",
];

/// The non-test source files of one crate, as `(path, text)`.
type Sources = Vec<(String, String)>;

/// Reads the non-test code under `directory`. `test_support.rs` is a
/// `#[cfg(test)]` module in a file of its own.
fn sources(directory: &str) -> Sources {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join(directory), &mut files).unwrap_or_default();
    let mut read = Vec::new();
    for file in files {
        let path = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_file(&path) || path.ends_with("/test_support.rs") || path.contains("_tests/") {
            continue;
        }
        let contents = std::fs::read_to_string(&file).unwrap_or_default();
        read.push((path, non_test_lines(&contents).join("\n")));
    }
    read
}

/// The arguments of a call, given the text after its `(`.
fn arguments(text: &str) -> Option<Vec<&str>> {
    let mut found = Vec::new();
    let (mut depth, mut start, mut quoted) = (0_usize, 0, false);
    let mut characters = text.char_indices();
    while let Some((at, c)) = characters.next() {
        match c {
            '\\' if quoted => {
                characters.next();
            }
            '"' => quoted = !quoted,
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                found.push(text[start..at].trim());
                found.retain(|argument| !argument.is_empty());
                return Some(found);
            }
            ')' | ']' | '}' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                found.push(text[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    None
}

/// The methods of a method router such as `get(page).post(change)`.
fn handled_methods(expression: &str) -> Option<Vec<String>> {
    let mut methods = Vec::new();
    let mut rest = expression;
    while !rest.is_empty() {
        let (name, after) = rest.split_once('(')?;
        let name = name.trim().trim_start_matches('.');
        let name = name.rsplit("::").next().unwrap_or(name);
        if !["get", "post", "put", "patch", "delete", "head", "options"].contains(&name) {
            return None;
        }
        methods.push(name.to_uppercase());
        let length = arguments(after).and_then(|_| closing(after))?;
        rest = after[length + 1..].trim();
    }
    (!methods.is_empty()).then_some(methods)
}

/// Where the `)` of a call is, given the text after its `(`.
fn closing(text: &str) -> Option<usize> {
    text.match_indices(')')
        .map(|(at, _)| at)
        .find(|at| arguments(&text[..=*at]).is_some())
}

/// The value of the string constant `name` in `text`.
fn constant(text: &str, name: &str) -> Option<String> {
    text.match_indices(&format!("const {name}:"))
        .find_map(|(at, _)| {
            let (kind, value) = text[at..].split_once('=')?;
            kind.trim_end().ends_with("str").then_some(value)
        })
        .and_then(literal_at_start)
}

/// The path an argument of `.route` names: a literal, a constant of the same
/// file or of the module it is qualified with, or a constant whose name has one
/// value in the crate.
fn route_path(sources: &Sources, text: &str, argument: &str) -> Option<String> {
    if argument.starts_with('"') {
        return literal_at_start(argument);
    }
    let (module, name) = match argument.rsplit_once("::") {
        Some((module, name)) => (module.rsplit("::").next(), name),
        None => (None, argument),
    };
    if let Some(module) = module {
        let file = format!("/{module}.rs");
        let own = sources
            .iter()
            .filter(|(path, _)| path.ends_with(&file))
            .find_map(|(_, text)| constant(text, name));
        if own.is_some() {
            return own;
        }
    } else if let Some(own) = constant(text, name) {
        return Some(own);
    }
    let values: BTreeSet<String> = sources
        .iter()
        .filter_map(|(_, text)| constant(text, name))
        .collect();
    (values.len() == 1)
        .then(|| values.into_iter().next())
        .flatten()
}

/// `path` with the names of its parameters left out, as in `/users/{}/disable`.
fn without_names(path: &str) -> String {
    path.split('/')
        .map(|part| if part.starts_with('{') { "{}" } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// A route's path in the form [`without_names`] gives.
fn table_path(route: &Route) -> String {
    let parts: Vec<&str> = route
        .path
        .iter()
        .map(|segment| match segment {
            Segment::Lit(text) => text,
            _ => "{}",
        })
        .collect();
    format!("/{}", parts.join("/"))
}

/// Compares the `.route(...)` calls in `sources`, the code of `upstream`, with
/// the route table. Returns one message per route that only one of them has and
/// per call the scan cannot read. `HEAD` is left out: axum answers it wherever
/// `GET` is registered.
fn route_disagreements(upstream: Upstream, sources: &Sources) -> Vec<String> {
    let mut problems = Vec::new();
    let mut served = BTreeSet::new();
    for (file, text) in sources {
        for call in UNREADABLE_ROUTERS {
            if text.contains(call) {
                problems.push(format!("{file}: {call}...) is not followed by this scan"));
            }
        }
        for (at, call) in text.match_indices(".route(") {
            let after = &text[at + call.len()..];
            let arguments = arguments(after).unwrap_or_default();
            let read = match arguments.as_slice() {
                [path, handlers] => route_path(sources, text, path).zip(handled_methods(handlers)),
                _ => None,
            };
            let Some((path, methods)) = read else {
                let start: String = after.chars().take(60).collect();
                problems.push(format!("{file}: cannot read .route({start:?}"));
                continue;
            };
            if INTERNAL_PATHS.contains(&(path.as_str(), upstream)) {
                continue;
            }
            let path = without_names(&path);
            served.extend(methods.into_iter().map(|method| (path.clone(), method)));
        }
    }
    let table: BTreeSet<(String, String)> = ROUTES
        .iter()
        .filter(|route| route.class.upstream() == upstream)
        .flat_map(|route| {
            let methods = route
                .methods
                .iter()
                .filter(|method| **method != Method::Head);
            methods.map(|method| (table_path(route), method.as_str().to_owned()))
        })
        .collect();
    for (path, method) in served.difference(&table) {
        problems.push(format!("{method} {path} is served but not in the table"));
    }
    for (path, method) in table.difference(&served) {
        problems.push(format!("{method} {path} is in the table but not served"));
    }
    problems
}

#[test]
fn vault_serves_no_gateway_route_missing_from_the_table() {
    let sources = sources("crates/sinete-vault/src");
    let problems = route_disagreements(Upstream::Vault, &sources);
    assert!(
        problems.is_empty(),
        "the vault:\n- {}",
        problems.join("\n- ")
    );
}

#[test]
fn console_serves_no_public_route_missing_from_the_table() {
    let sources = sources("crates/sinete-site/src");
    let problems = route_disagreements(Upstream::Console, &sources);
    assert!(
        problems.is_empty(),
        "the console:\n- {}",
        problems.join("\n- ")
    );
}

#[test]
fn a_route_only_an_upstream_knows_is_found() {
    for (upstream, directory) in [
        (Upstream::Vault, "crates/sinete-vault/src"),
        (Upstream::Console, "crates/sinete-site/src"),
    ] {
        let problems = |added: &str| {
            let mut sources = sources(directory);
            sources.push((format!("{directory}/added.rs"), added.to_owned()));
            route_disagreements(upstream, &sources)
        };
        for added in [
            "router.route(\"/new\", get(page))",
            "router.route(\n    \"/new\",\n    axum::routing::get(|| async { f(\")\") }),\n)",
            "const NEW: &str = \"/new\";\nrouter.route(NEW, get(page))",
            "router.route(\"/new\", get(page)).route(\"/livez\", get(ok))",
        ] {
            let found = problems(added);
            assert_eq!(
                found,
                ["GET /new is served but not in the table"],
                "{added}"
            );
        }
        assert_eq!(
            problems("router.route(\"/new/{id}\", get(page).put(change))"),
            [
                "GET /new/{} is served but not in the table",
                "PUT /new/{} is served but not in the table",
            ]
        );
        for added in [
            "router.route(UNKNOWN, get(page))",
            "router.route(&format!(\"/{x}\"), get(page))",
            "router.route(\"/new\", any(page))",
            "router.route(\"/new\", handlers)",
            "router.nest(\"/new\", other)",
            "router.fallback(page)",
        ] {
            assert_eq!(problems(added).len(), 1, "{added}: {:?}", problems(added));
        }
    }
    let nothing = route_disagreements(Upstream::Vault, &Vec::new());
    assert!(nothing.contains(&"POST /a1 is in the table but not served".to_owned()));
}

// ---------------------------------------------------------------------------
// Rule 8: the request headers the vault and the console read.
// ---------------------------------------------------------------------------

/// The files that read request headers, and the classes whose requests reach
/// them. A read in any other file fails until the file is listed, so that a
/// reviewer sees which requests it serves.
const HEADER_READERS: &[(&str, &[Class])] = &[
    ("crates/sinete-vault/src/custody/http.rs", &[Class::Upload]),
    (
        "crates/sinete-vault/src/custody/login_http.rs",
        &[Class::Login],
    ),
    (
        "crates/sinete-vault/src/custody/login_passkeys_http.rs",
        &[Class::Login],
    ),
    // `POST /devices` and the agent's calls. Cookie is read for both: the
    // agent's calls are refused when they have one.
    (
        "crates/sinete-vault/src/custody/login_pairing_http.rs",
        &[Class::Login, Class::Machine],
    ),
    ("crates/sinete-vault/src/login/session.rs", &[Class::Login]),
    (
        "crates/sinete-site/src/auth.rs",
        &[Class::Page, Class::Download],
    ),
    (
        "crates/sinete-site/src/http.rs",
        &[Class::Page, Class::Download],
    ),
];

/// Reads that are not of a request the gateway sends, as `(path, argument)`.
/// Each line excuses one read.
const OTHER_HEADER_READS: &[(&str, &str)] = &[
    // The answer of the identity provider.
    (
        "crates/sinete-vault/src/login/fetch.rs",
        "header::CONTENT_ENCODING",
    ),
    // The parameter of `single_header`, whose calls are scanned.
    ("crates/sinete-vault/src/custody/http.rs", "name"),
];

/// Headers that frame the message. They are the connection's, and the gateway
/// writes its own.
const FRAMING: &[&str] = &["content-length", "transfer-encoding"];

/// The arguments that name a header in the reads of `text`.
///
/// `get_all` and an argument `header::NAME` belong to header maps only. Other
/// maps have `get`, `contains_key` and an index too, so those count when they
/// are called on something named `headers` or name a header no other map would
/// hold. A map under another name with a name built at run time is not found.
fn header_arguments(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for call in [".get(", ".get_all(", ".contains_key("] {
        for (at, _) in text.match_indices(call) {
            let receiver = text[..at].trim_end();
            let Some(argument) = arguments(&text[at + call.len()..])
                .and_then(|arguments| arguments.first().copied())
            else {
                continue;
            };
            if call == ".get_all("
                || receiver.ends_with("headers")
                || receiver.ends_with("headers()")
                || argument.contains("header::")
                || argument.starts_with("\"x-")
                || argument.starts_with("\"sec-")
            {
                found.push(argument);
            }
        }
    }
    for (at, call) in text.match_indices("single_header(") {
        if !text[..at].ends_with("fn ") {
            let arguments = arguments(&text[at + call.len()..]).unwrap_or_default();
            found.push(arguments.get(1).copied().unwrap_or("single_header"));
        }
    }
    for index in ["headers[", "headers()["] {
        for (at, _) in text.match_indices(index) {
            let rest = &text[at + index.len()..];
            found.push(rest.split(']').next().unwrap_or(rest));
        }
    }
    for whole in ["headers.iter()", "headers().iter()", "TypedHeader"] {
        if text.contains(whole) {
            found.push(whole);
        }
    }
    found
}

/// The header an argument names, in lower case.
fn header_name(text: &str, argument: &str) -> Option<String> {
    let argument = argument.trim_start_matches('&');
    if argument.starts_with('"') {
        return literal_at_start(argument).map(|name| name.to_lowercase());
    }
    if let Some((_, name)) = argument.rsplit_once("header::") {
        return Some(name.to_lowercase().replace('_', "-"));
    }
    constant(text, argument).map(|name| name.to_lowercase())
}

/// Returns one message per header read in `sources` that the gateway does not
/// forward to the file, or that the scan cannot read.
fn header_problems(sources: &Sources) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, text) in sources {
        let classes = HEADER_READERS
            .iter()
            .find(|(path, _)| path == file)
            .map(|(_, classes)| *classes);
        let mut excused: Vec<&str> = OTHER_HEADER_READS
            .iter()
            .filter(|(path, _)| path == file)
            .map(|(_, argument)| *argument)
            .collect();
        for argument in header_arguments(text) {
            if let Some(at) = excused.iter().position(|excuse| *excuse == argument) {
                excused.remove(at);
                continue;
            }
            let Some(name) = header_name(text, argument) else {
                problems.push(format!("{file}: cannot tell which header {argument} is"));
                continue;
            };
            let Some(classes) = classes else {
                problems.push(format!("{file}: reads {name} and is not in HEADER_READERS"));
                continue;
            };
            let forwarded = classes
                .iter()
                .any(|class| class.headers().contains(&name.as_str()));
            if !forwarded && !FRAMING.contains(&name.as_str()) {
                problems.push(format!("{file}: {name} is not forwarded to {classes:?}"));
            }
        }
    }
    problems
}

#[test]
fn upstreams_read_only_their_class_headers() {
    let mut all = sources("crates/sinete-vault/src");
    all.extend(sources("crates/sinete-site/src"));
    let problems = header_problems(&all);
    assert!(problems.is_empty(), "headers:\n- {}", problems.join("\n- "));
    for (file, _) in HEADER_READERS {
        let text = all.iter().find(|(path, _)| path == file);
        assert!(
            text.is_some_and(|(_, text)| !header_arguments(text).is_empty()),
            "{file} reads no header; remove it from HEADER_READERS"
        );
    }
}

#[test]
fn a_header_the_gateway_does_not_forward_is_found() {
    const UPLOAD: &str = "crates/sinete-vault/src/custody/http.rs";
    const CONSOLE: &str = "crates/sinete-site/src/http.rs";
    let problems = |file: &str, text: &str| header_problems(&vec![(file.into(), text.into())]);
    for read in [
        "request.headers().get(\"x-forwarded-for\")",
        "headers\n    .get_all(\"x-forwarded-for\")",
        "map.get(\"X-Forwarded-For\").or(map.get(\"x-forwarded-for\"))",
        "headers.contains_key(\"X-Forwarded-For\")",
        "headers[\"x-forwarded-for\"]",
        "single_header(headers, HeaderName::from_static(\"x-forwarded-for\"))",
        "const FROM: &str = \"x-forwarded-for\";\nheaders.get(FROM)",
        "headers.get(header::FORWARDED)",
        "headers.get(which)",
        "headers.iter()",
        "fn page(TypedHeader(host): TypedHeader<Host>)",
    ] {
        for file in [UPLOAD, CONSOLE] {
            assert_eq!(
                problems(file, read).len(),
                1,
                "{read}: {:?}",
                problems(file, read)
            );
        }
    }
    // One read is excused, not every read that looks like it.
    assert!(problems(UPLOAD, "headers.get_all(name)").is_empty());
    let twice = "headers.get_all(name); headers.get(name)";
    assert_eq!(problems(UPLOAD, twice).len(), 1);
    // A header of another class.
    assert_eq!(
        problems(UPLOAD, "headers.get(header::COOKIE)"),
        [format!("{UPLOAD}: cookie is not forwarded to [Upload]")]
    );
    assert!(problems(CONSOLE, "headers.get(header::COOKIE)").is_empty());
    // A file nobody listed, and a map that has nothing to do with headers.
    let other = "crates/sinete-site/src/new.rs";
    assert_eq!(problems(other, "headers.get(header::COOKIE)").len(), 1);
    assert!(problems(other, "fields.get(\"name\")").is_empty());
}
