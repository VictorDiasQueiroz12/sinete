//! Pins the dependency rules between the workspace crates.
//!
//! Two rules are checked against `cargo metadata`:
//!
//! 1. An Apache-2.0 crate never depends on an AGPL-3.0-only crate.
//! 2. Every edge between workspace crates is on [`ALLOWED_EDGES`], which is
//!    today's graph. A new edge fails the test until the list is edited in the
//!    same pull request, so the change is visible to the reviewer.
//!
//! All dependency kinds count the same: normal, build and dev. Today no
//! workspace crate has a build or dev dependency on another workspace crate,
//! so treating them alike matches the current graph and needs no exceptions.
//! If a dev edge is ever needed, it is listed like any other edge.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const APACHE: &str = "Apache-2.0";
const AGPL: &str = "AGPL-3.0-only";

/// The workspace-internal dependency edges allowed today, as
/// `(dependent, dependency)`. Keep sorted by dependent, then dependency.
///
/// Not listed on purpose: `sinete-vault -> sinete-tasks`. The re-modularization
/// plan allows it, but nothing uses it yet; the slice that wires the tasks into
/// the vault adds the dependency and this line together.
const ALLOWED_EDGES: &[(&str, &str)] = &[
    ("sinete", "sinete-console"),
    ("sinete", "sinete-core"),
    ("sinete", "sinete-custody-console"),
    ("sinete", "sinete-db"),
    ("sinete", "sinete-edge"),
    ("sinete", "sinete-vault"),
    ("sinete-agent-ui", "sinete-agent"),
    ("sinete-console", "sinete-core"),
    ("sinete-console", "sinete-db"),
    ("sinete-console", "sinete-proto"),
    ("sinete-custody-console", "sinete-console"),
    ("sinete-custody-console", "sinete-core"),
    ("sinete-custody-console", "sinete-db"),
    ("sinete-db", "sinete-core"),
    ("sinete-edge", "sinete-core"),
    ("sinete-edge", "sinete-db"),
    ("sinete-edge", "sinete-packs"),
    ("sinete-edge", "sinete-proto"),
    ("sinete-keys", "sinete-core"),
    ("sinete-tasks", "sinete-core"),
    ("sinete-tasks", "sinete-db"),
    ("sinete-vault", "sinete-core"),
    ("sinete-vault", "sinete-db"),
    ("sinete-vault", "sinete-keys"),
    ("sinete-vault", "sinete-packs"),
    ("sinete-vault", "sinete-proto"),
    ("sinete-vault", "sinete-rc2-ffi"),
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
