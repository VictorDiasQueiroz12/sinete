//! Runs `packs/br-icp/pack.toml` through both parsers and compares what each
//! says about a fixed list of hosts.
//!
//! The edge parser ([`ApplicationPack`] and the registry built from [`Pack`])
//! and the vault parser ([`PortalHosts`]) are separate on purpose and are not
//! merged. They agree on every host in [`AGREED`]. They disagree only on
//! host spelling ([`DIFFER`]): the edge normalizes the host before the lookup,
//! the vault looks up the text it is given. Both outcomes are pinned as they
//! are today; neither is a bug to fix here. The one deliberate difference in
//! content is [`PASSTHROUGH`]: third-party resource hosts that the edge serves
//! (without a certificate) and the vault never exposes.

use std::path::PathBuf;

use crate::apps::AppRegistry;
use crate::config::PackRef;
use crate::packs::{ApplicationPack, Pack};
use crate::vault_hosts::PortalHosts;

fn pack_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs/br-icp/pack.toml")
}

/// Whether the edge exposes `host` for `app`: the registry resolves it (with
/// drafts included, so the allowlist is what decides) and the edge allowlist
/// accepts the resolved application.
fn edge_allows(app: &str, host: &str) -> bool {
    let path = pack_path();
    let pack = Pack::load(&path).expect("pack loads");
    let selection = PackRef {
        path: path.clone(),
        applications: pack.applications.iter().map(|a| a.id.clone()).collect(),
        include_draft: true,
        observation: Vec::new(),
    };
    let registry = AppRegistry::new(pack.app_configs(&selection).expect("selection applies"))
        .expect("registry builds");
    let allowlist = ApplicationPack::load(&path).expect("allowlist loads");
    registry
        .resolve(host, 443)
        .is_ok_and(|resolved| resolved.id.as_str() == app && allowlist.allows(&resolved))
}

/// Whether the vault parser exposes `host` for `app`, with no selection.
fn vault_allows(app: &str, host: &str) -> bool {
    let text = std::fs::read_to_string(pack_path()).expect("pack readable");
    PortalHosts::parse(&text, None)
        .expect("vault parser accepts the pack")
        .allows(app, host)
}

/// `(app, host, expected verdict)`: both parsers must give this verdict.
const AGREED: &[(&str, &str, bool)] = &[
    // Confirmed entries.
    ("br/ecac", "cav.receita.fazenda.gov.br", true),
    ("br/ecac", "sso.acesso.gov.br", true),
    ("br/ecac", "certificado.sso.acesso.gov.br", true),
    ("br/esocial", "login.esocial.gov.br", true),
    ("br/sefaz-sp-nfe", "nfe.fazenda.sp.gov.br", true),
    // Draft entry: hosts not confirmed, never exposed by default.
    ("br/sp-nfse", "nfe.prefeitura.sp.gov.br", false),
    // The ids that were merged into br/ecac no longer expose anything.
    ("br/govbr", "sso.acesso.gov.br", false),
    (
        "br/govbr-certificado",
        "certificado.sso.acesso.gov.br",
        false,
    ),
    // Absent hosts.
    ("br/ecac", "example.org", false),
    ("br/ecac", "receita.fazenda.gov.br", false),
    ("br/ecac", "evil.cav.receita.fazenda.gov.br", false),
    // A listed host under another application's id.
    ("br/esocial", "cav.receita.fazenda.gov.br", false),
    ("br/ecac", "login.esocial.gov.br", false),
];

/// `(app, host)`: third-party hosts the edge exposes for the application and
/// the vault does not, so nothing is ever listed or signed for them.
const PASSTHROUGH: &[(&str, &str)] = &[
    ("br/ecac", "hcaptcha.com"),
    ("br/ecac", "newassets.hcaptcha.com"),
];

/// `(app, host, edge verdict, vault verdict)`: spellings the parsers treat
/// differently today.
const DIFFER: &[(&str, &str, bool, bool)] = &[
    ("br/ecac", "CAV.Receita.Fazenda.gov.br", true, false),
    ("br/ecac", "cav.receita.fazenda.gov.br.", true, false),
];

#[test]
fn both_parsers_agree_on_confirmed_draft_and_absent_hosts() {
    for (app, host, expected) in AGREED {
        assert_eq!(edge_allows(app, host), *expected, "edge: {app} {host}");
        assert_eq!(vault_allows(app, host), *expected, "vault: {app} {host}");
    }
}

#[test]
fn parsers_differ_only_on_host_spelling() {
    for (app, host, edge, vault) in DIFFER {
        assert_eq!(edge_allows(app, host), *edge, "edge: {app} {host}");
        assert_eq!(vault_allows(app, host), *vault, "vault: {app} {host}");
    }
}

#[test]
fn pass_through_hosts_are_served_by_the_edge_and_never_exposed_by_the_vault() {
    for (app, host) in PASSTHROUGH {
        assert!(edge_allows(app, host), "edge: {app} {host}");
        assert!(!vault_allows(app, host), "vault: {app} {host}");
        // Never under another application.
        assert!(!edge_allows("br/esocial", host), "edge: other app {host}");
    }
}
