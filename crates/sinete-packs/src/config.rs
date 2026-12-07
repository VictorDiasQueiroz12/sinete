//! Application settings shared by the edge configuration and the pack
//! loaders: one configured host ([`AppConfig`]) and one pack selection
//! ([`PackRef`]).

use std::path::PathBuf;

use serde::Deserialize;

/// One application host reachable through the proxy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Exact host name browsers use. No wildcards, no suffix matching.
    pub host: String,
    /// Application id used by policies and the history, such as `br/ecac`.
    pub id: String,
    /// Port browsers `CONNECT` to and the portal listens on.
    #[serde(default = "default_https_port")]
    pub port: u16,
    /// Address to dial instead of `host:port` (the portal certificate is still
    /// verified against `host`). For tests and split-horizon DNS.
    #[serde(default)]
    pub connect_to: Option<String>,
    /// Restricts the application to this vault certificate. The vault still
    /// decides; absent, every certificate the vault allows is offered.
    #[serde(default)]
    pub certificate: Option<String>,
    /// Observation mode for the application (see [`crate::apps`]).
    #[serde(default)]
    pub observation: bool,
    /// Domains whose unlisted hosts are tunneled and recorded, without any
    /// client certificate, while `observation` is on.
    #[serde(default)]
    pub observe_domains: Vec<String>,
    /// The portal asks for the client certificate through a TLS 1.2
    /// renegotiation after the first request. The edge then reaches it with
    /// the renegotiating connector (see `sinete-portal`), TLS 1.2 only.
    #[serde(default)]
    pub renegotiates: bool,
    /// Marks this host as a third-party resource of an application (for
    /// example a captcha script), set by packs from `passthrough_hosts`. The
    /// value is the application's first listed host. A pass-through host is
    /// tunneled and recorded like the application, never presents a client
    /// certificate and is never offered to the vault for signing; the vault
    /// verifies the session against the named host.
    #[serde(default)]
    pub passthrough_for: Option<String>,
}

/// Applications taken from a country pack (`[[edge.proxy.packs]]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRef {
    /// The pack's `pack.toml`.
    pub path: PathBuf,
    /// Application ids to enable. Nothing is enabled implicitly.
    pub applications: Vec<String>,
    /// Allow entries marked `status = "draft"` (unconfirmed hosts).
    #[serde(default)]
    pub include_draft: bool,
    /// Application ids (among `applications`) that run in observation
    /// mode, observing their pack's `observe_domains`.
    #[serde(default)]
    pub observation: Vec<String>,
}

fn default_https_port() -> u16 {
    443
}
