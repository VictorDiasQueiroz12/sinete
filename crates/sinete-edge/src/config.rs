//! Configuration of the `edge` process, read from the `[edge]` table of
//! `sinete.toml`.
//!
//! ```toml
//! [edge]
//! listen = "127.0.0.1:7402"
//!
//! [edge.proxy]
//! listen = "127.0.0.1:7404"
//! ca = { cert = "/etc/sinete/edge-ca.pem", key = "/etc/sinete/edge-ca.key" }
//! upstream_roots = { kind = "webpki" }
//!
//! [[edge.proxy.apps]]
//! host = "cav.receita.fazenda.gov.br"
//! id = "br/ecac"
//! certificate = "cert-0001"
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;

/// Default port of the `edge` process (health endpoints).
pub const DEFAULT_PORT: u16 = 7402;

/// Default port of the TLS proxy.
pub const DEFAULT_PROXY_PORT: u16 = 7404;

/// Default lifetime of a leaf certificate minted for a portal host: one day.
pub const DEFAULT_LEAF_VALIDITY_SECS: u64 = 24 * 60 * 60;

/// Default largest request body the proxy buffers (and records) before
/// forwarding: 16 MiB.
pub const DEFAULT_MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;

/// Configuration of the `edge` process.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Address of the health endpoints (`/livez`, `/readyz`). Loopback by
    /// default: exposing the process is an explicit decision.
    pub listen: SocketAddr,
    /// The TLS proxy. Absent means the proxy is off.
    pub proxy: Option<ProxyConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            proxy: None,
        }
    }
}

/// Configuration of the TLS proxy (`[edge.proxy]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// Address the proxy accepts `CONNECT` on. Loopback by default.
    #[serde(default = "default_proxy_listen")]
    pub listen: SocketAddr,
    /// The company CA that mints the leaf certificates browsers see.
    pub ca: CaConfig,
    /// Roots used to verify the real portals.
    #[serde(default)]
    pub upstream_roots: UpstreamRoots,
    /// Largest request body buffered and recorded before forwarding. Larger
    /// requests are refused with `413`.
    #[serde(default = "default_max_request_body")]
    pub max_request_body: usize,
    /// The applications (portals) the proxy serves. Every other host is
    /// refused.
    #[serde(default)]
    pub apps: Vec<AppConfig>,
}

/// Where the company CA certificate and key live.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaConfig {
    /// PEM file with the CA certificate.
    pub cert: PathBuf,
    /// PEM file with the CA private key (PKCS#8). Development only: in
    /// production the CA key belongs in the vault or an HSM.
    pub key: PathBuf,
    /// Lifetime of each minted leaf certificate, in seconds.
    #[serde(default = "default_leaf_validity")]
    pub leaf_validity_secs: u64,
}

/// Trust anchors for the upstream (portal) TLS connections.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum UpstreamRoots {
    /// The Mozilla root program, compiled in (`webpki-roots`).
    #[default]
    Webpki,
    /// Only the certificates in a PEM file.
    Pem {
        /// PEM file with one or more root certificates.
        path: PathBuf,
    },
}

/// One application (portal) reachable through the proxy.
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
    /// Certificate the vault signs the client handshake with. Interim: the
    /// vault will choose it per user and policy.
    pub certificate: String,
    /// The portal needs TLS 1.2 renegotiation for client authentication.
    /// Such apps are refused until a legacy connector is installed (see
    /// [`crate::proxy::UpstreamConnector`]).
    #[serde(default)]
    pub legacy_tls: bool,
}

fn default_proxy_listen() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PROXY_PORT))
}

fn default_max_request_body() -> usize {
    DEFAULT_MAX_REQUEST_BODY
}

fn default_leaf_validity() -> u64 {
    DEFAULT_LEAF_VALIDITY_SECS
}

fn default_https_port() -> u16 {
    443
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listens_on_loopback_by_default() {
        let config = Config::default();
        assert!(config.listen.ip().is_loopback());
        assert!(config.proxy.is_none());
        assert!(default_proxy_listen().ip().is_loopback());
    }

    #[test]
    fn parses_a_proxy_table() {
        let text = r#"
            [proxy]
            ca = { cert = "ca.pem", key = "ca.key" }

            [[proxy.apps]]
            host = "cav.receita.fazenda.gov.br"
            id = "br/ecac"
            certificate = "cert-1"

            [[proxy.apps]]
            host = "legacy.example"
            id = "br/legacy"
            certificate = "cert-2"
            legacy_tls = true
            port = 8443
        "#;
        let config: Config = toml::from_str(text).unwrap();
        let proxy = config.proxy.unwrap();
        assert!(proxy.listen.ip().is_loopback());
        assert!(matches!(proxy.upstream_roots, UpstreamRoots::Webpki));
        assert_eq!(proxy.ca.leaf_validity_secs, DEFAULT_LEAF_VALIDITY_SECS);
        assert_eq!(proxy.apps.len(), 2);
        assert_eq!(proxy.apps[0].port, 443);
        assert!(!proxy.apps[0].legacy_tls);
        assert!(proxy.apps[1].legacy_tls);
        assert_eq!(proxy.apps[1].port, 8443);
    }

    #[test]
    fn parses_pem_roots() {
        let text = r#"
            ca = { cert = "ca.pem", key = "ca.key" }
            upstream_roots = { kind = "pem", path = "roots.pem" }
        "#;
        let proxy: ProxyConfig = toml::from_str(text).unwrap();
        assert!(matches!(proxy.upstream_roots, UpstreamRoots::Pem { .. }));
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = r#"
            ca = { cert = "ca.pem", key = "ca.key" }
            verify_upstream = false
        "#;
        assert!(toml::from_str::<ProxyConfig>(text).is_err());
    }
}
