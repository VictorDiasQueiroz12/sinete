//! Configuration of the `edge` process, read from the `[edge]` table of
//! `sinete.toml`.
//!
//! ```toml
//! [edge]
//! listen = "127.0.0.1:7402"
//! # Optional additional guard for every configured portal:
//! # application_pack = "/usr/share/sinete/packs/br-icp/pack.toml"
//!
//! [edge.vault]
//! certificate_chains = "/etc/sinete/chains"   # <certificate id>.pem
//!
//! [edge.proxy]
//! listen = "127.0.0.1:7404"
//! ca = { cert = "/etc/sinete/edge-ca.pem", key = "/etc/sinete/edge-ca.key" }
//! upstream_roots = { kind = "webpki" }
//! client_auth = { kind = "mtls", device_ca = "/etc/sinete/device-ca.pem", server_cert = "/etc/sinete/edge.pem", server_key = "/etc/sinete/edge.key" }
//!
//! [[edge.proxy.packs]]
//! path = "/usr/share/sinete/packs/br-icp/pack.toml"
//! applications = ["br/ecac", "br/sefaz-sp"]
//!
//! [[edge.proxy.apps]]
//! host = "portal.example.com.br"
//! id = "br/example"
//! ```
//!
//! Every table rejects unknown fields, and every default is the strict
//! choice: loopback listeners, device mTLS required (there is no default for
//! [`ProxyConfig::client_auth`]), draft pack entries ignored, observation
//! mode off.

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

/// Default largest part of a response body that is recorded: 8 MiB. Longer
/// bodies are still forwarded in full; the record is marked truncated.
pub const DEFAULT_MAX_RECORDED_RESPONSE_BODY: usize = 8 * 1024 * 1024;

/// Default time for one vault call that is not a signature, in milliseconds.
pub const DEFAULT_VAULT_CALL_TIMEOUT_MS: u64 = 5_000;

/// Default time for one `Sign` call, in milliseconds.
pub const DEFAULT_VAULT_SIGN_TIMEOUT_MS: u64 = 10_000;

/// Default number of attempts for idempotent vault calls.
pub const DEFAULT_VAULT_ATTEMPTS: u32 = 3;

/// Configuration of the `edge` process.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Address of the health endpoints (`/livez`, `/readyz`). Loopback by
    /// default: exposing the process is an explicit decision.
    pub listen: SocketAddr,
    /// Optional exact allowlist that restricts the proxy's configured portals.
    /// Relative paths are resolved from the working directory.
    pub application_pack: Option<PathBuf>,
    /// How the edge talks to the vault. The endpoint and its mTLS identity
    /// are not here: the caller hands [`crate::EdgeDeps`] a ready channel.
    pub vault: VaultConfig,
    /// The TLS proxy. Absent means the proxy is off.
    pub proxy: Option<ProxyConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            application_pack: None,
            vault: VaultConfig::default(),
            proxy: None,
        }
    }
}

/// Vault client settings (`[edge.vault]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VaultConfig {
    /// Time for one `ListAllowedCertificates` call, in milliseconds.
    pub call_timeout_ms: u64,
    /// Time for one `Sign` call, in milliseconds.
    pub sign_timeout_ms: u64,
    /// Attempts for idempotent calls (`ListAllowedCertificates`), at least 1.
    /// `Sign` is never retried: every attempt is a ledger event.
    pub attempts: u32,
    /// Directory with the public chain of each vault certificate, as
    /// `<certificate id>.pem` (leaf first), for legacy certificates. Custody
    /// returns its public chain over the authenticated Vault channel.
    pub certificate_chains: Option<PathBuf>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            call_timeout_ms: DEFAULT_VAULT_CALL_TIMEOUT_MS,
            sign_timeout_ms: DEFAULT_VAULT_SIGN_TIMEOUT_MS,
            attempts: DEFAULT_VAULT_ATTEMPTS,
            certificate_chains: None,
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
    /// Who may open tunnels. Required: there is no default, so a proxy never
    /// starts without device authentication by accident.
    pub client_auth: ClientAuthConfig,
    /// Roots used to verify the real portals.
    #[serde(default)]
    pub upstream_roots: UpstreamRoots,
    /// Largest request body buffered and recorded before forwarding. Larger
    /// requests are refused with `413`.
    #[serde(default = "default_max_request_body")]
    pub max_request_body: usize,
    /// Largest part of each response body that is recorded. The rest is
    /// forwarded but not recorded, and the record says so.
    #[serde(default = "default_max_recorded_response_body")]
    pub max_recorded_response_body: usize,
    /// Applications (portals) configured one host at a time.
    #[serde(default)]
    pub apps: Vec<AppConfig>,
    /// Applications taken from country packs.
    #[serde(default)]
    pub packs: Vec<PackRef>,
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

/// How the PC agent authenticates to the proxy listener.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ClientAuthConfig {
    /// TLS with a client certificate from the organization's device CA. The
    /// device id is the `urn:sinete:device:<id>` URI in its `SubjectAltName`.
    Mtls {
        /// PEM file with the device CA certificate(s).
        device_ca: PathBuf,
        /// PEM files with CRLs of the device CA (revoked devices).
        #[serde(default)]
        device_crls: Vec<PathBuf>,
        /// PEM file with the listener's certificate chain (what the agent
        /// verifies).
        server_cert: PathBuf,
        /// PEM file with the listener's private key (PKCS#8).
        server_key: PathBuf,
        /// Certificate policy OID (dotted) the device CA puts in certificates
        /// whose key is TPM-attested. Absent: no device counts as attested.
        #[serde(default)]
        attested_policy_oid: Option<String>,
    },
    /// **Development and tests only.** Plain TCP, every connection is the
    /// one device named here (never attested). Refused unless the proxy
    /// listens on loopback. The session token is still required.
    InsecureDev {
        /// Device id reported to the vault.
        device_id: String,
    },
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
    /// The portal needs TLS 1.2 renegotiation for client authentication.
    /// Such apps are refused until a legacy connector is installed (see
    /// [`crate::proxy::UpstreamConnector`]).
    #[serde(default)]
    pub legacy_tls: bool,
    /// Observation mode for the application (see [`crate::apps`]).
    #[serde(default)]
    pub observation: bool,
    /// Domains whose unlisted hosts are tunneled and recorded, without any
    /// client certificate, while `observation` is on.
    #[serde(default)]
    pub observe_domains: Vec<String>,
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

fn default_proxy_listen() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PROXY_PORT))
}

fn default_max_request_body() -> usize {
    DEFAULT_MAX_REQUEST_BODY
}

fn default_max_recorded_response_body() -> usize {
    DEFAULT_MAX_RECORDED_RESPONSE_BODY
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

    const MTLS: &str = r#"client_auth = { kind = "mtls", device_ca = "d.pem", server_cert = "s.pem", server_key = "s.key" }"#;

    #[test]
    fn listens_on_loopback_by_default() {
        let config = Config::default();
        assert!(config.listen.ip().is_loopback());
        assert!(config.proxy.is_none());
        assert!(default_proxy_listen().ip().is_loopback());
        assert_eq!(config.vault.attempts, DEFAULT_VAULT_ATTEMPTS);
    }

    #[test]
    fn parses_a_proxy_table() {
        let text = format!(
            r#"
            [proxy]
            ca = {{ cert = "ca.pem", key = "ca.key" }}
            {MTLS}

            [[proxy.apps]]
            host = "cav.receita.fazenda.gov.br"
            id = "br/ecac"

            [[proxy.apps]]
            host = "legacy.example"
            id = "br/legacy"
            certificate = "cert-2"
            legacy_tls = true
            port = 8443

            [[proxy.packs]]
            path = "packs/br-icp/pack.toml"
            applications = ["br/ecac"]
        "#
        );
        let config: Config = toml::from_str(&text).unwrap();
        let proxy = config.proxy.unwrap();
        assert!(proxy.listen.ip().is_loopback());
        assert!(matches!(proxy.upstream_roots, UpstreamRoots::Webpki));
        assert!(matches!(
            proxy.client_auth,
            ClientAuthConfig::Mtls {
                attested_policy_oid: None,
                ..
            }
        ));
        assert_eq!(proxy.ca.leaf_validity_secs, DEFAULT_LEAF_VALIDITY_SECS);
        assert_eq!(
            proxy.max_recorded_response_body,
            DEFAULT_MAX_RECORDED_RESPONSE_BODY
        );
        assert_eq!(proxy.apps.len(), 2);
        assert_eq!(proxy.apps[0].port, 443);
        assert!(proxy.apps[0].certificate.is_none());
        assert!(!proxy.apps[0].legacy_tls);
        assert!(!proxy.apps[0].observation);
        assert!(proxy.apps[1].legacy_tls);
        assert_eq!(proxy.apps[1].port, 8443);
        assert!(!proxy.packs[0].include_draft);
    }

    #[test]
    fn client_auth_is_required() {
        let text = r#"ca = { cert = "ca.pem", key = "ca.key" }"#;
        assert!(toml::from_str::<ProxyConfig>(text).is_err());
    }

    #[test]
    fn parses_pem_roots_and_dev_mode() {
        let text = r#"
            ca = { cert = "ca.pem", key = "ca.key" }
            client_auth = { kind = "insecure_dev", device_id = "dev-pc" }
            upstream_roots = { kind = "pem", path = "roots.pem" }
        "#;
        let proxy: ProxyConfig = toml::from_str(text).unwrap();
        assert!(matches!(proxy.upstream_roots, UpstreamRoots::Pem { .. }));
        assert!(matches!(
            proxy.client_auth,
            ClientAuthConfig::InsecureDev { .. }
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!(
            r#"
            ca = {{ cert = "ca.pem", key = "ca.key" }}
            {MTLS}
            verify_upstream = false
        "#
        );
        assert!(toml::from_str::<ProxyConfig>(&text).is_err());
        assert!(toml::from_str::<Config>("[vault]\nendpoint = \"x\"").is_err());
    }
}
