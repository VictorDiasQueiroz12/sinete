//! Configuration of the `vault` process: the `[vault]` table of
//! `sinete.toml`, plus the installation-wide settings of its top level.
//!
//! ```toml
//! # Top level, shared by every process (see [`Installation`]).
//! public_origin = "https://sinete.example.com"   # also the WebAuthn origin; its host is the RP id
//!
//! [login]                                         # sign-in through the identity provider
//! policy_file = "/etc/sinete/oidc.toml"
//! ca_file = "/etc/sinete/idp-ca.pem"              # optional
//!
//! [unsafe]                                        # every switch that weakens security; all off
//! # database_tls_disabled = true
//! # private_idp_addresses = true
//!
//! [vault]
//! listen = "127.0.0.1:7401"        # /livez, /readyz (plain HTTP)
//! grpc_listen = "127.0.0.1:7411"   # Vault + VaultAdmin over mTLS
//! organization = "acme"
//!
//! [vault.database]
//! url_file = "/run/secrets/vault-database-url"
//! ca_cert = "/etc/sinete/postgres-ca.pem"
//! max_connections = 10             # 1 to 100
//!
//! [vault.tls]
//! ca_cert = "/etc/sinete/pki/ca.pem"
//! cert = "/etc/sinete/pki/vault.pem"
//! key = "/etc/sinete/pki/vault.key"
//!
//! [vault.kek]
//! sealed_file = "/var/lib/sinete/kek.sealed"
//!
//! [vault.approvals]
//! required = 2                     # 1 to 10; equals console.usage_approval_quorum
//!
//! [vault.custody]                  # the single-origin HTTPS listener behind the gateway
//! listen = "127.0.0.1:7445"
//! database_url_file = "/run/secrets/vault-database-url"
//! kek_path = "/run/secrets/wrapping-key"
//! kek_id = "fbb33842-0676-49ed-82e5-716201c442db"
//! cert_path = "/etc/sinete/custody.pem"
//! key_path = "/etc/sinete/custody.key"
//! gateway_client_ca = "/etc/sinete/clients-ca.pem"
//!
//! [vault.agent]                    # what an agent is told and given (plan 0005)
//! edge_address = "sinete.example.com:443"   # host:port; the host is public_origin's
//! edge_ca = "/etc/sinete/agent/edge-ca.crt"       # public: the CA of the Edge's listener
//! portal_ca = "/etc/sinete/agent/portal-ca.crt"   # public: the CA the Edge signs portal hosts with
//! portal_url = "https://portal.example.com/"
//! device_ca_cert = "/etc/sinete/agent/device-ca.crt"  # the CA the Edge trusts for devices
//! device_ca_key = "/etc/sinete/agent/device-ca.key"   # its private key: signs device certificates (mode 0600)
//! # device_ca_key_group_readable = true   # allow mode 0640, for a group-readable Secret volume
//! ```
//!
//! Every default is the secure choice: loopback addresses, verified TLS to
//! Postgres, two approvers. Secrets are never inline: the database URL is
//! read from a file. The relying party of the passkeys is derived from
//! `public_origin`: its id is the host and its only origin is `public_origin`
//! itself.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use secrecy::SecretString;
use serde::Deserialize;
use sinete_core::webauthn::RelyingParty;
use url::Url;
use zeroize::Zeroizing;

use crate::DEFAULT_PORT;
use crate::custody::CustodyConfig;

/// Default port of the vault's gRPC (mTLS) listener.
pub const DEFAULT_GRPC_PORT: u16 = 7411;

/// The largest `approvals.required`, the same bound as the console's quorum.
pub(crate) const MAX_APPROVALS_REQUIRED: usize = 10;

/// The largest `database.max_connections`.
const MAX_DATABASE_CONNECTIONS: u32 = 100;

/// Installation-wide settings that `sinete.toml` keeps at its top level,
/// outside `[vault]`. They are not read from the `[vault]` table: the `sinete`
/// binary copies them into [`Config::installation`] before it starts the
/// process.
#[derive(Clone, Debug, Default)]
pub struct Installation {
    /// The installation's one public HTTPS origin (`public_origin`). The
    /// `WebAuthn` relying party id is its host, and the login redirect URI is
    /// this origin followed by `/auth/oidc/callback`. Required by
    /// `[vault.custody]`.
    pub public_origin: Option<String>,
    /// The sign-in files (`[login]`). Without them the Vault serves no login
    /// route and answers `503` on the console's readiness endpoint.
    pub login: Option<LoginConfig>,
    /// `unsafe.database_tls_disabled`: connect to Postgres without TLS.
    pub database_tls_disabled: bool,
    /// `unsafe.private_idp_addresses`: let the Vault's requests to the
    /// identity provider reach loopback and private addresses.
    pub private_idp_addresses: bool,
}

/// The top-level `[login]` table: the files that configure sign-in.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    /// The OIDC policy file: one TOML document with the provider, who is
    /// admitted, the role mapping and the assurance levels.
    pub policy_file: PathBuf,
    /// PEM bundle that is the only trust for the identity provider's TLS
    /// certificate. Without it the system roots apply.
    pub ca_file: Option<PathBuf>,
}

/// The `[vault.agent]` table: what the Vault tells an agent at
/// `/.well-known/sinete` and the key it signs device certificates with (plan
/// 0005, sections 4.1 and 4.2). Requires `[vault.custody]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Address of the Edge's device listener, `host:port`. The host must be
    /// the host of `public_origin`: the agent refuses a document that names
    /// another one.
    pub edge_address: String,
    /// PEM file with the public certificate of the CA that signs the Edge
    /// listener's certificate. Served to agents as `edge_ca`; the Vault stops
    /// at start if it holds anything but certificates.
    pub edge_ca: PathBuf,
    /// PEM file with the public certificate of the CA the Edge signs portal
    /// hosts with. Served to agents as `portal_ca`.
    pub portal_ca: PathBuf,
    /// The portal an agent opens by default, an HTTPS URL.
    pub portal_url: String,
    /// PEM file with the device CA certificate, the same one the Edge loads as
    /// `device_ca`.
    pub device_ca_cert: PathBuf,
    /// PEM file with the device CA's private key. The Vault signs one device
    /// certificate per redeemed pairing with it. It must be the key of
    /// `device_ca_cert`.
    pub device_ca_key: PathBuf,
    /// Whether the key file may also be readable by its group (mode `0640`).
    /// Off by default: the Vault refuses to start with a key file readable by
    /// the group or by others. A Kubernetes Secret volume with `fsGroup` is
    /// group readable, so the chart turns this on.
    #[serde(default)]
    pub device_ca_key_group_readable: bool,
}

impl AgentConfig {
    /// Checks the values that do not need files, against `public_origin`.
    ///
    /// # Errors
    ///
    /// The first invalid setting.
    pub fn validate(&self, public_origin: Option<&str>) -> Result<(), ConfigError> {
        let host = public_origin
            .and_then(|origin| Url::parse(origin).ok())
            .and_then(|url| url.host_str().map(str::to_owned));
        let edge_ok = self
            .edge_address
            .rsplit_once(':')
            .is_some_and(|(edge_host, port)| {
                host.as_deref() == Some(edge_host)
                    && port.parse::<u16>().is_ok_and(|port| port != 0)
                    && port.bytes().all(|byte| byte.is_ascii_digit())
            });
        if !edge_ok {
            return Err(ConfigError::Fixed(
                "vault.agent.edge_address must be host:port with the host of public_origin",
            ));
        }
        let portal_ok = Url::parse(&self.portal_url).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        });
        if !portal_ok {
            return Err(ConfigError::Fixed(
                "vault.agent.portal_url must be an https URL with no credentials, query or fragment",
            ));
        }
        Ok(())
    }
}

/// Configuration of the `vault` process.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// HTTP address of the process. It serves `/livez` and `/readyz` in plain
    /// HTTP when gRPC is configured or custody is not. With custody and no
    /// gRPC, `custody.listen` defaults to this address and the HTTPS custody
    /// listener takes it. Loopback by default: exposing the process is an
    /// explicit decision.
    pub listen: SocketAddr,
    /// gRPC (mTLS) address. Loopback by default.
    pub grpc_listen: SocketAddr,
    /// Serve only paired Custody TLS operations and signed Custody usage grants on gRPC.
    pub custody_rpc_only: bool,
    /// The workspace organization (certificates, policies, admins). In
    /// `custody_rpc_only` mode the installed organization comes from Postgres.
    pub organization: String,
    /// The organization's UTC offset in minutes, for `context.local_time`
    /// (Brasília, -180, by default).
    pub utc_offset_minutes: i16,
    /// Postgres.
    pub database: DatabaseConfig,
    /// mTLS material.
    pub tls: TlsConfig,
    /// Where the KEK comes from.
    pub kek: KekConfig,
    /// Change approvals.
    pub approvals: ApprovalsConfig,
    /// Isolated HTTPS listener for staging local A1 credentials.
    pub custody: Option<CustodyConfig>,
    /// What agents are told and given. Needs `custody`.
    pub agent: Option<AgentConfig>,
    /// The top-level settings, copied in by the binary. Never read from the
    /// `[vault]` table.
    #[serde(skip)]
    pub installation: Installation,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            grpc_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_GRPC_PORT)),
            custody_rpc_only: false,
            organization: "default".to_owned(),
            utc_offset_minutes: -180,
            database: DatabaseConfig::default(),
            tls: TlsConfig::default(),
            kek: KekConfig::default(),
            approvals: ApprovalsConfig::default(),
            custody: None,
            agent: None,
            installation: Installation::default(),
        }
    }
}

/// Postgres connection settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DatabaseConfig {
    /// File holding the connection URL (vault role). Required to serve.
    pub url_file: Option<PathBuf>,
    /// CA certificate (PEM) of the Postgres server; system roots if unset.
    pub ca_cert: Option<PathBuf>,
    /// Pool size, 1 to 100.
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url_file: None,
            ca_cert: None,
            max_connections: 10,
        }
    }
}

/// mTLS material: the internal CA certificate and this process' leaf.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    /// Internal CA certificate (PEM).
    pub ca_cert: Option<PathBuf>,
    /// The vault's leaf chain (PEM, leaf first).
    pub cert: Option<PathBuf>,
    /// The vault's leaf key (PKCS#8 PEM).
    pub key: Option<PathBuf>,
    /// How often the leaf files are re-read, so a rotated leaf is picked up
    /// without a restart. At least 10 seconds.
    pub reload_interval_seconds: u64,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            ca_cert: None,
            cert: None,
            key: None,
            reload_interval_seconds: 300,
        }
    }
}

/// Where the KEK comes from.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct KekConfig {
    /// Sealed KEK file (Shamir unseal). Must be writable by the vault for
    /// `kek rotate`. Required to serve.
    pub sealed_file: Option<PathBuf>,
}

/// How changes are approved. The `WebAuthn` relying party is not configured
/// here: it is derived from the top-level `public_origin`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApprovalsConfig {
    /// Distinct administrators, other than the proposer, that must approve
    /// a change, 1 to 10. Must match the console's quorum.
    pub required: usize,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self { required: 2 }
    }
}

/// Checks `public_origin` with the rule of the code that uses it: `https`, a
/// DNS name as host (lowercase labels, at least one dot, no IP literal, no bare
/// `localhost`; a `*.localhost` name passes), an optional non-default port, and
/// no path, query, fragment or credentials.
///
/// # Errors
///
/// Returns [`ConfigError::PublicOrigin`] for anything else.
pub fn check_public_origin(value: &str) -> Result<(), ConfigError> {
    crate::login::oidc::Origin::parse(value)
        .map(|_| ())
        .map_err(|_| ConfigError::PublicOrigin)
}

/// A configuration value that cannot work.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A required setting is missing.
    #[error("vault.{0} is required")]
    Missing(&'static str),
    /// A setting is out of range.
    #[error("vault.{0} is invalid")]
    Invalid(&'static str),
    /// A setting is out of range, with a message that names its bounds.
    #[error("{0}")]
    Fixed(&'static str),
    /// `public_origin` is absent but `[vault.custody]` needs it.
    #[error("public_origin is required when vault.custody is configured")]
    PublicOriginMissing,
    /// `public_origin` is not a canonical HTTPS origin with a DNS name.
    #[error(
        "public_origin must be a canonical https origin: a lowercase DNS name with at least one dot (not an IP address, not localhost), an optional non-default port and nothing else"
    )]
    PublicOrigin,
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
}

impl Config {
    /// Checks the values that do not need files.
    ///
    /// # Errors
    ///
    /// The first invalid setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let org_ok = !self.organization.is_empty()
            && self.organization.len() <= 63
            && self.organization.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || (i > 0 && matches!(b, b'_' | b'.' | b'-'))
            });
        if self.custody_rpc_only && self.kek.sealed_file.is_some() {
            return Err(ConfigError::Invalid("kek.sealed_file"));
        }
        if !org_ok {
            return Err(ConfigError::Invalid("organization"));
        }
        if !(1..=MAX_APPROVALS_REQUIRED).contains(&self.approvals.required) {
            return Err(ConfigError::Fixed(
                "vault.approvals.required must be between 1 and 10",
            ));
        }
        if !(1..=MAX_DATABASE_CONNECTIONS).contains(&self.database.max_connections) {
            return Err(ConfigError::Fixed(
                "vault.database.max_connections must be between 1 and 100",
            ));
        }
        if self.tls.reload_interval_seconds < 10 {
            return Err(ConfigError::Invalid("tls.reload_interval_seconds"));
        }
        if !(-720..=840).contains(&self.utc_offset_minutes) {
            return Err(ConfigError::Invalid("utc_offset_minutes"));
        }
        if self.custody.as_ref().is_some_and(|custody| {
            !(1..=crate::custody::MAX_DATABASE_MAX_CONNECTIONS)
                .contains(&custody.database_max_connections)
        }) {
            return Err(ConfigError::Invalid("custody.database_max_connections"));
        }
        // The custody listener serves the one public origin: it must be there.
        // The passkeys are registered and approved for it, and the relying
        // party is derived from it (see `relying_party`). Whatever reads the
        // origin later applies the rule of `check_public_origin`, so a bad one
        // fails here and not as a login that never becomes ready.
        if let Some(origin) = self.installation.public_origin.as_deref() {
            check_public_origin(origin)?;
        } else if self.custody.is_some() {
            return Err(ConfigError::PublicOriginMissing);
        }
        if let Some(agent) = &self.agent {
            if self.custody.is_none() {
                return Err(ConfigError::Fixed("vault.agent requires vault.custody"));
            }
            agent.validate(self.installation.public_origin.as_deref())?;
        }
        if let Some(custody) = self.custody.as_ref().filter(|_| self.grpc_is_configured()) {
            let listen = custody
                .listen
                .ok_or(ConfigError::Missing("custody.listen"))?;
            if listen.port() != 0 && (listen == self.listen || listen == self.grpc_listen) {
                return Err(ConfigError::Invalid("custody.listen"));
            }
        }
        Ok(())
    }

    /// The relying party the passkeys are registered for, derived from
    /// `public_origin`: the id is its host and the only origin is the origin
    /// itself. Without `public_origin` the id is empty and no change can be
    /// approved.
    #[must_use]
    pub fn relying_party(&self) -> RelyingParty {
        let origin = self.installation.public_origin.as_deref();
        match origin.and_then(|origin| {
            Url::parse(origin)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
        }) {
            Some(id) => RelyingParty {
                id,
                origins: origin.map(str::to_owned).into_iter().collect(),
            },
            None => RelyingParty {
                id: String::new(),
                origins: Vec::new(),
            },
        }
    }

    /// The addresses this process binds, by configuration key. A listener that
    /// the configuration leaves unused (for example `grpc_listen` when gRPC is
    /// not configured) is not listed.
    #[must_use]
    pub fn listeners(&self) -> Vec<(&'static str, SocketAddr)> {
        let grpc = self.grpc_is_configured();
        let custody_listen = self.custody.as_ref().and_then(|custody| custody.listen);
        let mut listeners = Vec::new();
        // Custody without gRPC and with its own address leaves `listen` unused.
        if grpc || custody_listen.is_none() {
            listeners.push(("vault.listen", self.listen));
        }
        if grpc {
            listeners.push(("vault.grpc_listen", self.grpc_listen));
        }
        if let Some(custody) = &self.custody {
            if let Some(address) = custody.listen {
                listeners.push(("vault.custody.listen", address));
            }
            if let Some(address) = custody.health_listen {
                listeners.push(("vault.custody.health_listen", address));
            }
        }
        listeners
    }

    pub(crate) fn grpc_is_configured(&self) -> bool {
        self.custody_rpc_only
            || self.database.url_file.is_some()
            || self.tls.ca_cert.is_some()
            || self.tls.cert.is_some()
            || self.tls.key.is_some()
            || self.kek.sealed_file.is_some()
    }

    /// The database URL, read from `database.url_file` (trimmed).
    ///
    /// # Errors
    ///
    /// Missing setting or unreadable file.
    pub fn database_url(&self) -> Result<SecretString, ConfigError> {
        let path = self
            .database
            .url_file
            .as_ref()
            .ok_or(ConfigError::Missing("database.url_file"))?;
        let text =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
                    path: path.clone(),
                    source,
                })?,
            );
        let url = text.trim();
        if url.is_empty() {
            return Err(ConfigError::Invalid("database.url_file"));
        }
        Ok(SecretString::from(url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `[vault.custody]` table with every required key, plus `extra`.
    fn custody_table(extra: &str) -> String {
        format!(
            r#"
            [custody]
            database_url_file = "/test/database-url"
            kek_path = "/test/wrapping-key"
            kek_id = "fbb33842-0676-49ed-82e5-716201c442db"
            cert_path = "/test/custody.pem"
            key_path = "/test/custody.key"
            gateway_client_ca = "/test/clients.pem"
            {extra}
            "#
        )
    }

    fn custody_config(origin: Option<&str>) -> Config {
        let mut config: Config = toml::from_str(&custody_table("")).unwrap();
        config.installation.public_origin = origin.map(str::to_owned);
        config
    }

    #[test]
    fn defaults_are_secure_and_valid() {
        let c = Config::default();
        assert!(c.listen.ip().is_loopback());
        assert!(c.grpc_listen.ip().is_loopback());
        assert!(!c.installation.database_tls_disabled);
        assert!(!c.installation.private_idp_addresses);
        assert_eq!(c.approvals.required, 2);
        assert_eq!(c.database.max_connections, 10);
        c.validate().unwrap();
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<Config>("lsiten = \"0.0.0.0:1\"").is_err());
        assert!(toml::from_str::<Config>("[tls]\ncert_file = \"x\"").is_err());
        let c: Config =
            toml::from_str("organization = \"acme\"\n[approvals]\nrequired = 3").unwrap();
        assert_eq!(c.approvals.required, 3);
    }

    #[test]
    fn the_top_level_settings_are_not_read_from_the_vault_table() {
        for misplaced in [
            "public_origin = \"https://sinete.example.com\"",
            "unsafe = { database_tls_disabled = true }",
            "[installation]\npublic_origin = \"https://sinete.example.com\"",
        ] {
            let error = toml::from_str::<Config>(misplaced).unwrap_err().to_string();
            assert!(error.contains("unknown field"), "{misplaced}: {error}");
        }
    }

    #[test]
    fn an_unknown_key_is_refused_in_every_table() {
        for text in [
            "unknown_key = 1".to_owned(),
            "[approvals]\nunknown_key = 1".to_owned(),
            "[database]\nunknown_key = 1".to_owned(),
            "[tls]\nunknown_key = 1".to_owned(),
            "[kek]\nunknown_key = 1".to_owned(),
            custody_table("unknown_key = 1"),
        ] {
            let error = toml::from_str::<Config>(&text).unwrap_err().to_string();
            assert!(error.contains("unknown field"), "{text}: {error}");
            assert!(error.contains("unknown_key"), "{text}: {error}");
        }
    }

    #[test]
    fn the_relying_party_is_the_host_of_the_public_origin() {
        // The relying party was forced to be the host of the console origin;
        // passkeys registered under that id must keep verifying.
        for (origin, id) in [
            ("https://console.example.test", "console.example.test"),
            ("https://console.example.test:8443", "console.example.test"),
            ("https://console.localhost:7443", "console.localhost"),
        ] {
            let relying_party = custody_config(Some(origin)).relying_party();
            assert_eq!(relying_party.id, id);
            assert_eq!(relying_party.origins, [origin]);
        }
        // A parent domain is not the host.
        assert_ne!(
            custody_config(Some("https://console.example.test"))
                .relying_party()
                .id,
            "example.test"
        );
        // Without an origin no change can be approved.
        let none = Config::default().relying_party();
        assert!(none.id.is_empty() && none.origins.is_empty());
    }

    #[test]
    fn custody_needs_a_canonical_https_public_origin() {
        assert!(
            custody_config(Some("https://console.example.test"))
                .validate()
                .is_ok()
        );
        let missing = custody_config(None).validate().unwrap_err();
        assert!(matches!(missing, ConfigError::PublicOriginMissing));
        assert!(missing.to_string().contains("public_origin"));
        for origin in [
            "http://console.example.test",
            "https://CONSOLE.example.test",
            "https://console.example.test:0",
            "https://console.example.test:443",
            "https://console.example.test/",
            "https://console.example.test?x=1",
            "https://192.0.2.10",
            "https://[2001:db8::1]:7443",
            "https://localhost",
            "https://localhost:7443",
            "https://console",
        ] {
            assert!(
                matches!(
                    custody_config(Some(origin)).validate(),
                    Err(ConfigError::PublicOrigin)
                ),
                "{origin}"
            );
        }
        // The rule applies without custody too, and `*.localhost` names pass.
        let mut config = Config::default();
        config.installation.public_origin = Some("http://localhost:7403".to_owned());
        assert!(matches!(config.validate(), Err(ConfigError::PublicOrigin)));
        config.installation.public_origin = Some("https://console.localhost:7443".to_owned());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn custody_requires_its_own_address_when_grpc_is_configured() {
        let mut config = custody_config(Some("https://console.example.test"));

        assert!(!config.grpc_is_configured());
        assert!(config.validate().is_ok());

        config.database.url_file = Some("/test/grpc-database-url".into());
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Missing("custody.listen"))
        ));
        config.custody.as_mut().unwrap().listen = Some(config.grpc_listen);
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid("custody.listen"))
        ));
        config.custody.as_mut().unwrap().listen = Some("127.0.0.1:7445".parse().unwrap());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn listeners_name_the_addresses_the_process_binds() {
        let names = |config: &Config| {
            config
                .listeners()
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&Config::default()), ["vault.listen"]);

        let mut config = custody_config(Some("https://console.example.test"));
        // Custody alone, on `listen`.
        assert_eq!(names(&config), ["vault.listen"]);
        config.custody.as_mut().unwrap().listen = Some("127.0.0.1:7445".parse().unwrap());
        config.custody.as_mut().unwrap().health_listen = Some("127.0.0.1:7401".parse().unwrap());
        assert_eq!(
            names(&config),
            ["vault.custody.listen", "vault.custody.health_listen"]
        );
        config.database.url_file = Some("/test/grpc-database-url".into());
        assert_eq!(
            names(&config),
            [
                "vault.listen",
                "vault.grpc_listen",
                "vault.custody.listen",
                "vault.custody.health_listen"
            ]
        );
    }

    #[test]
    fn the_custody_pool_size_must_be_between_one_and_one_hundred() {
        let mut config = custody_config(Some("https://console.example.test"));
        assert_eq!(
            config.custody.as_ref().unwrap().database_max_connections,
            10
        );
        for size in [0, 101, u32::MAX] {
            config.custody.as_mut().unwrap().database_max_connections = size;
            assert!(matches!(
                config.validate(),
                Err(ConfigError::Invalid("custody.database_max_connections"))
            ));
        }
        for size in [1, 10, 100] {
            config.custody.as_mut().unwrap().database_max_connections = size;
            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn the_vault_pool_size_must_be_between_one_and_one_hundred() {
        let mut config = Config::default();
        for size in [0, 101, u32::MAX] {
            config.database.max_connections = size;
            let error = config.validate().unwrap_err();
            assert_eq!(
                error.to_string(),
                "vault.database.max_connections must be between 1 and 100"
            );
        }
        for size in [1, 10, 100] {
            config.database.max_connections = size;
            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn the_approval_quorum_must_be_between_one_and_ten() {
        let mut config = Config::default();
        for required in [0, 11, usize::MAX] {
            config.approvals.required = required;
            let error = config.validate().unwrap_err();
            assert_eq!(
                error.to_string(),
                "vault.approvals.required must be between 1 and 10"
            );
        }
        for required in [1, 2, 10] {
            config.approvals.required = required;
            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn invalid_values_are_rejected() {
        let c = Config {
            organization: "Acme Corp".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err());
        assert!(matches!(
            Config::default().database_url(),
            Err(ConfigError::Missing(_))
        ));
    }

    #[test]
    fn listens_on_loopback_by_default() {
        assert!(Config::default().listen.ip().is_loopback());
    }
}
