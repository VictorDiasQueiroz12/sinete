//! Configuration of the `vault` process: the `[vault]` table of
//! `sinete.toml`.
//!
//! ```toml
//! [vault]
//! listen = "127.0.0.1:7401"        # /livez, /readyz (plain HTTP)
//! grpc_listen = "127.0.0.1:7411"   # Vault + VaultAdmin over mTLS
//! organization = "acme"
//!
//! [vault.database]
//! url_file = "/run/secrets/vault-database-url"
//! ca_cert = "/etc/sinete/postgres-ca.pem"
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
//! required = 2
//! rp_id = "sinete.example.com"
//! origins = ["https://sinete.example.com"]
//! ```
//!
//! Every default is the secure choice: loopback addresses, verified TLS to
//! Postgres, two approvers. Secrets are never inline: the database URL is
//! read from a file.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{DEFAULT_PORT, custody::CustodyConfig};

/// Default port of the vault's gRPC (mTLS) listener.
pub const DEFAULT_GRPC_PORT: u16 = 7411;

/// Configuration of the `vault` process.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Health endpoints address. Loopback by default: exposing the process
    /// is an explicit decision.
    pub listen: SocketAddr,
    /// gRPC (mTLS) address. Loopback by default.
    pub grpc_listen: SocketAddr,
    /// Serve only paired Custody TLS operations and signed Custody usage grants on gRPC.
    pub custody_rpc_only: bool,
    /// The organization this vault serves (certificates, policies, admins).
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
    /// Turns TLS to Postgres off. Only for a local development database.
    pub disable_tls_for_local_dev: bool,
    /// Pool size.
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url_file: None,
            ca_cert: None,
            disable_tls_for_local_dev: false,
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

/// How changes are approved.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApprovalsConfig {
    /// Distinct administrators, other than the proposer, that must approve
    /// a change (at least 1). Must match the console's quorum.
    pub required: usize,
    /// `WebAuthn` relying party id the console registered the passkeys
    /// for. Empty means no change can be approved.
    pub rp_id: String,
    /// Accepted `WebAuthn` origins (the console's public origin).
    pub origins: Vec<String>,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            required: 2,
            rp_id: String::new(),
            origins: Vec::new(),
        }
    }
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
        if self.approvals.required == 0 {
            return Err(ConfigError::Invalid("approvals.required"));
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
        // The passkeys are registered and approved for the console's origin, and
        // the apply-time check verifies them against these settings. When the
        // settings are present they must name that origin; with none (no change
        // can be approved) there is nothing to compare.
        if let Some(custody) = &self.custody {
            let host = url::Url::parse(&custody.console_origin)
                .ok()
                .and_then(|origin| origin.host_str().map(str::to_owned));
            if !self.approvals.rp_id.is_empty()
                && host.as_deref() != Some(self.approvals.rp_id.as_str())
            {
                return Err(ConfigError::Invalid("approvals.rp_id"));
            }
            if !self.approvals.origins.is_empty()
                && !self.approvals.origins.contains(&custody.console_origin)
            {
                return Err(ConfigError::Invalid("approvals.origins"));
            }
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

    #[test]
    fn defaults_are_secure_and_valid() {
        let c = Config::default();
        assert!(c.listen.ip().is_loopback());
        assert!(c.grpc_listen.ip().is_loopback());
        assert!(!c.database.disable_tls_for_local_dev);
        assert_eq!(c.approvals.required, 2);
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
    fn approval_settings_must_name_the_console_origin_when_present() {
        let mut config: Config = toml::from_str(
            r#"
            [custody]
            database_url_file = "/test/database-url"
            kek_path = "/test/wrapping-key"
            kek_id = "fbb33842-0676-49ed-82e5-716201c442db"
            cert_path = "/test/custody.pem"
            key_path = "/test/custody.key"
            console_origin = "https://console.example.test"
            public_origin = "https://vault.example.test"
            "#,
        )
        .unwrap();
        // Absent settings: nothing to compare.
        assert!(config.validate().is_ok());
        config.approvals.rp_id = "console.example.test".to_owned();
        config.approvals.origins = vec!["https://console.example.test".to_owned()];
        assert!(config.validate().is_ok());

        let mut other_host = config.clone();
        other_host.approvals.rp_id = "vault.example.test".to_owned();
        assert!(matches!(
            other_host.validate(),
            Err(ConfigError::Invalid("approvals.rp_id"))
        ));
        let mut other_origin = config.clone();
        other_origin.approvals.origins = vec!["https://vault.example.test".to_owned()];
        assert!(matches!(
            other_origin.validate(),
            Err(ConfigError::Invalid("approvals.origins"))
        ));
        // A parent domain is not the host: the RP id must be the console's host.
        let mut parent = config.clone();
        parent.approvals.rp_id = "example.test".to_owned();
        assert!(matches!(
            parent.validate(),
            Err(ConfigError::Invalid("approvals.rp_id"))
        ));
        // Each setting is checked on its own when only one is present.
        let mut only_origins = config;
        only_origins.approvals.rp_id.clear();
        assert!(only_origins.validate().is_ok());
        only_origins.approvals.origins = vec!["https://other.example.test".to_owned()];
        assert!(matches!(
            only_origins.validate(),
            Err(ConfigError::Invalid("approvals.origins"))
        ));
    }

    #[test]
    fn custody_requires_its_own_address_when_grpc_is_configured() {
        let mut config: Config = toml::from_str(
            r#"
            [custody]
            database_url_file = "/test/database-url"
            kek_path = "/test/wrapping-key"
            kek_id = "fbb33842-0676-49ed-82e5-716201c442db"
            cert_path = "/test/custody.pem"
            key_path = "/test/custody.key"
            console_origin = "https://console.example.test"
            public_origin = "https://vault.example.test"
            "#,
        )
        .unwrap();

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
    fn the_custody_pool_size_must_be_between_one_and_one_hundred() {
        let mut config: Config = toml::from_str(
            r#"
            [custody]
            database_url_file = "/test/database-url"
            kek_path = "/test/wrapping-key"
            kek_id = "fbb33842-0676-49ed-82e5-716201c442db"
            cert_path = "/test/custody.pem"
            key_path = "/test/custody.key"
            console_origin = "https://console.example.test"
            public_origin = "https://vault.example.test"
            "#,
        )
        .unwrap();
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
    fn invalid_values_are_rejected() {
        let c = Config {
            organization: "Acme Corp".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err());
        let c = Config {
            approvals: ApprovalsConfig {
                required: 0,
                ..ApprovalsConfig::default()
            },
            ..Config::default()
        };
        assert!(c.validate().is_err());
        assert!(matches!(
            Config::default().database_url(),
            Err(ConfigError::Missing(_))
        ));
    }
}
