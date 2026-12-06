//! The contents of `sinete.toml` as the binary reads them: the top-level
//! settings, the process tables, the checks that span tables, and the errors
//! an old file gets.
//!
//! The keys that more than one process reads live at the top level, once:
//!
//! - `public_origin`, the installation's one public HTTPS origin. The
//!   `WebAuthn` relying party id is its host.
//! - `[login]`, the OIDC policy file and the identity provider's CA bundle.
//! - `[unsafe]`, every switch that weakens a security property. All are off,
//!   and nothing else in the file turns these behaviours on.
//!
//! The process tables (`[vault]`, `[edge]`, `[console]`) hold only what their
//! process reads. A key that is not listed is refused, and a key that an
//! earlier release had is refused with the key that replaces it.

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::{Scope, admin};

/// The file read when no `--config` or `SINETE_CONFIG` names one.
const DEFAULT_FILE: &str = "sinete.toml";

/// The `[unsafe]` table: every switch that weakens a security property.
///
/// All switches are off by default, and a key that is not listed here is
/// refused. [`Config::warn_unsafe`] logs one warning line for each switch that
/// is on when a process starts.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Unsafe {
    /// Connect to Postgres without TLS. Only for a disposable database on a
    /// local development network. The owner commands take the same decision
    /// from their `--disable-tls-for-local-dev` option.
    database_tls_disabled: bool,
    /// Let the Vault's requests to the identity provider reach loopback and
    /// private addresses (10/8, 172.16/12, 192.168/16, CGNAT, IPv6
    /// unique-local). Link-local addresses (the metadata service) and the
    /// other refused ranges stay refused. For an identity provider inside the
    /// cluster or on a private network.
    private_idp_addresses: bool,
    /// Serve the console over plain HTTP on loopback, at
    /// `http://localhost:<console.listen port>`, for development.
    console_http_loopback: bool,
}

impl Unsafe {
    /// One warning line for each switch that is on, naming the switch.
    pub(crate) fn warnings(self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.database_tls_disabled {
            lines.push(
                "unsafe.database_tls_disabled is on: connections to Postgres are not encrypted"
                    .to_owned(),
            );
        }
        if self.private_idp_addresses {
            lines.push(
                "unsafe.private_idp_addresses is on: requests to the identity provider may reach loopback and private addresses"
                    .to_owned(),
            );
        }
        if self.console_http_loopback {
            lines.push(
                "unsafe.console_http_loopback is on: the console accepts plain HTTP on loopback"
                    .to_owned(),
            );
        }
        lines
    }
}

/// Contents of `sinete.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Config {
    /// The installation's one public HTTPS origin, such as
    /// `https://sinete.example.com`: scheme, host and an optional non-default
    /// port. The `WebAuthn` relying party id is its host, so passkeys stay valid
    /// as long as the host does. The gateway's `PUBLIC_HOST` and
    /// `PUBLIC_AUTHORITY` are derived from the same value by the chart and by
    /// Compose.
    public_origin: Option<String>,
    /// Sign-in through the installation's identity provider.
    login: Option<sinete_vault::LoginConfig>,
    /// The switches that weaken security. All off.
    #[serde(rename = "unsafe")]
    unsafe_switches: Unsafe,
    /// The `vault` process.
    pub(crate) vault: sinete_vault::Config,
    /// The `edge` process.
    pub(crate) edge: sinete_portal::Config,
    /// The `console` process, started only when this table is present.
    pub(crate) console: Option<sinete_site::Config>,
    /// The databases the console and the edge connect to.
    pub(crate) database: admin::DatabaseConfig,
    /// The console's identity on the internal Vault channel.
    pub(crate) console_services: Option<admin::ConsoleServices>,
    /// The edge's identity on the internal Vault channel, and its audit key.
    pub(crate) edge_services: Option<admin::EdgeServices>,
}

/// Keys that earlier releases had, with what replaces each. A file that still
/// has one fails to load with this text. A path through an array of tables
/// names the table as `name[]`.
const REMOVED_KEYS: &[(&str, &str)] = &[
    (
        "database.disable_tls_for_local_dev",
        "set unsafe.database_tls_disabled",
    ),
    (
        "vault.database.disable_tls_for_local_dev",
        "set unsafe.database_tls_disabled",
    ),
    (
        "vault.custody.disable_database_tls_for_local_dev",
        "set unsafe.database_tls_disabled",
    ),
    (
        "vault.custody.allow_private_addresses",
        "set unsafe.private_idp_addresses",
    ),
    (
        "console.allow_insecure_loopback",
        "set unsafe.console_http_loopback",
    ),
    ("console.origin", "set the top-level public_origin"),
    (
        "vault.custody.console_origin",
        "set the top-level public_origin",
    ),
    (
        "vault.custody.public_origin",
        "set the top-level public_origin",
    ),
    (
        "console.vault_origin",
        "removed: the Vault is served on public_origin, there is no second host",
    ),
    (
        "vault.approvals.rp_id",
        "removed: the relying party id is the host of public_origin",
    ),
    (
        "vault.approvals.origins",
        "removed: the only origin is public_origin",
    ),
    (
        "vault.custody.oidc_config_file",
        "set login.policy_file in the top-level [login] table",
    ),
    (
        "vault.custody.oidc_ca_file",
        "set login.ca_file in the top-level [login] table",
    ),
    (
        "console_services.kek_file",
        "removed: the console has no audit key",
    ),
    (
        "edge.proxy.apps[].legacy_tls",
        "removed: the edge has no connector for TLS renegotiation",
    ),
    (
        "console.sso_only",
        "removed: the console always signs in through the Vault",
    ),
    (
        "console.session_source",
        "removed: the console always reads sessions from the Vault",
    ),
];

/// The keys of `table` that earlier releases had, as `(path, replacement)`.
fn removed_keys(table: &toml::Table) -> Vec<(&'static str, &'static str)> {
    fn has(value: &toml::Value, path: &[&str]) -> bool {
        let Some((first, rest)) = path.split_first() else {
            return true;
        };
        let (key, array) = match first.strip_suffix("[]") {
            Some(key) => (key, true),
            None => (*first, false),
        };
        let Some(next) = value.get(key) else {
            return false;
        };
        match (array, next.as_array()) {
            (true, Some(items)) => items.iter().any(|item| has(item, rest)),
            (true, None) => false,
            (false, _) => has(next, rest),
        }
    }

    let root = toml::Value::Table(table.clone());
    REMOVED_KEYS
        .iter()
        .filter(|(path, _)| has(&root, &path.split('.').collect::<Vec<_>>()))
        .copied()
        .collect()
}

impl Config {
    /// Reads the configuration file.
    ///
    /// A file named by `--config` or `SINETE_CONFIG` must exist. Without one,
    /// `sinete.toml` in the working directory is read if it exists, and secure
    /// defaults apply if it does not.
    pub(crate) fn load(explicit: Option<&Path>) -> Result<Self> {
        let path = explicit.unwrap_or_else(|| Path::new(DEFAULT_FILE));
        match std::fs::read_to_string(path) {
            Ok(text) => {
                Self::parse(&text).with_context(|| format!("invalid config {}", path.display()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => {
                Ok(Self::default())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "the configuration file {} does not exist (named by --config or SINETE_CONFIG)",
                path.display()
            ),
            Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    /// Parses the text of a configuration file and checks what spans tables.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let table: toml::Table = toml::from_str(text)?;
        let removed = removed_keys(&table);
        if !removed.is_empty() {
            let lines: String = removed
                .iter()
                .map(|(key, replacement)| format!("\n  {key}: {replacement}"))
                .collect();
            bail!("the file has keys that were removed:{lines}");
        }
        let mut config: Self = toml::from_str(text)?;
        config.finish(&table)?;
        Ok(config)
    }

    /// Checks the top-level settings and copies them to the tables of the
    /// processes that read them.
    fn finish(&mut self, table: &toml::Table) -> Result<()> {
        if let Some(origin) = &self.public_origin {
            check_public_origin(origin, self.unsafe_switches.console_http_loopback)?;
        }
        self.vault.installation = sinete_vault::Installation {
            public_origin: self.public_origin.clone(),
            login: self.login.clone(),
            database_tls_disabled: self.unsafe_switches.database_tls_disabled,
            private_idp_addresses: self.unsafe_switches.private_idp_addresses,
        };
        if let Some(console) = &mut self.console {
            console.origin.clone_from(&self.public_origin);
            console.allow_insecure_loopback = self.unsafe_switches.console_http_loopback;
        }
        self.database.tls_disabled = self.unsafe_switches.database_tls_disabled;
        self.check_quorum(table)
    }

    /// The Vault's quorum and the console's must be equal when one file holds
    /// both. A file with only one of them is checked by that process.
    fn check_quorum(&self, table: &toml::Table) -> Result<()> {
        let required = table
            .get("vault")
            .and_then(|vault| vault.get("approvals"))
            .and_then(|approvals| approvals.get("required"))
            .and_then(toml::Value::as_integer);
        let quorum = self
            .console
            .as_ref()
            .and_then(|console| console.usage_approval_quorum);
        match (required, quorum) {
            (Some(required), Some(quorum)) if required != i64::from(quorum) => bail!(
                "vault.approvals.required ({required}) and console.usage_approval_quorum ({quorum}) must be equal"
            ),
            _ => Ok(()),
        }
    }

    /// Fails when two listeners of the processes `scope` starts would bind the
    /// same address.
    pub(crate) fn check_listeners(&self, scope: Scope) -> Result<()> {
        let mut listeners: Vec<(&'static str, SocketAddr)> = Vec::new();
        if matches!(scope, Scope::All | Scope::Vault) {
            listeners.extend(self.vault.listeners());
        }
        if matches!(scope, Scope::All | Scope::Edge) {
            listeners.extend(self.edge.listeners());
        }
        if matches!(scope, Scope::All | Scope::Console)
            && let Some(console) = &self.console
        {
            listeners.push(("console.listen", console.listen));
        }
        for (index, (first, first_address)) in listeners.iter().enumerate() {
            for (second, second_address) in &listeners[index + 1..] {
                if same_listener(*first_address, *second_address) {
                    bail!("{first} and {second} listen on the same address ({first_address})");
                }
            }
        }
        Ok(())
    }

    /// Logs one warning line for each `[unsafe]` switch that is on.
    pub(crate) fn warn_unsafe(&self) {
        for line in self.unsafe_switches.warnings() {
            tracing::warn!("{line}");
        }
    }
}

/// Whether two listeners would try to bind the same port on addresses that
/// overlap. Port 0 asks the system for a free port and never collides.
fn same_listener(first: SocketAddr, second: SocketAddr) -> bool {
    first.port() != 0
        && first.port() == second.port()
        && (first.ip() == second.ip()
            || first.ip().is_unspecified()
            || second.ip().is_unspecified())
}

/// Checks `public_origin`: a canonical `https` origin, or `http://localhost`
/// with `unsafe.console_http_loopback`.
fn check_public_origin(value: &str, http_loopback: bool) -> Result<()> {
    let invalid = || {
        anyhow::anyhow!(
            "public_origin must be a canonical origin, https://host with an optional port and nothing else (http://localhost:<port> only with unsafe.console_http_loopback)"
        )
    };
    let url = url::Url::parse(value).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?;
    let loopback_http = http_loopback && url.scheme() == "http" && host == "localhost";
    if (url.scheme() != "https" && !loopback_http)
        || url.port() == Some(0)
        || url.origin().ascii_serialization() != value
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A file that is valid in every table.
    const VALID: &str = r#"
        public_origin = "https://sinete.example.test"

        [login]
        policy_file = "/etc/sinete/oidc.toml"
        ca_file = "/etc/sinete/idp-ca.pem"

        [vault]
        listen = "127.0.0.1:7401"

        [console]
        listen = "127.0.0.1:7403"
    "#;

    fn error(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn a_valid_file_copies_the_top_level_settings_to_the_processes() {
        let config = Config::parse(&format!(
            "{VALID}\n[unsafe]\nprivate_idp_addresses = true\ndatabase_tls_disabled = true"
        ))
        .unwrap();
        let installation = &config.vault.installation;
        assert_eq!(
            installation.public_origin.as_deref(),
            Some("https://sinete.example.test")
        );
        assert_eq!(
            installation
                .login
                .as_ref()
                .map(|login| login.policy_file.as_path()),
            Some(Path::new("/etc/sinete/oidc.toml"))
        );
        assert!(installation.private_idp_addresses && installation.database_tls_disabled);
        let console = config.console.as_ref().unwrap();
        assert_eq!(
            console.origin.as_deref(),
            Some("https://sinete.example.test")
        );
        assert!(!console.allow_insecure_loopback);
        assert!(config.database.tls_disabled);
        assert_eq!(
            config.public_origin.as_deref(),
            Some("https://sinete.example.test")
        );
        // The relying party is the host of the origin, as `approvals.rp_id` was.
        assert_eq!(config.vault.relying_party().id, "sinete.example.test");
    }

    #[test]
    fn an_empty_file_is_secure_defaults() {
        let config = Config::parse("").unwrap();
        assert!(config.console.is_none());
        assert!(config.vault.listen.ip().is_loopback());
        assert_eq!(config.unsafe_switches, Unsafe::default());
        assert!(config.unsafe_switches.warnings().is_empty());
    }

    #[test]
    fn a_named_configuration_file_must_exist() {
        let missing = std::env::temp_dir().join(format!("sinete-missing-{}.toml", uuid_like()));
        let message = Config::load(Some(&missing)).unwrap_err().to_string();
        assert!(message.contains("does not exist"), "{message}");
        assert!(message.contains("--config or SINETE_CONFIG"), "{message}");
        assert!(
            message.contains(&missing.display().to_string()),
            "{message}"
        );
    }

    #[test]
    fn a_named_file_is_read_and_the_default_file_may_be_absent() {
        let path = std::env::temp_dir().join(format!("sinete-named-{}.toml", uuid_like()));
        std::fs::write(&path, VALID).unwrap();
        let config = Config::load(Some(&path)).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(config.console.is_some());
        // Without a name, a missing `sinete.toml` means defaults. The test
        // directory of the crate has none.
        let default = Config::load(None);
        assert!(default.is_ok() || Path::new(DEFAULT_FILE).exists());
    }

    /// A unique suffix for a file name.
    fn uuid_like() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        format!("{nanos}-{}", std::process::id())
    }

    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        for text in [
            "lsiten = 1",
            "[vault]\nlisten = \"127.0.0.1:1\"\nlsiten = 1",
            "[edge]\nlisten = \"127.0.0.1:1\"\nlsiten = 1",
            "[console]\nlsiten = 1",
            "[login]\npolicy_file = \"/p\"\nversion = 1",
            "[unsafe]\ndatabase_tls_disable = true",
            "[database]\nconsole_url_file = \"/u\"\nextra = 1",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_unsafe_table_refuses_unknown_keys_and_every_switch_is_off_by_default() {
        let error = error("[unsafe]\nallow_private_addresses = true");
        assert!(error.contains("unknown field"), "{error}");
        assert!(error.contains("allow_private_addresses"), "{error}");
        let config = Config::parse("[unsafe]").unwrap();
        assert_eq!(config.unsafe_switches, Unsafe::default());
    }

    #[test]
    fn each_unsafe_switch_that_is_on_produces_one_warning_naming_it() {
        let all = Config::parse(
            "[unsafe]\ndatabase_tls_disabled = true\nprivate_idp_addresses = true\nconsole_http_loopback = true",
        );
        // The loopback switch needs a loopback origin to be used, but the table
        // alone is valid.
        let lines = all.unwrap().unsafe_switches.warnings();
        assert_eq!(lines.len(), 3);
        for (line, name) in lines.iter().zip([
            "unsafe.database_tls_disabled",
            "unsafe.private_idp_addresses",
            "unsafe.console_http_loopback",
        ]) {
            assert!(line.contains(name), "{line}");
        }
        let one = Config::parse("[unsafe]\nprivate_idp_addresses = true").unwrap();
        assert_eq!(one.unsafe_switches.warnings().len(), 1);
    }

    #[test]
    fn nothing_else_turns_an_unsafe_behaviour_on() {
        // Every key that used to carry one of the three behaviours is refused,
        // and each refusal names the switch that replaces it.
        for (text, replacement) in [
            (
                "[database]\ndisable_tls_for_local_dev = true",
                "unsafe.database_tls_disabled",
            ),
            (
                "[vault.database]\ndisable_tls_for_local_dev = true",
                "unsafe.database_tls_disabled",
            ),
            (
                "[vault.custody]\ndisable_database_tls_for_local_dev = true",
                "unsafe.database_tls_disabled",
            ),
            (
                "[vault.custody]\nallow_private_addresses = true",
                "unsafe.private_idp_addresses",
            ),
            (
                "[console]\nallow_insecure_loopback = true",
                "unsafe.console_http_loopback",
            ),
        ] {
            let error = error(text);
            assert!(error.contains("were removed"), "{error}");
            assert!(error.contains(replacement), "{text}: {error}");
        }
    }

    #[test]
    fn every_removed_key_fails_with_the_key_that_replaces_it() {
        let samples: BTreeMap<&str, &str> = BTreeMap::from([
            (
                "database.disable_tls_for_local_dev",
                "[database]\ndisable_tls_for_local_dev = true",
            ),
            (
                "vault.database.disable_tls_for_local_dev",
                "[vault.database]\ndisable_tls_for_local_dev = true",
            ),
            (
                "vault.custody.disable_database_tls_for_local_dev",
                "[vault.custody]\ndisable_database_tls_for_local_dev = true",
            ),
            (
                "vault.custody.allow_private_addresses",
                "[vault.custody]\nallow_private_addresses = true",
            ),
            (
                "console.allow_insecure_loopback",
                "[console]\nallow_insecure_loopback = true",
            ),
            (
                "console.origin",
                "[console]\norigin = \"https://c.example.test\"",
            ),
            (
                "vault.custody.console_origin",
                "[vault.custody]\nconsole_origin = \"https://c.example.test\"",
            ),
            (
                "vault.custody.public_origin",
                "[vault.custody]\npublic_origin = \"https://c.example.test\"",
            ),
            (
                "console.vault_origin",
                "[console]\nvault_origin = \"https://v.example.test\"",
            ),
            (
                "vault.approvals.rp_id",
                "[vault.approvals]\nrp_id = \"c.example.test\"",
            ),
            (
                "vault.approvals.origins",
                "[vault.approvals]\norigins = [\"https://c.example.test\"]",
            ),
            (
                "vault.custody.oidc_config_file",
                "[vault.custody]\noidc_config_file = \"/p\"",
            ),
            (
                "vault.custody.oidc_ca_file",
                "[vault.custody]\noidc_ca_file = \"/c\"",
            ),
            (
                "console_services.kek_file",
                "[console_services]\nkek_file = \"/k\"",
            ),
            (
                "edge.proxy.apps[].legacy_tls",
                "[[edge.proxy.apps]]\nhost = \"a.example\"\nid = \"x/y\"\nlegacy_tls = true",
            ),
            ("console.sso_only", "[console]\nsso_only = true"),
            (
                "console.session_source",
                "[console]\nsession_source = \"vault\"",
            ),
        ]);
        for (key, replacement) in REMOVED_KEYS {
            let text = samples
                .get(key)
                .unwrap_or_else(|| panic!("no sample for {key}"));
            let error = error(text);
            assert!(error.contains(key), "{key}: {error}");
            assert!(error.contains(replacement), "{key}: {error}");
        }
        assert_eq!(samples.len(), REMOVED_KEYS.len());
    }

    #[test]
    fn several_removed_keys_are_all_reported_at_once() {
        let error = error(
            "[console]\norigin = \"https://c.example.test\"\n[vault.approvals]\nrp_id = \"c.example.test\"",
        );
        assert!(error.contains("console.origin"), "{error}");
        assert!(error.contains("vault.approvals.rp_id"), "{error}");
    }

    #[test]
    fn public_origin_is_a_canonical_https_origin() {
        for good in [
            "https://sinete.example.test",
            "https://sinete.example.test:8443",
            "https://console.localhost:7443",
        ] {
            assert!(
                Config::parse(&format!("public_origin = \"{good}\"")).is_ok(),
                "{good}"
            );
        }
        for bad in [
            "http://sinete.example.test",
            "https://sinete.example.test/",
            "https://sinete.example.test/path",
            "https://sinete.example.test:443",
            "https://sinete.example.test:0",
            "https://user@sinete.example.test",
            "https://sinete.example.test?x=1",
            "https://SINETE.example.test",
            "sinete.example.test",
            "",
        ] {
            let error = error(&format!("public_origin = \"{bad}\""));
            assert!(error.contains("public_origin"), "{bad}: {error}");
        }
    }

    #[test]
    fn plain_http_localhost_needs_the_unsafe_switch() {
        let origin = "public_origin = \"http://localhost:7403\"";
        assert!(error(origin).contains("unsafe.console_http_loopback"));
        let config = Config::parse(&format!(
            "{origin}\n[unsafe]\nconsole_http_loopback = true\n[console]"
        ))
        .unwrap();
        assert!(config.console.unwrap().allow_insecure_loopback);
        // The switch does not admit any other http origin.
        let other =
            "public_origin = \"http://example.test\"\n[unsafe]\nconsole_http_loopback = true";
        assert!(Config::parse(other).is_err());
    }

    #[test]
    fn the_quorums_must_be_equal_when_one_file_holds_both() {
        let console = |quorum: u8| format!("[console]\nusage_approval_quorum = {quorum}");
        let vault = |required: u8| format!("[vault.approvals]\nrequired = {required}");
        assert!(Config::parse(&format!("{}\n{}", vault(2), console(2))).is_ok());
        let error = error(&format!("{}\n{}", vault(3), console(2)));
        assert_eq!(
            error,
            "vault.approvals.required (3) and console.usage_approval_quorum (2) must be equal"
        );
        // A file with one side only is checked by the process that reads it.
        assert!(Config::parse(&console(5)).is_ok());
        assert!(Config::parse(&vault(5)).is_ok());
    }

    fn scope_error(text: &str, scope: Scope) -> String {
        Config::parse(text)
            .unwrap()
            .check_listeners(scope)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn listeners_of_one_process_must_not_share_an_address() {
        let vault = "[vault]\nlisten = \"127.0.0.1:7401\"\ngrpc_listen = \"127.0.0.1:7401\"\n\
                     [vault.database]\nurl_file = \"/d\"";
        assert_eq!(
            scope_error(vault, Scope::Vault),
            "vault.listen and vault.grpc_listen listen on the same address (127.0.0.1:7401)"
        );
        let edge = "[edge]\nlisten = \"127.0.0.1:7402\"\n[edge.proxy]\nlisten = \"0.0.0.0:7402\"\n\
                    ca = { cert = \"c\", key = \"k\" }\n\
                    client_auth = { kind = \"insecure_dev\", device_id = \"d\" }";
        assert_eq!(
            scope_error(edge, Scope::Edge),
            "edge.listen and edge.proxy.listen listen on the same address (127.0.0.1:7402)"
        );
        let custody = "[vault]\nlisten = \"127.0.0.1:7401\"\n[vault.custody]\n\
                       listen = \"127.0.0.1:7445\"\nhealth_listen = \"127.0.0.1:7445\"\n\
                       database_url_file = \"/d\"\nkek_path = \"/k\"\n\
                       kek_id = \"fbb33842-0676-49ed-82e5-716201c442db\"\n\
                       cert_path = \"/c\"\nkey_path = \"/k\"\ngateway_client_ca = \"/g\"";
        assert_eq!(
            scope_error(custody, Scope::Vault),
            "vault.custody.listen and vault.custody.health_listen listen on the same address (127.0.0.1:7445)"
        );
    }

    #[test]
    fn listeners_of_different_processes_collide_only_under_all() {
        let text = "[vault]\nlisten = \"127.0.0.1:7500\"\n[edge]\nlisten = \"127.0.0.1:7500\"\n\
                    [console]\nlisten = \"127.0.0.1:7403\"";
        let config = Config::parse(text).unwrap();
        assert!(config.check_listeners(Scope::Vault).is_ok());
        assert!(config.check_listeners(Scope::Edge).is_ok());
        assert_eq!(
            config.check_listeners(Scope::All).unwrap_err().to_string(),
            "vault.listen and edge.listen listen on the same address (127.0.0.1:7500)"
        );
        let console =
            "[vault]\nlisten = \"127.0.0.1:7403\"\n[console]\nlisten = \"127.0.0.1:7403\"";
        assert_eq!(
            Config::parse(console)
                .unwrap()
                .check_listeners(Scope::All)
                .unwrap_err()
                .to_string(),
            "vault.listen and console.listen listen on the same address (127.0.0.1:7403)"
        );
        // The shipped defaults do not collide.
        assert!(
            Config::parse("[console]")
                .unwrap()
                .check_listeners(Scope::All)
                .is_ok()
        );
    }

    #[test]
    fn an_unspecified_address_collides_with_any_address_on_its_port_and_port_zero_never() {
        let address = |text: &str| text.parse::<SocketAddr>().unwrap();
        assert!(same_listener(
            address("0.0.0.0:80"),
            address("127.0.0.1:80")
        ));
        assert!(same_listener(address("127.0.0.1:80"), address("[::]:80")));
        assert!(!same_listener(
            address("127.0.0.1:80"),
            address("127.0.0.2:80")
        ));
        assert!(!same_listener(address("0.0.0.0:80"), address("0.0.0.0:81")));
        assert!(!same_listener(address("0.0.0.0:0"), address("0.0.0.0:0")));
    }
}
