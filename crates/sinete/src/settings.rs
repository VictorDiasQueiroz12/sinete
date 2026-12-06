//! The contents of `sinete.toml` as the binary reads them: the top-level
//! settings, the process tables and the checks that span tables.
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
//! process reads. A key that is not listed is refused as an unknown field.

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
/// refused. [`Config::unsafe_warnings`] gives one warning line for each switch that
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
}

impl Unsafe {
    /// One warning line for each switch that is on and that the process of
    /// `scope` reads, naming the switch. The processes that serve connect to
    /// Postgres; only the Vault talks to the identity provider. The parent of
    /// `sinete all` reads neither, and each child warns for itself.
    pub(crate) fn warnings(self, scope: Scope) -> Vec<String> {
        let mut lines = Vec::new();
        if self.database_tls_disabled
            && matches!(scope, Scope::Vault | Scope::Edge | Scope::Console)
        {
            lines.push(
                "unsafe.database_tls_disabled is on: connections to Postgres are not encrypted"
                    .to_owned(),
            );
        }
        if self.private_idp_addresses && scope == Scope::Vault {
            lines.push(
                "unsafe.private_idp_addresses is on: requests to the identity provider may reach loopback and private addresses"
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
        let mut config: Self = toml::from_str(text)?;
        config.finish(&table)?;
        Ok(config)
    }

    /// Checks the top-level settings and copies them to the tables of the
    /// processes that read them.
    fn finish(&mut self, table: &toml::Table) -> Result<()> {
        if let Some(origin) = &self.public_origin {
            check_public_origin(origin)?;
        }
        self.vault.installation = sinete_vault::Installation {
            public_origin: self.public_origin.clone(),
            login: self.login.clone(),
            database_tls_disabled: self.unsafe_switches.database_tls_disabled,
            private_idp_addresses: self.unsafe_switches.private_idp_addresses,
        };
        if let Some(console) = &mut self.console {
            console.origin.clone_from(&self.public_origin);
        }
        self.database.tls_disabled = self.unsafe_switches.database_tls_disabled;
        self.check_quorum(table)
    }

    /// The Vault's quorum and the console's must be equal when one file holds
    /// both. The Vault's value is its effective one: the default when the
    /// `[vault]` table does not set `approvals.required`. A file without a
    /// `[vault]` table is checked by the process that reads it.
    fn check_quorum(&self, table: &toml::Table) -> Result<()> {
        let quorum = self
            .console
            .as_ref()
            .and_then(|console| console.usage_approval_quorum);
        match quorum {
            Some(quorum)
                if table.contains_key("vault")
                    && self.vault.approvals.required != usize::from(quorum) =>
            {
                bail!(
                    "vault.approvals.required ({}) and console.usage_approval_quorum ({quorum}) must be equal",
                    self.vault.approvals.required
                )
            }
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

    /// The warning lines for the `[unsafe]` switches that are on and that the
    /// process of `scope` reads.
    pub(crate) fn unsafe_warnings(&self, scope: Scope) -> Vec<String> {
        self.unsafe_switches.warnings(scope)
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

/// Checks `public_origin` with the rule of the code that uses it: a canonical
/// `https` origin whose host is a DNS name (see
/// [`sinete_vault::check_public_origin`]).
fn check_public_origin(value: &str) -> Result<()> {
    sinete_vault::check_public_origin(value)?;
    Ok(())
}

#[cfg(test)]
mod tests {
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
        assert!(config.database.tls_disabled);
        assert_eq!(
            config.public_origin.as_deref(),
            Some("https://sinete.example.test")
        );
        // The relying party is the host of the origin.
        assert_eq!(config.vault.relying_party().id, "sinete.example.test");
    }

    #[test]
    fn an_empty_file_is_secure_defaults() {
        let config = Config::parse("").unwrap();
        assert!(config.console.is_none());
        assert!(config.vault.listen.ip().is_loopback());
        assert_eq!(config.unsafe_switches, Unsafe::default());
        for scope in [Scope::All, Scope::Vault, Scope::Edge, Scope::Console] {
            assert!(config.unsafe_warnings(scope).is_empty());
        }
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
    fn an_unknown_key_is_refused_in_every_table() {
        for text in [
            "unknown_key = 1",
            "[login]\npolicy_file = \"/p\"\nunknown_key = 1",
            "[unsafe]\nunknown_key = true",
            "[vault]\nunknown_key = 1",
            "[vault.database]\nunknown_key = 1",
            "[vault.tls]\nunknown_key = 1",
            "[vault.kek]\nunknown_key = 1",
            "[vault.approvals]\nunknown_key = 1",
            "[vault.custody]\nunknown_key = 1",
            "[edge]\nunknown_key = 1",
            "[edge.vault]\nunknown_key = 1",
            "[edge.proxy]\nunknown_key = 1",
            "[console]\nunknown_key = 1",
            "[database]\nunknown_key = 1",
            "[console_services]\nunknown_key = 1",
            "[edge_services]\nunknown_key = 1",
        ] {
            let error = error(text);
            assert!(error.contains("unknown field"), "{text}: {error}");
            assert!(error.contains("unknown_key"), "{text}: {error}");
        }
    }

    #[test]
    fn the_unsafe_table_refuses_unknown_keys_and_every_switch_is_off_by_default() {
        let error = error("[unsafe]\nunknown_key = true");
        assert!(error.contains("unknown field"), "{error}");
        assert!(error.contains("unknown_key"), "{error}");
        let config = Config::parse("[unsafe]").unwrap();
        assert_eq!(config.unsafe_switches, Unsafe::default());
    }

    #[test]
    fn each_unsafe_switch_that_is_on_produces_one_warning_naming_it() {
        let all =
            Config::parse("[unsafe]\ndatabase_tls_disabled = true\nprivate_idp_addresses = true");
        let lines = all.unwrap().unsafe_warnings(Scope::Vault);
        assert_eq!(lines.len(), 2);
        for (line, name) in lines.iter().zip([
            "unsafe.database_tls_disabled",
            "unsafe.private_idp_addresses",
        ]) {
            assert!(line.contains(name), "{line}");
        }
        let one = Config::parse("[unsafe]\nprivate_idp_addresses = true").unwrap();
        assert_eq!(one.unsafe_warnings(Scope::Vault).len(), 1);
        assert!(one.unsafe_warnings(Scope::Edge).is_empty());
        assert!(one.unsafe_warnings(Scope::Console).is_empty());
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
            "https://192.0.2.10",
            "https://192.0.2.10:8443",
            "https://[2001:db8::1]",
            "https://localhost",
            "https://localhost:7443",
            "https://sinete",
            "sinete.example.test",
            "",
        ] {
            let error = error(&format!("public_origin = \"{bad}\""));
            assert!(error.contains("public_origin"), "{bad}: {error}");
        }
    }

    #[test]
    fn plain_http_is_refused_whatever_the_host() {
        for origin in ["http://localhost:7403", "http://example.test"] {
            let error = error(&format!("public_origin = \"{origin}\""));
            assert!(error.contains("public_origin"), "{origin}: {error}");
        }
    }

    #[test]
    fn the_quorums_must_be_equal_when_one_file_holds_both() {
        let console = |quorum: u8| format!("[console]\nusage_approval_quorum = {quorum}");
        let vault = |required: u8| format!("[vault.approvals]\nrequired = {required}");
        assert!(Config::parse(&format!("{}\n{}", vault(2), console(2))).is_ok());
        let mismatch = error(&format!("{}\n{}", vault(3), console(2)));
        assert_eq!(
            mismatch,
            "vault.approvals.required (3) and console.usage_approval_quorum (2) must be equal"
        );
        // A `[vault]` table that does not set the quorum has the default, 2.
        assert!(Config::parse(&format!("[vault]\n{}", console(2))).is_ok());
        assert_eq!(
            error(&format!("[vault]\n{}", console(3))),
            "vault.approvals.required (2) and console.usage_approval_quorum (3) must be equal"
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
