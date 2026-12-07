use std::net::{Ipv4Addr, SocketAddr};

use serde::Deserialize;

use crate::{AuthError, CustodyGatewayConfig, TlsConfig};

/// Default port of the `console` process.
pub const DEFAULT_PORT: u16 = 7403;

/// Configuration of the `console` process, read from the `[console]` table of
/// `sinete.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Address to listen on. Loopback by default: exposing the process is an
    /// explicit decision.
    pub listen: SocketAddr,
    /// The installation's public origin, such as `https://console.example.com`.
    /// Not read from the `[console]` table: the `sinete` binary copies the
    /// top-level `public_origin` here. The hostname is the `WebAuthn` relying
    /// party ID. Without native TLS, an HTTPS origin requires a reverse proxy
    /// on the same host and a loopback listener.
    #[serde(skip)]
    pub origin: Option<String>,
    /// Server identity for native HTTPS, loaded at startup.
    pub tls: Option<TlsConfig>,
    /// The private Vault client: the A1 deletion, session, devices and approval
    /// endpoints. The Vault serves the A1 upload page and the sign-in routes on
    /// the console's own origin, behind the gateway. Required to serve the
    /// console UI.
    pub custody_gateway: Option<Box<CustodyGatewayConfig>>,
    /// Absolute path of an existing directory with a populated desktop-client
    /// release catalog. Without it the downloads page lists no release.
    pub release_cache_dir: Option<std::path::PathBuf>,
    /// Required Workspace approvals when submitting an A1 usage proposal, 1 to
    /// 10. Set to the Vault's quorum (`vault.approvals.required`) to enable
    /// submission in Custody.
    pub usage_approval_quorum: Option<u8>,
    /// Private mTLS Vault origin for applying signed certificate-use proposals.
    pub approval_vault_endpoint: Option<String>,
    /// Country or operator-maintained catalog of applications shown in use rules.
    pub application_pack: Option<std::path::PathBuf>,
    /// Pack applications the console offers in use rules, normally the same
    /// list the Edge and the Vault use. Defaults to every confirmed or active
    /// application in the pack. Every id must be in the pack, and none may repeat.
    pub application_ids: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            origin: None,
            tls: None,
            custody_gateway: None,
            release_cache_dir: None,
            usage_approval_quorum: None,
            approval_vault_endpoint: None,
            application_pack: None,
            application_ids: None,
        }
    }
}

/// Checks that `console.usage_approval_quorum`, when set, is 1 to 10.
pub(crate) fn validate_approval_quorum(config: &Config) -> Result<(), AuthError> {
    match config.usage_approval_quorum {
        Some(required) if !(1..=10).contains(&required) => Err(AuthError::ApprovalQuorum),
        _ => Ok(()),
    }
}

/// Checks `console.application_ids` against the pack the console loads:
/// each id must be in the pack and none may repeat.
pub(crate) fn validate_application_ids(config: &Config) -> Result<(), AuthError> {
    let Some(ids) = config.application_ids.as_deref() else {
        return Ok(());
    };
    let all = crate::usage::applications(config.application_pack.as_deref(), None)?;
    let mut seen = std::collections::HashSet::new();
    if ids
        .iter()
        .all(|id| seen.insert(id.as_str()) && crate::usage::application_name(&all, id).is_some())
    {
        Ok(())
    } else {
        Err(AuthError::ApplicationIds)
    }
}

/// Checks that `console.release_cache_dir`, when set, is an absolute path to an
/// existing directory.
pub(crate) fn validate_release_cache_dir(config: &Config) -> Result<(), AuthError> {
    match &config.release_cache_dir {
        Some(path) if !path.is_absolute() || !path.is_dir() => Err(AuthError::ReleaseCacheDir),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_key_and_a_missing_session_url_fail_at_parse_time() {
        let valid = "listen = \"127.0.0.1:7403\"";
        assert!(toml::from_str::<Config>(valid).is_ok());
        let error = toml::from_str::<Config>(&format!("{valid}\nunknown_key = 1"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unknown field") && error.contains("unknown_key"),
            "{error}"
        );
        let gateway = "[custody_gateway]\ndelete_url = \"https://vault.example.test/a1/delete\"\nca_path = \"ca.pem\"\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"";
        let error = toml::from_str::<Config>(&format!("{valid}\n{gateway}"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("session_url"), "{error}");
        assert!(
            toml::from_str::<Config>(&format!(
                "{valid}\n{gateway}\nsession_url = \"https://vault.example.test/internal/login/session\""
            ))
            .is_ok()
        );
    }

    #[test]
    fn listens_on_loopback_by_default() {
        assert!(Config::default().listen.ip().is_loopback());
    }

    #[test]
    fn the_release_cache_directory_must_be_absolute_and_exist() {
        let mut config = Config::default();
        assert!(validate_release_cache_dir(&config).is_ok());
        let existing = std::env::temp_dir();
        config.release_cache_dir = Some(existing.clone());
        assert!(validate_release_cache_dir(&config).is_ok());
        for bad in [
            std::path::PathBuf::from("relative/releases"),
            existing.join(format!("sinete-missing-{}", uuid::Uuid::now_v7())),
        ] {
            config.release_cache_dir = Some(bad);
            let error = validate_release_cache_dir(&config).unwrap_err();
            assert_eq!(
                error.to_string(),
                "console.release_cache_dir must be an absolute path to an existing directory"
            );
        }
        // A file is not a directory.
        let file = existing.join(format!("sinete-file-{}", uuid::Uuid::now_v7()));
        std::fs::write(&file, b"x").unwrap();
        config.release_cache_dir = Some(file.clone());
        assert!(validate_release_cache_dir(&config).is_err());
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn application_ids_must_be_a_subset_of_the_pack_without_repeats() {
        // The shipped pack is the default when no `application_pack` is set.
        let mut config = Config::default();
        assert!(validate_application_ids(&config).is_ok());
        let first = "br/ecac".to_owned();
        config.application_ids = Some(vec![first.clone()]);
        assert!(validate_application_ids(&config).is_ok());
        for bad in [
            vec![first.clone(), first],
            vec!["br/not-in-the-pack".to_owned()],
        ] {
            config.application_ids = Some(bad);
            let error = validate_application_ids(&config).unwrap_err();
            assert_eq!(
                error.to_string(),
                "console.application_ids must name each application of console.application_pack once"
            );
        }
    }

    #[test]
    fn the_approval_quorum_must_be_between_one_and_ten() {
        let mut config = Config::default();
        assert!(validate_approval_quorum(&config).is_ok());
        for good in [1, 2, 10] {
            config.usage_approval_quorum = Some(good);
            assert!(validate_approval_quorum(&config).is_ok(), "{good}");
        }
        for bad in [0, 11, 255] {
            config.usage_approval_quorum = Some(bad);
            let error = validate_approval_quorum(&config).unwrap_err();
            assert_eq!(
                error.to_string(),
                "console.usage_approval_quorum must be between 1 and 10",
                "{bad}"
            );
        }
    }
}
