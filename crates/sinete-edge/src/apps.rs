//! Applications: which portal hosts the proxy serves, and as what.
//!
//! Resolution is by exact host name (case-insensitive, one trailing dot
//! ignored). There are no wildcards and no suffix matching: a host that is
//! not configured is refused, so the edge never becomes an open proxy and
//! a certificate can never be used for a site outside the policy.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use rustls_pki_types::DnsName;

use crate::config::AppConfig;
use crate::signer::CertificateId;

/// Application id used by policies and the history, such as `br/ecac`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AppId(String);

impl AppId {
    /// Wraps an application id.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One application the proxy serves.
#[derive(Clone, Debug)]
pub struct Application {
    /// Application id.
    pub id: AppId,
    /// Normalized host name (lowercase, no trailing dot).
    pub host: String,
    /// Port browsers connect to and the portal listens on.
    pub port: u16,
    /// Address to dial instead of `host:port`, if any.
    pub connect_to: Option<String>,
    /// Certificate used for client authentication at the portal.
    pub certificate: CertificateId,
    /// The portal needs TLS 1.2 renegotiation (legacy connector).
    pub legacy_tls: bool,
}

/// Why a host could not be resolved or the registry could not be built.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// The host is not a configured application.
    #[error("host is not a configured application")]
    UnknownHost,
    /// The host is configured, but not on this port.
    #[error("port is not allowed for this application")]
    PortNotAllowed,
    /// A configured host is not a valid DNS name.
    #[error("invalid application host {0:?}")]
    InvalidHost(String),
    /// The same host is configured twice.
    #[error("duplicate application host {0:?}")]
    DuplicateHost(String),
    /// An application id is empty.
    #[error("empty application id for host {0:?}")]
    EmptyId(String),
}

/// Host to application map. Built once from configuration.
#[derive(Clone, Debug, Default)]
pub struct AppRegistry {
    by_host: HashMap<String, Arc<Application>>,
}

impl AppRegistry {
    /// Builds the registry from configured applications.
    ///
    /// # Errors
    ///
    /// Fails on an invalid or duplicate host, or an empty id.
    pub fn new(apps: impl IntoIterator<Item = AppConfig>) -> Result<Self, AppError> {
        let mut by_host = HashMap::new();
        for app in apps {
            let host =
                normalize_host(&app.host).ok_or_else(|| AppError::InvalidHost(app.host.clone()))?;
            if app.id.trim().is_empty() {
                return Err(AppError::EmptyId(host));
            }
            let application = Application {
                id: AppId::new(app.id),
                host: host.clone(),
                port: app.port,
                connect_to: app.connect_to,
                certificate: CertificateId::new(app.certificate),
                legacy_tls: app.legacy_tls,
            };
            if by_host
                .insert(host.clone(), Arc::new(application))
                .is_some()
            {
                return Err(AppError::DuplicateHost(host));
            }
        }
        Ok(Self { by_host })
    }

    /// Finds the application for `host:port`.
    ///
    /// # Errors
    ///
    /// [`AppError::UnknownHost`] if the host is not configured (exact match
    /// only), [`AppError::PortNotAllowed`] if the port differs.
    pub fn resolve(&self, host: &str, port: u16) -> Result<Arc<Application>, AppError> {
        let host = normalize_host(host).ok_or(AppError::UnknownHost)?;
        let app = self.by_host.get(&host).ok_or(AppError::UnknownHost)?;
        if app.port != port {
            return Err(AppError::PortNotAllowed);
        }
        Ok(Arc::clone(app))
    }

    /// Number of configured applications.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_host.len()
    }

    /// True if no application is configured (the proxy refuses everything).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_host.is_empty()
    }
}

/// Lowercases, drops one trailing dot and checks that the result is a DNS
/// name (not an IP address, not a wildcard).
fn normalize_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || host.contains('*') {
        return None;
    }
    DnsName::try_from(host.as_str()).ok()?;
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(host: &str, id: &str) -> AppConfig {
        AppConfig {
            host: host.into(),
            id: id.into(),
            port: 443,
            connect_to: None,
            certificate: "cert-1".into(),
            legacy_tls: false,
        }
    }

    fn registry() -> AppRegistry {
        AppRegistry::new([app("cav.receita.fazenda.gov.br", "br/ecac")]).unwrap()
    }

    #[test]
    fn resolves_exact_host_case_insensitively() {
        let r = registry();
        assert_eq!(
            r.resolve("cav.receita.fazenda.gov.br", 443)
                .unwrap()
                .id
                .as_str(),
            "br/ecac"
        );
        assert!(r.resolve("CAV.Receita.Fazenda.GOV.br", 443).is_ok());
        assert!(r.resolve("cav.receita.fazenda.gov.br.", 443).is_ok());
    }

    #[test]
    fn denies_unknown_hosts_and_suffixes() {
        let r = registry();
        for host in [
            "receita.fazenda.gov.br",
            "evil.cav.receita.fazenda.gov.br",
            "cav.receita.fazenda.gov.br.evil.example",
            "127.0.0.1",
            "",
            "*.receita.fazenda.gov.br",
        ] {
            assert!(
                matches!(r.resolve(host, 443), Err(AppError::UnknownHost)),
                "{host}"
            );
        }
    }

    #[test]
    fn denies_other_ports() {
        assert!(matches!(
            registry().resolve("cav.receita.fazenda.gov.br", 8443),
            Err(AppError::PortNotAllowed)
        ));
    }

    #[test]
    fn rejects_bad_configuration() {
        assert!(matches!(
            AppRegistry::new([app("a.example", "x"), app("A.example.", "y")]),
            Err(AppError::DuplicateHost(_))
        ));
        assert!(matches!(
            AppRegistry::new([app("*.example", "x")]),
            Err(AppError::InvalidHost(_))
        ));
        assert!(matches!(
            AppRegistry::new([app("10.0.0.1", "x")]),
            Err(AppError::InvalidHost(_))
        ));
        assert!(matches!(
            AppRegistry::new([app("a.example", " ")]),
            Err(AppError::EmptyId(_))
        ));
    }
}
