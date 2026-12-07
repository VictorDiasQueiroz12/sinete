//! Applications: which portal hosts the proxy serves, and as what.
//!
//! Resolution is by exact host name (case-insensitive, one trailing dot
//! ignored). There are no wildcards and no suffix matching: a host that is
//! not configured is refused, so the edge never becomes an open proxy and
//! a certificate can never be used for a site outside the policy.
//!
//! # Observation mode
//!
//! An application with `observation = true` is used to learn which hosts a
//! portal really needs (the pack lists come from such recordings). For that
//! application, and only for it, the edge:
//!
//! 1. serves its **listed** hosts exactly as in normal mode: same device
//!    and session checks, same recording (fail closed), the vault chooses
//!    and signs, and a vault denial still shows the block page;
//! 2. if the vault allows **no** certificate for a listed host, forwards
//!    the traffic without client authentication instead of showing the "no
//!    certificate" block page (nothing is signed, so nothing beyond what
//!    the vault allows happens);
//! 3. accepts `CONNECT` to an **unlisted** host that equals or is a
//!    subdomain of one of its `observe_domains` (instead of the "site not
//!    allowed" block page), and tunnels it recorded and forwarded, but never
//!    with a client certificate: the vault is never asked to sign for a host
//!    that is not listed. Such sessions are recorded with `listed = false`.
//!
//! What observation mode never relaxes: device mTLS, the session token, the
//! `Host` check inside a tunnel, the port check, request recording before
//! forwarding, upstream certificate verification, and every vault decision.
//! Hosts outside `observe_domains` are refused as usual.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use rustls_pki_types::DnsName;

use crate::config::AppConfig;

/// Id of a certificate held by the vault.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CertificateId(String);

impl CertificateId {
    /// Wraps a certificate id.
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

/// One application host the proxy serves.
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
    /// Restricts the application to this vault certificate, if set.
    pub certificate: Option<CertificateId>,
    /// Observation mode (see the [module docs](self)).
    pub observation: bool,
    /// False for an unlisted host tunneled in observation mode: such a
    /// tunnel never presents a client certificate.
    pub listed: bool,
    /// The portal asks for the client certificate through a TLS 1.2
    /// renegotiation after the first request. Never set on an unlisted host.
    pub renegotiates: bool,
    /// For a third-party resource host of an application (a pack's
    /// `passthrough_hosts`): the application's first listed host, against
    /// which the session is verified. Such a host never gets a client
    /// certificate and the vault is never asked to sign for it.
    pub passthrough_for: Option<String>,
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
    /// An observed domain is not a valid DNS name, or is set without
    /// `observation = true`.
    #[error("invalid observed domain {0:?}")]
    InvalidObservedDomain(String),
    /// A pass-through host names a target that is not a listed,
    /// non-pass-through host of the same application.
    #[error("invalid pass-through target {target:?} for host {host:?}")]
    InvalidPassthrough {
        /// The pass-through host.
        host: String,
        /// The host it claims to serve.
        target: String,
    },
}

/// An observed domain and the application it belongs to.
#[derive(Clone, Debug)]
struct Observed {
    domain: String,
    app: Arc<Application>,
}

/// Host to application map. Built once from configuration.
#[derive(Clone, Debug, Default)]
pub struct AppRegistry {
    by_host: HashMap<String, Arc<Application>>,
    observed: Vec<Observed>,
}

impl AppRegistry {
    /// Builds the registry from configured application hosts.
    ///
    /// # Errors
    ///
    /// Fails on an invalid or duplicate host, an empty id, or an invalid
    /// observed domain.
    pub fn new(apps: impl IntoIterator<Item = AppConfig>) -> Result<Self, AppError> {
        let mut by_host = HashMap::new();
        let mut observed: Vec<Observed> = Vec::new();
        for app in apps {
            let host =
                normalize_host(&app.host).ok_or_else(|| AppError::InvalidHost(app.host.clone()))?;
            if app.id.trim().is_empty() {
                return Err(AppError::EmptyId(host));
            }
            if !app.observation
                && let Some(domain) = app.observe_domains.first()
            {
                return Err(AppError::InvalidObservedDomain(domain.clone()));
            }
            let passthrough_for = match &app.passthrough_for {
                Some(first) => Some(
                    normalize_host(first).ok_or_else(|| AppError::InvalidHost(first.clone()))?,
                ),
                None => None,
            };
            let application = Arc::new(Application {
                id: AppId::new(app.id),
                host: host.clone(),
                port: app.port,
                connect_to: app.connect_to,
                certificate: app.certificate.map(CertificateId::new),
                observation: app.observation,
                listed: true,
                renegotiates: app.renegotiates,
                passthrough_for,
            });
            for domain in &app.observe_domains {
                let normalized = normalize_host(domain)
                    .ok_or_else(|| AppError::InvalidObservedDomain(domain.clone()))?;
                if !observed.iter().any(|o| o.domain == normalized) {
                    observed.push(Observed {
                        domain: normalized,
                        app: Arc::clone(&application),
                    });
                }
            }
            if by_host.insert(host.clone(), application).is_some() {
                return Err(AppError::DuplicateHost(host));
            }
        }
        // A pass-through host is verified as another host of its own
        // application: that host must exist, belong to the same application
        // and not be a pass-through host itself.
        for app in by_host.values() {
            let Some(target) = &app.passthrough_for else {
                continue;
            };
            let valid = by_host
                .get(target)
                .is_some_and(|t| t.id == app.id && t.passthrough_for.is_none());
            if !valid {
                return Err(AppError::InvalidPassthrough {
                    host: app.host.clone(),
                    target: target.clone(),
                });
            }
        }
        // Most specific (longest) domain first.
        observed.sort_by_key(|o| std::cmp::Reverse(o.domain.len()));
        Ok(Self { by_host, observed })
    }

    /// Finds the listed application for `host:port`.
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

    /// Like [`AppRegistry::resolve`], but an unlisted host under an observed
    /// domain resolves to an unlisted copy of the observing application
    /// (see the [module docs](self)), on that application's port.
    ///
    /// # Errors
    ///
    /// As [`AppRegistry::resolve`].
    pub fn route(&self, host: &str, port: u16) -> Result<Arc<Application>, AppError> {
        match self.resolve(host, port) {
            Err(AppError::UnknownHost) => {}
            other => return other,
        }
        let host = normalize_host(host).ok_or(AppError::UnknownHost)?;
        let observed = self
            .observed
            .iter()
            .find(|o| {
                host == o.domain
                    || host
                        .strip_suffix(o.domain.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            })
            .ok_or(AppError::UnknownHost)?;
        if observed.app.port != port {
            return Err(AppError::PortNotAllowed);
        }
        Ok(Arc::new(Application {
            id: observed.app.id.clone(),
            host,
            port,
            connect_to: None,
            certificate: None,
            observation: true,
            listed: false,
            renegotiates: false,
            passthrough_for: None,
        }))
    }

    /// Number of configured application hosts.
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
pub(crate) fn normalize_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || host.contains('*') {
        return None;
    }
    DnsName::try_from(host.as_str()).ok()?;
    // `DnsName` accepts dotted-quad text; an IP address is not a portal host.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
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
            certificate: None,
            observation: false,
            observe_domains: Vec::new(),
            renegotiates: false,
            passthrough_for: None,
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
            assert!(
                matches!(r.route(host, 443), Err(AppError::UnknownHost)),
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
        let mut not_observing = app("a.example", "x");
        not_observing.observe_domains = vec!["example".into()];
        assert!(matches!(
            AppRegistry::new([not_observing]),
            Err(AppError::InvalidObservedDomain(_))
        ));
    }

    #[test]
    fn a_pass_through_target_must_be_a_listed_host_of_the_same_application() {
        let third = |target: &str| {
            let mut a = app("captcha.third.example", "br/ecac");
            a.passthrough_for = Some(target.into());
            a
        };
        let own = || app("cav.receita.fazenda.gov.br", "br/ecac");
        // A listed host of the same application, in either order.
        let r = AppRegistry::new([own(), third("CAV.receita.fazenda.gov.br.")]).unwrap();
        assert_eq!(
            r.resolve("captcha.third.example", 443)
                .unwrap()
                .passthrough_for
                .as_deref(),
            Some("cav.receita.fazenda.gov.br")
        );
        assert!(AppRegistry::new([third("cav.receita.fazenda.gov.br"), own()]).is_ok());
        // Unknown target.
        assert!(matches!(
            AppRegistry::new([own(), third("nowhere.example")]),
            Err(AppError::InvalidPassthrough { .. })
        ));
        // A host of another application.
        let mut other = own();
        other.id = "br/other".into();
        assert!(matches!(
            AppRegistry::new([other, third("cav.receita.fazenda.gov.br")]),
            Err(AppError::InvalidPassthrough { .. })
        ));
        // Itself, or another pass-through host.
        assert!(matches!(
            AppRegistry::new([own(), third("captcha.third.example")]),
            Err(AppError::InvalidPassthrough { .. })
        ));
        let mut chained = app("img.third.example", "br/ecac");
        chained.passthrough_for = Some("captcha.third.example".into());
        assert!(matches!(
            AppRegistry::new([own(), third("cav.receita.fazenda.gov.br"), chained]),
            Err(AppError::InvalidPassthrough { .. })
        ));
    }

    #[test]
    fn observation_routes_only_observed_domains_without_certificate() {
        let mut observing = app("sso.acesso.gov.br", "br/govbr");
        observing.observation = true;
        observing.observe_domains = vec!["acesso.gov.br".into()];
        observing.certificate = Some("cert-1".into());
        let r =
            AppRegistry::new([observing, app("cav.receita.fazenda.gov.br", "br/ecac")]).unwrap();
        let listed = r.route("sso.acesso.gov.br", 443).unwrap();
        assert!(listed.listed && listed.observation);
        let unlisted = r.route("certificado.sso.acesso.gov.br", 443).unwrap();
        assert!(!unlisted.listed);
        assert_eq!(unlisted.id.as_str(), "br/govbr");
        assert!(unlisted.certificate.is_none());
        assert_eq!(unlisted.host, "certificado.sso.acesso.gov.br");
        assert!(r.route("acesso.gov.br", 443).is_ok());
        for host in ["evilacesso.gov.br", "gov.br", "acesso.gov.br.evil"] {
            assert!(
                matches!(r.route(host, 443), Err(AppError::UnknownHost)),
                "{host}"
            );
        }
        assert!(matches!(
            r.route("x.acesso.gov.br", 8443),
            Err(AppError::PortNotAllowed)
        ));
        // Exact resolution never observes.
        assert!(r.resolve("x.acesso.gov.br", 443).is_err());
    }
}
