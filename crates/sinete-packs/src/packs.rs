//! Country packs: data files (`packs/<id>/pack.toml`) listing the public
//! hosts of well-known portals, loaded into the [`AppRegistry`].
//!
//! A pack only *offers* applications. The edge serves an application from a
//! pack only if `[[edge.proxy.packs]]` names it in `applications`, and
//! entries marked `status = "draft"` (hosts not yet confirmed from public
//! documentation) are refused unless `include_draft = true`. If
//! `[edge].application_pack` is configured, an additional exact allowlist
//! limits the proxy to listed active or confirmed entries.
//!
//! Validation is strict: unknown fields, malformed ids, invalid or duplicate
//! hosts, a confirmed entry without a source, or an enabled id the pack does
//! not have are all errors, so a typo never silently disables a portal or
//! enables another.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::BasicConstraints;

use crate::apps::{self, AppError, AppRegistry, Application};
use crate::config::{AppConfig, PackRef};

const MAX_PACK_BYTES: usize = 1024 * 1024;

/// Why a pack could not be loaded or applied.
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    /// The pack file could not be read.
    #[error("cannot read pack {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The pack exceeds the maximum size.
    #[error("pack exceeds the 1 MiB size limit")]
    TooLarge,
    /// The pack is not valid TOML or has unknown fields.
    #[error("invalid pack: {0}")]
    Parse(#[from] toml::de::Error),
    /// The pack parses but breaks a rule.
    #[error("invalid pack {pack:?}: {reason}")]
    Invalid {
        /// The pack id (or path when the id itself is bad).
        pack: String,
        /// What is wrong.
        reason: String,
    },
    /// The resulting application list is invalid (for example a host that
    /// is also configured by hand).
    #[error("applications: {0}")]
    Apps(#[from] AppError),
}

/// Confirmation status of a pack entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackStatus {
    /// Hosts confirmed from public documentation (see `sources`).
    Confirmed,
    /// Hosts explicitly marked active in an operator-provided pack.
    Active,
    /// Hosts not yet confirmed; ignored unless explicitly included.
    Draft,
}

/// The holder-data OIDs of the country's certificate profile. Not used by
/// the edge yet; parsed so that the whole file is validated.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateProfile {
    /// OID of the person data otherName.
    pub person_data_oid: Option<String>,
    /// OID of the company CNPJ otherName.
    pub company_cnpj_oid: Option<String>,
    /// OID of the company responsible otherName.
    pub company_responsible_oid: Option<String>,
}

/// One application offered by a pack.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackApplication {
    /// Application id, `<namespace>/<name>`, lowercase.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Exact host names.
    pub hosts: Vec<String>,
    /// Port of every host.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Confirmation status.
    pub status: PackStatus,
    /// Public documents the hosts were confirmed from.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Domains observed when the application runs in observation mode.
    #[serde(default)]
    pub observe_domains: Vec<String>,
    /// The portal asks for the client certificate through a TLS 1.2
    /// renegotiation after the first request (the host has no
    /// `CertificateRequest` in its first handshake). The edge reaches such an
    /// application with the renegotiating connector.
    #[serde(default)]
    pub renegotiates: bool,
    /// Exact third-party hosts the portal loads resources from (a captcha,
    /// for example). They are served through the edge, recorded, and never
    /// get a client certificate. They share the application's namespace of
    /// hosts: a host cannot be listed twice anywhere in the pack.
    #[serde(default)]
    pub passthrough_hosts: Vec<String>,
}

/// Extra trust the edge applies when verifying real portals.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTrust {
    /// PEM certificates of intermediate CAs that portals fail to send. They
    /// only help build the chain: the chain must still end at a configured
    /// trust anchor, and name, validity and signatures are still checked.
    #[serde(default)]
    pub intermediates: Vec<String>,
}

/// A parsed and validated pack.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    /// Pack id, such as `br-icp`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// BCP 47 locale of the portals.
    pub locale: Option<String>,
    /// IANA time zone of the country.
    pub timezone: Option<String>,
    /// Certificate profile.
    #[serde(default)]
    pub certificate_profile: CertificateProfile,
    /// Extra trust for verifying the pack's portals.
    #[serde(default)]
    pub upstream_trust: UpstreamTrust,
    /// Applications offered.
    #[serde(default, rename = "application")]
    pub applications: Vec<PackApplication>,
}

/// Exact application allowlist. A pack restricts the proxy's configured
/// applications and does not enable any host by itself.
#[derive(Clone, Debug)]
pub struct ApplicationPack {
    hosts: HashMap<String, (String, u16)>,
}

impl ApplicationPack {
    /// Loads a file into an allowlist. Draft entries remain disabled.
    ///
    /// # Errors
    /// Fails if the pack cannot be read, is invalid, or has no applications.
    pub fn load(path: &Path) -> Result<Self, PackError> {
        Self::from_pack(Pack::load(path)?)
    }

    /// Parses an application allowlist from TOML. Draft entries remain disabled.
    ///
    /// # Errors
    /// Fails if the TOML is invalid or the pack has no applications.
    pub fn from_toml(text: &str) -> Result<Self, PackError> {
        Self::from_pack(Pack::parse(text)?)
    }

    fn from_pack(pack: Pack) -> Result<Self, PackError> {
        if pack.applications.is_empty() {
            return Err(pack.invalid("application allowlist has no applications"));
        }
        let mut hosts = HashMap::new();
        for app in pack.applications {
            if app.status == PackStatus::Draft {
                continue;
            }
            for host in app.hosts.into_iter().chain(app.passthrough_hosts) {
                let canonical = normalize_pack_host(&host).ok_or_else(|| PackError::Invalid {
                    pack: pack.id.clone(),
                    reason: "invalid application allowlist host".to_owned(),
                })?;
                hosts.insert(canonical, (app.id.clone(), app.port));
            }
        }
        Ok(Self { hosts })
    }

    /// Whether the allowlist exposes this resolved application: it must be a
    /// listed host whose id and port match a non-draft pack entry.
    #[must_use]
    pub fn allows(&self, app: &Application) -> bool {
        app.listed
            && self
                .hosts
                .get(&app.host)
                .is_some_and(|(id, port)| id == app.id.as_str() && *port == app.port)
    }
}

fn default_port() -> u16 {
    443
}

fn valid_id_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 64
        && !part.starts_with('-')
        && !part.ends_with('-')
        && part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_metadata(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

/// The one host validator of pack files, used by the edge parser and the
/// vault's: a lower-case DNS name with at least two labels of letters,
/// digits and hyphens, a last label that is not all digits or `0x` and hex
/// digits (which some resolvers read as a number), and nothing else.
pub(crate) fn normalize_pack_host(host: &str) -> Option<String> {
    let host = apps::normalize_host(host)?;
    let (_, last_label) = host.rsplit_once('.')?;
    if host.len() > 253
        || !host
            .split('.')
            .all(|label| label.len() <= 63 && valid_id_part(label))
        || last_label.bytes().all(|byte| byte.is_ascii_digit())
        || last_label
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(host)
}

/// Checks that an `[upstream_trust]` certificate is a CA (Basic Constraints
/// `cA = true`) and is valid now.
fn check_intermediate(der: &CertificateDer<'_>) -> Result<(), &'static str> {
    let certificate = Certificate::from_der(der.as_ref()).map_err(|_| "not a valid certificate")?;
    let tbs = certificate.tbs_certificate();
    let is_ca = matches!(
        tbs.get_extension::<BasicConstraints>(),
        Ok(Some((_, constraints))) if constraints.ca
    );
    if !is_ca {
        return Err("not a CA certificate (Basic Constraints cA must be true)");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock before 1970")?;
    let validity = tbs.validity();
    if now < validity.not_before.to_unix_duration() {
        return Err("not valid yet");
    }
    if now > validity.not_after.to_unix_duration() {
        return Err("expired");
    }
    Ok(())
}

impl Pack {
    /// Parses and validates pack text.
    ///
    /// # Errors
    ///
    /// [`PackError::Parse`] or [`PackError::Invalid`].
    pub fn parse(text: &str) -> Result<Self, PackError> {
        if text.len() > MAX_PACK_BYTES {
            return Err(PackError::TooLarge);
        }
        let pack: Self = toml::from_str(text)?;
        pack.validate()?;
        Ok(pack)
    }

    /// Reads, parses and validates a pack file.
    ///
    /// # Errors
    ///
    /// As [`Pack::parse`], or [`PackError::Io`].
    pub fn load(path: &Path) -> Result<Self, PackError> {
        let io_error = |source| PackError::Io {
            path: path.to_owned(),
            source,
        };
        if !std::fs::metadata(path).map_err(io_error)?.is_file() {
            return Err(io_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pack must be a regular file",
            )));
        }
        let mut text = String::new();
        std::fs::File::open(path)
            .map_err(io_error)?
            .take(MAX_PACK_BYTES as u64 + 1)
            .read_to_string(&mut text)
            .map_err(io_error)?;
        Self::parse(&text)
    }

    fn invalid(&self, reason: impl Into<String>) -> PackError {
        PackError::Invalid {
            pack: self.id.clone(),
            reason: reason.into(),
        }
    }

    fn validate(&self) -> Result<(), PackError> {
        if !valid_id_part(&self.id) {
            return Err(self.invalid("pack id must be lowercase letters, digits and '-'"));
        }
        if !valid_metadata(&self.name)
            || [&self.locale, &self.timezone]
                .into_iter()
                .flatten()
                .any(|value| !valid_metadata(value))
        {
            return Err(self.invalid("invalid pack metadata"));
        }
        let mut ids = HashSet::new();
        let mut hosts = HashSet::new();
        for app in &self.applications {
            let valid = app
                .id
                .split_once('/')
                .is_some_and(|(ns, name)| valid_id_part(ns) && valid_id_part(name));
            if !valid {
                return Err(self.invalid(format!("invalid application id {:?}", app.id)));
            }
            if !ids.insert(app.id.as_str()) {
                return Err(self.invalid(format!("duplicate application id {:?}", app.id)));
            }
            if !valid_metadata(&app.name) {
                return Err(self.invalid(format!("{}: invalid name", app.id)));
            }
            if app.port == 0 {
                return Err(self.invalid(format!("{}: invalid port", app.id)));
            }
            if app.hosts.is_empty() {
                return Err(self.invalid(format!("{}: no hosts", app.id)));
            }
            for host in &app.hosts {
                let normalized = normalize_pack_host(host)
                    .ok_or_else(|| self.invalid(format!("{}: invalid host {host:?}", app.id)))?;
                if !hosts.insert(normalized) {
                    return Err(self.invalid(format!("{}: duplicate host {host:?}", app.id)));
                }
            }
            for host in &app.passthrough_hosts {
                let normalized = normalize_pack_host(host).ok_or_else(|| {
                    self.invalid(format!("{}: invalid passthrough host {host:?}", app.id))
                })?;
                if !hosts.insert(normalized) {
                    return Err(
                        self.invalid(format!("{}: duplicate passthrough host {host:?}", app.id))
                    );
                }
            }
            for domain in &app.observe_domains {
                if apps::normalize_host(domain).is_none() {
                    return Err(self.invalid(format!("{}: invalid domain {domain:?}", app.id)));
                }
            }
            if app.status == PackStatus::Confirmed
                && (app.sources.is_empty()
                    || !app.sources.iter().all(|s| s.starts_with("https://")))
            {
                return Err(self.invalid(format!(
                    "{}: a confirmed entry needs https:// sources",
                    app.id
                )));
            }
        }
        self.parsed_intermediates()?;
        Ok(())
    }

    fn parsed_intermediates(&self) -> Result<Vec<CertificateDer<'static>>, PackError> {
        self.upstream_trust
            .intermediates
            .iter()
            .map(|pem| {
                let der = CertificateDer::from_pem_slice(pem.as_bytes())
                    .map_err(|e| self.invalid(format!("upstream_trust intermediate: {e}")))?;
                check_intermediate(&der)
                    .map_err(|why| self.invalid(format!("upstream_trust intermediate: {why}")))?;
                Ok(der)
            })
            .collect()
    }

    /// The intermediate CA certificates of `[upstream_trust]`.
    ///
    /// # Errors
    ///
    /// [`PackError::Invalid`] if one is not a PEM certificate (checked at
    /// parse time, so this only fails for a hand-built value).
    pub fn upstream_intermediates(&self) -> Result<Vec<CertificateDer<'static>>, PackError> {
        self.parsed_intermediates()
    }

    /// The application hosts `selection` enables from this pack.
    ///
    /// # Errors
    ///
    /// [`PackError::Invalid`] if `selection` names an id the pack does not
    /// have, a draft entry without `include_draft`, or an observation id it
    /// does not enable.
    pub fn app_configs(&self, selection: &PackRef) -> Result<Vec<AppConfig>, PackError> {
        for id in &selection.observation {
            if !selection.applications.contains(id) {
                return Err(self.invalid(format!(
                    "observation id {id:?} is not among the enabled applications"
                )));
            }
        }
        let mut out = Vec::new();
        for id in &selection.applications {
            let app = self
                .applications
                .iter()
                .find(|a| &a.id == id)
                .ok_or_else(|| self.invalid(format!("no application {id:?}")))?;
            if app.status == PackStatus::Draft && !selection.include_draft {
                return Err(self.invalid(format!(
                    "{id} is a draft (unconfirmed hosts); set include_draft = true to use it"
                )));
            }
            let observation = selection.observation.contains(id);
            for (i, host) in app.hosts.iter().enumerate() {
                out.push(AppConfig {
                    host: host.clone(),
                    id: app.id.clone(),
                    port: app.port,
                    connect_to: None,
                    certificate: None,
                    observation,
                    renegotiates: app.renegotiates,
                    // Attach the observed domains once per application.
                    observe_domains: if observation && i == 0 {
                        app.observe_domains.clone()
                    } else {
                        Vec::new()
                    },
                    passthrough_for: None,
                });
            }
            for host in &app.passthrough_hosts {
                out.push(AppConfig {
                    host: host.clone(),
                    id: app.id.clone(),
                    port: app.port,
                    connect_to: None,
                    certificate: None,
                    observation,
                    observe_domains: Vec::new(),
                    passthrough_for: app.hosts.first().cloned(),
                    renegotiates: false,
                });
            }
        }
        Ok(out)
    }
}

/// Builds the registry from individually configured applications plus every
/// enabled pack application.
///
/// # Errors
///
/// Fails if a pack cannot be loaded or applied, or the combined list is
/// invalid (for example the same host twice).
pub fn registry_from_parts(
    apps: &[AppConfig],
    packs: &[PackRef],
) -> Result<AppRegistry, PackError> {
    let mut apps = apps.to_vec();
    for selection in packs {
        let pack = Pack::load(&selection.path)?;
        apps.extend(pack.app_configs(selection)?);
    }
    Ok(AppRegistry::new(apps)?)
}

/// The intermediate CA certificates of every selected pack's
/// `[upstream_trust]`.
///
/// # Errors
///
/// Fails if a pack cannot be loaded.
pub fn upstream_intermediates(
    packs: &[PackRef],
) -> Result<Vec<CertificateDer<'static>>, PackError> {
    let mut out = Vec::new();
    for selection in packs {
        out.extend(Pack::load(&selection.path)?.upstream_intermediates()?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BR_ICP: &str = include_str!("../../../packs/br-icp/pack.toml");

    fn selection(apps: &[&str]) -> PackRef {
        PackRef {
            path: PathBuf::from("pack.toml"),
            applications: apps.iter().map(|s| (*s).to_owned()).collect(),
            include_draft: false,
            observation: Vec::new(),
        }
    }

    #[test]
    fn the_br_icp_pack_is_valid() {
        let pack = Pack::parse(BR_ICP).unwrap();
        assert_eq!(pack.id, "br-icp");
        // The AC SERPRO AR46 intermediate that cav.receita.fazenda.gov.br omits.
        assert_eq!(pack.upstream_intermediates().unwrap().len(), 1);
        let confirmed: Vec<&str> = pack
            .applications
            .iter()
            .filter(|a| a.status == PackStatus::Confirmed)
            .map(|a| a.id.as_str())
            .collect();
        assert!(confirmed.contains(&"br/ecac"), "{confirmed:?}");
        let apps = pack.app_configs(&selection(&confirmed)).unwrap();
        let registry = AppRegistry::new(apps).unwrap();
        assert_eq!(
            registry
                .resolve("cav.receita.fazenda.gov.br", 443)
                .unwrap()
                .id
                .as_str(),
            "br/ecac"
        );
    }

    #[test]
    fn application_allowlist_matches_exact_application_and_port() {
        let text = r#"
            id = "xx"
            name = "Test"
            [[application]]
            id = "xx/live"
            name = "Active"
            hosts = ["Exact.Example."]
            status = "active"
            port = 8443
        "#;
        let pack = ApplicationPack::from_toml(text).unwrap();
        let mut app = Application {
            id: crate::apps::AppId::new("xx/live"),
            host: "exact.example".to_owned(),
            port: 8443,
            connect_to: None,
            certificate: None,
            observation: false,
            listed: true,
            renegotiates: false,
            passthrough_for: None,
        };
        assert!(pack.allows(&app));
        app.port = 443;
        assert!(!pack.allows(&app));
        app.port = 8443;
        app.id = crate::apps::AppId::new("xx/other");
        assert!(!pack.allows(&app));

        let no_apps = r#"id = "xx"
                        name = "Test""#;
        assert!(Pack::parse(no_apps).is_ok());
        assert!(ApplicationPack::from_toml(no_apps).is_err());
        assert!(matches!(
            ApplicationPack::from_toml(&" ".repeat(MAX_PACK_BYTES + 1)),
            Err(PackError::TooLarge)
        ));
    }

    #[test]
    fn application_allowlist_rejects_wildcards_and_address_spellings() {
        for host in [
            "*.example.com",
            "https://example.com",
            "example.com:443",
            "not_a_dns_label.example",
            "127.0.0.1",
            "0177.0.0.01",
            "0x7f.0.0.0x01",
            "localhost",
            "example.com..",
        ] {
            let text = format!(
                r#"
                id = "xx"
                name = "Test"
                [[application]]
                id = "xx/app"
                name = "A"
                status = "active"
                hosts = ["{host}"]
                "#,
            );
            assert!(ApplicationPack::from_toml(&text).is_err(), "{host}");
        }
    }

    #[test]
    fn drafts_need_explicit_opt_in() {
        let text = r#"
            id = "xx"
            name = "Test"
            [[application]]
            id = "xx/a"
            name = "A"
            hosts = ["a.example"]
            status = "draft"
        "#;
        let pack = Pack::parse(text).unwrap();
        assert!(pack.app_configs(&selection(&["xx/a"])).is_err());
        let mut s = selection(&["xx/a"]);
        s.include_draft = true;
        assert_eq!(pack.app_configs(&s).unwrap().len(), 1);
        assert!(pack.app_configs(&selection(&["xx/b"])).is_err());
    }

    #[test]
    fn renegotiation_is_a_pack_field_and_only_the_sao_paulo_entry_has_it() {
        let pack = Pack::parse(BR_ICP).unwrap();
        let renegotiating: Vec<&str> = pack
            .applications
            .iter()
            .filter(|a| a.renegotiates)
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(renegotiating, ["br/sp-nfse"]);
        let mut selection = selection(&["br/sp-nfse", "br/ecac"]);
        selection.include_draft = true;
        let registry = AppRegistry::new(pack.app_configs(&selection).unwrap()).unwrap();
        let sp = registry.resolve("nfe.prefeitura.sp.gov.br", 443).unwrap();
        assert!(sp.renegotiates);
        let ecac = registry.resolve("cav.receita.fazenda.gov.br", 443).unwrap();
        assert!(!ecac.renegotiates);
    }

    #[test]
    fn observation_carries_the_domains() {
        let text = r#"
            id = "xx"
            name = "Test"
            [[application]]
            id = "xx/a"
            name = "A"
            hosts = ["a.example", "b.example"]
            status = "confirmed"
            sources = ["https://example.com/doc"]
            observe_domains = ["example"]
        "#;
        let pack = Pack::parse(text).unwrap();
        let mut s = selection(&["xx/a"]);
        s.observation = vec!["xx/a".into()];
        let apps = pack.app_configs(&s).unwrap();
        assert!(apps.iter().all(|a| a.observation));
        let registry = AppRegistry::new(apps).unwrap();
        assert!(!registry.route("c.example", 443).unwrap().listed);
        let mut bad = selection(&["xx/a"]);
        bad.observation = vec!["xx/z".into()];
        assert!(pack.app_configs(&bad).is_err());
    }

    #[test]
    fn rejects_invalid_packs() {
        for (what, text) in [
            ("unknown field", "id = \"xx\"\nname = \"T\"\nextra = 1\n"),
            (
                "bad id",
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"Bad Id\"\nname = \"A\"\nhosts = [\"a.example\"]\nstatus = \"draft\"\n",
            ),
            (
                "bad host",
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = [\"*.example\"]\nstatus = \"draft\"\n",
            ),
            (
                "no hosts",
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = []\nstatus = \"draft\"\n",
            ),
            (
                "confirmed without source",
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = [\"a.example\"]\nstatus = \"confirmed\"\n",
            ),
            (
                "bad status",
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = [\"a.example\"]\nstatus = \"maybe\"\n",
            ),
            (
                "duplicate host",
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = [\"a.example\"]\nstatus = \"draft\"\n[[application]]\nid = \"xx/b\"\nname = \"B\"\nhosts = [\"A.example.\"]\nstatus = \"draft\"\n",
            ),
        ] {
            assert!(Pack::parse(text).is_err(), "{what}");
        }
    }
    const WITH_PASSTHROUGH: &str = r#"
        id = "xx"
        name = "Test"
        [[application]]
        id = "xx/a"
        name = "A"
        hosts = ["login.example", "sso.example"]
        passthrough_hosts = ["captcha.third.example"]
        status = "confirmed"
        sources = ["https://example.com/doc"]
    "#;

    #[test]
    fn passthrough_hosts_follow_the_application_without_a_certificate() {
        let pack = Pack::parse(WITH_PASSTHROUGH).unwrap();
        let apps = pack.app_configs(&selection(&["xx/a"])).unwrap();
        assert_eq!(apps.len(), 3);
        assert!(apps[..2].iter().all(|a| a.passthrough_for.is_none()));
        assert_eq!(apps[2].host, "captcha.third.example");
        assert_eq!(apps[2].id, "xx/a");
        assert_eq!(apps[2].passthrough_for.as_deref(), Some("login.example"));
        let registry = AppRegistry::new(apps).unwrap();
        let third = registry.resolve("captcha.third.example", 443).unwrap();
        assert_eq!(third.passthrough_for.as_deref(), Some("login.example"));
        assert!(
            registry
                .resolve("login.example", 443)
                .unwrap()
                .passthrough_for
                .is_none()
        );
        // The allowlist exposes pass-through hosts of active entries only.
        let allow = ApplicationPack::from_toml(WITH_PASSTHROUGH).unwrap();
        assert!(allow.allows(&third));
        let draft = WITH_PASSTHROUGH.replace("confirmed", "draft");
        let allow = ApplicationPack::from_toml(&draft).unwrap();
        assert!(!allow.allows(&third));
    }

    #[test]
    fn passthrough_hosts_are_validated_like_hosts() {
        for (what, extra) in [
            ("wildcard", "passthrough_hosts = [\"*.third.example\"]"),
            ("address", "passthrough_hosts = [\"127.0.0.1\"]"),
            (
                "duplicate of a host",
                "passthrough_hosts = [\"login.example\"]",
            ),
            (
                "duplicate inside the list",
                "passthrough_hosts = [\"c.third.example\", \"C.third.example.\"]",
            ),
        ] {
            let text = format!(
                "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = [\"login.example\"]\nstatus = \"draft\"\n{extra}\n"
            );
            assert!(Pack::parse(&text).is_err(), "{what}");
        }
        let other_app = "id = \"xx\"\nname = \"T\"\n[[application]]\nid = \"xx/a\"\nname = \"A\"\nhosts = [\"a.example\"]\npassthrough_hosts = [\"b.example\"]\nstatus = \"draft\"\n[[application]]\nid = \"xx/b\"\nname = \"B\"\nhosts = [\"b.example\"]\nstatus = \"draft\"\n";
        assert!(
            Pack::parse(other_app).is_err(),
            "host of another application"
        );
    }

    #[test]
    fn upstream_trust_must_hold_pem_certificates() {
        let ok = "id = \"xx\"\nname = \"T\"\n[upstream_trust]\nintermediates = []\n";
        assert!(
            Pack::parse(ok)
                .unwrap()
                .upstream_intermediates()
                .unwrap()
                .is_empty()
        );
        for bad in [
            "not pem",
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----",
        ] {
            let text = format!(
                "id = \"xx\"\nname = \"T\"\n[upstream_trust]\nintermediates = [\"\"\"{bad}\"\"\"]\n"
            );
            assert!(Pack::parse(&text).is_err(), "{bad}");
        }
    }

    fn pem_of(params: rcgen::CertificateParams) -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    fn trust_text(pem: &str) -> String {
        format!(
            "id = \"xx\"\nname = \"T\"\n[upstream_trust]\nintermediates = [\"\"\"{pem}\"\"\"]\n"
        )
    }

    #[test]
    fn upstream_trust_must_be_current_ca_certificates() {
        let mut ca = rcgen::CertificateParams::new(vec!["ca.example".into()]).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        assert!(Pack::parse(&trust_text(&pem_of(ca.clone()))).is_ok());

        // An end-entity certificate is not an intermediate CA.
        let leaf = rcgen::CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        let err = Pack::parse(&trust_text(&pem_of(leaf))).unwrap_err();
        assert!(err.to_string().contains("not a CA"), "{err}");

        // Expired, and not yet valid.
        let mut expired = ca.clone();
        expired.not_before = rcgen::date_time_ymd(2000, 1, 1);
        expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let err = Pack::parse(&trust_text(&pem_of(expired))).unwrap_err();
        assert!(err.to_string().contains("expired"), "{err}");
        let mut future = ca;
        future.not_before = rcgen::date_time_ymd(4000, 1, 1);
        future.not_after = rcgen::date_time_ymd(4001, 1, 1);
        let err = Pack::parse(&trust_text(&pem_of(future))).unwrap_err();
        assert!(err.to_string().contains("not valid yet"), "{err}");
    }
}
