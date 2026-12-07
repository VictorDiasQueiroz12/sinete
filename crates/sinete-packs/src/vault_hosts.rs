//! The vault's private application-pack parser, moved verbatim from the
//! vault's custody agent module. It is deliberately separate from
//! [`crate::packs`]: the two parsers differ on purpose and are not merged.

use std::collections::{HashMap, HashSet};
use std::io;

use serde::Deserialize;

const MAX_PACK_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
struct Pack {
    #[serde(rename = "application")]
    applications: Vec<Application>,
}

#[derive(Deserialize)]
struct Application {
    id: String,
    #[serde(default)]
    name: String,
    hosts: Vec<String>,
    #[serde(default)]
    passthrough_hosts: Vec<String>,
    status: ReleaseStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReleaseStatus {
    Confirmed,
    Active,
    Draft,
}

/// An application a pack exposes: its id, the name a person sees and the first
/// of its hosts, which is where "open portal" goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExposedApplication {
    /// The application id, such as `br/ecac`.
    pub id: String,
    /// The display name. The id when the pack gives none.
    pub name: String,
    /// The first host of the application, lower case, with no trailing dot.
    pub host: String,
    /// Every listed host of the application, then its pass-through hosts, as
    /// `host:443`, lower case: the authorities a browser may tunnel to for
    /// this portal. Only the portal list uses them. They are not exposed
    /// hosts: [`PortalHosts::allows`] never says yes to a pass-through host.
    pub authorities: Vec<String>,
}

/// Portal host to application id, for the hosts a pack exposes, and the
/// exposed applications in the pack's order.
pub struct PortalHosts {
    hosts: HashMap<String, String>,
    applications: Vec<ExposedApplication>,
}

impl PortalHosts {
    /// Parses a pack, optionally limited to the selected application ids.
    ///
    /// # Errors
    ///
    /// Fails on a malformed pack, a bad id or host, a duplicate, or a
    /// selected id the pack does not have. The last two say so: the message
    /// names `application_ids`.
    #[allow(clippy::too_many_lines)]
    pub fn parse(input: &str, application_ids: Option<&[String]>) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid custody application pack",
            )
        };
        if input.len() > MAX_PACK_BYTES {
            return Err(invalid());
        }
        let pack: Pack = toml::from_str(input).map_err(|_| invalid())?;
        let mut selected = application_ids.map(|_| HashSet::new());
        if let (Some(application_ids), Some(selected)) = (application_ids, &mut selected)
            && application_ids
                .iter()
                .any(|id| !selected.insert(id.as_str()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "application_ids lists an application twice",
            ));
        }
        let mut hosts = HashMap::new();
        let mut applications = Vec::new();
        let mut known_hosts = HashSet::new();
        let mut ids = HashSet::new();
        for app in pack.applications {
            let valid_part = |part: &str| {
                !part.is_empty()
                    && part.len() <= 64
                    && part.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
                    && !part.starts_with('-')
                    && !part.ends_with('-')
            };
            if !app
                .id
                .split_once('/')
                .is_some_and(|(ns, app)| valid_part(ns) && valid_part(app))
                || !ids.insert(app.id.clone())
                || app.hosts.is_empty()
            {
                return Err(invalid());
            }
            let exposed = !matches!(app.status, ReleaseStatus::Draft)
                && selected
                    .as_mut()
                    .is_none_or(|selected| selected.remove(app.id.as_str()));
            let mut first_host = None;
            let mut authorities = Vec::new();
            let mut valid_host = |host: &str| -> Option<String> {
                let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
                (host.contains('.')
                    && host.len() <= 253
                    && host
                        .split('.')
                        .all(|label| label.len() <= 63 && valid_part(label))
                    && host
                        .rsplit('.')
                        .next()
                        .is_some_and(|last| !last.bytes().all(|byte| byte.is_ascii_digit()))
                    && known_hosts.insert(host.clone()))
                .then_some(host)
            };
            for host in &app.hosts {
                let host = valid_host(host).ok_or_else(invalid)?;
                if exposed {
                    first_host.get_or_insert_with(|| host.clone());
                    authorities.push(format!("{host}:443"));
                    hosts.insert(host, app.id.clone());
                }
            }
            for host in &app.passthrough_hosts {
                let host = valid_host(host).ok_or_else(invalid)?;
                if exposed {
                    authorities.push(format!("{host}:443"));
                }
            }
            if let Some(host) = first_host {
                applications.push(ExposedApplication {
                    name: if app.name.is_empty() {
                        app.id.clone()
                    } else {
                        app.name
                    },
                    id: app.id,
                    host,
                    authorities,
                });
            }
        }
        if selected.is_some_and(|remaining| !remaining.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "application_ids names an application that the pack does not have",
            ));
        }
        Ok(Self {
            hosts,
            applications,
        })
    }

    /// The exposed applications, in the order the pack lists them.
    #[must_use]
    pub fn applications(&self) -> &[ExposedApplication] {
        &self.applications
    }

    /// Whether any exposed host belongs to `app`.
    #[must_use]
    pub fn exposes_application(&self, app: &str) -> bool {
        self.hosts.values().any(|id| id == app)
    }

    /// Whether `host` is exposed for exactly `app`.
    #[must_use]
    pub fn allows(&self, app: &str, host: &str) -> bool {
        self.hosts.get(host).is_some_and(|id| id == app)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = r#"
        [[application]]
        id = "br/ecac"
        name = "e-CAC"
        hosts = ["cav.receita.fazenda.gov.br"]
        status = "confirmed"

        [[application]]
        id = "br/sefaz"
        name = "SEFAZ"
        hosts = ["www.sefaz.example.gov.br"]
        status = "confirmed"
    "#;

    fn ids(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn exposed_applications_keep_the_pack_order_name_and_first_host() {
        let pack = r#"
            [[application]]
            id = "br/second"
            name = "Second"
            hosts = ["B.example.gov.br.", "c.example.gov.br"]
            status = "confirmed"

            [[application]]
            id = "br/draft"
            name = "Draft"
            hosts = ["d.example.gov.br"]
            status = "draft"

            [[application]]
            id = "br/nameless"
            hosts = ["e.example.gov.br"]
            status = "active"
        "#;
        let all = PortalHosts::parse(pack, None).unwrap();
        let listed: Vec<_> = all
            .applications()
            .iter()
            .map(|app| (app.id.as_str(), app.name.as_str(), app.host.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("br/second", "Second", "b.example.gov.br"),
                ("br/nameless", "br/nameless", "e.example.gov.br"),
            ]
        );
        let selected = PortalHosts::parse(pack, Some(&ids(&["br/nameless"]))).unwrap();
        assert_eq!(selected.applications().len(), 1);
    }

    #[test]
    fn application_ids_must_be_a_subset_of_the_pack() {
        let all = PortalHosts::parse(PACK, None).unwrap();
        assert!(all.allows("br/ecac", "cav.receita.fazenda.gov.br"));
        assert!(all.allows("br/sefaz", "www.sefaz.example.gov.br"));

        let some = PortalHosts::parse(PACK, Some(&ids(&["br/ecac"]))).unwrap();
        assert!(some.exposes_application("br/ecac"));
        assert!(!some.exposes_application("br/sefaz"));

        let unknown = PortalHosts::parse(PACK, Some(&ids(&["br/ecac", "br/missing"])))
            .err()
            .unwrap();
        assert_eq!(
            unknown.to_string(),
            "application_ids names an application that the pack does not have"
        );
        let twice = PortalHosts::parse(PACK, Some(&ids(&["br/ecac", "br/ecac"])))
            .err()
            .unwrap();
        assert_eq!(
            twice.to_string(),
            "application_ids lists an application twice"
        );
    }

    #[test]
    fn authorities_list_every_listed_host_then_the_pass_through_hosts_without_exposing_them() {
        let pack = r#"
            [[application]]
            id = "br/ecac"
            name = "e-CAC"
            hosts = ["Cav.example.gov.br.", "sso.example.gov.br"]
            passthrough_hosts = ["captcha.third.example"]
            status = "confirmed"

            [[application]]
            id = "br/draft"
            name = "Draft"
            hosts = ["d.example.gov.br"]
            passthrough_hosts = ["draft.third.example"]
            status = "draft"
        "#;
        let all = PortalHosts::parse(pack, None).unwrap();
        let apps = all.applications();
        assert_eq!(apps.len(), 1);
        assert_eq!(
            apps[0].authorities,
            [
                "cav.example.gov.br:443",
                "sso.example.gov.br:443",
                "captcha.third.example:443",
            ]
        );
        // A pass-through host is never an exposed host.
        assert!(all.allows("br/ecac", "sso.example.gov.br"));
        assert!(!all.allows("br/ecac", "captcha.third.example"));
        assert!(!all.exposes_application("br/draft"));
        // The host rules apply to pass-through hosts, and a host is listed once.
        for bad in [
            r#"passthrough_hosts = ["*.third.example"]"#,
            r#"passthrough_hosts = ["127.0.0.1"]"#,
            r#"passthrough_hosts = ["cav.example.gov.br"]"#,
            r#"passthrough_hosts = ["a.third.example", "A.third.example."]"#,
        ] {
            let text = format!(
                "[[application]]\nid = \"br/ecac\"\nname = \"e\"\nhosts = [\"cav.example.gov.br\"]\n{bad}\nstatus = \"confirmed\"\n"
            );
            assert!(PortalHosts::parse(&text, None).is_err(), "{bad}");
        }
    }
}
