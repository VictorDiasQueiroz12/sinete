//! The vault's private application-pack parser, moved verbatim from the
//! vault's custody agent module. It is deliberately separate from
//! [`crate::packs`]: the two parsers differ on purpose and are not merged.

use std::{
    collections::{HashMap, HashSet},
    io,
};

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
    hosts: Vec<String>,
    status: ReleaseStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReleaseStatus {
    Confirmed,
    Active,
    Draft,
}

/// Portal host to application id, for the hosts a pack exposes.
pub struct PortalHosts(HashMap<String, String>);

impl PortalHosts {
    /// Parses a pack, optionally limited to the selected application ids.
    ///
    /// # Errors
    ///
    /// Fails on a malformed pack, a bad id or host, a duplicate, or a
    /// selected id the pack does not have.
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
            return Err(invalid());
        }
        let mut hosts = HashMap::new();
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
            for host in app.hosts {
                let host = host.strip_suffix('.').unwrap_or(&host).to_ascii_lowercase();
                if !host.contains('.')
                    || host.len() > 253
                    || !host
                        .split('.')
                        .all(|label| label.len() <= 63 && valid_part(label))
                    || host
                        .rsplit('.')
                        .next()
                        .is_none_or(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
                    || !known_hosts.insert(host.clone())
                {
                    return Err(invalid());
                }
                if exposed {
                    hosts.insert(host, app.id.clone());
                }
            }
        }
        if selected.is_some_and(|remaining| !remaining.is_empty()) {
            return Err(invalid());
        }
        Ok(Self(hosts))
    }

    /// Whether any exposed host belongs to `app`.
    #[must_use]
    pub fn exposes_application(&self, app: &str) -> bool {
        self.0.values().any(|id| id == app)
    }

    /// Whether `host` is exposed for exactly `app`.
    #[must_use]
    pub fn allows(&self, app: &str, host: &str) -> bool {
        self.0.get(host).is_some_and(|id| id == app)
    }
}
