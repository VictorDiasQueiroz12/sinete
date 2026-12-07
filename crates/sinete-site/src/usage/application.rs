use std::collections::HashSet;

use serde::Deserialize;

use crate::auth::AuthError;

#[derive(Deserialize)]
pub(crate) struct Application {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) status: ReleaseStatus,
    hosts: Vec<String>,
    #[serde(skip)]
    pub(super) available: bool,
}

/// The catalog name of the application `id`, if the catalog lists it.
pub(crate) fn application_name<'a>(applications: &'a [Application], id: &str) -> Option<&'a str> {
    applications
        .iter()
        .find(|application| application.id == id)
        .map(|application| application.name.as_str())
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReleaseStatus {
    Confirmed,
    Active,
    Draft,
}

#[derive(Deserialize)]
struct Pack {
    #[serde(rename = "application")]
    applications: Vec<Application>,
}

pub(crate) fn applications(
    path: Option<&std::path::Path>,
    application_ids: Option<&[String]>,
) -> Result<Vec<Application>, AuthError> {
    use std::io::Read;
    let mut text = String::new();
    if let Some(path) = path {
        const LIMIT: u32 = 256 * 1024;
        let file = std::fs::File::open(path).map_err(|_| AuthError::ApplicationPack)?;
        file.take(u64::from(LIMIT) + 1)
            .read_to_string(&mut text)
            .map_err(|_| AuthError::ApplicationPack)?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > u64::from(LIMIT) {
            return Err(AuthError::ApplicationPack);
        }
    }
    let input = if path.is_some() {
        &text
    } else {
        include_str!("../../../../packs/br-icp/pack.toml")
    };
    parse_applications(input, application_ids)
}

fn parse_applications(
    input: &str,
    application_ids: Option<&[String]>,
) -> Result<Vec<Application>, AuthError> {
    let Pack { mut applications } =
        toml::from_str(input).map_err(|_| AuthError::ApplicationPack)?;
    let mut ids = HashSet::new();
    if applications.iter().any(|application| {
        application.name.trim().is_empty()
            || application.hosts.is_empty()
            || !ids.insert(application.id.as_str())
    }) {
        return Err(AuthError::ApplicationPack);
    }
    let mut requested = application_ids.map(|_| HashSet::new());
    if let (Some(application_ids), Some(requested)) = (application_ids, &mut requested)
        && application_ids
            .iter()
            .any(|id| !requested.insert(id.as_str()))
    {
        return Err(AuthError::ApplicationPack);
    }
    for application in &mut applications {
        if application.status != ReleaseStatus::Draft {
            application.available = requested
                .as_mut()
                .is_none_or(|requested| requested.remove(application.id.as_str()));
        }
    }
    if requested.is_some_and(|remaining| !remaining.is_empty()) {
        return Err(AuthError::ApplicationPack);
    }
    Ok(applications)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "invalid fixture data fails the catalog test"
)]
mod tests {
    use super::*;

    #[test]
    fn application_selection_marks_drafts_and_unexposed_portals_unavailable() {
        let default = applications(None, None).unwrap();
        assert!(
            default
                .iter()
                .any(|app| app.id == "br/ecac" && app.available)
        );
        assert!(
            default
                .iter()
                .any(|app| { app.id == "br/govbr-certificado" && !app.available })
        );

        let selection = ["br/ecac".to_owned()];
        let catalog = applications(None, Some(&selection)).unwrap();
        let enabled: Vec<_> = catalog.iter().filter(|app| app.available).collect();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].id, "br/ecac");
        assert_eq!(catalog.len(), default.len());
        assert!(
            applications(None, Some(&[]))
                .unwrap()
                .iter()
                .all(|app| !app.available)
        );
    }

    #[test]
    fn application_selection_rejects_duplicates_unknown_ids_and_explicit_drafts() {
        for invalid in [
            vec!["br/ecac".into(), "br/ecac".into()],
            vec!["br/missing".into()],
            vec!["br/govbr-certificado".into()],
        ] {
            assert!(matches!(
                applications(None, Some(&invalid)),
                Err(AuthError::ApplicationPack)
            ));
        }
    }
}
