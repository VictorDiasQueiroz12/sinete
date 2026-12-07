//! The Sinete the person typed: its address, its discovery document and the
//! portals it offers.
//!
//! The person types one thing, the address (`sinete.company.com`). The agent
//! adds `https://`, asks `GET /.well-known/sinete` for the Sinete's settings
//! over HTTPS verified with the system roots, and refuses a document that
//! cannot be trusted: one whose Edge host differs from the typed host, or
//! whose paths leave the origin. At a successful pairing the document is
//! stored in the Sinete's folder; later starts use the stored copy and
//! never fetch it again.

use std::path::{Path, PathBuf};
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use url::Url;

use super::Error;
use super::config;
use super::pair;

/// Where a Sinete publishes its settings, on its own origin.
const DISCOVERY_PATH: &str = "/.well-known/sinete";
/// Where the Vault lists the portals a released computer may open.
const PORTALS_PATH: &str = "/agent/portals";
/// The page where the person types the code.
const DEVICES_PATH: &str = "/devices";
/// The page where the person confirms their identity again.
const REAUTH_PATH: &str = "/auth/reauth";
/// A discovery document holds two CA bundles; it is never this large.
const MAX_DOCUMENT: usize = 32 * 1024;
const MAX_ADDRESS: usize = 253;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The typed address of a Sinete, checked.
#[derive(Debug, Clone)]
pub(super) struct Address {
    origin: Url,
    host: String,
    shown: String,
    folder: String,
}

impl Address {
    /// Reads what the person typed: a host name with an optional port, with
    /// or without a leading `https://` and a trailing `/`. Anything else
    /// (another scheme, a path, a query, credentials) is refused.
    pub(super) fn parse(typed: &str) -> Result<Self, Error> {
        let typed = typed.trim();
        let rest = typed.strip_prefix("https://").unwrap_or(typed);
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty()
            || rest.len() > MAX_ADDRESS
            || rest.contains("://")
            || rest.bytes().any(|byte| {
                !byte.is_ascii_graphic() || matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'@' | b'%')
            })
        {
            return Err(Error::Address);
        }
        let url = Url::parse(&format!("https://{rest}")).map_err(|_| Error::Address)?;
        if url.port() == Some(0)
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Address);
        }
        let host = url.host_str().ok_or(Error::Address)?.to_owned();
        let shown = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let bare = host.trim_matches(['[', ']']);
        let mut folder = bare.replace(':', "-");
        if let Some(port) = url.port() {
            folder = format!("{folder}_{port}");
        }
        if folder.starts_with('.')
            || !folder
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(Error::Address);
        }
        let origin = Url::parse(&url.origin().ascii_serialization()).map_err(|_| Error::Address)?;
        Ok(Self {
            origin,
            host: bare.to_owned(),
            shown,
            folder,
        })
    }

    /// `host` or `host:port`, as shown to the person.
    pub(super) fn shown(&self) -> &str {
        &self.shown
    }

    /// The name of this Sinete's folder in the data folder.
    pub(super) fn folder(&self) -> &str {
        &self.folder
    }

    fn join(&self, path: &str) -> Result<Url, Error> {
        self.origin.join(path).map_err(|_| Error::Address)
    }

    /// The page where the person types the pairing code.
    pub(super) fn devices(&self) -> Result<Url, Error> {
        self.join(DEVICES_PATH)
    }

    /// The page where the person confirms their identity again.
    pub(super) fn reauth(&self) -> Result<Url, Error> {
        self.join(REAUTH_PATH)
    }

    /// The Vault's portal list route.
    pub(super) fn portals(&self) -> Result<Url, Error> {
        self.join(PORTALS_PATH)
    }
}

/// The default folder for the agent's per-Sinete folders.
///
/// - macOS: `$HOME/Library/Application Support/Sinete`
/// - Windows: `%APPDATA%\Sinete`
/// - elsewhere: `$XDG_DATA_HOME/sinete` when that is an absolute path, else
///   `$HOME/.local/share/sinete`
///
/// `None` when the variables it needs are unset.
#[must_use]
pub fn default_data_dir() -> Option<PathBuf> {
    let var = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
    };
    let absolute = |name: &str| var(name).filter(|path| path.has_root());
    if cfg!(target_os = "macos") {
        Some(
            absolute("HOME")?
                .join("Library")
                .join("Application Support")
                .join("Sinete"),
        )
    } else if cfg!(windows) {
        Some(var("APPDATA")?.join("Sinete"))
    } else {
        Some(
            absolute("XDG_DATA_HOME")
                .or_else(|| absolute("HOME").map(|home| home.join(".local").join("share")))?
                .join("sinete"),
        )
    }
}

/// The discovery document exactly as a Sinete publishes it, and as it is
/// stored. It holds no secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Document {
    /// `host:port` of the Edge. The host must be the typed host.
    edge_address: String,
    /// PEM of the CA that signs the Edge's certificate.
    edge_ca: String,
    /// PEM of the CA that signs the portals' certificates.
    portal_ca: String,
    /// The Sinete's default portal. The portal list is what the agent
    /// offers; this is only checked.
    portal_url: String,
    /// Path on the Sinete's origin that starts a pairing.
    pairing_start: String,
    /// Path on the Sinete's origin that redeems a pairing.
    pairing_token: String,
}

/// A discovery document that passed every check, with what is derived from
/// it.
#[derive(Debug, Clone)]
pub(super) struct Settings {
    document: Document,
    edge_name: ServerName<'static>,
    pairing_start: Url,
    pairing_token: Url,
}

impl Settings {
    /// Checks `document` for the Sinete at `address`.
    ///
    /// # Errors
    ///
    /// [`Error::NotASinete`] for anything that cannot be trusted.
    pub(super) fn check(address: &Address, document: Document) -> Result<Self, Error> {
        let edge: http::uri::Authority = document
            .edge_address
            .parse()
            .map_err(|_| Error::NotASinete)?;
        if edge.port_u16().is_none_or(|port| port == 0)
            || edge.as_str().contains('@')
            || !edge
                .host()
                .trim_matches(['[', ']'])
                .eq_ignore_ascii_case(&address.host)
        {
            return Err(Error::NotASinete);
        }
        let edge_name = ServerName::try_from(edge.host().trim_matches(['[', ']']).to_owned())
            .map_err(|_| Error::NotASinete)?;
        let portal = config::https_url(&document.portal_url).map_err(|_| Error::NotASinete)?;
        if !matches!(portal.host(), Some(url::Host::Domain(_))) {
            return Err(Error::NotASinete);
        }
        for pem in [&document.edge_ca, &document.portal_ca] {
            config::certificates(pem).map_err(|_| Error::NotASinete)?;
        }
        let pairing_start = same_origin_path(address, &document.pairing_start)?;
        let pairing_token = same_origin_path(address, &document.pairing_token)?;
        Ok(Self {
            document,
            edge_name,
            pairing_start,
            pairing_token,
        })
    }

    /// Parses and checks a document received from the Sinete.
    fn parse(address: &Address, bytes: &[u8]) -> Result<Self, Error> {
        let document = serde_json::from_slice(bytes).map_err(|_| Error::NotASinete)?;
        Self::check(address, document)
    }

    /// Reads the copy stored in the Sinete's folder.
    pub(super) fn from_stored(address: &Address, text: &str) -> Result<Self, Error> {
        Self::parse(address, text.as_bytes()).map_err(|_| Error::StoredSettings)
    }

    /// The JSON to store.
    pub(super) fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string_pretty(&self.document).map_err(|_| Error::StoredSettings)
    }

    /// The Edge's `host:port`.
    pub(super) fn edge_address(&self) -> &str {
        &self.document.edge_address
    }

    /// The name the Edge's certificate must carry.
    pub(super) fn edge_name(&self) -> &ServerName<'static> {
        &self.edge_name
    }

    /// PEM of the Edge's CA.
    pub(super) fn edge_ca(&self) -> &str {
        &self.document.edge_ca
    }

    /// PEM of the portals' CA.
    pub(super) fn portal_ca(&self) -> &str {
        &self.document.portal_ca
    }

    /// Where a pairing starts.
    pub(super) fn pairing_start(&self) -> &Url {
        &self.pairing_start
    }

    /// Where a pairing is redeemed.
    pub(super) fn pairing_token(&self) -> &Url {
        &self.pairing_token
    }
}

/// `path` resolved on the Sinete's origin. It must be an absolute path on
/// that origin and nothing else: not another host, a scheme-relative
/// address, a query or a fragment.
fn same_origin_path(address: &Address, path: &str) -> Result<Url, Error> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.bytes().any(|byte| {
            !byte.is_ascii_graphic() || matches!(byte, b'\\' | b'?' | b'#' | b'%' | b'@')
        })
    {
        return Err(Error::NotASinete);
    }
    let url = address.join(path).map_err(|_| Error::NotASinete)?;
    if url.origin() != address.origin.origin() || url.query().is_some() || url.fragment().is_some()
    {
        return Err(Error::NotASinete);
    }
    Ok(url)
}

/// Fetches and checks the discovery document of the Sinete at `address`.
///
/// # Errors
///
/// [`Error::NoNetwork`] when the address cannot be reached,
/// [`Error::NotASinete`] when it answers with anything but a valid
/// document: another status, a redirect, another content type, a document
/// that fails the checks of [`Settings::check`].
pub(super) async fn discover(
    client: &reqwest::Client,
    address: &Address,
) -> Result<Settings, Error> {
    let response = client
        .get(address.join(DISCOVERY_PATH)?)
        .header(ACCEPT, "application/json")
        .timeout(REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() || error.is_timeout() {
                Error::NoNetwork
            } else {
                Error::NotASinete
            }
        })?;
    let json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().starts_with("application/json"));
    if response.status() != http::StatusCode::OK || !json {
        return Err(Error::NotASinete);
    }
    let bytes = pair::read_limited(response, MAX_DOCUMENT)
        .await
        .map_err(|_| Error::NotASinete)?;
    Settings::parse(address, &bytes)
}

/// A portal the person may open on this computer: one application of the
/// Sinete's pack for which the person has a certificate through a published
/// rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalInfo {
    id: String,
    name: String,
    url: Url,
    authorities: Vec<String>,
}

impl PortalInfo {
    pub(super) fn new(id: String, name: String, url: Url, authorities: Vec<String>) -> Self {
        Self {
            id,
            name,
            url,
            authorities,
        }
    }

    /// The `host:port` authorities the browser may tunnel to for this
    /// portal: the application's hosts and its third-party resource hosts.
    /// The portal's own address is among them.
    #[must_use]
    pub fn authorities(&self) -> &[String] {
        &self.authorities
    }

    /// The application's identifier in the Sinete's pack.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The name to show the person.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The portal's address (`https://`, on a host name).
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The tunnel destination, `host:port`.
    pub(super) fn target(&self) -> Result<String, Error> {
        let host = self.url.host_str().ok_or(Error::Config)?;
        let port = self.url.port_or_known_default().ok_or(Error::Config)?;
        Ok(format!("{host}:{port}"))
    }
}

#[derive(Deserialize)]
struct RawPortal {
    id: String,
    name: String,
    url: String,
    authorities: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct RawPortals {
    released: bool,
    portals: Vec<RawPortal>,
}

/// What the Vault answered to the portal list request.
pub(super) struct PortalList {
    /// Whether an administrator released this computer.
    pub(super) released: bool,
    /// The portals this person may open on it.
    pub(super) portals: Vec<PortalInfo>,
}

const MAX_PORTALS: usize = 64;
const MAX_NAME: usize = 128;
const MAX_AUTHORITIES: usize = 32;
/// A 253-character host and `:65535`.
const MAX_AUTHORITY: usize = 253 + 6;

/// Checks one portal's authorities: a bounded list of distinct `host:port`
/// pairs, each a lower-case DNS name and a port from 1 to 65535 written in
/// plain digits, and nothing else.
fn checked_authorities(list: Vec<String>) -> Result<Vec<String>, Error> {
    if list.len() > MAX_AUTHORITIES {
        return Err(Error::PairResponse);
    }
    for (index, authority) in list.iter().enumerate() {
        let valid = authority.len() <= MAX_AUTHORITY
            && authority.rsplit_once(':').is_some_and(|(host, port)| {
                valid_port(port)
                    && host.contains('.')
                    && host.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label.bytes().all(|byte| {
                                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                            })
                    })
                    && !host
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'.')
            });
        if !valid || list[..index].contains(authority) {
            return Err(Error::PairResponse);
        }
    }
    Ok(list)
}

/// A port from 1 to 65535 in plain digits: no sign, no leading zero.
fn valid_port(port: &str) -> bool {
    port.bytes().all(|byte| byte.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u16>().is_ok()
}

impl RawPortals {
    /// Checks every portal: a short id, a printable name, an `https://`
    /// address on a host name and a valid list of authorities.
    pub(super) fn check(self) -> Result<PortalList, Error> {
        if self.portals.len() > MAX_PORTALS || (!self.released && !self.portals.is_empty()) {
            return Err(Error::PairResponse);
        }
        let portals = self
            .portals
            .into_iter()
            .map(|raw| {
                let url = config::https_url(&raw.url).map_err(|_| Error::PairResponse)?;
                let name: String = raw.name.chars().filter(|c| !c.is_control()).collect();
                if !matches!(url.host(), Some(url::Host::Domain(_)))
                    || raw.id.is_empty()
                    || raw.id.len() > 64
                    || !raw
                        .id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                    || name.trim().is_empty()
                    || name.chars().count() > MAX_NAME
                {
                    return Err(Error::PairResponse);
                }
                let authorities = checked_authorities(raw.authorities)?;
                Ok(PortalInfo::new(
                    raw.id,
                    name.trim().to_owned(),
                    url,
                    authorities,
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PortalList {
            released: self.released,
            portals,
        })
    }
}

/// The addresses of the Sinetes inside `data_dir` that hold a stored
/// discovery document, sorted. The app uses it to find the Sinete this
/// computer was paired with.
#[must_use]
pub fn stored_sinetes(data_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return Vec::new();
    };
    let mut addresses = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join("site.json").is_file())
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let address = match name.rsplit_once('_') {
                Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => {
                    format!("{host}:{port}")
                }
                _ => name.clone(),
            };
            // Only folders this agent would have made.
            Address::parse(&address)
                .is_ok_and(|parsed| parsed.folder() == name)
                .then_some(address)
        })
        .collect::<Vec<_>>();
    addresses.sort();
    addresses
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(typed: &str) -> Address {
        Address::parse(typed).unwrap()
    }

    fn ca() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    fn document(edge_address: &str) -> Document {
        Document {
            edge_address: edge_address.into(),
            edge_ca: ca(),
            portal_ca: ca(),
            portal_url: "https://portal.example.test/".into(),
            pairing_start: "/agent/pair/start".into(),
            pairing_token: "/agent/pair/token".into(),
        }
    }

    #[test]
    fn addresses_are_normalised_and_odd_ones_refused() {
        for (typed, shown, folder, origin) in [
            (
                "sinete.company.com",
                "sinete.company.com",
                "sinete.company.com",
                "https://sinete.company.com/",
            ),
            (
                "  https://Sinete.Company.com/ ",
                "sinete.company.com",
                "sinete.company.com",
                "https://sinete.company.com/",
            ),
            (
                "sinete.company.com:8443",
                "sinete.company.com:8443",
                "sinete.company.com_8443",
                "https://sinete.company.com:8443/",
            ),
            (
                "127.0.0.1:9000",
                "127.0.0.1:9000",
                "127.0.0.1_9000",
                "https://127.0.0.1:9000/",
            ),
            (
                "[::1]:9000",
                "[::1]:9000",
                "--1_9000",
                "https://[::1]:9000/",
            ),
        ] {
            let parsed = address(typed);
            assert_eq!(parsed.shown(), shown, "{typed}");
            assert_eq!(parsed.folder(), folder, "{typed}");
            assert_eq!(parsed.origin.as_str(), origin, "{typed}");
        }
        for bad in [
            "",
            "   ",
            "http://sinete.company.com",
            "ftp://sinete.company.com",
            "sinete.company.com/path",
            "https://sinete.company.com/path",
            "sinete.company.com?x=1",
            "sinete.company.com#x",
            "user@sinete.company.com",
            "sinete.company.com:0",
            "sinete company.com",
            "sinete.company.com\\x",
            "..",
            ".hidden.example",
            "sinete.company.com:notaport",
        ] {
            assert!(
                matches!(Address::parse(bad), Err(Error::Address)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_edge_host_must_be_the_typed_host() {
        let typed = address("sinete.company.com");
        // The port may differ, the host may not.
        for good in ["sinete.company.com:443", "SINETE.company.com:9443"] {
            assert!(Settings::check(&typed, document(good)).is_ok(), "{good}");
        }
        let edge_names = ["other.company.com:443", "sinete.company.com.evil.test:443"];
        for bad in edge_names {
            assert!(matches!(
                Settings::check(&typed, document(bad)),
                Err(Error::NotASinete)
            ));
        }
        for bad in [
            "sinete.company.com",
            "sinete.company.com:0",
            "user@sinete.company.com:443",
        ] {
            assert!(matches!(
                Settings::check(&typed, document(bad)),
                Err(Error::NotASinete)
            ));
        }
    }

    #[test]
    fn paths_must_stay_on_the_origin() {
        let typed = address("sinete.company.com");
        for good in ["/agent/pair/start", "/a/b/c"] {
            assert!(same_origin_path(&typed, good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "agent/pair/start",
            "//evil.test/agent",
            "https://evil.test/agent",
            "/agent?x=1",
            "/agent#x",
            "/\\evil.test",
            "/a b",
            "/%2e%2e/x",
            "/agent@evil.test",
        ] {
            assert!(
                matches!(same_origin_path(&typed, bad), Err(Error::NotASinete)),
                "{bad:?}"
            );
        }
        assert_eq!(
            same_origin_path(&typed, "/agent/pair/start")
                .unwrap()
                .as_str(),
            "https://sinete.company.com/agent/pair/start"
        );
    }

    #[test]
    fn a_portal_list_is_checked_entry_by_entry() {
        let raw = |released: bool, portals: &[(&str, &str, &str)]| RawPortals {
            released,
            portals: portals
                .iter()
                .map(|(id, name, url)| RawPortal {
                    id: (*id).into(),
                    name: (*name).into(),
                    url: (*url).into(),
                    authorities: Vec::new(),
                })
                .collect(),
        };
        let list = raw(
            true,
            &[("mtr", "MTR\u{7}  ", "https://portal.example.test/")],
        )
        .check()
        .unwrap();
        assert!(list.released);
        assert_eq!(list.portals[0].id(), "mtr");
        assert_eq!(list.portals[0].name(), "MTR");
        assert_eq!(
            list.portals[0].url().as_str(),
            "https://portal.example.test/"
        );
        assert!(raw(true, &[]).check().unwrap().portals.is_empty());
        assert!(!raw(false, &[]).check().unwrap().released);
        for bad in [
            raw(false, &[("a", "A", "https://p.example.test/")]),
            raw(true, &[("", "A", "https://p.example.test/")]),
            raw(true, &[("a/b", "A", "https://p.example.test/")]),
            raw(true, &[("a", "", "https://p.example.test/")]),
            raw(true, &[("a", "A", "http://p.example.test/")]),
            raw(true, &[("a", "A", "https://127.0.0.1/")]),
            raw(true, &[("a", "A", "https://u@p.example.test/")]),
        ] {
            assert!(matches!(bad.check(), Err(Error::PairResponse)));
        }
    }

    fn portals_json(authorities: &str) -> String {
        format!(
            r#"{{"released": true, "portals": [{{"id": "br.ecac", "name": "e-CAC",
                "url": "https://cav.example.gov.br/", "authorities": {authorities}}}]}}"#
        )
    }

    fn check(authorities: &str) -> Result<PortalList, Error> {
        serde_json::from_str::<RawPortals>(&portals_json(authorities))
            .unwrap()
            .check()
    }

    #[test]
    fn a_portal_keeps_its_valid_authorities() {
        let list = check(r#"["cav.example.gov.br:443", "captcha.third.example:443"]"#).unwrap();
        assert_eq!(
            list.portals[0].authorities(),
            ["cav.example.gov.br:443", "captcha.third.example:443"]
        );
        assert!(check("[]").unwrap().portals[0].authorities().is_empty());
        // Any port from 1 to 65535.
        for port in ["1", "8443", "65535"] {
            let text = format!(r#"["cav.example.gov.br:{port}"]"#);
            assert!(check(&text).is_ok(), "{port}");
        }
    }

    #[test]
    fn a_malformed_authority_makes_the_whole_list_invalid() {
        for bad in [
            r#"["cav.example.gov.br"]"#,
            r#"["cav.example.gov.br:0"]"#,
            r#"["cav.example.gov.br:65536"]"#,
            r#"["cav.example.gov.br:0443"]"#,
            r#"["cav.example.gov.br:+443"]"#,
            r#"["cav.example.gov.br:44a"]"#,
            r#"["cav.example.gov.br:"]"#,
            r#"["CAV.example.gov.br:443"]"#,
            r#"["*.example.gov.br:443"]"#,
            r#"["127.0.0.1:443"]"#,
            r#"["user@cav.example.gov.br:443"]"#,
            r#"["https://cav.example.gov.br:443"]"#,
            r#"["cav.example.gov.br:443/x"]"#,
            r#"["localhost:443"]"#,
            r#"["a.example.test:443", "a.example.test:443"]"#,
            r#"[""]"#,
        ] {
            assert!(matches!(check(bad), Err(Error::PairResponse)), "{bad}");
        }
        let many: Vec<String> = (0..=MAX_AUTHORITIES)
            .map(|n| format!("\"h{n}.example.test:443\""))
            .collect();
        let many = format!("[{}]", many.join(","));
        assert!(matches!(check(&many), Err(Error::PairResponse)));
        let long = format!("[\"{}.example.test:443\"]", "a".repeat(250));
        assert!(matches!(check(&long), Err(Error::PairResponse)));
        // A portal without the field is refused too: the Vault always sends it.
        let missing = r#"{"released": true, "portals": [{"id": "a", "name": "A", "url": "https://a.example.test/"}]}"#;
        assert!(serde_json::from_str::<RawPortals>(missing).is_err());
    }
}
