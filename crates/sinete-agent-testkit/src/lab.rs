//! The whole test deployment wired together: PKI, Console, portal, Edge,
//! fake browser and an `agent.toml` that points the agent at them.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::browser::{Behavior, FakeBrowser};
use crate::console::{Console, ConsoleSpec};
use crate::edge::Edge;
use crate::pki::{PORTAL_HOST, Pki};
use crate::portal::FakePortal;
use crate::tempdir::TempDir;
use crate::tokens::{DEFAULT_TTL, Tokens};

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a fixture"
)]
/// How a [`Lab`] is set up. Start from [`LabSpec::new`] and change fields.
pub struct LabSpec {
    /// The ALPN protocol the Edge offers.
    pub edge_alpn: Vec<u8>,
    /// Prefix of the tokens the Console issues.
    pub token_prefix: String,
    /// Lifetime of a session, in whole seconds as the Console reports it.
    pub session_ttl: Duration,
    /// Whether the Edge knows the tokens the Console issues.
    pub register_tokens: bool,
    /// Give the agent a device certificate from a CA the Edge does not
    /// trust.
    pub rogue_device: bool,
    /// Set `browser_portal_ca` (the browser then gets the SPKI pin).
    pub pin_browser_ca: bool,
    /// What the fake browser does.
    pub browser: Behavior,
    /// Write the files' paths in `agent.toml` relative to its directory.
    pub relative_paths: bool,
    /// Point `console_origin` here instead of at the Console (for example
    /// at [`closed_origin`]).
    pub console_origin: Option<String>,
}

impl LabSpec {
    /// The usual setup: the Edge offers `edge_alpn`, tokens start with
    /// `token_prefix` and are known to the Edge, the session lasts ten
    /// minutes, the device certificate is good and the browser pins the
    /// portal CA.
    pub fn new(edge_alpn: &[u8], token_prefix: &str) -> Self {
        Self {
            edge_alpn: edge_alpn.to_vec(),
            token_prefix: token_prefix.to_owned(),
            session_ttl: DEFAULT_TTL,
            register_tokens: true,
            rogue_device: false,
            pin_browser_ca: true,
            browser: Behavior::default(),
            relative_paths: false,
            console_origin: None,
        }
    }
}

/// An `https://` origin on loopback where nothing listens.
pub async fn closed_origin() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    drop(listener);
    origin
}

/// A running deployment. Everything stops and the files go when it drops.
pub struct Lab {
    /// Every key and certificate.
    pub pki: Pki,
    /// The tokens issued and accepted.
    pub tokens: Tokens,
    /// The Console.
    pub console: Console,
    /// The portal behind the Edge.
    pub portal: FakePortal,
    /// The Edge.
    pub edge: Edge,
    /// The fake browser, configured as `browser` in `agent.toml`.
    pub browser: FakeBrowser,
    /// The agent's `agent.toml`.
    pub config: PathBuf,
    dir: TempDir,
}

impl Lab {
    /// Starts everything on free loopback ports.
    pub async fn start(spec: LabSpec) -> Self {
        let pki = Pki::new();
        let tokens = Tokens::new();
        let console = Console::start(
            &pki,
            &tokens,
            ConsoleSpec {
                token_prefix: spec.token_prefix.clone(),
                ttl: spec.session_ttl,
                register_tokens: spec.register_tokens,
            },
        )
        .await;
        let portal = FakePortal::new(&pki);
        let edge = Edge::start(&pki, &tokens, &portal, &spec.edge_alpn).await;
        let dir = TempDir::new("lab");
        let browser_dir = dir.path().join("browser");
        fs::create_dir(&browser_dir).unwrap();
        let browser = FakeBrowser::install(&browser_dir, spec.browser);
        let device = if spec.rogue_device {
            pki.rogue_device()
        } else {
            pki.device()
        };
        let write = |name: &str, contents: &str| {
            let path = dir.path().join(name);
            fs::write(&path, contents).unwrap();
            path
        };
        let server_ca = write("server-ca.pem", pki.server_ca_pem());
        let portal_ca = write("portal-ca.pem", pki.portal_ca_pem());
        let device_cert = write("device.pem", &device.cert_pem);
        let device_key = write("device-key.pem", &device.key_pem);
        let shown = |path: &Path| -> String {
            let path = if spec.relative_paths {
                path.strip_prefix(dir.path()).unwrap()
            } else {
                path
            };
            path.to_str().unwrap().to_owned()
        };
        let mut toml = format!(
            "console_origin = {:?}\n\
             console_ca = {:?}\n\
             edge_address = {:?}\n\
             edge_ca = {:?}\n\
             device_cert = {:?}\n\
             device_key = {:?}\n\
             portal_ca = {:?}\n\
             portal_url = \"https://{PORTAL_HOST}/\"\n\
             browser = {:?}\n",
            spec.console_origin.as_deref().unwrap_or(console.origin()),
            shown(&server_ca),
            edge.address(),
            shown(&server_ca),
            shown(&device_cert),
            shown(&device_key),
            shown(&portal_ca),
            shown(browser.path()),
        );
        if spec.pin_browser_ca {
            use std::fmt::Write as _;

            let _ = writeln!(toml, "browser_portal_ca = {:?}", shown(&portal_ca));
        }
        let config = write("agent.toml", &toml);
        Self {
            pki,
            tokens,
            console,
            portal,
            edge,
            browser,
            config,
            dir,
        }
    }

    /// The directory that holds `agent.toml`, the PEM files and the
    /// browser's directory.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Every secret of the flows so far: the tokens issued and the PKCE
    /// verifiers presented. Add the proxy password yourself.
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets = self.tokens.issued();
        secrets.extend(self.console.verifiers());
        secrets
    }
}
