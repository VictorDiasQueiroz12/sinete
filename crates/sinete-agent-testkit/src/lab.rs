//! The whole test deployment wired together: PKI, Sinete (discovery,
//! pairing, portal list), portal, Edge and fake browser, and the flags that
//! point the agent at them.
//!
//! There is no configuration file: the agent is given the Sinete's address,
//! a data folder and the lab's CA ([`Lab::address`], [`Lab::data_dir`],
//! [`Lab::extra_ca`], or all three as command-line flags with
//! [`Lab::args`]).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::browser::{Behavior, FakeBrowser};
use crate::console::{Console, ConsoleSpec};
use crate::edge::Edge;
use crate::pki::Pki;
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
    /// Issue the device certificate from a CA the Edge does not trust.
    pub rogue_device: bool,
    /// Make the discovery document name a portal CA that did not sign the
    /// portal's certificate, so the portal fails to verify and the browser
    /// pins the wrong CA.
    pub wrong_portal_ca: bool,
    /// What the fake browser does.
    pub browser: Behavior,
    /// Hand the agent this address instead of the Sinete's (for example
    /// the origin from [`closed_origin`], with or without `https://`).
    pub console_origin: Option<String>,
}

impl LabSpec {
    /// The usual setup: the Edge offers `edge_alpn`, tokens start with
    /// `token_prefix` and are known to the Edge, the session lasts ten
    /// minutes, the device certificate is good and the discovery document
    /// names the portal's own CA.
    pub fn new(edge_alpn: &[u8], token_prefix: &str) -> Self {
        Self {
            edge_alpn: edge_alpn.to_vec(),
            token_prefix: token_prefix.to_owned(),
            session_ttl: DEFAULT_TTL,
            register_tokens: true,
            rogue_device: false,
            wrong_portal_ca: false,
            browser: Behavior::default(),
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
    /// The Sinete's Console side: discovery, pairing and the portal list.
    pub console: Console,
    /// The portal behind the Edge.
    pub portal: FakePortal,
    /// The Edge.
    pub edge: Edge,
    /// The fake browser the tests hand to the agent.
    pub browser: FakeBrowser,
    address: String,
    data_dir: PathBuf,
    extra_ca: PathBuf,
    dir: TempDir,
}

impl Lab {
    /// Starts everything on free loopback ports.
    pub async fn start(spec: LabSpec) -> Self {
        let pki = Pki::new();
        let tokens = Tokens::new();
        let portal = FakePortal::new(&pki);
        let edge = Edge::start(&pki, &tokens, &portal, &spec.edge_alpn).await;
        let issuer = if spec.rogue_device {
            pki.rogue_device_issuer()
        } else {
            pki.device_issuer()
        };
        let console = Console::start(
            &pki,
            &tokens,
            ConsoleSpec {
                token_prefix: spec.token_prefix.clone(),
                ttl: spec.session_ttl,
                register_tokens: spec.register_tokens,
                edge_address: edge.address().to_owned(),
                edge_ca_pem: pki.server_ca_pem().to_owned(),
                portal_ca_pem: if spec.wrong_portal_ca {
                    pki.other_portal_ca_pem().to_owned()
                } else {
                    pki.portal_ca_pem().to_owned()
                },
                issuer,
            },
        )
        .await;
        let dir = TempDir::new("lab");
        let browser_dir = dir.path().join("browser");
        fs::create_dir(&browser_dir).unwrap();
        let browser = FakeBrowser::install(&browser_dir, spec.browser);
        let extra_ca = dir.path().join("server-ca.pem");
        fs::write(&extra_ca, pki.server_ca_pem()).unwrap();
        let address = match &spec.console_origin {
            Some(origin) => origin.strip_prefix("https://").unwrap_or(origin).to_owned(),
            None => console.address().to_owned(),
        };
        Self {
            pki,
            tokens,
            console,
            portal,
            edge,
            browser,
            address,
            data_dir: dir.path().join("data"),
            extra_ca,
            dir,
        }
    }

    /// The directory of the lab: the browser's directory, the lab CA and
    /// the data folder are inside it. Tests may write their own files here.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// What a person types: the Sinete's `host:port`.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The agent's data folder for this lab (one folder per Sinete in it).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// The agent's folder for this lab's Sinete: where the device key, the
    /// device certificate and the stored settings are.
    pub fn sinete_dir(&self) -> PathBuf {
        let folder = self.address.replace(':', "_");
        self.data_dir.join(folder)
    }

    /// The PEM file with the only CA the agent trusts for the Sinete's
    /// HTTPS in this lab (the `--extra-ca` of the `portal` command).
    pub fn extra_ca(&self) -> &Path {
        &self.extra_ca
    }

    /// The hidden flags of `sinete-agent portal` for this lab:
    /// `--sinete <address> --data-dir <dir> --extra-ca <pem>`.
    pub fn args(&self) -> Vec<OsString> {
        vec![
            OsString::from("--sinete"),
            OsString::from(&self.address),
            OsString::from("--data-dir"),
            self.data_dir.clone().into_os_string(),
            OsString::from("--extra-ca"),
            self.extra_ca.clone().into_os_string(),
        ]
    }

    /// Every secret of the flows so far: the tokens issued, the PKCE
    /// verifiers presented and, once the agent made it, the device key
    /// (every line of the PEM body, and the whole body). Add the proxy
    /// password yourself.
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets = self.tokens.issued();
        secrets.extend(self.console.verifiers());
        if let Ok(pem) = fs::read_to_string(self.sinete_dir().join("device-key.pem")) {
            let lines = pem
                .lines()
                .filter(|line| !line.starts_with("-----") && !line.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            secrets.push(lines.concat());
            secrets.extend(lines);
        }
        secrets
    }
}
