//! The macOS host performs the platform calls that need Security.framework
//! and CryptoTokenKit. This process owns the broker, session and policy.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use tokio::net::UnixStream;

use super::{
    Broker, Certificate, CodeIdentity, CodeRequirement, Gateway, InstallError,
    InstalledCertificate, Installer, PeerError, PeerIdentifier, PeerIdentity, PeerPolicy, PeerUser,
    UnixBroker, UnixUidIdentifier,
};
use crate::ipc::IpcError;

const EXTENSION_ID: &str = "com.ryro.sinete.preview.token";

#[derive(Deserialize)]
struct Location {
    container: PathBuf,
    user: u32,
    team: Option<String>,
    ad_hoc_development: bool,
}

#[derive(Deserialize)]
struct Installed {
    id: String,
    label: String,
}

#[derive(Deserialize)]
struct Peer {
    bundle_id: String,
    team_id: Option<String>,
}

/// A connection to the signed app's macOS host, exclusive per App Group.
///
/// Each operation runs in a fresh, time-bounded host process so a stale
/// CTK configuration or a hung `ctkd` cannot strand the agent.
pub struct MacOsToken {
    host: PathBuf,
    location: Location,
    policy: PeerPolicy,
    _lock: File,
}

fn command(host: &Path, operation: &str) -> Command {
    let mut command = Command::new(host);
    command
        .arg("--ctk-host")
        .arg(operation)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    command
}

fn parse<T: serde::de::DeserializeOwned>(output: &Output) -> io::Result<T> {
    if !output.status.success() {
        return Err(io::Error::other(
            "the macOS token host refused the operation",
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(io::Error::other)
}

impl MacOsToken {
    /// Opens the host executable and locks its App Group to this agent
    /// instance before the broker replaces any stale socket.
    ///
    /// # Errors
    ///
    /// If the host or container cannot be reached, or another instance
    /// already holds the lock.
    pub fn open(host: &Path) -> io::Result<Self> {
        let location: Location = parse(&command(host, "location").output()?)?;
        let user = PeerUser::Uid(location.user);
        let policy = if location.ad_hoc_development {
            PeerPolicy::ad_hoc_extension(
                user,
                EXTENSION_ID,
                &CodeIdentity {
                    team_id: location.team.clone(),
                    ..CodeIdentity::default()
                },
            )
            .map_err(io::Error::other)?
        } else {
            let team = location
                .team
                .clone()
                .ok_or_else(|| io::Error::other("the macOS token host has no Developer ID team"))?;
            PeerPolicy::Extension {
                user,
                allowed: vec![CodeRequirement {
                    bundle_id: Some(EXTENSION_ID.to_owned()),
                    team_id: Some(team),
                }],
            }
        };
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(location.container.join("sinete-broker.lock"))?;
        file.try_lock().map_err(io::Error::from)?;
        Ok(Self {
            host: host.to_path_buf(),
            location,
            policy,
            _lock: file,
        })
    }

    /// Binds the agent broker in the group container. Run on a Tokio runtime.
    ///
    /// # Errors
    ///
    /// If the socket cannot be bound.
    pub fn bind(self: &Arc<Self>, gateway: Arc<dyn Gateway>) -> Result<UnixBroker, IpcError> {
        UnixBroker::bind(
            &self.location.container,
            Broker::new(gateway, self.policy.clone()),
            self.clone(),
        )
    }
}

impl Installer for MacOsToken {
    fn installed(&self) -> Result<Vec<InstalledCertificate>, InstallError> {
        let output = command(&self.host, "installed")
            .output()
            .map_err(|_| InstallError::Read)?;
        if output.status.code() == Some(3) {
            return Err(InstallError::MacOsExtensionDisabled);
        }
        let items: Vec<Installed> = parse(&output).map_err(|_| InstallError::Read)?;
        Ok(items
            .into_iter()
            .map(|item| InstalledCertificate {
                id: item.id,
                label: item.label,
            })
            .collect())
    }

    fn install(&self, certificate: &Certificate) -> Result<(), InstallError> {
        let chain: Vec<String> = certificate
            .chain
            .iter()
            .map(|der| STANDARD.encode(der))
            .collect();
        let data = serde_json::to_vec(&serde_json::json!({
            "id": certificate.id,
            "label": certificate.label,
            "chain": chain,
        }))
        .map_err(|_| InstallError::Change)?;
        let mut child = command(&self.host, "install")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|_| InstallError::Change)?;
        let written = child
            .stdin
            .take()
            .ok_or(InstallError::Change)
            .and_then(|mut stdin| stdin.write_all(&data).map_err(|_| InstallError::Change));
        let result = child.wait().map_err(|_| InstallError::Change)?;
        written?;
        if !result.success() {
            return Err(InstallError::Change);
        }
        Ok(())
    }

    fn remove(&self, id: &str) -> Result<(), InstallError> {
        let status = command(&self.host, "remove")
            .arg(id)
            .status()
            .map_err(|_| InstallError::Change)?;
        if !status.success() {
            return Err(InstallError::Change);
        }
        Ok(())
    }
}

impl PeerIdentifier<UnixStream> for MacOsToken {
    fn identify(&self, stream: &UnixStream) -> Result<PeerIdentity, PeerError> {
        let mut identity = UnixUidIdentifier.identify(stream)?;
        if identity.user != PeerUser::Uid(self.location.user) {
            return Err(PeerError::UserMismatch);
        }
        // The helper sees the same kernel connection, with only that fd
        // available as stdin. No PID lookup and no bytes from the client.
        let fd = stream
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| PeerError::Unidentified)?;
        let output = command(&self.host, "peer")
            .stdin(Stdio::from(fd))
            .output()
            .map_err(|_| PeerError::Unidentified)?;
        let peer: Peer = parse(&output).map_err(|_| PeerError::UnknownCode)?;
        identity.code = Some(CodeIdentity {
            bundle_id: Some(peer.bundle_id),
            team_id: peer.team_id,
            ..CodeIdentity::default()
        });
        Ok(identity)
    }
}
