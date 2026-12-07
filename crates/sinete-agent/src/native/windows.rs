//! Windows: the certificate store installer and the named pipe of the
//! broker. The unsafe code (stores, pipe, process lookup) is in
//! `sinete-ksp`; this file only joins it to the agent's traits.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use sinete_ksp::{CertificateStore, ClientIdentity, PipeServer};
use tokio::sync::Semaphore;

use super::broker::{Broker, MAX_BROKER_CONNECTIONS};
use super::installer::{Certificate, InstallError, InstalledCertificate, Installer};
use super::peer::{CodeIdentity, PeerIdentity, PeerUser};
use crate::ipc::IpcError;

/// Puts the certificates into `CurrentUser\My` (key provider information
/// pointing at the Sinete provider) and the intermediates into
/// `CurrentUser\CA`.
#[derive(Debug, Clone)]
pub struct WindowsInstaller {
    store: CertificateStore,
    marker: Option<PathBuf>,
}

impl WindowsInstaller {
    /// An installer for the current user's stores.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: CertificateStore::new(),
            marker: Self::installation_marker(),
        }
    }

    /// The machine installation's marker when launched from the MSI folder.
    /// The installer removes it during uninstall. ZIP builds have no marker.
    #[must_use]
    pub fn installation_marker() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let marker = exe.parent()?.join("installed");
        marker.is_dir().then_some(marker)
    }
}

impl Default for WindowsInstaller {
    fn default() -> Self {
        Self::new()
    }
}

impl Installer for WindowsInstaller {
    fn component_ready(&self) -> bool {
        self.marker.as_ref().is_none_or(|marker| marker.is_dir())
            && sinete_ksp::provider_available()
    }

    fn installed(&self) -> Result<Vec<InstalledCertificate>, InstallError> {
        let held = self.store.installed().map_err(|_| InstallError::Read)?;
        Ok(held
            .into_iter()
            .map(|item| InstalledCertificate {
                id: item.id,
                label: item.label,
            })
            .collect())
    }

    fn install(&self, certificate: &Certificate) -> Result<(), InstallError> {
        self.store
            .install(&certificate.id, &certificate.label, &certificate.chain)
            .map_err(|_| InstallError::Change)
    }

    fn remove(&self, id: &str) -> Result<(), InstallError> {
        self.store.remove(id).map_err(|_| InstallError::Change)
    }
}

/// The broker listening on the agent's named pipe,
/// `\\.\pipe\sinete-agent-<user SID>`.
pub struct WindowsBroker {
    server: PipeServer,
    broker: Arc<Broker>,
    permits: Arc<Semaphore>,
}

impl std::fmt::Debug for WindowsBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsBroker").finish_non_exhaustive()
    }
}

/// What the broker's policy sees of a pipe client.
fn peer_identity(client: ClientIdentity) -> PeerIdentity {
    PeerIdentity {
        user: PeerUser::Sid(client.user_sid),
        code: Some(CodeIdentity {
            path: Some(client.path),
            sha256: Some(client.sha256),
            publisher: client.publisher,
            ..CodeIdentity::default()
        }),
    }
}

impl WindowsBroker {
    /// The user's security identifier, for the broker's
    /// [`PeerPolicy::Caller`](super::PeerPolicy).
    #[must_use]
    pub fn session_user() -> Option<PeerUser> {
        sinete_ksp::current_user_sid().map(PeerUser::Sid)
    }

    /// Creates the pipe (private to the user and `LocalSystem`, no remote
    /// clients). Call from a Tokio runtime.
    ///
    /// # Errors
    ///
    /// [`IpcError::Io`] if the pipe cannot be created, including when
    /// another process already owns the name.
    pub fn bind(service: Broker) -> Result<Self, IpcError> {
        let sid = sinete_ksp::current_user_sid().ok_or_else(|| {
            IpcError::Io(std::io::Error::other("cannot read the user's identifier"))
        })?;
        let server = PipeServer::bind(&sinete_ksp::pipe_name(&sid), &sid)?;
        Ok(Self {
            server,
            broker: Arc::new(service),
            permits: Arc::new(Semaphore::new(MAX_BROKER_CONNECTIONS)),
        })
    }

    /// Accepts connections until `shutdown` completes. A client the system
    /// cannot identify is dropped; the broker's policy decides about the
    /// rest.
    ///
    /// # Errors
    ///
    /// [`IpcError::Io`] if the pipe fails in a way tied to no one client.
    pub async fn serve(mut self, shutdown: impl Future<Output = ()>) -> Result<(), IpcError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                accepted = self.server.accept() => match accepted {
                    Ok((stream, client)) => {
                        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
                            tracing::warn!("too many broker connections, dropping one");
                            continue;
                        };
                        let broker = Arc::clone(&self.broker);
                        let identity = peer_identity(client);
                        tokio::spawn(async move {
                            if let Err(error) = broker.serve_once(&identity, stream).await {
                                tracing::warn!(%error, "refused a broker connection");
                            }
                            drop(permit);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                        tracing::warn!("dropped a pipe client that could not be identified");
                    }
                    Err(error) => return Err(error.into()),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{Caller, PeerPolicy};

    fn client(path: &str, publisher: Option<&str>) -> ClientIdentity {
        ClientIdentity {
            pid: 4242,
            user_sid: "S-1-5-21-1".into(),
            path: path.into(),
            sha256: "a".repeat(64),
            publisher: publisher.map(str::to_owned),
        }
    }

    #[test]
    fn the_pipe_clients_the_system_names_decide_who_shares_a_window() {
        let policy = PeerPolicy::windows(PeerUser::Sid("S-1-5-21-1".into()));
        let chrome = peer_identity(client(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Some("Google LLC"),
        ));
        assert!(matches!(policy.caller(&chrome), Caller::Browser { .. }));
        // The same file name without a verified publisher, or another
        // program, is asked every time.
        for other in [
            client(r"C:\Users\a\chrome.exe", None),
            client(r"C:\Users\a\tool.exe", Some("Google LLC")),
            client(r"C:\Users\a\tool.exe", Some("Example Publisher")),
        ] {
            assert_eq!(policy.caller(&peer_identity(other)), Caller::Program);
        }
    }
}
