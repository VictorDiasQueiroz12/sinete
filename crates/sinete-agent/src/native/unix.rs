//! The Unix socket of the broker.

use std::future::Future;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use super::broker::{self, Broker, MAX_BROKER_CONNECTIONS};
use super::peer::PeerIdentifier;
use crate::ipc::IpcError;

/// The broker listening on a Unix socket in the App Group container.
/// Removes its socket file when dropped.
pub struct UnixBroker {
    listener: UnixListener,
    path: PathBuf,
    broker: Arc<Broker>,
    identifier: Arc<dyn PeerIdentifier<UnixStream>>,
    permits: Arc<Semaphore>,
}

impl std::fmt::Debug for UnixBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixBroker")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn insecure(path: &Path, reason: &'static str) -> IpcError {
    IpcError::InsecureDirectory {
        path: path.to_path_buf(),
        reason,
    }
}

impl UnixBroker {
    /// Binds `<container>/sinete-broker.sock`, mode 0600. `container` must
    /// be a real directory (the App Group container); a stale socket from a
    /// previous run is replaced, any other file there is an error. Call from
    /// a Tokio runtime.
    ///
    /// # Errors
    ///
    /// [`IpcError::InsecureDirectory`] if `container` is not a real
    /// directory or something other than a socket is in the way,
    /// [`IpcError::Io`] if binding fails.
    pub fn bind(
        container: &Path,
        service: Broker,
        identifier: Arc<dyn PeerIdentifier<UnixStream>>,
    ) -> Result<Self, IpcError> {
        if !std::fs::symlink_metadata(container)?.is_dir() {
            return Err(insecure(container, "not a real directory"));
        }
        let path = broker::broker_socket_path(container);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&path)?,
            Ok(_) => {
                return Err(insecure(&path, "a file that is not a socket is in the way"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            path,
            broker: Arc::new(service),
            identifier,
            permits: Arc::new(Semaphore::new(MAX_BROKER_CONNECTIONS)),
        })
    }

    /// Path of the bound socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.path
    }

    /// Accepts connections until `shutdown` completes.
    ///
    /// # Errors
    ///
    /// [`IpcError::Io`] if accepting fails in a way that is not tied to one
    /// connection.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<(), IpcError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted?;
                    self.accept(stream);
                }
            }
        }
    }

    fn accept(&self, stream: UnixStream) {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            tracing::warn!("too many broker connections, dropping one");
            return;
        };
        let identifier = Arc::clone(&self.identifier);
        let broker = Arc::clone(&self.broker);
        tokio::spawn(async move {
            let lookup = tokio::task::spawn_blocking(move || {
                let identity = identifier.identify(&stream)?;
                Ok::<_, super::peer::PeerError>((identity, stream))
            });
            let (identity, stream) = match lookup.await {
                Ok(Ok(connection)) => connection,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "refused a broker connection");
                    return;
                }
                Err(error) => {
                    tracing::warn!(%error, "broker peer lookup failed");
                    return;
                }
            };
            if let Err(error) = broker.serve(&identity, stream).await {
                tracing::warn!(%error, "refused a broker connection");
            }
            drop(permit);
        });
    }
}

impl Drop for UnixBroker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
