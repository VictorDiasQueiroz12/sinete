//! The Unix socket of the broker.

use std::future::Future;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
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
    /// Device and inode of the socket this broker created: only that file
    /// is removed at the end.
    file: (u64, u64),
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
    /// be a real directory that only its owner can write to (the App Group
    /// container): another user who could write there could remove or
    /// replace the socket's entry whatever the socket's own mode. A socket
    /// left by a run that died is replaced; a socket another instance still
    /// answers on is an error (one instance per container), and any other
    /// file there is an error. Call from a Tokio runtime.
    ///
    /// # Errors
    ///
    /// [`IpcError::InsecureDirectory`] if `container` is not a real
    /// directory, is writable by group or others, is not owned by the user
    /// who binds, or something other than a socket is in the way;
    /// [`IpcError::Io`] if binding fails, or with kind `AddrInUse` if
    /// another instance is listening.
    pub fn bind(
        container: &Path,
        service: Broker,
        identifier: Arc<dyn PeerIdentifier<UnixStream>>,
    ) -> Result<Self, IpcError> {
        let meta = std::fs::symlink_metadata(container)?;
        if !meta.is_dir() {
            return Err(insecure(container, "not a real directory"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(insecure(container, "writable by group or others"));
        }
        let path = broker::broker_socket_path(container);
        match std::fs::symlink_metadata(&path) {
            Ok(old) if old.file_type().is_socket() => {
                if old.uid() != meta.uid() {
                    return Err(insecure(&path, "a socket of another user is in the way"));
                }
                match std::os::unix::net::UnixStream::connect(&path) {
                    Ok(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            "another broker is listening on this socket",
                        )
                        .into());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(&path)?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(_) => {
                return Err(insecure(&path, "a file that is not a socket is in the way"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let listener = UnixListener::bind(&path)?;
        let made = std::fs::symlink_metadata(&path)?;
        let file = (made.dev(), made.ino());
        // Whatever happens next, only this socket is ours to remove.
        if made.uid() != meta.uid() {
            remove_if_ours(&path, file);
            return Err(insecure(
                container,
                "not owned by the user who binds the socket",
            ));
        }
        if let Err(error) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        {
            remove_if_ours(&path, file);
            return Err(error.into());
        }
        Ok(Self {
            listener,
            path,
            file,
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
        let identity = match self.identifier.identify(&stream) {
            Ok(identity) => identity,
            Err(error) => {
                tracing::warn!(%error, "refused a broker connection");
                return;
            }
        };
        let broker = Arc::clone(&self.broker);
        tokio::spawn(async move {
            if let Err(error) = broker.serve(&identity, stream).await {
                tracing::warn!(%error, "refused a broker connection");
            }
            drop(permit);
        });
    }
}

/// Removes the socket at `path` if it is still the file `file` (device and
/// inode): a socket another instance made there is not ours.
fn remove_if_ours(path: &Path, file: (u64, u64)) {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| (meta.dev(), meta.ino()) == file) {
        let _ = std::fs::remove_file(path);
    }
}

impl Drop for UnixBroker {
    fn drop(&mut self) {
        remove_if_ours(&self.path, self.file);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener as StdListener;

    use sinete_agent_testkit::tempdir::TempDir;

    use super::*;
    use crate::native::{
        BoxFuture, BrokerCertificate, Gateway, GatewayError, GatewaySign, PeerPolicy, PeerUser,
        UnixUidIdentifier,
    };

    struct Nothing;

    impl Gateway for Nothing {
        fn certificates(&self) -> Vec<BrokerCertificate> {
            Vec::new()
        }

        fn chain(&self, _certificate_id: &str) -> Option<Vec<String>> {
            None
        }

        fn sign(&self, _request: GatewaySign) -> BoxFuture<'_, Result<Vec<u8>, GatewayError>> {
            Box::pin(async { Err(GatewayError::NotReady) })
        }
    }

    fn bind(container: &Path) -> Result<UnixBroker, IpcError> {
        let policy = PeerPolicy::Extension {
            user: PeerUser::Uid(0),
            allowed: Vec::new(),
        };
        UnixBroker::bind(
            container,
            Broker::new(Arc::new(Nothing), policy),
            Arc::new(UnixUidIdentifier),
        )
    }

    fn container(name: &str, mode: u32) -> TempDir {
        let dir = TempDir::new(name);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        dir
    }

    #[tokio::test]
    async fn a_container_others_can_write_to_is_refused() {
        for mode in [0o777, 0o770, 0o707, 0o722] {
            let dir = container("ub-mode", mode);
            assert!(
                matches!(bind(dir.path()), Err(IpcError::InsecureDirectory { .. })),
                "{mode:o}"
            );
            assert!(!broker::broker_socket_path(dir.path()).exists());
        }
        // Readable by others is fine (an App Group container often is).
        let dir = container("ub-ok", 0o755);
        let broker = bind(dir.path()).unwrap();
        let mode = std::fs::metadata(broker.socket_path()).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn a_second_instance_does_not_take_the_first_ones_socket() {
        let dir = container("ub-two", 0o700);
        let first = bind(dir.path()).unwrap();
        let path = first.socket_path().to_path_buf();
        // The first instance's listener must be answering for the second
        // to see it: accept in the background.
        let serving = tokio::spawn(first.serve(std::future::pending()));
        match bind(dir.path()) {
            Err(IpcError::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
            }
            other => panic!("expected AddrInUse, got {other:?}"),
        }
        // The refused second bind did not remove the first one's socket.
        assert!(path.exists());
        serving.abort();
        let _ = serving.await;
        // Once the first is gone (its file removed with it), a new one binds.
        assert!(!path.exists());
        assert!(bind(dir.path()).is_ok());
    }

    #[tokio::test]
    async fn a_stale_socket_is_replaced_and_only_our_own_file_is_removed() {
        let dir = container("ub-stale", 0o700);
        let path = broker::broker_socket_path(dir.path());
        // A socket nobody listens on (the run that made it died).
        drop(StdListener::bind(&path).unwrap());
        assert!(path.exists());
        let broker = bind(dir.path()).unwrap();
        // Someone replaces our entry with another socket; dropping the
        // broker must not remove that one.
        std::fs::remove_file(&path).unwrap();
        let other = StdListener::bind(&path).unwrap();
        drop(broker);
        assert!(path.exists());
        drop(other);
    }
}
