//! Where the socket lives and how its directory is secured.
//!
//! On Linux the socket is `$XDG_RUNTIME_DIR/sinete/agent.sock`. The runtime
//! directory is created by the login manager, owned by the session user and
//! not readable by anyone else; its owner is the session uid the peer
//! check compares against. The `sinete` subdirectory is created with mode
//! 0700 and checked on every start, so a directory planted by another user
//! is refused instead of reused.
//!
//! macOS (`$TMPDIR`, per user) and Windows (named pipe
//! `\\.\pipe\sinete-agent-<session id>`) are not implemented yet.

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use super::IpcError;

/// Name of the directory created inside the runtime directory.
pub const DIR_NAME: &str = "sinete";
/// File name of the socket.
pub const SOCKET_NAME: &str = "agent.sock";

/// Per-user runtime directory (`$XDG_RUNTIME_DIR`).
///
/// # Errors
///
/// [`IpcError::NoRuntimeDir`] if the variable is unset, empty or relative.
/// There is deliberately no fallback to a shared directory such as `/tmp`.
pub fn runtime_dir() -> Result<PathBuf, IpcError> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(IpcError::NoRuntimeDir)?;
    Ok(dir)
}

/// Default socket path: `$XDG_RUNTIME_DIR/sinete/agent.sock`.
///
/// # Errors
///
/// See [`runtime_dir`].
pub fn default_socket_path() -> Result<PathBuf, IpcError> {
    Ok(runtime_dir()?.join(DIR_NAME).join(SOCKET_NAME))
}

/// Creates (or checks) `<runtime_dir>/sinete` with mode 0700 and returns
/// the directory and the session uid (owner of `runtime_dir`).
///
/// # Errors
///
/// [`IpcError::InsecureDirectory`] if `runtime_dir` or the subdirectory is
/// a symlink, not a directory, accessible by group or others, or owned by
/// someone else; [`IpcError::Io`] on I/O errors.
#[cfg(unix)]
pub fn prepare_socket_dir(runtime_dir: &Path) -> Result<(PathBuf, u32), IpcError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let base = std::fs::symlink_metadata(runtime_dir)?;
    if !base.is_dir() {
        return Err(insecure(runtime_dir, "not a directory"));
    }
    if base.mode() & 0o077 != 0 {
        return Err(insecure(runtime_dir, "accessible by group or others"));
    }
    let session_uid = base.uid();

    let dir = runtime_dir.join(DIR_NAME);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() {
        return Err(insecure(&dir, "not a directory"));
    }
    if meta.uid() != session_uid {
        return Err(insecure(&dir, "owned by another user"));
    }
    if meta.mode() & 0o777 != 0o700 {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok((dir, session_uid))
}

#[cfg(unix)]
fn insecure(path: &Path, reason: &'static str) -> IpcError {
    IpcError::InsecureDirectory {
        path: path.to_path_buf(),
        reason,
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sinete-agent-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn creates_private_directory() {
        let base = scratch("private");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (dir, uid) = prepare_socket_dir(&base).unwrap();
        let meta = std::fs::metadata(&dir).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);
        assert_eq!(meta.uid(), uid);
        // Idempotent, and tightens loose permissions.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        prepare_socket_dir(&base).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_shared_runtime_dir() {
        let base = scratch("shared");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            prepare_socket_dir(&base),
            Err(IpcError::InsecureDirectory { .. })
        ));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_symlinked_socket_dir() {
        let base = scratch("symlink");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = base.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, base.join(DIR_NAME)).unwrap();
        assert!(matches!(
            prepare_socket_dir(&base),
            Err(IpcError::InsecureDirectory { .. })
        ));
        std::fs::remove_dir_all(&base).unwrap();
    }
}
