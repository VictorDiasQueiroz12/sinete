//! Where the socket lives and how its directory is secured.
//!
//! On Linux the socket is `$XDG_RUNTIME_DIR/sinete/agent.sock`. The runtime
//! directory is created by the login manager, owned by the session user and
//! not readable by anyone else; its owner is the session uid the peer
//! check compares against. The `sinete` subdirectory is created with mode
//! 0700 and checked on every start, so a directory planted by another user
//! is refused instead of reused.
//!
//! macOS demo uses `$TMPDIR/sinete-demo/agent.sock`. Production macOS
//! sockets and Windows named pipes are not implemented yet.

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use super::IpcError;

/// Name of the directory created inside the runtime directory.
pub const DIR_NAME: &str = "sinete";
/// File name of the socket.
pub const SOCKET_NAME: &str = "agent.sock";

#[cfg(target_os = "macos")]
const MACOS_DEMO_DIR_NAME: &str = "sinete-demo";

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

/// Gets the macOS demo's per-user runtime directory from `$TMPDIR`.
///
/// # Errors
///
/// [`IpcError::Io`] if `TMPDIR` is unset or relative.
#[cfg(target_os = "macos")]
pub fn macos_demo_runtime_dir() -> Result<PathBuf, IpcError> {
    let dir = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TMPDIR must be set to an absolute path for the macOS demo",
            )
        })?;
    // Strip trailing separators so symlink_metadata checks the final component.
    Ok(dir.components().collect())
}

/// Looks up the macOS demo socket under the private, absolute `$TMPDIR`.
/// Does not create any files or fall back to a shared temporary directory.
///
/// # Errors
///
/// [`IpcError::InsecureDirectory`] if `TMPDIR` is not a private directory,
/// or [`IpcError::Io`] if it is unset, relative, or its metadata cannot be read.
#[cfg(target_os = "macos")]
pub fn macos_demo_socket_path() -> Result<PathBuf, IpcError> {
    let runtime_dir = macos_demo_runtime_dir()?;
    private_runtime_uid(&runtime_dir)?;
    Ok(runtime_dir.join(MACOS_DEMO_DIR_NAME).join(SOCKET_NAME))
}

/// Checks the macOS demo endpoint and returns the socket directory's UID.
/// Call immediately before connecting, then verify the connected peer's UID
/// against the returned UID.
///
/// # Errors
///
/// [`IpcError::InsecureDirectory`] for an unexpected path, file type,
/// owner or mode. [`IpcError::Io`] if metadata cannot be read.
#[cfg(target_os = "macos")]
pub fn validate_macos_demo_socket(path: &Path) -> Result<u32, IpcError> {
    use std::ffi::OsStr;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let Some(dir) = path.parent().filter(|dir| {
        dir.is_absolute() && dir.file_name() == Some(OsStr::new(MACOS_DEMO_DIR_NAME))
    }) else {
        return Err(insecure(
            path,
            "expected the absolute macOS demo socket path",
        ));
    };
    if path.file_name() != Some(OsStr::new(SOCKET_NAME)) {
        return Err(insecure(path, "expected the macOS demo socket filename"));
    }
    let runtime_dir: PathBuf = dir
        .parent()
        .ok_or_else(|| insecure(dir, "expected a private runtime directory"))?
        .components()
        .collect();
    let runtime_uid = private_runtime_uid(&runtime_dir)?;
    let dir_meta = std::fs::symlink_metadata(dir)?;
    if !dir_meta.is_dir() || dir_meta.mode() & 0o7777 != 0o700 || dir_meta.uid() != runtime_uid {
        return Err(insecure(
            dir,
            "expected a private directory owned by the runtime user",
        ));
    }
    let socket_meta = std::fs::symlink_metadata(path)?;
    if !socket_meta.file_type().is_socket()
        || socket_meta.mode() & 0o7777 != 0o600
        || socket_meta.uid() != dir_meta.uid()
    {
        return Err(insecure(
            path,
            "expected a private Unix socket owned by the runtime user",
        ));
    }
    Ok(dir_meta.uid())
}

/// Creates or checks the demo's mode-0700 directory under the given runtime
/// directory. Call from a Tokio runtime.
///
/// # Errors
///
/// [`IpcError::InsecureDirectory`] if the runtime directory is relative,
/// shared or owned by another user, or the socket directory has an
/// unexpected owner or type. [`IpcError::Io`] if reading peer credentials
/// or preparing the directory fails.
#[cfg(target_os = "macos")]
pub fn prepare_macos_demo_socket_dir(runtime_dir: &Path) -> Result<(PathBuf, u32), IpcError> {
    if !runtime_dir.is_absolute() {
        return Err(insecure(runtime_dir, "expected an absolute path"));
    }
    let runtime_dir: PathBuf = runtime_dir.components().collect();
    let session_uid = private_runtime_uid(&runtime_dir)?;
    // A connected pair gives us the OS-reported UID of this process.
    let (local, _peer) = tokio::net::UnixStream::pair()?;
    if session_uid != local.peer_cred()?.uid() {
        return Err(insecure(&runtime_dir, "owned by another user"));
    }
    prepare_dir(&runtime_dir, MACOS_DEMO_DIR_NAME, session_uid)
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
    prepare_dir(runtime_dir, DIR_NAME, private_runtime_uid(runtime_dir)?)
}

#[cfg(unix)]
fn private_runtime_uid(runtime_dir: &Path) -> Result<u32, IpcError> {
    use std::os::unix::fs::MetadataExt;

    let base = std::fs::symlink_metadata(runtime_dir)?;
    if !base.is_dir() {
        return Err(insecure(runtime_dir, "not a directory"));
    }
    if base.mode() & 0o077 != 0 {
        return Err(insecure(runtime_dir, "accessible by group or others"));
    }
    Ok(base.uid())
}

#[cfg(unix)]
fn prepare_dir(
    runtime_dir: &Path,
    name: &str,
    session_uid: u32,
) -> Result<(PathBuf, u32), IpcError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let dir = runtime_dir.join(name);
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
