//! Local channel between the desktop app (`sinete-agent-ui`) and the
//! agent service.
//!
//! - [`protocol`]: versioned request, response and event types.
//! - [`codec`]: length-prefixed JSON framing with a size limit.
//! - [`peer`]: OS-level authentication of the connecting process.
//! - [`paths`]: socket location and directory permissions.
//! - [`client`]: the app side of the channel.

pub mod codec;
pub mod paths;
pub mod peer;
pub mod protocol;

#[cfg(unix)]
pub mod client;

use std::path::PathBuf;

use thiserror::Error;

pub use codec::MAX_FRAME_LEN;
pub use protocol::PROTOCOL_VERSION;

/// Errors on the local channel.
#[derive(Debug, Error)]
pub enum IpcError {
    /// A frame exceeds [`MAX_FRAME_LEN`].
    #[error("frame of {0} bytes exceeds the limit of {MAX_FRAME_LEN} bytes")]
    FrameTooLarge(usize),
    /// The peer speaks another protocol version.
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    /// Malformed JSON, unknown field or unknown message type.
    #[error("invalid message: {0}")]
    Json(#[from] serde_json::Error),
    /// I/O error on the socket.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// The other side closed the connection.
    #[error("connection closed")]
    Closed,
    /// The service sent something that does not answer the request.
    #[error("unexpected reply from the agent service")]
    UnexpectedReply,
    /// No per-user runtime directory is available.
    #[error("XDG_RUNTIME_DIR is not set to an absolute path")]
    NoRuntimeDir,
    /// The socket directory is not private to the session user.
    #[error("refusing insecure directory {path}: {reason}")]
    InsecureDirectory {
        /// The offending path.
        path: PathBuf,
        /// What is wrong with it.
        reason: &'static str,
    },
}
