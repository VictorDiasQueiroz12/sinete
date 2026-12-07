//! The error type of the local channel.

use std::path::PathBuf;

use thiserror::Error;

use super::codec::MAX_FRAME_LEN;

/// Errors on the local channel.
#[derive(Debug, Error)]
pub enum IpcError {
    /// A frame exceeds [`MAX_FRAME_LEN`].
    #[error("frame of {0} bytes exceeds the limit of {MAX_FRAME_LEN} bytes")]
    FrameTooLarge(usize),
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
