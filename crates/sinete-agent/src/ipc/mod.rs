//! Local channel between the desktop app (`sinete-agent-ui`) and the
//! agent service.
//!
//! - [`protocol`]: request, response and event types.
//! - [`codec`]: length-prefixed JSON framing with a size limit.
//! - [`peer`]: OS-level authentication of the connecting process.
//! - [`paths`]: socket location and directory permissions.
//! - [`client`]: the app side of the channel.

pub mod codec;
mod error;
pub mod paths;
pub mod peer;
pub mod protocol;

#[cfg(unix)]
pub mod client;

pub use codec::MAX_FRAME_LEN;
pub use error::IpcError;
