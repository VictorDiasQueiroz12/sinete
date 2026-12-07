//! Native use of the organization's certificates (plan 0006, slice A).
//!
//! The agent keeps the operating system's own certificate store equal to the
//! list the Vault allows on this computer, and answers the one small program
//! that lives inside the system's signing interface.
//!
//! - [`Native`] is the engine. It polls the Vault's list ([`NativeVault`]),
//!   installs, replaces and removes certificates through an [`Installer`] to
//!   match it, and removes everything when the session ends, is revoked, or
//!   the person signs out. A crash's leftovers are removed by
//!   [`Native::recover`] at the next start.
//! - [`Broker`] is the local channel the CTK extension (macOS) and the KSP
//!   DLL (Windows) call: it lists the installed certificates and forwards
//!   one digest and its scheme to the Vault, returning the signature
//!   unchanged. [`PeerPolicy`] decides which peers it serves.
//! - [`Confirm`] is the 10-minute confirmation window per certificate. The
//!   app answers it through [`Event::ConfirmUse`](crate::ipc::protocol::Event)
//!   and [`Request::ConfirmUse`](crate::ipc::protocol::Request).
//!
//! The real operating-system installers (`CryptoTokenKit` on macOS, the key
//! storage provider and `CurrentUser\My` on Windows) and the code-identity
//! lookups of the peers are the work of the macOS and Windows slices; this
//! module gives them the traits ([`Installer`], [`PeerIdentifier`]) and a
//! fake ([`MemoryInstaller`]).
//!
//! No key, token, digest or signature appears in a log or a `Debug` output.

mod broker;
mod confirm;
mod engine;
mod installer;
mod peer;
#[cfg(unix)]
mod unix;
mod vault;
#[cfg(windows)]
mod windows;

pub use self::broker::{
    BROKER_IO_TIMEOUT, Broker, BrokerCertificate, BrokerErrorCode, BrokerRequest, BrokerResponse,
    Gateway, GatewayError, GatewaySign, MAX_BROKER_CONNECTIONS, MAX_BROKER_RESPONSE_LEN,
    broker_socket_path,
};
pub use self::confirm::{CONFIRM_ASK_TIMEOUT, CONFIRM_WINDOW, Confirm};
pub use self::engine::{EndCallback, Native, SyncError, SyncReport, Timing};
pub use self::installer::{
    Certificate, InstallError, InstalledCertificate, Installer, MemoryInstaller,
};
#[cfg(unix)]
pub use self::peer::UnixUidIdentifier;
pub use self::peer::{
    BrowserRule, Caller, CodeIdentity, CodeRequirement, PeerError, PeerIdentifier, PeerIdentity,
    PeerPolicy, PeerUser, PolicyError,
};
#[cfg(unix)]
pub use self::unix::UnixBroker;
pub use self::vault::{BoxFuture, NativeVault};
#[cfg(windows)]
pub use self::windows::{WindowsBroker, WindowsInstaller};
