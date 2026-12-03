//! Authentication of the process on the other end of the local channel.
//!
//! The service only talks to the desktop app of the user whose session it
//! serves. The operating system tells us who the peer is; we never trust
//! anything the peer says about itself.
//!
//! - Linux: `SO_PEERCRED`, read through tokio's safe
//!   [`UnixStream::peer_cred`](tokio::net::UnixStream::peer_cred).
//! - macOS: the demo checks the UID; `MacOsPeerVerifier` rejects every peer
//!   until production code-signature verification exists.
//! - Windows: stub, rejects every peer (see `WindowsPeerVerifier`).

use thiserror::Error;

/// Identity of the peer as reported by the operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// User id of the peer process.
    pub uid: u32,
    /// Process id of the peer, when the platform reports it.
    pub pid: Option<i32>,
}

/// Why a peer was refused.
#[derive(Debug, Error)]
pub enum PeerError {
    /// The peer runs as another user.
    #[error("peer uid {peer} does not match session uid {expected}")]
    UidMismatch {
        /// Uid of the session this service serves.
        expected: u32,
        /// Uid reported for the peer.
        peer: u32,
    },
    /// The operating system could not tell who the peer is.
    #[error("could not read peer credentials: {0}")]
    Credentials(#[source] std::io::Error),
    /// Peer verification is not implemented on this platform yet, so every
    /// peer is refused.
    #[error("peer verification is not implemented on this platform")]
    Unsupported,
}

/// Decides whether the process at the other end of `S` may talk to the
/// service. Implementations must fail closed.
pub trait PeerVerifier<S>: Send + Sync + 'static {
    /// Returns the peer's credentials if it is allowed, an error otherwise.
    ///
    /// # Errors
    ///
    /// [`PeerError`] when the peer is refused or cannot be identified.
    fn verify(&self, stream: &S) -> Result<PeerCredentials, PeerError>;
}

/// The rule shared by every platform: the peer must run as the session user.
///
/// Root is not special: a process running as root can already read the
/// service's memory, and allowing it here would only widen the surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SameUserPolicy {
    expected_uid: u32,
}

impl SameUserPolicy {
    /// Accepts only peers running as `expected_uid`.
    #[must_use]
    pub fn new(expected_uid: u32) -> Self {
        Self { expected_uid }
    }

    /// Uid this policy accepts.
    #[must_use]
    pub fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Checks credentials reported by the operating system.
    ///
    /// # Errors
    ///
    /// [`PeerError::UidMismatch`] if the uid differs.
    pub fn check(&self, peer: &PeerCredentials) -> Result<(), PeerError> {
        if peer.uid == self.expected_uid {
            Ok(())
        } else {
            Err(PeerError::UidMismatch {
                expected: self.expected_uid,
                peer: peer.uid,
            })
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn verify_unix(self, stream: &tokio::net::UnixStream) -> Result<PeerCredentials, PeerError> {
        let cred = stream.peer_cred().map_err(PeerError::Credentials)?;
        let peer = PeerCredentials {
            uid: cred.uid(),
            pid: cred.pid(),
        };
        self.check(&peer)?;
        Ok(peer)
    }
}

/// Linux verifier: reads `SO_PEERCRED` and applies [`SameUserPolicy`].
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub struct LinuxPeerVerifier {
    policy: SameUserPolicy,
}

#[cfg(target_os = "linux")]
impl LinuxPeerVerifier {
    /// Accepts only peers running as `session_uid`.
    #[must_use]
    pub fn new(session_uid: u32) -> Self {
        Self {
            policy: SameUserPolicy::new(session_uid),
        }
    }
}

#[cfg(target_os = "linux")]
impl PeerVerifier<tokio::net::UnixStream> for LinuxPeerVerifier {
    fn verify(&self, stream: &tokio::net::UnixStream) -> Result<PeerCredentials, PeerError> {
        self.policy.verify_unix(stream)
    }
}

/// UID verification for the macOS demo service, which serves fixed data only.
/// This cannot authenticate the code signature of the peer.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy)]
pub struct MacOsDemoPeerVerifier {
    policy: SameUserPolicy,
}

#[cfg(target_os = "macos")]
impl MacOsDemoPeerVerifier {
    /// Accepts only demo peers running as `session_uid`.
    #[must_use]
    pub fn new(session_uid: u32) -> Self {
        Self {
            policy: SameUserPolicy::new(session_uid),
        }
    }
}

#[cfg(target_os = "macos")]
impl PeerVerifier<tokio::net::UnixStream> for MacOsDemoPeerVerifier {
    fn verify(&self, stream: &tokio::net::UnixStream) -> Result<PeerCredentials, PeerError> {
        self.policy.verify_unix(stream)
    }
}

/// macOS verifier (stub).
///
/// The plan is `getpeereid` (available through tokio's `peer_cred`) for the
/// uid, plus the peer's audit token and code signature (`SecCodeCopyGuestWithAttributes`)
/// to pin the app to Sinete's Developer ID. Until that is implemented this
/// verifier refuses every peer.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, Default)]
pub struct MacOsPeerVerifier;

#[cfg(target_os = "macos")]
impl PeerVerifier<tokio::net::UnixStream> for MacOsPeerVerifier {
    fn verify(&self, _stream: &tokio::net::UnixStream) -> Result<PeerCredentials, PeerError> {
        Err(PeerError::Unsupported)
    }
}

/// Windows verifier (stub).
///
/// The plan: the service creates the named pipe with a DACL that grants
/// access only to the interactive session user's SID and rejects remote
/// clients (`PIPE_REJECT_REMOTE_CLIENTS`); on connect it reads the client
/// with `GetNamedPipeClientProcessId` / `ImpersonateNamedPipeClient` and
/// compares the token's user SID and session id. That needs FFI with
/// `// SAFETY:` comments in a dedicated module. Until then this verifier
/// refuses every peer.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsPeerVerifier;

#[cfg(windows)]
impl PeerVerifier<tokio::net::windows::named_pipe::NamedPipeServer> for WindowsPeerVerifier {
    fn verify(
        &self,
        _stream: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> Result<PeerCredentials, PeerError> {
        Err(PeerError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_uid_is_accepted() {
        let policy = SameUserPolicy::new(1000);
        assert!(
            policy
                .check(&PeerCredentials {
                    uid: 1000,
                    pid: Some(42)
                })
                .is_ok()
        );
    }

    #[test]
    fn different_uid_is_rejected() {
        let policy = SameUserPolicy::new(1000);
        let err = policy
            .check(&PeerCredentials {
                uid: 1001,
                pid: Some(42),
            })
            .unwrap_err();
        assert!(matches!(
            err,
            PeerError::UidMismatch {
                expected: 1000,
                peer: 1001
            }
        ));
    }

    #[test]
    fn root_is_not_special() {
        let policy = SameUserPolicy::new(1000);
        assert!(
            policy
                .check(&PeerCredentials { uid: 0, pid: None })
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_verifier_reads_real_peer_credentials() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let own_uid = a.peer_cred().unwrap().uid();

        let accepted = LinuxPeerVerifier::new(own_uid).verify(&a).unwrap();
        assert_eq!(accepted.uid, own_uid);

        let other = own_uid.wrapping_add(1);
        let err = LinuxPeerVerifier::new(other).verify(&a).unwrap_err();
        assert!(matches!(err, PeerError::UidMismatch { .. }));
    }
}
