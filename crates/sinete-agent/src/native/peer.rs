//! Who may talk to the broker.
//!
//! The operating system says who the peer is; nothing the peer says about
//! itself is used. Finding out is platform work ([`PeerIdentifier`]): the
//! macOS slice reads the peer's audit token and checks its code signature,
//! the Windows slice reads the pipe client's process, executable, hash and
//! publisher. This module owns the decision ([`PeerPolicy`]) and the one
//! lookup that needs no unsafe code ([`UnixUidIdentifier`], the user only).

use std::path::Path;

use thiserror::Error;

use crate::ipc::protocol::ProgramInfo;
use crate::portal::ProgramClaim;

/// The user a peer runs as, in the form the system reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerUser {
    /// A Unix user id.
    Uid(u32),
    /// A Windows security identifier (`S-1-5-21-...`).
    Sid(String),
}

/// What is known about the code behind a peer, as the system reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeIdentity {
    /// The Apple Team ID the code is signed with.
    pub team_id: Option<String>,
    /// The bundle identifier in the signature.
    pub bundle_id: Option<String>,
    /// Full path of the executable.
    pub path: Option<String>,
    /// SHA-256 of the executable, 64 lower case hex digits.
    pub sha256: Option<String>,
    /// The code-signing publisher.
    pub publisher: Option<String>,
}

/// A peer as the system identified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// The user the peer runs as.
    pub user: PeerUser,
    /// The code behind the peer, when the system could tell.
    pub code: Option<CodeIdentity>,
}

/// A code the broker serves: every field that is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeRequirement {
    /// The Team ID the code must be signed with.
    pub team_id: Option<String>,
    /// The bundle identifier the signature must carry.
    pub bundle_id: Option<String>,
}

/// Why a peer was refused.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerError {
    /// The peer runs as another user.
    #[error("the peer runs as another user")]
    UserMismatch,
    /// The code behind the peer is not the Sinete extension.
    #[error("the peer is not the Sinete extension")]
    UnknownCode,
    /// The system could not tell who the peer is.
    #[error("cannot tell who the peer is")]
    Unidentified,
}

/// Finds out who is at the other end of `S`. Implementations fail closed
/// and use only what the operating system reports.
pub trait PeerIdentifier<S>: Send + Sync + 'static {
    /// The identity of the peer of `stream`.
    ///
    /// # Errors
    ///
    /// [`PeerError::Unidentified`] when the system does not say.
    fn identify(&self, stream: &S) -> Result<PeerIdentity, PeerError>;
}

/// The decision about a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerPolicy {
    /// macOS: the peer must be the Sinete `CryptoTokenKit` extension, run as
    /// `user`, and its code must meet one of `allowed`. The system does not
    /// name the program behind a signing request, so the caller is
    /// unknown.
    Extension {
        /// The session user.
        user: PeerUser,
        /// The codes that are the extension.
        allowed: Vec<CodeRequirement>,
    },
    /// Windows: the peer is the program that loaded the provider (a
    /// browser, any program) and must run as `user`. Its executable,
    /// hash and publisher become the program claim and the text of the
    /// confirmation.
    Caller {
        /// The session user.
        user: PeerUser,
    },
}

impl PeerPolicy {
    /// Decides about `identity`. Returns the program claim to send to the
    /// Vault: the system's account of the caller, or `None` when unknown.
    ///
    /// # Errors
    ///
    /// [`PeerError::UserMismatch`] for another user,
    /// [`PeerError::UnknownCode`] when an extension's code does not meet a
    /// requirement (or is not known at all).
    pub fn check(&self, identity: &PeerIdentity) -> Result<Option<ProgramClaim>, PeerError> {
        match self {
            Self::Extension { user, allowed } => {
                if &identity.user != user {
                    return Err(PeerError::UserMismatch);
                }
                let code = identity.code.as_ref().ok_or(PeerError::UnknownCode)?;
                if allowed.iter().any(|required| meets(code, required)) {
                    Ok(None)
                } else {
                    Err(PeerError::UnknownCode)
                }
            }
            Self::Caller { user } => {
                if &identity.user != user {
                    return Err(PeerError::UserMismatch);
                }
                Ok(identity.code.as_ref().map(|code| ProgramClaim {
                    path: code.path.clone(),
                    sha256: code.sha256.clone(),
                    publisher: code.publisher.clone(),
                }))
            }
        }
    }
}

/// Whether `found` is what `wanted` asks for; an unset `wanted` asks for
/// nothing.
fn same(wanted: Option<&String>, found: Option<&String>) -> bool {
    wanted.is_none_or(|wanted| found == Some(wanted))
}

/// Whether `code` meets `required`. A requirement with no field set meets
/// nothing: it would be "any code".
fn meets(code: &CodeIdentity, required: &CodeRequirement) -> bool {
    if required.team_id.is_none() && required.bundle_id.is_none() {
        return false;
    }
    same(required.team_id.as_ref(), code.team_id.as_ref())
        && same(required.bundle_id.as_ref(), code.bundle_id.as_ref())
}

/// What the confirmation shows about a claim: the executable's file name,
/// its path and its publisher. `None` without a path.
#[must_use]
pub(super) fn program_info(claim: Option<&ProgramClaim>) -> Option<ProgramInfo> {
    let claim = claim?;
    let path = claim.path.as_deref()?;
    let name = Path::new(path).file_name().map_or_else(
        || path.to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    Some(ProgramInfo {
        name,
        path: path.to_owned(),
        publisher: claim.publisher.clone(),
    })
}

/// The Unix lookup that needs no unsafe code: the peer's user id from the
/// socket. It reports no code identity, so a [`PeerPolicy::Extension`]
/// refuses it; macOS uses the identifier of its own slice.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UnixUidIdentifier;

#[cfg(unix)]
impl PeerIdentifier<tokio::net::UnixStream> for UnixUidIdentifier {
    fn identify(&self, stream: &tokio::net::UnixStream) -> Result<PeerIdentity, PeerError> {
        let credentials = stream.peer_cred().map_err(|_| PeerError::Unidentified)?;
        Ok(PeerIdentity {
            user: PeerUser::Uid(credentials.uid()),
            code: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extension(user: u32) -> PeerPolicy {
        PeerPolicy::Extension {
            user: PeerUser::Uid(user),
            allowed: vec![CodeRequirement {
                team_id: Some("TEAM123456".into()),
                bundle_id: Some("br.com.sinete.token".into()),
            }],
        }
    }

    fn identity(user: u32, team: Option<&str>, bundle: Option<&str>) -> PeerIdentity {
        PeerIdentity {
            user: PeerUser::Uid(user),
            code: Some(CodeIdentity {
                team_id: team.map(str::to_owned),
                bundle_id: bundle.map(str::to_owned),
                ..CodeIdentity::default()
            }),
        }
    }

    #[test]
    fn the_extension_is_served_and_nobody_else() {
        let policy = extension(501);
        let good = identity(501, Some("TEAM123456"), Some("br.com.sinete.token"));
        assert_eq!(policy.check(&good), Ok(None));
        for bad in [
            identity(502, Some("TEAM123456"), Some("br.com.sinete.token")),
            identity(501, Some("OTHERTEAM1"), Some("br.com.sinete.token")),
            identity(501, Some("TEAM123456"), Some("br.com.other.app")),
            identity(501, Some("TEAM123456"), None),
            identity(501, None, Some("br.com.sinete.token")),
            identity(501, None, None),
        ] {
            assert!(policy.check(&bad).is_err(), "{bad:?}");
        }
        let unsigned = PeerIdentity {
            user: PeerUser::Uid(501),
            code: None,
        };
        assert_eq!(policy.check(&unsigned), Err(PeerError::UnknownCode));
        assert_eq!(
            policy.check(&identity(
                0,
                Some("TEAM123456"),
                Some("br.com.sinete.token")
            )),
            Err(PeerError::UserMismatch)
        );
    }

    #[test]
    fn a_requirement_with_no_field_meets_nothing() {
        let policy = PeerPolicy::Extension {
            user: PeerUser::Uid(1),
            allowed: vec![CodeRequirement::default()],
        };
        assert!(
            policy
                .check(&identity(1, Some("TEAM123456"), Some("x")))
                .is_err()
        );
    }

    #[test]
    fn the_windows_caller_becomes_the_program_claim() {
        let policy = PeerPolicy::Caller {
            user: PeerUser::Sid("S-1-5-21-1".into()),
        };
        let browser = PeerIdentity {
            user: PeerUser::Sid("S-1-5-21-1".into()),
            code: Some(CodeIdentity {
                path: Some(r"C:\Program Files\Browser\browser.exe".into()),
                sha256: Some("a".repeat(64)),
                publisher: Some("Example Publisher".into()),
                ..CodeIdentity::default()
            }),
        };
        let claim = policy.check(&browser).unwrap().unwrap();
        assert_eq!(claim.publisher.as_deref(), Some("Example Publisher"));
        let info = program_info(Some(&claim)).unwrap();
        assert_eq!(info.path, r"C:\Program Files\Browser\browser.exe");
        let other = PeerIdentity {
            user: PeerUser::Sid("S-1-5-21-2".into()),
            code: None,
        };
        assert_eq!(policy.check(&other), Err(PeerError::UserMismatch));
        let unknown = PeerIdentity {
            user: PeerUser::Sid("S-1-5-21-1".into()),
            code: None,
        };
        assert_eq!(policy.check(&unknown), Ok(None));
        assert_eq!(program_info(None), None);
    }
}
