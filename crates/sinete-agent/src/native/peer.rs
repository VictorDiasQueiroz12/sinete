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
    /// The code-signing publisher. Set only when the system verified the
    /// signature (on Windows, an Authenticode signature that chains to a
    /// trusted root); an unsigned or unverifiable program has `None`.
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

/// A code the broker serves. Both fields must be set and both must match:
/// a Team ID alone would let any other application of the same team
/// through, a bundle identifier alone would let anyone who signs with that
/// name through. A requirement with a field missing meets nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeRequirement {
    /// The Team ID the code must be signed with.
    pub team_id: Option<String>,
    /// The bundle identifier the signature must carry.
    pub bundle_id: Option<String>,
}

/// A browser the Windows policy lets share a confirmation window: a
/// publisher the system verified and the executable's file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRule {
    /// The verified code-signing publisher, as the system reports it.
    pub publisher: String,
    /// The executable's file name, compared without regard to case.
    pub executable: String,
}

/// Who is asking, for the confirmation window (decision H6): the window
/// is per certificate and per caller.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Caller {
    /// The system does not name the program (macOS: the peer is the
    /// extension). The window is per certificate.
    Anonymous,
    /// A browser with a verified publisher (Windows). Its processes share
    /// one window per certificate; another browser has its own.
    Browser {
        /// The verified publisher.
        publisher: String,
        /// The executable's file name, lower case.
        executable: String,
    },
    /// Any other program on Windows, signed or not, identified or not. It
    /// shares no window and no question: it confirms every time.
    Program,
}

/// Why a policy was not built.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The app is signed with a Developer ID (it has a Team ID): the ad hoc
    /// development mode is refused.
    #[error("the ad hoc development mode is refused for a Developer ID signed app")]
    DeveloperIdApp,
    /// The bundle identifier is empty.
    #[error("the extension's bundle identifier is empty")]
    NoBundleId,
}

/// The browsers of [`PeerPolicy::windows`]: publisher and executable.
const BROWSERS: [(&str, &str); 3] = [
    ("Google LLC", "chrome.exe"),
    ("Microsoft Corporation", "msedge.exe"),
    ("Mozilla Corporation", "firefox.exe"),
];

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
    /// Development only: the extension is signed ad hoc, so it has a bundle
    /// identifier and no Team ID. Build it with
    /// [`PeerPolicy::ad_hoc_extension`], which refuses a Developer ID
    /// signed app.
    AdHocExtension {
        /// The session user.
        user: PeerUser,
        /// The bundle identifier the ad hoc signature carries.
        bundle_id: String,
    },
    /// Windows: the peer is the program that loaded the provider (a
    /// browser, any program) and must run as `user`. Its executable,
    /// hash and publisher become the program claim and the text of the
    /// confirmation. Only a program that matches one of `browsers` shares
    /// a confirmation window; every other program, and a peer the system
    /// could not describe, confirms each time ([`Caller::Program`]).
    Caller {
        /// The session user.
        user: PeerUser,
        /// The browsers that share a window.
        browsers: Vec<BrowserRule>,
    },
}

impl PeerPolicy {
    /// The Windows policy for `user` with the browsers of H6 (Chrome, Edge
    /// and Firefox, by verified publisher).
    #[must_use]
    pub fn windows(user: PeerUser) -> Self {
        Self::Caller {
            user,
            browsers: BROWSERS
                .iter()
                .map(|(publisher, executable)| BrowserRule {
                    publisher: (*publisher).to_owned(),
                    executable: (*executable).to_owned(),
                })
                .collect(),
        }
    }

    /// The ad hoc development policy for the extension `bundle_id`. `app`
    /// is the identity of the running app itself: an app signed with a
    /// Developer ID carries a Team ID and never gets this mode.
    ///
    /// # Errors
    ///
    /// [`PolicyError::DeveloperIdApp`] when `app` has a Team ID,
    /// [`PolicyError::NoBundleId`] when `bundle_id` is empty.
    pub fn ad_hoc_extension(
        user: PeerUser,
        bundle_id: &str,
        app: &CodeIdentity,
    ) -> Result<Self, PolicyError> {
        if app.team_id.is_some() {
            return Err(PolicyError::DeveloperIdApp);
        }
        if bundle_id.is_empty() {
            return Err(PolicyError::NoBundleId);
        }
        Ok(Self::AdHocExtension {
            user,
            bundle_id: bundle_id.to_owned(),
        })
    }

    /// Who is asking, for the confirmation window. Only what the system
    /// reported counts.
    #[must_use]
    pub fn caller(&self, identity: &PeerIdentity) -> Caller {
        match self {
            Self::Extension { .. } | Self::AdHocExtension { .. } => Caller::Anonymous,
            Self::Caller { browsers, .. } => identity
                .code
                .as_ref()
                .and_then(|code| browser_of(code, browsers))
                .unwrap_or(Caller::Program),
        }
    }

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
            Self::AdHocExtension { user, bundle_id } => {
                if &identity.user != user {
                    return Err(PeerError::UserMismatch);
                }
                let code = identity.code.as_ref().ok_or(PeerError::UnknownCode)?;
                if code.team_id.is_none() && code.bundle_id.as_ref() == Some(bundle_id) {
                    Ok(None)
                } else {
                    Err(PeerError::UnknownCode)
                }
            }
            Self::Caller { user, .. } => {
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

/// Whether `code` meets `required`: both the Team ID and the bundle
/// identifier must be set, not empty, and equal. A requirement with a field
/// missing meets nothing.
fn meets(code: &CodeIdentity, required: &CodeRequirement) -> bool {
    match (&required.team_id, &required.bundle_id) {
        (Some(team), Some(bundle)) if !team.is_empty() && !bundle.is_empty() => {
            code.team_id.as_ref() == Some(team) && code.bundle_id.as_ref() == Some(bundle)
        }
        _ => false,
    }
}

/// The file name of a Windows or Unix path, lower case.
fn executable_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

/// `code` as a browser of `browsers`: its verified publisher and its
/// executable's name must both match one rule.
fn browser_of(code: &CodeIdentity, browsers: &[BrowserRule]) -> Option<Caller> {
    let publisher = code.publisher.as_deref().filter(|name| !name.is_empty())?;
    let executable = executable_name(code.path.as_deref()?);
    browsers
        .iter()
        .any(|rule| {
            rule.publisher == publisher && rule.executable.eq_ignore_ascii_case(&executable)
        })
        .then(|| Caller::Browser {
            publisher: publisher.to_owned(),
            executable,
        })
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
            browsers: Vec::new(),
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

    #[test]
    fn the_extension_needs_both_the_team_and_the_bundle() {
        let only_team = PeerPolicy::Extension {
            user: PeerUser::Uid(501),
            allowed: vec![CodeRequirement {
                team_id: Some("TEAM123456".into()),
                bundle_id: None,
            }],
        };
        let only_bundle = PeerPolicy::Extension {
            user: PeerUser::Uid(501),
            allowed: vec![CodeRequirement {
                team_id: None,
                bundle_id: Some("br.com.sinete.token".into()),
            }],
        };
        let empty = PeerPolicy::Extension {
            user: PeerUser::Uid(501),
            allowed: vec![CodeRequirement {
                team_id: Some(String::new()),
                bundle_id: Some(String::new()),
            }],
        };
        // Another application of the same team, the same user.
        let sibling = identity(501, Some("TEAM123456"), Some("br.com.sinete.app"));
        let real = identity(501, Some("TEAM123456"), Some("br.com.sinete.token"));
        for policy in [&only_team, &only_bundle, &empty] {
            assert_eq!(policy.check(&sibling), Err(PeerError::UnknownCode));
            assert_eq!(policy.check(&real), Err(PeerError::UnknownCode));
        }
        assert_eq!(extension(501).check(&sibling), Err(PeerError::UnknownCode));
        assert_eq!(extension(501).check(&real), Ok(None));
    }

    #[test]
    fn the_ad_hoc_mode_is_explicit_and_refused_for_a_developer_id_app() {
        let user = PeerUser::Uid(501);
        let ad_hoc_app = CodeIdentity {
            bundle_id: Some("br.com.sinete.app".into()),
            ..CodeIdentity::default()
        };
        let signed_app = CodeIdentity {
            team_id: Some("TEAM123456".into()),
            bundle_id: Some("br.com.sinete.app".into()),
            ..CodeIdentity::default()
        };
        assert_eq!(
            PeerPolicy::ad_hoc_extension(user.clone(), "br.com.sinete.token", &signed_app),
            Err(PolicyError::DeveloperIdApp)
        );
        assert_eq!(
            PeerPolicy::ad_hoc_extension(user.clone(), "", &ad_hoc_app),
            Err(PolicyError::NoBundleId)
        );
        let policy =
            PeerPolicy::ad_hoc_extension(user, "br.com.sinete.token", &ad_hoc_app).unwrap();
        // The ad hoc extension has the bundle and no team.
        assert_eq!(
            policy.check(&identity(501, None, Some("br.com.sinete.token"))),
            Ok(None)
        );
        for bad in [
            identity(501, None, Some("br.com.other.app")),
            identity(501, None, None),
            // A signed program with the right bundle name is not ad hoc.
            identity(501, Some("TEAM123456"), Some("br.com.sinete.token")),
            identity(502, None, Some("br.com.sinete.token")),
        ] {
            assert!(policy.check(&bad).is_err(), "{bad:?}");
        }
        assert_eq!(policy.caller(&identity(501, None, None)), Caller::Anonymous);
    }

    fn windows_peer(path: Option<&str>, publisher: Option<&str>) -> PeerIdentity {
        PeerIdentity {
            user: PeerUser::Sid("S-1-5-21-1".into()),
            code: Some(CodeIdentity {
                path: path.map(str::to_owned),
                publisher: publisher.map(str::to_owned),
                ..CodeIdentity::default()
            }),
        }
    }

    #[test]
    fn only_a_browser_with_a_verified_publisher_is_a_shared_caller() {
        let policy = PeerPolicy::windows(PeerUser::Sid("S-1-5-21-1".into()));
        let chrome = windows_peer(
            Some(r"C:\Program Files\Google\Chrome\Application\Chrome.exe"),
            Some("Google LLC"),
        );
        assert_eq!(
            policy.caller(&chrome),
            Caller::Browser {
                publisher: "Google LLC".into(),
                executable: "chrome.exe".into(),
            }
        );
        // Another program of the same user, a browser's name without its
        // publisher, a publisher without a browser's name, no publisher
        // (unsigned or unverified) and no identity at all: each confirms
        // every time.
        for other in [
            windows_peer(Some(r"C:\Users\a\tool.exe"), Some("Example Publisher")),
            windows_peer(Some(r"C:\Users\a\chrome.exe"), None),
            windows_peer(Some(r"C:\Users\a\chrome.exe"), Some("Example Publisher")),
            windows_peer(
                Some(r"C:\Program Files\Microsoft Office\word.exe"),
                Some("Microsoft Corporation"),
            ),
            windows_peer(None, Some("Google LLC")),
            PeerIdentity {
                user: PeerUser::Sid("S-1-5-21-1".into()),
                code: None,
            },
        ] {
            assert_eq!(policy.caller(&other), Caller::Program, "{other:?}");
            // They are still served: the confirmation is what protects.
            assert!(policy.check(&other).is_ok());
        }
        // Two browsers do not share a caller.
        let edge = windows_peer(
            Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            Some("Microsoft Corporation"),
        );
        assert_ne!(policy.caller(&edge), policy.caller(&chrome));
    }
}
