//! How the app starts: the launch mode and the data folder.
//!
//! The app runs in one of two explicit modes ([`Launch`]): the
//! demonstration (`--demo`, simulated data) or the real device flow, the
//! default. In the real mode the app runs the agent's device engine in
//! process ([`start`]): it opens the Sinete this computer was paired with,
//! from the agent's data folder (`--data-dir <dir>` or the per-user default
//! from [`default_data_dir`]; there is no configuration file). The app never
//! reads an extra CA: that is for the `pair` command of labs.
//!
//! Path rules are pure functions of the operating system and the
//! environment, so every platform's rules are tested on any platform.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sinete_agent::native::Installer;
use sinete_agent::portal::{self, Portal};

use crate::client::{EventFeed, LocalAgent};

/// How the app was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Launch {
    /// `--demo`: simulated data and no sign-in.
    Demo,
    /// The real device flow with the data folder `data_dir`, or the
    /// default folder when `None`.
    Live {
        /// The `--data-dir` path, if given.
        data_dir: Option<PathBuf>,
    },
}

/// Parses the command line (without the program name).
///
/// Accepts `--demo`, `--data-dir <path>` and `--data-dir=<path>`; the two
/// modes exclude each other. macOS process serial numbers (`-psn_…`), which older
/// Finder versions add, are ignored.
pub(crate) fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Launch, String> {
    let mut demo = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        if text == "--demo" {
            demo = true;
        } else if text == "--data-dir" {
            let value = args
                .next()
                .ok_or_else(|| String::from("--data-dir needs a folder path"))?;
            set_data_dir(&mut data_dir, PathBuf::from(value))?;
        } else if let Some(value) = arg
            .to_str()
            .and_then(|text| text.strip_prefix("--data-dir="))
        {
            set_data_dir(&mut data_dir, PathBuf::from(value))?;
        } else if text.starts_with("-psn_") {
            // Added by the Finder on older macOS versions.
        } else {
            return Err(format!(
                "unknown argument {text:?}; use --demo or --data-dir <folder>"
            ));
        }
    }
    match (demo, data_dir) {
        (true, Some(_)) => Err(String::from("--demo and --data-dir exclude each other")),
        (true, None) => Ok(Launch::Demo),
        (false, data_dir) => Ok(Launch::Live { data_dir }),
    }
}

fn set_data_dir(data_dir: &mut Option<PathBuf>, value: PathBuf) -> Result<(), String> {
    if value.as_os_str().is_empty() {
        return Err(String::from("--data-dir needs a folder path"));
    }
    if data_dir.replace(value).is_some() {
        return Err(String::from("--data-dir was given more than once"));
    }
    Ok(())
}

/// Operating systems with their own path rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Os {
    /// macOS.
    Mac,
    /// Windows.
    Windows,
    /// Linux and other Unix systems (XDG rules).
    Linux,
}

impl Os {
    /// The system this build runs on.
    pub(crate) const CURRENT: Os = if cfg!(target_os = "macos") {
        Os::Mac
    } else if cfg!(windows) {
        Os::Windows
    } else {
        Os::Linux
    };
}

/// Reads an environment variable; empty values count as unset.
fn non_empty(var: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    var(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// An absolute Unix path from the environment (`HOME`, `XDG_DATA_HOME`).
fn absolute(var: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    non_empty(var, name).filter(|path| path.has_root())
}

/// The per-user default folder of the agent's data (one folder per Sinete
/// address inside it):
///
/// - macOS: `$HOME/Library/Application Support/Sinete`
/// - Windows: `%APPDATA%\Sinete`
/// - Linux: `$XDG_DATA_HOME/sinete` when that is an absolute path, else
///   `$HOME/.local/share/sinete`
///
/// `None` when the variables it needs are unset.
pub(crate) fn default_data_dir(os: Os, var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    Some(match os {
        Os::Mac => absolute(var, "HOME")?
            .join("Library")
            .join("Application Support")
            .join("Sinete"),
        Os::Windows => non_empty(var, "APPDATA")?.join("Sinete"),
        Os::Linux => absolute(var, "XDG_DATA_HOME")
            .or_else(|| absolute(var, "HOME").map(|home| home.join(".local").join("share")))?
            .join("sinete"),
    })
}

#[cfg(windows)]
pub(crate) enum InstalledInstance {
    Unmanaged,
    Running,
    Locked(std::fs::File),
}

#[cfg(windows)]
pub(crate) fn lock_installed_instance(launch: &Launch) -> std::io::Result<InstalledInstance> {
    use std::fs::{self, OpenOptions, TryLockError};
    use std::io::Error;

    let managed = sinete_agent::native::WindowsInstaller::installation_marker().is_some();
    if launch == &Launch::Demo || !managed {
        return Ok(InstalledInstance::Unmanaged);
    }
    let folder = non_empty(&|name| std::env::var_os(name), "LOCALAPPDATA")
        .map(|local| PathBuf::from(local).join("Sinete"))
        .ok_or_else(|| Error::other("the Windows user data folder is unavailable"))?;
    fs::create_dir_all(&folder)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join("agent.lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(InstalledInstance::Locked(lock)),
        Err(TryLockError::WouldBlock) => Ok(InstalledInstance::Running),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Why the real mode cannot start. Each case names the profile, so the
/// screen can say which file to fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SetupError {
    /// Neither `--config` nor the variables for the default location.
    NoProfileLocation,
    /// No file at the profile path.
    ProfileMissing(PathBuf),
    /// The profile exists but cannot be read.
    ProfileUnreadable(PathBuf),
    /// The profile is not a valid configuration or names an unacceptable
    /// endpoint.
    ProfileInvalid(PathBuf),
    /// A CA file the profile names cannot be loaded.
    Certificate(PathBuf),
    /// The device certificate, its key or its device id is invalid.
    DeviceIdentity(PathBuf),
    /// Anything else the engine reported (its messages hold no secrets).
    Engine {
        /// The profile.
        profile: PathBuf,
        /// The engine's message.
        message: String,
    },
}

impl SetupError {
    /// The profile the error is about, if one was chosen.
    pub(crate) fn profile(&self) -> Option<&Path> {
        match self {
            Self::NoProfileLocation => None,
            Self::ProfileMissing(path)
            | Self::ProfileUnreadable(path)
            | Self::ProfileInvalid(path)
            | Self::Certificate(path)
            | Self::DeviceIdentity(path)
            | Self::Engine { profile: path, .. } => Some(path),
        }
    }

    /// Whether the profile itself is missing: the first run.
    pub(crate) fn is_first_run(&self) -> bool {
        matches!(self, Self::NoProfileLocation | Self::ProfileMissing(_))
    }

    /// Whether the person is to type the address of their Sinete now: no
    /// Sinete is stored in the data folder yet.
    pub(crate) fn asks_address(&self) -> bool {
        matches!(self, Self::ProfileMissing(_))
    }
}

/// Why the address the person typed does not lead to a pairing. The
/// screen says it in the person's words and keeps the address to edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressProblem {
    /// Not an address this agent accepts, or one that does not answer as a
    /// Sinete (the person can only check the spelling).
    NotASinete,
    /// The address cannot be reached at all.
    NoNetwork,
}

impl AddressProblem {
    /// What an engine message about a refused pairing start means, if it is
    /// about the address. The engine's messages are fixed texts, so they
    /// are matched against its own error cases.
    pub(crate) fn from_engine_message(message: &str) -> Option<Self> {
        [
            (portal::Error::Address, Self::NotASinete),
            (portal::Error::NotASinete, Self::NotASinete),
            (portal::Error::NoNetwork, Self::NoNetwork),
        ]
        .into_iter()
        .find(|(error, _)| error.to_string() == message)
        .map(|(_, problem)| problem)
    }
}

/// Why a typed address did not open an engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opened {
    /// The address is the problem; the person edits it.
    Problem(AddressProblem),
    /// Something else is wrong on this computer.
    Setup(SetupError),
}

/// The engine of the real mode: the in-process agent and its events.
pub(crate) struct Engine {
    /// Answers requests by calling the portal handler directly.
    pub(crate) client: LocalAgent,
    /// The handler's events, for the app's subscription.
    pub(crate) feed: EventFeed,
    /// The Sinete's address, as the engine normalised it.
    pub(crate) address: String,
}

/// The data folder for the real mode: `--data-dir`, else the default
/// location for this system.
pub(crate) fn profile_path(data_dir: Option<PathBuf>) -> Result<PathBuf, SetupError> {
    data_dir
        .or_else(|| default_data_dir(Os::CURRENT, &|name| std::env::var_os(name)))
        .ok_or(SetupError::NoProfileLocation)
}

/// Opens the Sinete this computer was paired with, from the data folder
/// `profile`, and builds the device engine.
pub(crate) fn start(profile: &Path) -> Result<Engine, SetupError> {
    let addresses = portal::stored_sinetes(profile);
    let Some(address) = addresses.first() else {
        // Nothing paired yet: the first run, where the person types the
        // address of their Sinete.
        return Err(SetupError::ProfileMissing(profile.to_path_buf()));
    };
    let portal =
        Portal::open(address, profile, None).map_err(|error| setup_error(profile, &error))?;
    Ok(launch(portal, profile))
}

/// Opens the engine for the address the person typed (first run, or after
/// a wrong address), inside the data folder `profile`. Nothing is fetched
/// yet: the Sinete answers when the pairing starts. The app never reads an
/// extra CA.
pub(crate) fn open_address(profile: &Path, typed: &str) -> Result<Engine, Opened> {
    open_address_with(profile, typed, None)
}

/// [`open_address`] with, for labs and tests only, the one CA to trust.
pub(crate) fn open_address_with(
    profile: &Path,
    typed: &str,
    extra_ca: Option<&Path>,
) -> Result<Engine, Opened> {
    let portal = Portal::open(typed, profile, extra_ca).map_err(|error| match error {
        portal::Error::Address => Opened::Problem(AddressProblem::NotASinete),
        other => Opened::Setup(setup_error(profile, &other)),
    })?;
    Ok(launch(portal, profile))
}

/// The installer that puts the organization's certificates into this
/// operating system's store, or `None` where the system has none yet: the
/// macOS token extension and the Windows key storage provider come with
/// their own packages, and each returns its installer here. Without one the
/// agent keeps native use off and says so on the page.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // macOS has none yet, so the type is an Option
fn native_installer() -> Option<Arc<dyn Installer>> {
    Some(Arc::new(sinete_agent::native::WindowsInstaller::new()))
}

/// The installer for this operating system's store: none yet outside Windows.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)] // the macOS package fills it in
fn native_installer() -> Option<Arc<dyn Installer>> {
    None
}

/// Builds the engine around an opened `portal`, with the native store of
/// this system when it has one. The agent's record of installed
/// certificates lives in the data folder `profile`.
fn launch(portal: Portal, profile: &Path) -> Engine {
    build(
        portal,
        native_installer().map(|installer| (installer, profile)),
    )
}

/// Builds the engine around an opened `portal` with native use off.
#[cfg(test)]
pub(crate) fn start_portal(portal: Portal) -> Engine {
    build(portal, None)
}

fn build(portal: Portal, native: Option<(Arc<dyn Installer>, &Path)>) -> Engine {
    let address = portal.address().to_owned();
    let (client, feed) = LocalAgent::start(portal, native);
    Engine {
        client,
        feed,
        address,
    }
}

fn setup_error(profile: &Path, error: &portal::Error) -> SetupError {
    let path = profile.to_path_buf();
    match error {
        portal::Error::Store | portal::Error::StoredSettings => SetupError::ProfileUnreadable(path),
        portal::Error::Address | portal::Error::NotASinete => SetupError::ProfileInvalid(path),
        portal::Error::Certificate => SetupError::Certificate(path),
        portal::Error::DeviceIdentity => SetupError::DeviceIdentity(path),
        other => SetupError::Engine {
            profile: path,
            message: other.to_string(),
        },
    }
}

/// Shows `path` for a person: lossy UTF-8, never a panic.
pub(crate) fn display(path: &Path) -> String {
    path.as_os_str().to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn modes_are_explicit_and_real_is_the_default() {
        assert_eq!(parse_args(args(&[])), Ok(Launch::Live { data_dir: None }));
        assert_eq!(parse_args(args(&["--demo"])), Ok(Launch::Demo));
        assert_eq!(
            parse_args(args(&["--data-dir", "/var/sinete"])),
            Ok(Launch::Live {
                data_dir: Some(PathBuf::from("/var/sinete"))
            })
        );
        assert_eq!(
            parse_args(args(&["-psn_0_1234", "--data-dir=b"])),
            Ok(Launch::Live {
                data_dir: Some(PathBuf::from("b"))
            })
        );
        for bad in [
            &["--demo", "--data-dir", "a"][..],
            &["--data-dir"][..],
            &["--data-dir="][..],
            &["--data-dir", "a", "--data-dir", "b"][..],
            &["--browser", "x"][..],
            &["portal"][..],
            // The app has no configuration file any more, and never takes a
            // CA, a second Sinete address or a Sinete's address on its
            // command line: those are for the `pair` command of labs.
            &["--config", "agent.toml"][..],
            &["--extra-ca", "ca.pem"][..],
            &["--sinete", "sinete.example.test"][..],
        ] {
            assert!(parse_args(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn default_data_dir_follows_each_system() {
        let home = "/Users/ana";
        assert_eq!(
            default_data_dir(Os::Mac, &env(&[("HOME", home)])),
            Some(PathBuf::from(
                "/Users/ana/Library/Application Support/Sinete"
            ))
        );
        assert_eq!(
            default_data_dir(Os::Linux, &env(&[("HOME", "/home/ana")])),
            Some(PathBuf::from("/home/ana/.local/share/sinete"))
        );
        assert_eq!(
            default_data_dir(
                Os::Linux,
                &env(&[("HOME", "/home/ana"), ("XDG_DATA_HOME", "/data")])
            ),
            Some(PathBuf::from("/data/sinete"))
        );
        // A relative XDG_DATA_HOME is invalid and ignored.
        assert_eq!(
            default_data_dir(
                Os::Linux,
                &env(&[("HOME", "/home/ana"), ("XDG_DATA_HOME", "data")])
            ),
            Some(PathBuf::from("/home/ana/.local/share/sinete"))
        );
        let appdata = r"C:\Users\ana\AppData\Roaming";
        assert_eq!(
            default_data_dir(Os::Windows, &env(&[("APPDATA", appdata), ("HOME", home)])),
            Some(PathBuf::from(appdata).join("Sinete"))
        );
        // Missing, empty or relative variables give no default.
        assert_eq!(default_data_dir(Os::Mac, &env(&[])), None);
        assert_eq!(default_data_dir(Os::Mac, &env(&[("HOME", "")])), None);
        assert_eq!(default_data_dir(Os::Linux, &env(&[("HOME", "ana")])), None);
        assert_eq!(default_data_dir(Os::Windows, &env(&[("HOME", home)])), None);
    }

    #[test]
    fn missing_profile_is_the_first_run_and_names_the_file() {
        let path = std::env::temp_dir().join("sinete-ui-no-such-profile/agent.toml");
        let Err(error) = start(&path) else {
            panic!("expected an error");
        };
        assert_eq!(error, SetupError::ProfileMissing(path.clone()));
        assert!(error.is_first_run());
        assert_eq!(error.profile(), Some(path.as_path()));
        assert!(SetupError::NoProfileLocation.is_first_run());
        assert_eq!(SetupError::NoProfileLocation.profile(), None);
    }

    fn scratch_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("sinete-ui-address-{name}-{}", std::process::id()))
    }

    #[test]
    fn a_typed_address_the_agent_does_not_accept_is_a_wrong_address() {
        for typed in ["http://sinete.example.test", "sinete example", "", "a@b"] {
            assert_eq!(
                open_address_with(&scratch_dir("refused"), typed, None).err(),
                Some(Opened::Problem(AddressProblem::NotASinete)),
                "{typed:?}"
            );
        }
        // Nothing was written for an address that was refused.
        assert!(!scratch_dir("refused").exists());
    }

    #[test]
    fn the_engine_messages_about_the_address_are_told_apart() {
        for (error, problem) in [
            (portal::Error::NotASinete, Some(AddressProblem::NotASinete)),
            (portal::Error::Address, Some(AddressProblem::NotASinete)),
            (portal::Error::NoNetwork, Some(AddressProblem::NoNetwork)),
            (portal::Error::PairService, None),
            (portal::Error::DeviceNotReleased, None),
            (portal::Error::SecurityChanged, None),
        ] {
            assert_eq!(
                AddressProblem::from_engine_message(&error.to_string()),
                problem,
                "{error}"
            );
        }
        assert_eq!(AddressProblem::from_engine_message(""), None);
    }

    #[test]
    fn only_a_missing_sinete_asks_for_the_address() {
        let path = PathBuf::from("/data");
        assert!(SetupError::ProfileMissing(path.clone()).asks_address());
        assert!(!SetupError::NoProfileLocation.asks_address());
        assert!(!SetupError::ProfileUnreadable(path).asks_address());
    }
}
