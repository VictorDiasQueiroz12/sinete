//! How the app starts: the launch mode, the data folder and the browser.
//!
//! The app runs in one of two explicit modes ([`Launch`]): the
//! demonstration (`--demo`, simulated data) or the real device flow, the
//! default. In the real mode the app runs the agent's portal engine in
//! process ([`start`]): it opens the Sinete this computer was paired with,
//! from the agent's data folder (`--data-dir <dir>` or the per-user default
//! from [`default_data_dir`]; there is no configuration file), and finds a
//! Chromium-compatible browser (the first of [`browser_candidates`] that
//! exists). The app never reads an extra CA: that is for the `portal`
//! command of labs.
//!
//! Path rules are pure functions of the operating system and the
//! environment, so every platform's rules are tested on any platform.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use sinete_agent::portal::{self, Portal};

use crate::client::{AvailabilityFeed, EventFeed, LocalAgent};

/// How the app was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Launch {
    /// `--demo`: simulated data, no sign-in and no portal.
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

/// Where the app looks for a Chromium-compatible browser when the profile
/// names none, in order. Fixed, well-known install locations only: the
/// `PATH` is not searched.
///
/// - macOS: Google Chrome in `/Applications`, then in `~/Applications`
/// - Windows: Google Chrome (`%ProgramFiles%`, `%ProgramFiles(x86)%`, then
///   per user in `%LOCALAPPDATA%`), then Microsoft Edge (the same three
///   places). When none of them exists, [`start`] also tries the paths the
///   `App Paths` registry keys name (see [`registry_browsers`]).
/// - Linux: `chromium`, `chromium-browser`, `google-chrome`,
///   `google-chrome-stable` in `/usr/bin`
pub(crate) fn browser_candidates(os: Os, var: &dyn Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    match os {
        Os::Mac => {
            let chrome = Path::new("Google Chrome.app/Contents/MacOS/Google Chrome");
            let mut list = vec![Path::new("/Applications").join(chrome)];
            if let Some(home) = absolute(var, "HOME") {
                list.push(home.join("Applications").join(chrome));
            }
            list
        }
        Os::Windows => {
            let chrome = ["Google", "Chrome", "Application", "chrome.exe"];
            let edge = ["Microsoft", "Edge", "Application", "msedge.exe"];
            let program_files = ["ProgramFiles", "ProgramFiles(x86)"];
            let mut list = Vec::new();
            for (roots, parts) in [
                (&program_files[..], &chrome),
                (&["LOCALAPPDATA"][..], &chrome),
                (&program_files[..], &edge),
                (&["LOCALAPPDATA"][..], &edge),
            ] {
                for root in roots.iter().filter_map(|name| non_empty(var, name)) {
                    list.push(parts.iter().fold(root, |path, part| path.join(part)));
                }
            }
            list
        }
        Os::Linux => [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ]
        .iter()
        .map(|name| Path::new("/usr/bin").join(name))
        .collect(),
    }
}

/// The registry keys under which Windows installers record the browsers'
/// executables (`App Paths`), as `reg.exe query` arguments: the all-users
/// key in both registry views and the per-user key, for Chrome then Edge.
/// `/ve` asks for the key's default value, the executable's path.
pub(crate) fn app_paths_queries() -> Vec<Vec<String>> {
    let base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
    let wow = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths";
    let mut queries = Vec::new();
    for exe in ["chrome.exe", "msedge.exe"] {
        for key in [
            format!(r"HKLM\{base}\{exe}"),
            format!(r"HKLM\{wow}\{exe}"),
            format!(r"HKCU\{base}\{exe}"),
        ] {
            queries.push(vec![String::from("query"), key, String::from("/ve")]);
        }
    }
    queries
}

/// The executable named in the output of one `reg.exe query <key> /ve`:
/// the data of the first `REG_SZ` line. Only an absolute Windows path to an
/// `.exe` without environment references or control characters is
/// accepted (surrounding quotes are removed). The value's name is not
/// matched, because `(Default)` is localized.
pub(crate) fn parse_reg_executable(output: &str) -> Option<PathBuf> {
    let data = output.lines().find_map(|line| {
        let (_, rest) = line.split_once("REG_SZ")?;
        Some(rest.trim().trim_matches('"').trim())
    })?;
    let bytes = data.as_bytes();
    let absolute_drive_path =
        bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    (absolute_drive_path
        && !data.contains('%')
        && !data.chars().any(char::is_control)
        && data.to_ascii_lowercase().ends_with(".exe"))
    .then(|| PathBuf::from(data))
}

/// Browsers the `App Paths` registry keys name, found by running
/// `reg.exe query` (from `%SystemRoot%\System32`, with an argument vector
/// and no shell) and parsing its output. Needs no `unsafe` and no registry
/// crate. Empty when `SystemRoot` is unset or `reg.exe` fails.
pub(crate) fn registry_browsers(var: &dyn Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let Some(root) = non_empty(var, "SystemRoot") else {
        return Vec::new();
    };
    let reg = root.join("System32").join("reg.exe");
    let mut found: Vec<PathBuf> = Vec::new();
    for args in app_paths_queries() {
        let mut command = std::process::Command::new(&reg);
        command
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        hide_console(&mut command);
        let Ok(output) = command.output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        if let Some(path) = parse_reg_executable(&String::from_utf8_lossy(&output.stdout))
            && !found.contains(&path)
        {
            found.push(path);
        }
    }
    found
}

/// Keeps a console program started by this GUI process from flashing a
/// console window.
#[cfg(windows)]
fn hide_console(command: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_command: &mut std::process::Command) {}

/// Picks the isolated browser: the profile's `browser` when set (it must
/// exist), else the first candidate that exists.
pub(crate) fn find_browser(
    configured: Option<&Path>,
    candidates: &[PathBuf],
    exists: impl Fn(&Path) -> bool,
) -> Result<PathBuf, BrowserProblem> {
    match configured {
        Some(path) if exists(path) => Ok(path.to_path_buf()),
        Some(path) => Err(BrowserProblem::ConfiguredMissing(path.to_path_buf())),
        None => candidates
            .iter()
            .find(|path| exists(path))
            .cloned()
            .ok_or(BrowserProblem::NoneFound),
    }
}

/// Why no browser could be chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BrowserProblem {
    /// The profile names an executable that does not exist.
    ConfiguredMissing(PathBuf),
    /// No known location holds a browser.
    NoneFound,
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
    /// `browser_portal_ca` cannot be loaded.
    BrowserPortalCa(PathBuf),
    /// The device certificate, its key or its device id is invalid.
    DeviceIdentity(PathBuf),
    /// The profile's `browser` does not exist.
    BrowserMissing {
        /// The profile.
        profile: PathBuf,
        /// The configured executable.
        browser: PathBuf,
    },
    /// No browser in the known locations, and none configured.
    NoBrowser(PathBuf),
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
            | Self::BrowserPortalCa(path)
            | Self::DeviceIdentity(path)
            | Self::NoBrowser(path)
            | Self::BrowserMissing { profile: path, .. }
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
    /// No compatible browser is installed.
    NoBrowser,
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
    /// What the Sinete offers this person, for the app's subscription.
    pub(crate) availability: AvailabilityFeed,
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
/// `profile`, builds the portal engine and finds the browser.
pub(crate) fn start(profile: &Path) -> Result<Engine, SetupError> {
    start_with(profile, &system_browsers())
}

/// Where this computer may keep a browser: the fixed locations, and on
/// Windows the registry when none of them holds one.
fn system_browsers() -> Vec<PathBuf> {
    let var = |name: &str| std::env::var_os(name);
    let mut candidates = browser_candidates(Os::CURRENT, &var);
    // The registry is asked only when no fixed location holds a browser.
    if Os::CURRENT == Os::Windows && !candidates.iter().any(|path| path.is_file()) {
        candidates.extend(registry_browsers(&var));
    }
    candidates
}

/// Opens the engine for the address the person typed (first run, or after
/// a wrong address), inside the data folder `profile`. Nothing is fetched
/// yet: the Sinete answers when the pairing starts. The app never reads an
/// extra CA.
pub(crate) fn open_address(profile: &Path, typed: &str) -> Result<Engine, Opened> {
    open_address_with(profile, typed, &system_browsers(), None)
}

/// [`open_address`] with an explicit list of browser locations and, for
/// labs and tests only, the one CA to trust.
pub(crate) fn open_address_with(
    profile: &Path,
    typed: &str,
    candidates: &[PathBuf],
    extra_ca: Option<&Path>,
) -> Result<Engine, Opened> {
    let portal = Portal::open(typed, profile, extra_ca).map_err(|error| match error {
        portal::Error::Address => Opened::Problem(AddressProblem::NotASinete),
        other => Opened::Setup(setup_error(profile, &other)),
    })?;
    start_portal(portal, profile, candidates).map_err(|error| match error {
        SetupError::NoBrowser(_) => Opened::Problem(AddressProblem::NoBrowser),
        other => Opened::Setup(other),
    })
}

/// [`start`] with an explicit list of browser locations.
pub(crate) fn start_with(profile: &Path, candidates: &[PathBuf]) -> Result<Engine, SetupError> {
    let addresses = portal::stored_sinetes(profile);
    let Some(address) = addresses.first() else {
        // Nothing paired yet: the first run, where the person types the
        // address of their Sinete.
        return Err(SetupError::ProfileMissing(profile.to_path_buf()));
    };
    let portal =
        Portal::open(address, profile, None).map_err(|error| setup_error(profile, &error))?;
    start_portal(portal, profile, candidates)
}

/// Builds the engine around an opened `portal` and finds the browser.
pub(crate) fn start_portal(
    portal: Portal,
    profile: &Path,
    candidates: &[PathBuf],
) -> Result<Engine, SetupError> {
    let owned = || profile.to_path_buf();
    let browser =
        find_browser(None, candidates, Path::is_file).map_err(|problem| match problem {
            BrowserProblem::ConfiguredMissing(browser) => SetupError::BrowserMissing {
                profile: owned(),
                browser,
            },
            BrowserProblem::NoneFound => SetupError::NoBrowser(owned()),
        })?;
    let address = portal.address().to_owned();
    let (client, feed) = LocalAgent::start(portal, browser);
    let availability = client.availability_feed();
    Ok(Engine {
        client,
        feed,
        availability,
        address,
    })
}

fn setup_error(profile: &Path, error: &portal::Error) -> SetupError {
    let path = profile.to_path_buf();
    match error {
        portal::Error::Store | portal::Error::StoredSettings => SetupError::ProfileUnreadable(path),
        portal::Error::Address | portal::Error::NotASinete => SetupError::ProfileInvalid(path),
        portal::Error::Certificate => SetupError::Certificate(path),
        portal::Error::BrowserPortalCa => SetupError::BrowserPortalCa(path),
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
            // command line: those are for the `portal` command of labs.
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
    fn browser_candidates_are_a_short_fixed_list_per_system() {
        assert_eq!(
            browser_candidates(Os::Mac, &env(&[("HOME", "/Users/ana")])),
            [
                PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                PathBuf::from(
                    "/Users/ana/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
            ]
        );
        assert_eq!(browser_candidates(Os::Mac, &env(&[])).len(), 1);
        assert_eq!(
            browser_candidates(Os::Linux, &env(&[("HOME", "/home/ana")])),
            [
                PathBuf::from("/usr/bin/chromium"),
                PathBuf::from("/usr/bin/chromium-browser"),
                PathBuf::from("/usr/bin/google-chrome"),
                PathBuf::from("/usr/bin/google-chrome-stable"),
            ]
        );
        let (pf, pf86, local) = (
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Users\ana\AppData\Local",
        );
        let join = |root: &str, parts: &[&str]| {
            parts
                .iter()
                .fold(PathBuf::from(root), |path, part| path.join(part))
        };
        let chrome = ["Google", "Chrome", "Application", "chrome.exe"];
        let edge = ["Microsoft", "Edge", "Application", "msedge.exe"];
        assert_eq!(
            browser_candidates(
                Os::Windows,
                &env(&[
                    ("ProgramFiles", pf),
                    ("ProgramFiles(x86)", pf86),
                    ("LOCALAPPDATA", local)
                ])
            ),
            [
                join(pf, &chrome),
                join(pf86, &chrome),
                join(local, &chrome),
                join(pf, &edge),
                join(pf86, &edge),
                join(local, &edge),
            ]
        );
        assert!(browser_candidates(Os::Windows, &env(&[])).is_empty());
    }

    #[test]
    fn configured_browser_wins_and_must_exist() {
        let candidates = [PathBuf::from("/a"), PathBuf::from("/b")];
        let only_b = |path: &Path| path == Path::new("/b");
        assert_eq!(
            find_browser(None, &candidates, only_b),
            Ok(PathBuf::from("/b"))
        );
        assert_eq!(
            find_browser(Some(Path::new("/b")), &candidates, only_b),
            Ok(PathBuf::from("/b"))
        );
        assert_eq!(
            find_browser(Some(Path::new("/c")), &candidates, only_b),
            Err(BrowserProblem::ConfiguredMissing(PathBuf::from("/c")))
        );
        assert_eq!(
            find_browser(None, &candidates, |_| false),
            Err(BrowserProblem::NoneFound)
        );
    }

    #[test]
    fn missing_profile_is_the_first_run_and_names_the_file() {
        let path = std::env::temp_dir().join("sinete-ui-no-such-profile/agent.toml");
        let Err(error) = start_with(&path, &[]) else {
            panic!("expected an error");
        };
        assert_eq!(error, SetupError::ProfileMissing(path.clone()));
        assert!(error.is_first_run());
        assert_eq!(error.profile(), Some(path.as_path()));
        assert!(SetupError::NoProfileLocation.is_first_run());
        assert_eq!(SetupError::NoProfileLocation.profile(), None);
    }

    #[test]
    fn registry_queries_are_argument_vectors_for_both_browsers_and_views() {
        let queries = app_paths_queries();
        assert_eq!(queries.len(), 6);
        assert_eq!(
            queries[0],
            [
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe",
                "/ve"
            ]
        );
        assert_eq!(
            queries[1][1],
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"
        );
        assert_eq!(
            queries[5][1],
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"
        );
        assert!(
            queries
                .iter()
                .all(|args| args.len() == 3 && args[2] == "/ve")
        );
    }

    #[test]
    fn registry_output_gives_an_absolute_exe_path_or_nothing() {
        let key =
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe";
        let exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let output = |name: &str, kind: &str, data: &str| {
            format!("\r\n{key}\r\n    {name}    {kind}    {data}\r\n\r\n")
        };
        assert_eq!(
            parse_reg_executable(&output("(Default)", "REG_SZ", exe)),
            Some(PathBuf::from(exe))
        );
        // A localized value name and a quoted value.
        assert_eq!(
            parse_reg_executable(&output("(Predeterminado)", "REG_SZ", &format!("\"{exe}\""))),
            Some(PathBuf::from(exe))
        );
        for bad in [
            output("(Default)", "REG_SZ", r"relative\chrome.exe"),
            output(
                "(Default)",
                "REG_SZ",
                r"C:\Program Files\Google\Chrome\chrome.bat",
            ),
            output("(Default)", "REG_SZ", r"%ProgramFiles%\Google\chrome.exe"),
            output("(Default)", "REG_EXPAND_SZ", exe),
            output("(Default)", "REG_SZ", ""),
            String::from(
                "ERROR: The system was unable to find the specified registry key or value.\r\n",
            ),
            String::new(),
        ] {
            assert_eq!(parse_reg_executable(&bad), None, "{bad:?}");
        }
    }

    fn scratch_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("sinete-ui-address-{name}-{}", std::process::id()))
    }

    #[test]
    fn a_typed_address_the_agent_does_not_accept_is_a_wrong_address() {
        let browser = [PathBuf::from("/no/such/browser")];
        for typed in ["http://sinete.example.test", "sinete example", "", "a@b"] {
            assert_eq!(
                open_address_with(&scratch_dir("refused"), typed, &browser, None).err(),
                Some(Opened::Problem(AddressProblem::NotASinete)),
                "{typed:?}"
            );
        }
        // Nothing was written for an address that was refused.
        assert!(!scratch_dir("refused").exists());
    }

    #[test]
    fn a_good_address_without_a_browser_says_so_and_keeps_the_address() {
        assert_eq!(
            open_address_with(&scratch_dir("no-browser"), "sinete.example.test", &[], None).err(),
            Some(Opened::Problem(AddressProblem::NoBrowser))
        );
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
        assert!(!SetupError::NoBrowser(path).asks_address());
    }
}
