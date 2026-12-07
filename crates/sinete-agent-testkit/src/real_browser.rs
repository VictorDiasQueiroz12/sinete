//! A real Chrome or Microsoft Edge on the machine running the tests: how
//! to find it (the product's own rules), its version, how to start it
//! headless behind the agent's own launch code, and how to tell that none
//! of its processes is left.

use std::env;
use std::env::consts::EXE_SUFFIX;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tokio::task;

use crate::browser::{self, Started};

/// Which browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Google Chrome (or Chromium on Linux).
    Chrome,
    /// Microsoft Edge.
    Edge,
}

impl Kind {
    /// A name for messages and test output.
    pub fn name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Edge => "Edge",
        }
    }
}

/// An installed browser.
#[derive(Debug, Clone)]
pub struct RealBrowser {
    /// Which one it is.
    pub kind: Kind,
    /// Where it is installed.
    pub path: PathBuf,
    /// Its version, as the system reports it.
    pub version: String,
}

/// The places the desktop app looks for a browser when the profile names
/// none (`browser_candidates` in `sinete-agent-ui`, which this crate must
/// not depend on), restricted to `kind`. Edge is looked for only where the
/// app knows it: on Windows.
pub fn candidates(kind: Kind) -> Vec<PathBuf> {
    let var = |name: &str| {
        env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let under = |roots: &[&str], parts: &[&str]| -> Vec<PathBuf> {
        roots
            .iter()
            .filter_map(|name| var(name))
            .map(|root| parts.iter().fold(root, |path, part| path.join(part)))
            .collect()
    };
    match (env::consts::OS, kind) {
        ("windows", Kind::Chrome) => {
            let chrome = ["Google", "Chrome", "Application", "chrome.exe"];
            let mut list = under(&["ProgramFiles", "ProgramFiles(x86)"], &chrome);
            list.extend(under(&["LOCALAPPDATA"], &chrome));
            list
        }
        ("windows", Kind::Edge) => under(
            &["ProgramFiles", "ProgramFiles(x86)"],
            &["Microsoft", "Edge", "Application", "msedge.exe"],
        ),
        ("macos", Kind::Chrome) => {
            let chrome = ["Google Chrome.app", "Contents", "MacOS", "Google Chrome"];
            let mut list = vec![
                chrome
                    .iter()
                    .fold(PathBuf::from("/Applications"), |path, part| path.join(part)),
            ];
            list.extend(
                under(&["HOME"], &["Applications"])
                    .into_iter()
                    .map(|apps| chrome.iter().fold(apps, |path, part| path.join(part))),
            );
            list
        }
        ("linux", Kind::Chrome) => [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ]
        .iter()
        .map(|name| Path::new("/usr/bin").join(name))
        .collect(),
        _ => Vec::new(),
    }
}

/// The first of [`candidates`] that exists, with its version.
pub async fn find(kind: Kind) -> Option<RealBrowser> {
    let path = candidates(kind).into_iter().find(|path| path.is_file())?;
    let version = {
        let path = path.clone();
        task::spawn_blocking(move || read_version(&path))
            .await
            .unwrap()
    };
    Some(RealBrowser {
        kind,
        path,
        version,
    })
}

/// The product version of the executable at `path`. On Windows `chrome.exe
/// --version` prints nothing (it is not a console program), so the version
/// resource is read instead.
fn read_version(path: &Path) -> String {
    let output = if cfg!(windows) {
        Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-Item -LiteralPath $env:SINETE_EXE).VersionInfo.ProductVersion",
            ])
            .env("SINETE_EXE", path)
            .output()
    } else {
        Command::new(path).arg("--version").output()
    };
    match output {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(output) => format!("unknown (exit {:?})", output.status.code()),
        Err(error) => format!("unknown ({error})"),
    }
}

impl RealBrowser {
    /// Copies the wrapper (see `sinete-agent-fake-browser`'s `wrapper`
    /// binary) into `dir`, which must exist, and points it at this browser.
    /// `sandbox_off` adds `--no-sandbox`, for Linux runners that forbid the
    /// sandbox's namespaces.
    pub fn wrap(&self, dir: &Path, sandbox_off: bool) -> Wrapper {
        let executable = dir.join(format!("browser{EXE_SUFFIX}"));
        fs::copy(browser::helper("sinete-agent-browser-wrapper"), &executable).unwrap();
        let mut conf = format!("real={}\n", self.path.display());
        if sandbox_off {
            conf.push_str("sandbox=off\n");
        }
        fs::write(dir.join("wrapper.conf"), conf).unwrap();
        Wrapper {
            dir: dir.to_path_buf(),
            executable,
        }
    }
}

/// An installed wrapper: the executable to configure as the agent's
/// browser.
pub struct Wrapper {
    dir: PathBuf,
    executable: PathBuf,
}

impl Wrapper {
    /// The executable to hand the agent as its browser.
    pub fn path(&self) -> &Path {
        &self.executable
    }

    /// Waits for the agent to start the wrapper and returns the arguments
    /// the agent gave it and its process id.
    pub async fn started(&self) -> Started {
        browser::started_in(&self.dir).await
    }

    /// The arguments the real browser got.
    pub fn browser_arguments(&self) -> Vec<String> {
        self.read("child-argv").lines().map(str::to_owned).collect()
    }

    /// The path the agent started the wrapper from, as the system reports
    /// it to the process.
    pub fn executable_seen(&self) -> String {
        self.read("exe")
    }

    /// The real browser's own log (its standard error).
    pub fn log(&self) -> String {
        self.read("browser.log")
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }
}

/// The processes (`<pid> <name>`) whose command line mentions `needle`,
/// compared without regard to case: pass the profile directory's own name
/// to list every process of a browser started with it, the helpers
/// included.
pub async fn processes_mentioning(needle: &str) -> Vec<String> {
    let needle = needle.to_owned();
    task::spawn_blocking(move || list_processes(&needle))
        .await
        .unwrap()
}

#[cfg(windows)]
fn list_processes(needle: &str) -> Vec<String> {
    // The needle goes through the environment: on the command line it
    // would match PowerShell itself.
    let script = "$n = $env:SINETE_NEEDLE.ToLowerInvariant(); \
        Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and \
        $_.CommandLine -and $_.CommandLine.ToLowerInvariant().Contains($n) } | \
        ForEach-Object { \"$($_.ProcessId) $($_.Name)\" }";
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("SINETE_NEEDLE", needle)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cannot list processes: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(not(windows))]
fn list_processes(needle: &str) -> Vec<String> {
    let output = Command::new("ps")
        .args(["-axo", "pid=,args="])
        .output()
        .unwrap();
    assert!(output.status.success(), "cannot list processes");
    let needle = needle.to_lowercase();
    let own = std::process::id().to_string();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.starts_with(&format!("{own} ")) && line.to_lowercase().contains(&needle)
        })
        .map(|line| {
            let (pid, command) = line.split_once(' ').unwrap_or((line, ""));
            let name = command.split_whitespace().next().unwrap_or_default();
            format!("{pid} {name}")
        })
        .collect()
}
