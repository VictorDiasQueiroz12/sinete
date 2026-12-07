//! Runs a real Chrome or Microsoft Edge headless, for the agent's tests.
//!
//! The agent starts its browser with a fixed argument list and has no way
//! to add to it. A test hands the agent a copy of this executable as the
//! `browser`; the copy starts the real browser with the agent's arguments,
//! unchanged, plus a fixed set that only makes it headless, lets a test
//! reach it on a loopback `DevTools` port and keeps it from contacting the
//! network by itself. [`ADDED`] never touches certificates, proxy or
//! profile, and a unit test below keeps it so.
//!
//! Read from `wrapper.conf` next to the executable, one `key=value` per
//! line:
//!
//! - `real`: the path of the real browser (required);
//! - `sandbox=off`: also pass `--no-sandbox`, for Linux runners that forbid
//!   the sandbox's namespaces.
//!
//! Written next to the executable: `argv` (the arguments the agent passed,
//! one per line), `child-argv` (what the real browser got), `exe` (the path
//! this process was started from, as the system reports it), `pid` (written
//! last) and, where the real browser is a child process (everywhere but
//! Unix, where this process becomes the browser), `child-pid`. Chromium's
//! own stderr goes to `browser.log`.

use std::ffi::OsString;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{self, Command, ExitCode, Stdio};
use std::{env, io};

/// What this wrapper adds to the agent's arguments, in this order.
const ADDED: &[&str] = &[
    "--headless=new",
    "--remote-debugging-port=0",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-component-update",
    "--disable-background-networking",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-extensions",
    "--no-default-browser-check",
    "--mute-audio",
];
/// Exit status when the wrapper itself fails.
const FAILED: u8 = 70;

fn main() -> ExitCode {
    match run() {
        Ok(status) => ExitCode::from(status),
        Err(_) => ExitCode::from(FAILED),
    }
}

fn run() -> io::Result<u8> {
    let executable = env::current_exe()?;
    let dir = executable
        .parent()
        .ok_or_else(|| io::Error::other("the executable has no directory"))?
        .to_path_buf();
    let conf = fs::read_to_string(dir.join("wrapper.conf"))?;
    let setting = |key: &str| {
        conf.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(str::trim)
    };
    let real = setting("real").ok_or_else(|| io::Error::other("wrapper.conf has no `real`"))?;
    let sandbox_off = setting("sandbox") == Some("off");

    let received: Vec<OsString> = env::args_os().skip(1).collect();
    let passed = child_arguments(&received, sandbox_off);
    publish(&dir.join("argv"), &lines(&received))?;
    publish(&dir.join("child-argv"), &lines(&passed))?;
    publish(&dir.join("exe"), executable.to_string_lossy().as_bytes())?;

    let mut command = Command::new(real);
    command
        .args(&passed)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(File::create(dir.join("browser.log"))?);
    launch(&mut command, &dir)
}

/// The agent's arguments with [`ADDED`] (and `--no-sandbox` if asked)
/// before the last one, which is the URL.
fn child_arguments(received: &[OsString], sandbox_off: bool) -> Vec<OsString> {
    let split = received.len().saturating_sub(1);
    let (switches, url) = received.split_at(split);
    let mut passed = switches.to_vec();
    passed.extend(ADDED.iter().map(OsString::from));
    if sandbox_off {
        passed.push("--no-sandbox".into());
    }
    passed.extend_from_slice(url);
    passed
}

fn lines(arguments: &[OsString]) -> Vec<u8> {
    arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
}

/// Becomes the browser, so that it is the very process the agent started
/// and stops it kills.
#[cfg(unix)]
fn launch(command: &mut Command, dir: &Path) -> io::Result<u8> {
    use std::os::unix::process::CommandExt;

    publish(&dir.join("pid"), process::id().to_string().as_bytes())?;
    Err(command.exec())
}

/// Windows has no `exec`: the browser is a child, and this process waits
/// for it and passes its exit status on.
#[cfg(not(unix))]
fn launch(command: &mut Command, dir: &Path) -> io::Result<u8> {
    let mut child = command.spawn()?;
    publish(&dir.join("child-pid"), child.id().to_string().as_bytes())?;
    publish(&dir.join("pid"), process::id().to_string().as_bytes())?;
    let status = child.wait()?;
    Ok(status
        .code()
        .map_or(FAILED, |code| u8::try_from(code).unwrap_or(FAILED)))
}

/// Writes `contents` to `path` so that the file never shows half written.
fn publish(path: &Path, contents: &[u8]) -> io::Result<()> {
    let partial: PathBuf = path.with_extension("partial");
    fs::write(&partial, contents)?;
    fs::rename(partial, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_added_switches_never_touch_certificates_proxy_or_profile() {
        for switch in ADDED {
            for forbidden in [
                "certificate",
                "proxy",
                "user-data-dir",
                "ssl",
                "insecure",
                "host-resolver",
                "allow-running",
            ] {
                assert!(!switch.contains(forbidden), "{switch}");
            }
        }
        let passed = child_arguments(&["--a".into(), "https://example.test/".into()], true);
        let passed: Vec<_> = passed
            .iter()
            .map(|argument| argument.to_str().unwrap())
            .collect();
        assert_eq!(passed.first(), Some(&"--a"));
        assert_eq!(passed.last(), Some(&"https://example.test/"));
        assert!(passed.contains(&"--no-sandbox"));
        assert_eq!(passed.len(), 2 + ADDED.len() + 1);
    }
}
