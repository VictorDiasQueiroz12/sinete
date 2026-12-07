//! A fake browser that runs the same on Windows and Unix: a copy of the
//! `sinete-agent-fake-browser` executable in a directory of the test's own.
//!
//! The helper's contract (the files it reads and writes next to itself) is
//! documented in that crate. [`FakeBrowser`] is the test's side of it.

use std::env::consts::EXE_SUFFIX;
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::wait;

/// What the fake browser does besides staying up.
#[derive(Debug, Clone, Copy, Default)]
pub struct Behavior {
    /// Keep a file open inside the profile (exclusively on Windows).
    pub hold_profile_file: bool,
    /// Start a process that writes into the profile after the browser is
    /// gone, as Chromium's helpers do.
    pub late_write: bool,
    /// Exit successfully right after starting.
    pub exit_at_once: bool,
}

/// What the browser was started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// Its arguments, in order.
    pub arguments: Vec<String>,
    /// Its process id.
    pub pid: u32,
}

impl Started {
    /// The profile directory in `--user-data-dir=<dir>`.
    pub fn profile(&self) -> PathBuf {
        self.arguments
            .iter()
            .find_map(|argument| argument.strip_prefix("--user-data-dir="))
            .map(PathBuf::from)
            .expect("the browser was given no --user-data-dir")
    }
}

/// The loopback proxy as the fake browser learned it: its address from the
/// command line and the credential the agent answered the proxy's challenge
/// with over the browser's control pipe. Only a test sees the password; the
/// product shows it to nobody.
#[derive(Clone)]
pub struct Proxy {
    /// `127.0.0.1:<port>`.
    pub address: String,
    /// The user name.
    pub username: String,
    /// The password.
    pub password: String,
}

/// An installed fake browser. The directory is the caller's to clean up.
pub struct FakeBrowser {
    dir: PathBuf,
    executable: PathBuf,
}

/// Builds the helper crate once per test binary and returns the directory
/// that holds its executables. A nested `cargo build` of a crate without
/// dependencies: it takes a moment and does not disturb the features of the
/// build that runs the tests.
fn helpers() -> &'static Path {
    static HELPERS: OnceLock<PathBuf> = OnceLock::new();
    HELPERS.get_or_init(|| {
        // target/<profile>/deps/<test binary>
        let test_binary = std::env::current_exe().unwrap();
        let profile_dir = test_binary
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.args([
            "build",
            "--locked",
            "--quiet",
            "-p",
            "sinete-agent-fake-browser",
        ]);
        if profile_dir
            .file_name()
            .is_some_and(|name| name == "release")
        {
            build.arg("--release");
        }
        let status = build.status().unwrap();
        assert!(status.success(), "cannot build sinete-agent-fake-browser");
        profile_dir
    })
}

/// The path of one of the helper crate's executables, built.
pub(crate) fn helper(name: &str) -> PathBuf {
    let path = helpers().join(format!("{name}{EXE_SUFFIX}"));
    assert!(path.is_file(), "{} was not built", path.display());
    path
}

/// Waits for the helper in `dir` to publish `pid` (last) and reads what it
/// wrote: its arguments, one per line, and its process id.
pub(crate) async fn started_in(dir: &Path) -> Started {
    let pid = dir.join("pid");
    wait::until("the browser to start", || pid.is_file()).await;
    let pid = fs::read_to_string(pid).unwrap().trim().parse().unwrap();
    let arguments = fs::read_to_string(dir.join("argv"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    Started { arguments, pid }
}

impl FakeBrowser {
    /// Copies the helper into `dir` (which must exist) and configures it.
    pub fn install(dir: &Path, behavior: Behavior) -> Self {
        let executable = dir.join(format!("browser{EXE_SUFFIX}"));
        fs::copy(helper("sinete-agent-fake-browser"), &executable).unwrap();
        let flags: Vec<&str> = [
            (behavior.hold_profile_file, "hold"),
            (behavior.late_write, "late"),
            (behavior.exit_at_once, "exit"),
        ]
        .into_iter()
        .filter_map(|(on, flag)| on.then_some(flag))
        .collect();
        fs::write(dir.join("behavior"), flags.join("\n")).unwrap();
        Self {
            dir: dir.to_path_buf(),
            executable,
        }
    }

    /// The executable to configure as the agent's browser.
    pub fn path(&self) -> &Path {
        &self.executable
    }

    /// The directory the helper writes into.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Waits for the browser to start and returns what it was started
    /// with.
    pub async fn started(&self) -> Started {
        started_in(&self.dir).await
    }

    /// Waits for the agent to answer the fake browser's proxy challenge over
    /// the control pipe and returns what the browser learned. Unix only: the
    /// fake answers the pipe there. Panics, with what the fake saw, if the
    /// challenge was not answered with a credential.
    pub async fn proxy(&self) -> Proxy {
        let started = self.started().await;
        let address = started
            .arguments
            .iter()
            .find_map(|argument| argument.strip_prefix("--proxy-server=http://"))
            .expect("the browser was given no --proxy-server")
            .to_owned();
        let credential = self.dir.join("proxy-credential");
        let error = self.dir.join("proxy-error");
        wait::until("the proxy challenge to be answered", || {
            credential.is_file() || error.is_file()
        })
        .await;
        let text = fs::read_to_string(&credential).unwrap_or_else(|_| {
            panic!(
                "the proxy challenge failed: {}",
                fs::read_to_string(&error).unwrap_or_default()
            )
        });
        let (username, password) = text
            .split_once('\n')
            .expect("the credential file has two lines");
        Proxy {
            address,
            username: username.to_owned(),
            password: password.to_owned(),
        }
    }

    /// Whether the browser process is alive: it holds an exclusive lock on
    /// `alive` until it ends, so the lock cannot be taken while it runs.
    /// Call it after [`FakeBrowser::started`].
    pub fn is_running(&self) -> bool {
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("alive"))
            .unwrap();
        match file.try_lock() {
            Ok(()) => false,
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(error)) => panic!("cannot probe the browser: {error}"),
        }
    }

    /// Waits until the browser process is gone.
    pub async fn ended(&self) {
        wait::until("the fake browser to end", || !self.is_running()).await;
    }

    /// Tells the browser to exit with `status`, as when the user closes
    /// it.
    pub fn quit(&self, status: u8) {
        let partial = self.dir.join("quit.partial");
        fs::write(&partial, status.to_string()).unwrap();
        fs::rename(partial, self.dir.join("quit")).unwrap();
    }

    /// Waits for the late writer (see [`Behavior::late_write`]) to have
    /// written into the profile.
    pub async fn late_write(&self) {
        let late = self.dir.join("late");
        wait::until("the late writer", || late.is_file()).await;
        assert_eq!(
            fs::read_to_string(&late).unwrap(),
            "written",
            "the late writer could not write into the profile"
        );
    }
}
