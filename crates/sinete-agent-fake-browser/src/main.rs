//! A stand-in for the isolated browser, for the agent's tests.
//!
//! Tests copy this executable into a directory of their own and hand the copy
//! to the agent as the browser. Everything the helper needs from the test is
//! read from that directory, next to the executable:
//!
//! - `behavior`: optional lines, each one of `hold` (keep a file open inside
//!   the profile, exclusively on Windows), `late` (start a process that
//!   writes into the profile after this one is gone, like Chromium's
//!   helpers) and `exit` (exit successfully right after starting).
//! - `quit`: when this file appears, the helper exits with the status it
//!   holds (a decimal number, `0` when empty).
//!
//! The helper writes, also there: `argv` (the arguments, one per line),
//! `pid` (its process id, written last, so that its presence means the
//! helper is up) and `late` (written by the late writer: `written` or `failed`). It holds an
//! exclusive lock on `alive` for as long as it runs, which is how a test
//! tells that it is running on every system without `unsafe` code.
//!
//! On Unix it also answers the agent's `--remote-debugging-pipe` (see
//! `pipe.rs`) and leaves `proxy-credential` (user name and password, one per
//! line) or `proxy-error` next to the executable. It stops
//! by itself after three minutes so that a failed test leaves nothing behind.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::{self, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use std::{env, io, thread};

// The agent's control channel on Unix, in a file of its own that is part of
// this one (see the file's header).
#[cfg(unix)]
include!("pipe.rs");

/// First argument of the process that writes into the profile late.
const LATE_WRITER: &str = "--sinete-late-writer";
/// First argument of the short-lived process that starts the late writer, so
/// that the writer is not a child of the browser: it outlives the browser
/// even when the agent ends the browser's whole process tree, as a helper
/// that detached itself does.
const LATE_SPAWNER: &str = "--sinete-late-spawner";
/// The longest the helper lives without being told to stop.
const LIFETIME: Duration = Duration::from_secs(180);
/// How often the helper looks for `quit`.
const POLL: Duration = Duration::from_millis(20);
/// How long the late writer keeps trying to write into the profile.
const WRITE_ATTEMPTS: Duration = Duration::from_secs(5);
/// Exit status when the helper itself fails.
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
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|first| first == LATE_SPAWNER) {
        let profile = arguments
            .get(1)
            .ok_or_else(|| io::Error::other("no profile for the late spawner"))?;
        Command::new(&executable)
            .arg(LATE_WRITER)
            .arg(profile)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        return Ok(0);
    }
    if arguments.first().is_some_and(|first| first == LATE_WRITER) {
        let profile = arguments
            .get(1)
            .ok_or_else(|| io::Error::other("no profile for the late writer"))?;
        return write_late(&dir, Path::new(profile));
    }

    let behavior = fs::read_to_string(dir.join("behavior")).unwrap_or_default();
    let has = |flag: &str| behavior.lines().any(|line| line.trim() == flag);
    // Held until the process ends.
    let _alive = lock(&dir.join("alive"))?;
    let _parent_alive = lock(&dir.join("parent-alive"))?;
    let profile = arguments.iter().find_map(|argument| {
        argument
            .to_str()?
            .strip_prefix("--user-data-dir=")
            .map(PathBuf::from)
    });
    let _held = match (&profile, has("hold")) {
        (Some(profile), true) => Some(hold(profile)?),
        _ => None,
    };
    if let (Some(profile), true) = (&profile, has("late")) {
        Command::new(&executable)
            .arg(LATE_SPAWNER)
            .arg(profile)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?
            .wait()?;
    }
    let lines: Vec<String> = arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    publish(&dir.join("argv"), lines.join("\n").as_bytes())?;
    if has("exit") {
        publish(&dir.join("pid"), process::id().to_string().as_bytes())?;
        return Ok(0);
    }
    // The agent's control channel, where the system has one (see `pipe`).
    #[cfg(unix)]
    start(&dir, &lines);
    publish(&dir.join("pid"), process::id().to_string().as_bytes())?;
    let started = Instant::now();
    while started.elapsed() < LIFETIME {
        if let Ok(status) = fs::read_to_string(dir.join("quit")) {
            return Ok(status.trim().parse().unwrap_or(0));
        }
        thread::sleep(POLL);
    }
    Ok(0)
}

/// Opens `path` and takes an exclusive lock on it, waiting if need be.
fn lock(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.lock()?;
    Ok(file)
}

/// Creates a file inside the profile and keeps it open. On Windows it is
/// opened without sharing, so that removing it fails until this process
/// ends, as it does while Chromium has a profile file open.
fn hold(profile: &Path) -> io::Result<File> {
    let dir = profile.join("Default");
    fs::create_dir_all(&dir)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    options.open(dir.join("Cookies"))
}

/// Writes `contents` to `path` so that the file never shows half written.
fn publish(path: &Path, contents: &[u8]) -> io::Result<()> {
    let partial = path.with_extension("partial");
    fs::write(&partial, contents)?;
    fs::rename(partial, path)
}

/// The late writer: waits until the browser process is gone (its `alive`
/// lock is released), then writes into the profile and leaves `late`.
fn write_late(dir: &Path, profile: &Path) -> io::Result<u8> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("parent-alive"))?;
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(error),
        }
        if started.elapsed() > LIFETIME {
            return Ok(0);
        }
        thread::sleep(Duration::from_millis(5));
    }
    // The agent may be removing the profile at this very moment, and a
    // removal in between creating the directory and writing the file makes
    // the write fail: try again until the write lands. `late` says how it
    // went, so that a test never waits for a file that cannot come.
    let preferences = profile.join("Default");
    let deadline = Instant::now() + WRITE_ATTEMPTS;
    let mut written = false;
    while !written && Instant::now() < deadline {
        written = fs::create_dir_all(&preferences)
            .and_then(|()| fs::write(preferences.join("Preferences"), b"{}"))
            .is_ok();
        if !written {
            thread::sleep(Duration::from_millis(5));
        }
    }
    publish(
        &dir.join("late"),
        if written {
            &b"written"[..]
        } else {
            &b"failed"[..]
        },
    )?;
    Ok(0)
}
