//! The Windows end of the browser's control pipe.
//!
//! Chromium on Windows takes its `--remote-debugging-pipe` as two handle
//! numbers, `--remote-debugging-io-pipes=<read>,<write>`, that it expects to
//! have inherited at those very values (`AdoptPipes` in
//! `devtools_agent_host_impl.cc`). The standard library makes a handle
//! inheritable only inside `spawn`, so the parent cannot know the numbers.
//! A launcher can: it is started with the pipe as its standard input and
//! output, reads its own two handle numbers (`AsRawHandle`, no `unsafe`),
//! and starts the browser with them. The browser inherits both handles at
//! the same values, and the launcher waits for it.
//!
//! The launcher is the agent's own executable (`sinete-agent.exe`, which
//! ships next to the desktop app) started with [`LAUNCHER_FLAG`]. It writes
//! nothing to its standard output, which is the browser's end of the pipe.
//! The agent ends the browser by ending the launcher's process tree.

use std::ffi::OsString;
use std::process::ExitCode;

/// First argument that makes `sinete-agent` act as the launcher. The rest
/// are the browser's path and arguments.
pub const LAUNCHER_FLAG: &str = "--sinete-browser-launcher";

/// Runs as the launcher: starts the browser (the first of `arguments`, with
/// the rest as its arguments) with the pipe this process holds as standard
/// input and output, and returns the browser's exit status. On systems
/// other than Windows there is no launcher and this fails.
#[must_use]
pub fn run_browser_launcher(arguments: Vec<OsString>) -> ExitCode {
    launch(arguments)
}

#[cfg(not(windows))]
fn launch(_arguments: Vec<OsString>) -> ExitCode {
    ExitCode::FAILURE
}

#[cfg(windows)]
fn launch(arguments: Vec<OsString>) -> ExitCode {
    use std::io::{stdin, stdout};
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};

    let mut arguments = arguments.into_iter();
    let Some(browser) = arguments.next() else {
        return ExitCode::FAILURE;
    };
    let number = |handle: *mut std::ffi::c_void| u32::try_from(handle as usize).ok();
    let (Some(read), Some(write)) = (
        number(stdin().as_raw_handle()),
        number(stdout().as_raw_handle()),
    ) else {
        return ExitCode::FAILURE;
    };
    let status = Command::new(browser)
        .arg(format!("--remote-debugging-io-pipes={read},{write}"))
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// The executable that acts as the launcher: `sinete-agent.exe` in the
/// directory of the running program or, for programs the build tool puts in
/// a `deps` directory, in its parent.
#[cfg(windows)]
pub(super) fn executable() -> Result<std::path::PathBuf, super::Error> {
    let current = std::env::current_exe().map_err(|_| super::Error::Browser)?;
    let directory = current.parent().ok_or(super::Error::Browser)?;
    [Some(directory), directory.parent()]
        .into_iter()
        .flatten()
        .map(|dir| dir.join("sinete-agent.exe"))
        .find(|candidate| candidate.is_file())
        .ok_or(super::Error::Browser)
}
