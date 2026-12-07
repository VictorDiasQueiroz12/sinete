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
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

/// First argument that makes `sinete-agent` act as the launcher. The rest
/// are the browser's path and arguments.
pub const LAUNCHER_FLAG: &str = "--sinete-browser-launcher";

/// Runs as the launcher: starts the browser (the first of `arguments`, with
/// the rest as its arguments) with the pipe this process holds as standard
/// input and output, and returns the browser's exit status. On systems
/// other than Windows there is no launcher and this fails.
///
/// It is not a general program runner: it refuses unless its standard input
/// and output are not terminals (they are the control pipe), the program is
/// the absolute path of a known Chromium-family executable, and the
/// arguments carry `--remote-debugging-pipe` and the agent's temporary
/// profile (see [`check`]).
#[must_use]
pub fn run_browser_launcher(arguments: Vec<OsString>) -> ExitCode {
    let allowed = check(
        &arguments,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        &std::env::temp_dir(),
    );
    if allowed.is_err() {
        return ExitCode::FAILURE;
    }
    launch(arguments)
}

/// Executable names the launcher starts: the Chromium-compatible browsers
/// the desktop app looks for on Windows (`browser_candidates` in
/// `sinete-agent-ui`).
const BROWSER_NAMES: &[&str] = &["chrome.exe", "msedge.exe"];
/// The start of the name of the agent's temporary profile folder (see
/// `Profile::create` in the browser module).
const PROFILE_PREFIX: &str = "sinete-browser-";
const PROFILE_FLAG: &str = "--user-data-dir=";
const PIPE_FLAG: &str = "--remote-debugging-pipe";
const IO_PIPES_FLAG: &str = "--remote-debugging-io-pipes";

/// Why the launcher refuses an invocation.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// Standard input or output is a terminal, not the control pipe.
    Terminal,
    /// No program was given.
    NoProgram,
    /// The program is not an absolute path.
    NotAbsolute,
    /// The program's file name is not a known browser's.
    UnknownBrowser,
    /// `--remote-debugging-pipe` is missing, or the caller already chose
    /// the pipe's handles (only the launcher does).
    PipeFlag,
    /// No `--user-data-dir` naming a temporary profile of the agent.
    Profile,
}

/// Decides whether the launcher may start `arguments` (the program first):
/// standard input and output must not be terminals; the program must be an
/// absolute path whose file name is a known browser; the arguments must
/// include `--remote-debugging-pipe` (and not `--remote-debugging-io-pipes`,
/// which the launcher adds) and a `--user-data-dir` that is a folder of the
/// agent's temporary profiles directly in `temp_dir`.
fn check(
    arguments: &[OsString],
    stdin_is_terminal: bool,
    stdout_is_terminal: bool,
    temp_dir: &Path,
) -> Result<(), Refusal> {
    if stdin_is_terminal || stdout_is_terminal {
        return Err(Refusal::Terminal);
    }
    let (program, rest) = arguments.split_first().ok_or(Refusal::NoProgram)?;
    let program = Path::new(program);
    if !program.is_absolute() {
        return Err(Refusal::NotAbsolute);
    }
    let known = program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| BROWSER_NAMES.iter().any(|b| b.eq_ignore_ascii_case(name)));
    if !known {
        return Err(Refusal::UnknownBrowser);
    }
    let text = |argument: &OsString| argument.to_str().map(str::to_owned);
    let rest: Vec<String> = rest.iter().filter_map(text).collect();
    if !rest.iter().any(|argument| argument == PIPE_FLAG)
        || rest
            .iter()
            .any(|argument| argument.starts_with(IO_PIPES_FLAG))
    {
        return Err(Refusal::PipeFlag);
    }
    let profile = rest
        .iter()
        .find_map(|argument| argument.strip_prefix(PROFILE_FLAG))
        .map(Path::new)
        .is_some_and(|profile| {
            profile.parent() == Some(temp_dir)
                && profile
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.len() > PROFILE_PREFIX.len() && name.starts_with(PROFILE_PREFIX)
                    })
        });
    if !profile {
        return Err(Refusal::Profile);
    }
    Ok(())
}

#[cfg(not(windows))]
fn launch(_arguments: Vec<OsString>) -> ExitCode {
    ExitCode::FAILURE
}

#[cfg(windows)]
fn launch(arguments: Vec<OsString>) -> ExitCode {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};

    let mut arguments = arguments.into_iter();
    let Some(browser) = arguments.next() else {
        return ExitCode::FAILURE;
    };
    let number = |handle: *mut std::ffi::c_void| u32::try_from(handle as usize).ok();
    let (Some(read), Some(write)) = (
        number(io::stdin().as_raw_handle()),
        number(io::stdout().as_raw_handle()),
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

/// Where the launcher executable may be, given the running program:
/// `sinete-agent.exe` next to it. Only a program that runs from a build
/// tool's `deps` directory (a test) may also use its parent, where the build
/// puts `sinete-agent.exe`; an installed program never looks outside its own
/// folder.
#[cfg(any(windows, test))]
fn launcher_candidates(current: &Path) -> Vec<std::path::PathBuf> {
    let Some(directory) = current.parent() else {
        return Vec::new();
    };
    let mut candidates = vec![directory.join("sinete-agent.exe")];
    if directory.file_name().is_some_and(|name| name == "deps")
        && let Some(parent) = directory.parent()
    {
        candidates.push(parent.join("sinete-agent.exe"));
    }
    candidates
}

/// The executable that acts as the launcher (see [`launcher_candidates`]).
#[cfg(windows)]
pub(super) fn executable() -> Result<std::path::PathBuf, super::Error> {
    let current = std::env::current_exe().map_err(|_| super::Error::Browser)?;
    launcher_candidates(&current)
        .into_iter()
        .find(|candidate| {
            std::fs::symlink_metadata(candidate)
                .is_ok_and(|metadata| metadata.file_type().is_file())
        })
        .ok_or(super::Error::Browser)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn temp() -> std::path::PathBuf {
        std::env::temp_dir()
    }

    fn good() -> Vec<OsString> {
        let browser = temp().join("Chrome").join("chrome.exe");
        let profile = temp().join("sinete-browser-0123456789abcdef");
        vec![
            browser.into_os_string(),
            format!("--user-data-dir={}", profile.display()).into(),
            "--no-first-run".into(),
            "--remote-debugging-pipe".into(),
            "about:blank".into(),
        ]
    }

    #[test]
    fn the_agents_own_invocation_is_accepted() {
        assert_eq!(check(&good(), false, false, &temp()), Ok(()));
        let mut edge = good();
        edge[0] = temp().join("msedge.EXE").into_os_string();
        assert_eq!(check(&edge, false, false, &temp()), Ok(()));
    }

    #[test]
    fn a_terminal_is_refused() {
        assert_eq!(check(&good(), true, false, &temp()), Err(Refusal::Terminal));
        assert_eq!(check(&good(), false, true, &temp()), Err(Refusal::Terminal));
    }

    #[test]
    fn only_an_absolute_path_to_a_known_browser_is_run() {
        let with_program = |program: OsString| {
            let mut arguments = good();
            arguments[0] = program;
            check(&arguments, false, false, &temp())
        };
        assert_eq!(check(&[], false, false, &temp()), Err(Refusal::NoProgram));
        assert_eq!(with_program("chrome.exe".into()), Err(Refusal::NotAbsolute));
        assert_eq!(
            with_program(temp().join("cmd.exe").into_os_string()),
            Err(Refusal::UnknownBrowser)
        );
        assert_eq!(
            with_program(temp().join("notchrome.exe").into_os_string()),
            Err(Refusal::UnknownBrowser)
        );
        assert_eq!(
            with_program(temp().join("chrome.exe.bat").into_os_string()),
            Err(Refusal::UnknownBrowser)
        );
    }

    #[test]
    fn the_pipe_flag_and_the_agents_temporary_profile_are_required() {
        let without = |flag: &str| {
            let mut arguments = good();
            arguments.retain(|argument| !argument.to_string_lossy().starts_with(flag));
            check(&arguments, false, false, &temp())
        };
        assert_eq!(without("--remote-debugging-pipe"), Err(Refusal::PipeFlag));
        assert_eq!(without("--user-data-dir="), Err(Refusal::Profile));

        // The caller never picks the pipe's handles.
        let mut arguments = good();
        arguments.push("--remote-debugging-io-pipes=3,4".into());
        assert_eq!(
            check(&arguments, false, false, &temp()),
            Err(Refusal::PipeFlag)
        );

        // A profile elsewhere, or not named like the agent's.
        for profile in [
            temp().join("elsewhere").join("sinete-browser-abc"),
            temp().join("sinete-browser-"),
            temp().join("other-folder"),
            temp().join("sinete-browser-abc").join("child"),
        ] {
            let mut arguments = good();
            arguments[1] = format!("--user-data-dir={}", profile.display()).into();
            assert_eq!(
                check(&arguments, false, false, &temp()),
                Err(Refusal::Profile),
                "{}",
                profile.display()
            );
        }
        assert_eq!(
            check(&args(&["not-absolute"]), false, false, &temp()),
            Err(Refusal::NotAbsolute)
        );
    }

    #[test]
    fn the_launcher_is_looked_for_one_directory_up_only_from_a_deps_folder() {
        let at = |path: &str| launcher_candidates(Path::new(path));
        let base = temp().join("sinete-app");
        let installed = base.join("sinete-agent-ui.exe");
        assert_eq!(
            launcher_candidates(&installed),
            vec![base.join("sinete-agent.exe")]
        );
        let test = base.join("deps").join("real_browser-1234.exe");
        assert_eq!(
            launcher_candidates(&test),
            vec![
                base.join("deps").join("sinete-agent.exe"),
                base.join("sinete-agent.exe")
            ]
        );
        assert!(at("").is_empty());
    }
}
