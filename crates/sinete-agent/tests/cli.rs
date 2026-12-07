//! The `sinete-agent portal` command, run as the real executable against a
//! fake Console, Edge and portal on loopback, on every operating system.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, path::Path, process::Output, process::Stdio};

use common::spec;
use sinete_agent_testkit::{console::USER_CODE, lab::Lab, secrets, wait};
use tokio::process::Command;

/// Runs `sinete-agent portal --config <lab> --manual-pairing <extra>` to the
/// end and returns what it wrote.
async fn portal(lab: &Lab, extra: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sinete-agent"));
    command
        .arg("portal")
        .arg("--config")
        .arg(&lab.config)
        .arg("--manual-pairing");
    for argument in extra {
        command.arg(argument);
    }
    command.stdin(Stdio::null()).kill_on_drop(true);
    wait::bounded("the agent command to finish", command.output())
        .await
        .unwrap()
}

/// Everything the command printed.
fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[tokio::test]
async fn output_writes_the_portal_page_to_a_new_file_and_refuses_to_overwrite_it() {
    let lab = Lab::start(spec()).await;
    let page = lab.dir().join("page.html");

    let first = portal(&lab, &[Path::new("--output"), &page]).await;
    let shown = text(&first);
    assert!(first.status.success(), "{shown}");
    assert!(
        shown.contains(&format!("Compare this code in Sinete: {USER_CODE}")),
        "{shown}"
    );
    assert!(shown.contains("Portal responded with HTTP 200."), "{shown}");
    assert_eq!(fs::read_to_string(&page).unwrap(), lab.portal.body());
    secrets::assert_absent("the command's output", &shown, &lab.secrets());

    // The same path again: the command fails and the file is as it was.
    let second = portal(&lab, &[Path::new("--output"), &page]).await;
    let shown = text(&second);
    assert!(!second.status.success(), "{shown}");
    assert!(
        shown.contains("cannot write the output file or terminal"),
        "{shown}"
    );
    assert_eq!(fs::read_to_string(&page).unwrap(), lab.portal.body());
    secrets::assert_absent("the command's output", &shown, &lab.secrets());
    assert_eq!(lab.edge.seen().len(), 2, "each run asked for the page once");
}

// Unix only until the Windows browser pipe exists: the engine starts no
// browser on Windows.
#[cfg(unix)]
#[tokio::test]
async fn browser_mode_needs_no_terminal_and_prints_no_password() {
    let mut spec = spec();
    // A browser that exits at once, so that the command ends by itself.
    spec.browser = sinete_agent_testkit::browser::Behavior {
        exit_at_once: true,
        ..Default::default()
    };
    let lab = Lab::start(spec).await;
    // No terminal: standard input is null and the output is captured.
    let output = portal(&lab, &[Path::new("--browser"), lab.browser.path()]).await;
    let shown = text(&output);
    assert!(output.status.success(), "{shown}");
    assert!(
        lab.browser.dir().join("pid").exists(),
        "the browser was not started"
    );
    // Nobody types a proxy password, so the command says nothing about one.
    let lower = shown.to_lowercase();
    assert!(
        !lower.contains("password") && !lower.contains("prompt"),
        "{shown}"
    );
    secrets::assert_absent("the command's output", &shown, &lab.secrets());
}
