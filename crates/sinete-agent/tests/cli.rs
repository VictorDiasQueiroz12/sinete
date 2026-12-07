//! The `sinete-agent portal` command, run as the real executable against a
//! fake Console, Edge and portal on loopback, on every operating system.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, path::Path, process::Output, process::Stdio};

use common::spec;
use sinete_agent_testkit::{console::USER_CODE, lab::Lab, secrets, wait};
use tokio::process::Command;

/// Runs `sinete-agent portal <the lab's flags> --manual-pairing <extra>` to
/// the end and returns what it wrote.
async fn portal(lab: &Lab, extra: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sinete-agent"));
    command
        .arg("portal")
        .args(lab.args())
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

// Unix only: the fake browser reaches the control pipe through /dev/fd.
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

#[tokio::test]
async fn the_portal_command_runs_from_flags_and_a_data_dir_with_no_file() {
    let lab = Lab::start(spec()).await;
    assert!(!lab.data_dir().exists(), "the folder starts empty");
    let output = portal(&lab, &[]).await;
    let shown = text(&output);
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("Portal responded with HTTP 200."), "{shown}");

    // The only things the command wrote: the Sinete's folder with the
    // stored settings, the device key and the certificate. No file for
    // a person to write exists anywhere in the lab.
    let mut names = fs::read_dir(lab.sinete_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["device-cert.pem", "device-key.pem", "site.json"]);
    let mut anywhere = vec![lab.dir().to_path_buf()];
    while let Some(dir) = anywhere.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                anywhere.push(path);
            } else {
                assert_ne!(
                    path.extension().and_then(|extension| extension.to_str()),
                    Some("toml"),
                    "{}",
                    path.display()
                );
            }
        }
    }
    secrets::assert_absent("the command's output", &shown, &lab.secrets());
}

#[tokio::test]
async fn the_lab_flags_are_hidden_but_work_and_the_address_is_required() {
    let missing = Command::new(env!("CARGO_BIN_EXE_sinete-agent"))
        .arg("portal")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(!missing.status.success());
    assert!(text(&missing).contains("--sinete"), "{}", text(&missing));
    let help = Command::new(env!("CARGO_BIN_EXE_sinete-agent"))
        .args(["portal", "--help"])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    // The usage line still names the required `--sinete`; the option list
    // must not.
    let shown = text(&help);
    let options: Vec<&str> = shown
        .lines()
        .filter(|line| line.trim_start().starts_with('-'))
        .collect();
    for hidden in ["--sinete", "--data-dir", "--extra-ca"] {
        assert!(
            !options.iter().any(|line| line.contains(hidden)),
            "{hidden} is listed: {shown}"
        );
    }
}
