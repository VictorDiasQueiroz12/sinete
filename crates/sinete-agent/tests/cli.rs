//! The `sinete-agent pair` command, run as the real executable against a
//! fake Console on loopback, on every operating system.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, process::Output, process::Stdio};

use common::spec;
use sinete_agent_testkit::{console::USER_CODE, lab::Lab, secrets, wait};
use tokio::process::Command;

/// Runs `sinete-agent pair <the lab's flags> --manual-pairing` to the end
/// and returns what it wrote.
async fn pair(lab: &Lab) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sinete-agent"));
    command.arg("pair").args(lab.args()).arg("--manual-pairing");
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
async fn pair_prints_the_code_and_the_session_and_nothing_secret() {
    let lab = Lab::start(spec()).await;
    let output = pair(&lab).await;
    let shown = text(&output);
    assert!(output.status.success(), "{shown}");
    assert!(
        shown.contains(&format!("Compare this code in Sinete: {USER_CODE}")),
        "{shown}"
    );
    assert!(shown.contains("Session opened for computer"), "{shown}");
    secrets::assert_absent("the command's output", &shown, &lab.secrets());
}

#[tokio::test]
async fn the_pair_command_runs_from_flags_and_a_data_dir_with_no_file() {
    let lab = Lab::start(spec()).await;
    assert!(!lab.data_dir().exists(), "the folder starts empty");
    let output = pair(&lab).await;
    let shown = text(&output);
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("Session opened for computer"), "{shown}");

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
        .arg("pair")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(!missing.status.success());
    assert!(text(&missing).contains("--sinete"), "{}", text(&missing));
    let help = Command::new(env!("CARGO_BIN_EXE_sinete-agent"))
        .args(["pair", "--help"])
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
