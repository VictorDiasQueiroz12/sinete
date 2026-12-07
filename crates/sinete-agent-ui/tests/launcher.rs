//! The macOS preview launcher (`deploy/macos-preview/launch.sh`), run as the
//! real script against stand-ins for the two programs it starts. The real
//! device flow is what a plain open does; the demonstration must be asked
//! for. The script is plain bash, so this runs on any Unix system.
#![cfg(unix)]
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The bundle layout with stand-ins that record that they ran.
struct Bundle {
    dir: PathBuf,
}

impl Bundle {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("sinete-launcher-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("Contents/Resources")).unwrap();
        fs::create_dir_all(dir.join("Contents/MacOS")).unwrap();
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/macos-preview/launch.sh");
        let bundle = Self { dir };
        fs::copy(script, bundle.dir.join("Contents/Resources/launch.sh")).unwrap();
        // The app stand-in writes its arguments; the demo service stand-in
        // only says it was started.
        bundle.install(
            "sinete-agent-ui",
            "#!/bin/sh\necho \"ui $*\" > \"$(dirname \"$0\")/ran-app\"\n",
        );
        bundle.install(
            "sinete-agent",
            "#!/bin/sh\necho \"agent $*\" > \"$(dirname \"$0\")/ran-service\"\n",
        );
        bundle
    }

    fn install(&self, name: &str, text: &str) {
        let path = self.dir.join("Contents/MacOS").join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Runs the launcher with `args` and `mode` as `SINETE_PREVIEW_MODE`.
    fn run(&self, args: &[&str], mode: Option<&str>) -> Output {
        let mut command = Command::new("/bin/bash");
        command
            .arg(self.dir.join("Contents/Resources/launch.sh"))
            .args(args)
            .env_remove("SINETE_PREVIEW_MODE");
        if let Some(mode) = mode {
            command.env("SINETE_PREVIEW_MODE", mode);
        }
        command.output().unwrap()
    }

    /// What the app stand-in was started with, if it ran.
    fn app_ran(&self) -> Option<String> {
        fs::read_to_string(self.dir.join("Contents/MacOS/ran-app"))
            .ok()
            .map(|text| text.trim().to_owned())
    }

    fn service_ran(&self) -> bool {
        self.dir.join("Contents/MacOS/ran-service").exists()
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn launcher_starts_real_mode_by_default() {
    let bundle = Bundle::new("default");
    let output = bundle.run(&[], None);
    assert!(output.status.success(), "{output:?}");
    // The app alone, with no `--demo` and no demo service.
    assert_eq!(bundle.app_ran().as_deref(), Some("ui"));
    assert!(!bundle.service_ran());

    // An older Finder adds a process serial number: still the same.
    let bundle = Bundle::new("finder");
    assert!(bundle.run(&["-psn_0_12345"], None).status.success());
    assert_eq!(bundle.app_ran().as_deref(), Some("ui"));
    assert!(!bundle.service_ran());
}

#[test]
fn real_mode_chosen_by_argument_or_environment_passes_the_rest_to_the_app() {
    let bundle = Bundle::new("argument");
    assert!(
        bundle
            .run(&["--real", "--data-dir", "/some/folder"], None)
            .status
            .success()
    );
    assert_eq!(
        bundle.app_ran().as_deref(),
        Some("ui --data-dir /some/folder")
    );
    assert!(!bundle.service_ran());

    let bundle = Bundle::new("environment");
    assert!(bundle.run(&[], Some("real")).status.success());
    assert_eq!(bundle.app_ran().as_deref(), Some("ui"));
    // Both given and agreeing.
    assert!(bundle.run(&["--real"], Some("real")).status.success());
}

#[test]
fn a_choice_that_disagrees_or_is_unknown_starts_nothing() {
    for (name, args, mode) in [
        ("disagree-demo", &["--demo"][..], Some("real")),
        ("disagree-real", &["--real"][..], Some("demo")),
        ("unknown", &[][..], Some("fast")),
    ] {
        let bundle = Bundle::new(name);
        let output = bundle.run(args, mode);
        assert_eq!(output.status.code(), Some(2), "{name}: {output:?}");
        assert!(
            bundle.app_ran().is_none() && !bundle.service_ran(),
            "{name}"
        );
    }
}

#[test]
fn the_demonstration_takes_no_other_arguments() {
    let bundle = Bundle::new("demo-args");
    let output = bundle.run(&["--demo", "--data-dir", "/some/folder"], None);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(bundle.app_ran().is_none() && !bundle.service_ran());
}
