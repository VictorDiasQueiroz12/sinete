//! The sample profile shipped in the Windows preview ZIP stays valid.
//!
//! `deploy/windows-preview/agent.sample.toml` has every key commented out.
//! With the comment markers removed it must parse as an agent profile (the
//! parser rejects unknown keys), name every key the profile knows, and keep
//! its Windows paths as written.

// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use sinete_agent::portal::Config;

const SAMPLE: &str = include_str!("../../../deploy/windows-preview/agent.sample.toml");

/// Every key of the profile (see the agent README).
const KEYS: [&str; 11] = [
    "console_origin",
    "console_ca",
    "edge_address",
    "edge_server_name",
    "edge_ca",
    "device_cert",
    "device_key",
    "portal_ca",
    "portal_url",
    "browser_portal_ca",
    "browser",
];

fn uncommented() -> String {
    SAMPLE
        .lines()
        .map(|line| {
            let key = line
                .strip_prefix("# ")
                .and_then(|rest| rest.split(' ').next());
            match key {
                Some(key) if KEYS.contains(&key) => line.trim_start_matches("# ").to_owned(),
                _ => line.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn scratch_file(contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sinete-sample-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("agent.toml");
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn every_key_is_commented_and_the_sample_parses_once_uncommented() {
    for key in KEYS {
        assert!(
            SAMPLE
                .lines()
                .any(|line| line.starts_with(&format!("# {key} = "))),
            "the sample lacks a commented {key}"
        );
        assert!(
            !SAMPLE
                .lines()
                .any(|line| line.starts_with(&format!("{key} = "))),
            "{key} must stay commented"
        );
    }
    // As shipped, the file holds no setting at all.
    let shipped = scratch_file(SAMPLE);
    assert!(Config::load(&shipped).is_err());

    let path = scratch_file(&uncommented());
    let config = Config::load_relative_to_file(&path).expect("the uncommented sample parses");
    assert_eq!(
        config.browser(),
        Some(Path::new(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        ))
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
