//! The agent holds no code that launches or drives a browser, or that
//! answers a proxy challenge (plan 0006, section 4.7).
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

/// Every Rust file under `dir`.
fn sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn agent_has_no_browser_launch_proxy_or_portal_request() {
    // Written in pieces so that this file does not name them whole.
    let forbidden = [
        concat!("Fetch.", "authRequired"),
        concat!("--remote-", "debugging"),
        concat!("--proxy-", "server"),
        concat!("/agent/", "portals"),
    ];
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(!files.is_empty());
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for word in forbidden {
            assert!(!text.contains(word), "{} names {word}", file.display());
        }
    }
}
