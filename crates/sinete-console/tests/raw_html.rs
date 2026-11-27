//! Unescaped HTML is confined to `src/html/trusted.rs`.
//!
//! Complements the `disallowed-types` entry in the crate's `clippy.toml`,
//! which catches `use maud::PreEscaped` and type positions but not a fully
//! qualified constructor call or a hand-written `Render` impl.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

use std::fs;
use std::path::{Path, PathBuf};

const TRUSTED: &str = "src/html/trusted.rs";
const FORBIDDEN: [&str; 3] = ["PreEscaped", "impl Render", "render_to"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn raw_html_only_in_trusted_module() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(files.len() > 5, "scan found the sources");
    let mut offenders = Vec::new();
    for file in files {
        if file == root.join(TRUSTED) {
            continue;
        }
        let text = fs::read_to_string(&file).unwrap();
        for (n, line) in text.lines().enumerate() {
            if FORBIDDEN.iter().any(|f| line.contains(f)) {
                offenders.push(format!("{}:{}: {}", file.display(), n + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "unescaped HTML outside {TRUSTED}:\n{}",
        offenders.join("\n")
    );
}
