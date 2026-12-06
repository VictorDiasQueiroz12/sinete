//! Guards on how the console builds HTML.
//!
//! Pages are written with `maud`, which escapes every interpolated value.
//! Unescaped HTML (`PreEscaped`, a hand-written `Render` impl) would bypass
//! that, so it may not appear anywhere in `src/` unless its file is added to
//! `TRUSTED` in the same change, with a reviewer who reads that file. The
//! `Content-Security-Policy` also forbids inline code at runtime; the second
//! test keeps `style` attributes and event handlers out of the templates that
//! no unit test can render without a database.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

use std::fs;
use std::path::{Path, PathBuf};

/// Source files (relative to the crate root) allowed to emit unescaped HTML.
/// None today.
const TRUSTED: [&str; 0] = [];

/// Spellings through which `maud` lets text skip escaping.
const RAW_HTML: [&str; 4] = ["PreEscaped", "impl Render", "maud::Render", "render_to"];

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

fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(files.len() > 10, "the scan found the sources");
    files
        .into_iter()
        .map(|file| {
            let name = file
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (name, fs::read_to_string(&file).unwrap())
        })
        .collect()
}

/// The lines of `text` that spell one of `needles`.
fn lines_with<'a>(text: &'a str, needles: &[&str]) -> Vec<(usize, &'a str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| needles.iter().any(|needle| line.contains(needle)))
        .map(|(number, line)| (number + 1, line.trim()))
        .collect()
}

#[test]
fn unescaped_html_stays_out_of_the_console() {
    let mut offenders = Vec::new();
    for (name, text) in sources() {
        if TRUSTED.contains(&name.as_str()) {
            continue;
        }
        for (number, line) in lines_with(&text, &RAW_HTML) {
            offenders.push(format!("{name}:{number}: {line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "unescaped HTML outside the trusted files:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_raw_html_scan_finds_what_it_looks_for() {
    let sample = "use maud::PreEscaped;\nlet x = maud::PreEscaped(s);\nimpl Render for X {}\nplain";
    assert_eq!(lines_with(sample, &RAW_HTML).len(), 3);
    assert!(lines_with("html! { p { (name) } }", &RAW_HTML).is_empty());
}

/// Template source before its unit tests: attribute syntax of `maud`
/// (`style="..."`, `onclick=...`) that the rendered-page tests cannot reach.
#[test]
fn templates_have_no_style_attributes_or_event_handlers() {
    let handler = |line: &str| {
        line.match_indices(" on").any(|(at, _)| {
            let name: String = line[at + 1..]
                .chars()
                .take_while(char::is_ascii_lowercase)
                .collect();
            name.len() > 2 && line[at + 1 + name.len()..].starts_with('=')
        })
    };
    let mut offenders = Vec::new();
    let mut templates = 0;
    for (name, text) in sources() {
        if !text.contains("html! {") {
            continue;
        }
        templates += 1;
        let template = text.split("#[cfg(test)]").next().unwrap();
        for (number, line) in template.lines().enumerate() {
            if line.contains(" style=") || line.contains("(style=") || handler(line) {
                offenders.push(format!("{name}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    assert!(templates >= 7, "the scan found the templates");
    assert!(
        offenders.is_empty(),
        "inline style or event handler in a template:\n{}",
        offenders.join("\n")
    );
    assert!(handler("button onclick=(x)") && !handler("button class=(x) once"));
}
