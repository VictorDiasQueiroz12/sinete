//! Ratchets for the parts of the Google Rust Style Guide that rustfmt and
//! clippy do not enforce on stable.
//!
//! Five source scans run over the Rust files of every workspace crate. Each
//! rule has a table of today's violations in `style/allow.rs`, per file, and
//! the test fails in both directions:
//!
//! - a file with more violations than its entry (or an unlisted file with
//!   any) fails: fix the code, do not edit the table;
//! - a file with fewer violations than its entry fails too, until the entry is
//!   lowered or removed, so a cleaned file cannot regress and the tables only
//!   shrink. The failure message prints the entry to write.
//!
//! The rules:
//!
//! 1. Nested `use` (see [`nested_uses`]): no `::` inside the braces of a
//!    `use` statement; one statement imports from one module.
//! 2. Items in non-leaf modules (see [`item_lines`]): a module that declares
//!    child modules holds only declarations and re-exports.
//! 3. Glob imports (see [`glob_imports`]): none, except `use super::*` in test
//!    code, `use Enum::*`, and `pub use child::*` next to `mod child;`.
//! 4. Free functions imported by name and called bare (see
//!    [`bare_function_calls`]): call them through their module, except the
//!    framework constructors on [`FUNCTION_EXEMPT`].
//! 5. Uppercase hex literals (see [`uppercase_hex_literals`]): `0xff`, not
//!    `0xFF`.
//!
//! What counts as non-test code follows `boundaries.rs`: files under a
//! `tests/` directory, named `tests.rs` or ending in `_tests.rs` are test
//! code, as are the bodies of `#[cfg(test)]` items and comment lines (see
//! [`code_lines`], a copy of its `non_test_lines`). Two additions, because the
//! tree splits its test modules into files: a directory whose name ends in
//! `_tests` and the support files `testing.rs`, `test_support.rs` and
//! `*_test_support.rs` are test code as well. Non-test code needs a `/src/`
//! component in its path, so build scripts and `crates/db-tests-build.rs` are
//! out. The test support crates (`sinete-agent-testkit`,
//! `sinete-agent-fake-browser`) are scanned like any other crate. Only the
//! glob rule also reads test code, since it is about what test code may
//! import.
//!
//! The scans are line based and regex free, like the ones in `boundaries.rs`.
//! Each states its known false positives and misses on its function.

#[path = "style/allow.rs"]
mod allow;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Module files that declare child modules and are kept as they are, with the
/// reason. They are not counted by the item rule.
const ITEM_EXEMPT: &[(&str, &str)] = &[
    (
        "crates/sinete-agent-ui/src/main.rs",
        "binary root: declares the modules and holds `main`, as the guide tolerates",
    ),
    (
        "crates/sinete-db/src/lib.rs",
        "one line of glue next to the module declarations",
    ),
];

// ---------------------------------------------------------------------------
// Shared helpers (the first three mirror `boundaries.rs`).
// ---------------------------------------------------------------------------

/// Whether `path` (relative to the repository root, `/` separated) is test
/// code: under a `tests/` directory, named `tests.rs`, ending in `_tests.rs`,
/// under a directory ending in `_tests`, or a test support file.
fn is_test_file(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let name = parts.last().copied().unwrap_or(path);
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    let directories = &parts[..parts.len().saturating_sub(1)];
    parts.contains(&"tests")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || directories.iter().any(|part| part.ends_with("_tests"))
        || stem == "testing"
        || stem == "test_support"
        || stem.ends_with("_test_support")
}

/// Whether `path` is non-test source: under a `src/` directory and not test
/// code.
fn is_source(path: &str) -> bool {
    path.contains("/src/") && !is_test_file(path)
}

/// Collects every `.rs` file under `dir`, skipping `target` and hidden
/// directories.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out)?;
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// A line of code, with whether it sits inside a `#[cfg(test)]` item.
struct Line<'a> {
    text: &'a str,
    in_test: bool,
}

/// The lines of `contents` without comment lines, each marked as test code or
/// not.
///
/// Heuristic, line based, the same as `non_test_lines` in `boundaries.rs`: a
/// line starting with `#[cfg(test)]` or `#[cfg(all(test` marks the item that
/// follows as test code, up to the matching closing brace (counted per line,
/// so a brace inside a string or comment can fool it) or up to a `;` for a
/// `mod x;` item. Lines whose first characters are `//` are dropped, so doc
/// text may name anything.
fn code_lines(contents: &str) -> Vec<Line<'_>> {
    let mut lines = Vec::new();
    let mut pending_attr = false;
    let mut depth: usize = 0;
    for text in contents.lines() {
        let trimmed = text.trim_start();
        let in_test = if depth > 0 {
            depth = (depth + text.matches('{').count()).saturating_sub(text.matches('}').count());
            true
        } else if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test") {
            pending_attr = true;
            true
        } else if pending_attr {
            if !(trimmed.starts_with("#[") || trimmed.is_empty()) {
                let opens = text.matches('{').count();
                let closes = text.matches('}').count();
                if opens == 0 {
                    if trimmed.ends_with(';') {
                        pending_attr = false;
                    }
                } else {
                    pending_attr = false;
                    depth = opens.saturating_sub(closes);
                }
            }
            true
        } else {
            false
        };
        if !trimmed.starts_with("//") {
            lines.push(Line { text, in_test });
        }
    }
    lines
}

/// The non-test code lines of `contents`.
fn non_test_lines(contents: &str) -> Vec<Line<'_>> {
    code_lines(contents)
        .into_iter()
        .filter(|line| !line.in_test)
        .collect()
}

/// A `use` statement, joined on one line.
struct Use {
    text: String,
    /// Whether its first line is test code.
    in_test: bool,
}

/// `text` without a leading `pub`, `pub(crate)`, `pub(super)` or `pub(in ..)`.
fn strip_visibility(text: &str) -> &str {
    let Some(rest) = text.strip_prefix("pub") else {
        return text;
    };
    if let Some(after) = rest.strip_prefix(' ') {
        return after.trim_start();
    }
    if rest.starts_with('(')
        && let Some(end) = rest.find(')')
    {
        return rest[end + 1..].trim_start();
    }
    text
}

/// The `use` statements of `lines`, and for each line whether it belongs to
/// one. A statement starts at a line whose first token (after the visibility)
/// is `use` and runs to the line with its `;`. A trailing `//` comment is
/// dropped. Known misses: a `use` that follows an attribute on the same line,
/// and a `use` inside a multi-line string or a block comment, which would be
/// read as code.
fn scan_uses(lines: &[Line<'_>]) -> (Vec<Use>, Vec<bool>) {
    let mut statements = Vec::new();
    let mut in_use = vec![false; lines.len()];
    let mut current: Option<Use> = None;
    for (at, line) in lines.iter().enumerate() {
        let code = line.text.split("//").next().unwrap_or("").trim();
        if current.is_none() {
            if !strip_visibility(code).starts_with("use ") {
                continue;
            }
            current = Some(Use {
                text: String::new(),
                in_test: line.in_test,
            });
        }
        in_use[at] = true;
        if let Some(statement) = current.as_mut() {
            statement.text.push_str(code);
            statement.text.push(' ');
        }
        if code.contains(';')
            && let Some(done) = current.take()
        {
            statements.push(done);
        }
    }
    (statements, in_use)
}

/// Whether `text` is an out-of-line module declaration, `mod name;`, with any
/// visibility.
fn is_mod_declaration(text: &str) -> bool {
    let rest = strip_visibility(text);
    rest.starts_with("mod ") && rest.trim_end().ends_with(';')
}

/// Whether `line` is an attribute line.
fn is_attribute(line: &str) -> bool {
    line.starts_with("#[") || line.starts_with("#![")
}

// ---------------------------------------------------------------------------
// Rule 1: nested `use`.
// ---------------------------------------------------------------------------

/// Whether a `::` appears inside braces in `statement`.
fn has_nested_path(statement: &str) -> bool {
    let mut depth: usize = 0;
    let mut previous = ' ';
    for c in statement.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ':' if depth > 0 && previous == ':' => return true,
            _ => {}
        }
        previous = c;
    }
    false
}

/// The number of non-test `use` statements in `contents`, the text of the file
/// at `path` (relative to the repository root, `/` separated), that have a
/// `::` inside their braces, such as `use std::{io::Read, fs};`.
///
/// Zero for test code. Known misses: `use` statements inside macro bodies
/// that do not start a line.
fn nested_uses(path: &str, contents: &str) -> usize {
    if !is_source(path) {
        return 0;
    }
    let (statements, _) = scan_uses(&non_test_lines(contents));
    statements
        .iter()
        .filter(|statement| has_nested_path(&statement.text))
        .count()
}

// ---------------------------------------------------------------------------
// Rule 2: items in non-leaf modules.
// ---------------------------------------------------------------------------

/// The number of item lines of the non-test code in `contents`, the text of
/// the file at `path`, when the file is a non-leaf module: it declares at
/// least one child module with `mod name;`.
///
/// Item lines are the non-blank lines that are not part of a `use` statement
/// (re-exports included), not a `mod name;` declaration and not an attribute
/// line. Everything else counts, closing braces included, so the number is a
/// size, not a count of items. Zero for leaf modules, test code and the
/// [`ITEM_EXEMPT`] files. Known false positives: the continuation lines of a
/// multi-line attribute count; an inline `mod name { .. }` counts with its
/// body. Known misses: a non-leaf module whose children are all inline.
fn item_lines(path: &str, contents: &str) -> usize {
    if !is_source(path) || ITEM_EXEMPT.iter().any(|(exempt, _)| *exempt == path) {
        return 0;
    }
    let lines = non_test_lines(contents);
    if !lines
        .iter()
        .any(|line| is_mod_declaration(line.text.trim()))
    {
        return 0;
    }
    let (_, in_use) = scan_uses(&lines);
    lines
        .iter()
        .zip(in_use)
        .filter(|&(line, in_use)| {
            let text = line.text.trim();
            !in_use && !text.is_empty() && !is_mod_declaration(text) && !is_attribute(text)
        })
        .count()
}

// ---------------------------------------------------------------------------
// Rule 3: glob imports.
// ---------------------------------------------------------------------------

/// Whether the glob import `statement` is one the guide allows: a glob from
/// `super` in test code, `use Enum::*` (a single path segment starting with an
/// uppercase letter, or `Self`), or `pub use child::*` with a `mod child;` in
/// the same file (`modules` holds the names of those).
fn glob_is_allowed(statement: &Use, test_code: bool, modules: &[&str]) -> bool {
    let text = statement.text.trim();
    let body = strip_visibility(text);
    let public = body.len() != text.len();
    let body = body
        .strip_prefix("use ")
        .unwrap_or(body)
        .trim()
        .trim_end_matches(';')
        .trim();
    if test_code && body.starts_with("super::") {
        return true;
    }
    let Some(segment) = body.strip_suffix("::*") else {
        return false;
    };
    let single = segment
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !single {
        return false;
    }
    segment.starts_with(|c: char| c.is_ascii_uppercase()) || (public && modules.contains(&segment))
}

/// The number of glob imports in `contents`, the text of the file at `path`,
/// that are not allowed: any `*` in a `use` statement, except `use super::*`
/// (also `use super::{.., *}`) in test code, `use Enum::*` and `pub use
/// child::*` in a file that declares `mod child;`. This is the only scan that
/// reads test code, too. Known false positives: `use Name::*` is allowed for
/// any capitalized `Name`, not only for the enum whose method it sits in (a
/// miss, then); a `mod child;` in a `#[cfg(test)]` item does not count.
fn glob_imports(path: &str, contents: &str) -> usize {
    let lines = code_lines(contents);
    let modules: Vec<&str> = lines
        .iter()
        .filter(|line| !line.in_test)
        .map(|line| strip_visibility(line.text.trim()))
        .filter(|text| is_mod_declaration(text))
        .filter_map(|text| text.strip_prefix("mod "))
        .map(|name| name.trim().trim_end_matches(';').trim())
        .collect();
    let (statements, _) = scan_uses(&lines);
    statements
        .iter()
        .filter(|statement| statement.text.contains('*'))
        .filter(|statement| {
            let test_code = is_test_file(path) || statement.in_test;
            !glob_is_allowed(statement, test_code, &modules)
        })
        .count()
}

// ---------------------------------------------------------------------------
// Rule 4: free functions imported by name and called bare.
// ---------------------------------------------------------------------------

/// Words that are not names in a `use` statement.
const USE_KEYWORDS: &[&str] = &["use", "pub", "crate", "self", "super", "as", "in"];

/// Module prefixes whose functions are written bare by universal convention
/// and are not counted by the bare-call rule, with the reason. A function
/// imported from one of these modules, or from a submodule of it, is exempt;
/// the same name imported from any other module is counted.
const FUNCTION_EXEMPT: &[(&str, &str)] = &[
    (
        "axum::routing",
        "route constructors (`get`, `post`, `put`, `delete`, `patch`, `any`, `on`) are written \
         bare in every axum router",
    ),
    (
        "iced::widget",
        "widget constructors (`button`, `column`, `text`, ...) are written bare in every iced \
         view",
    ),
];

/// The full path and the name in scope of each leaf of the use tree `tree`,
/// whose leaves hang under `prefix` (empty or ending in `::`). The name is the
/// last path segment, or the alias after `as`.
fn flatten_use_tree(tree: &str, prefix: &str, out: &mut Vec<(String, String)>) {
    let mut depth: usize = 0;
    let mut start = 0;
    let mut items = Vec::new();
    for (at, c) in tree.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(&tree[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    items.push(&tree[start..]);
    for item in items.into_iter().map(str::trim).filter(|i| !i.is_empty()) {
        if let (Some(open), Some(close)) = (item.find('{'), item.rfind('}'))
            && open < close
        {
            let head = item[..open].trim().trim_end_matches("::");
            flatten_use_tree(&item[open + 1..close], &format!("{prefix}{head}::"), out);
            continue;
        }
        let (path, alias) = match item.split_once(" as ") {
            Some((path, alias)) => (path.trim(), Some(alias.trim())),
            None => (item, None),
        };
        let name = alias.unwrap_or_else(|| path.rsplit("::").next().unwrap_or(path));
        out.push((format!("{prefix}{path}"), name.to_string()));
    }
}

/// Whether the function imported from `path` is on [`FUNCTION_EXEMPT`].
fn is_exempt_function(path: &str) -> bool {
    FUNCTION_EXEMPT.iter().any(|(module, _)| {
        path.strip_prefix(module)
            .is_some_and(|rest| rest.starts_with("::"))
    })
}

/// The lowercase names a `use` statement brings into scope: its last path
/// segments, or the alias after `as`, except the ones imported from a
/// [`FUNCTION_EXEMPT`] module. Modules are in the list too, as a module and a
/// function look alike in a `use`; the call check tells them apart, since
/// nothing calls a module.
fn imported_names(statement: &str) -> Vec<String> {
    let rest = strip_visibility(statement.trim());
    let rest = rest.strip_prefix("use ").unwrap_or(rest);
    let rest = rest.trim().trim_end_matches(';').trim();
    let mut leaves = Vec::new();
    flatten_use_tree(rest, "", &mut leaves);
    leaves
        .into_iter()
        .filter(|(_, name)| {
            !USE_KEYWORDS.contains(&name.as_str())
                && name.starts_with(|c: char| c.is_ascii_lowercase())
        })
        .filter(|(path, _)| !is_exempt_function(path))
        .map(|(_, name)| name)
        .collect()
}

/// The number of calls of the bare function `name` in `line`: not a path
/// segment, a method or a definition.
fn bare_calls(line: &str, name: &str) -> usize {
    let call = format!("{name}(");
    line.match_indices(&call)
        .filter(|(at, _)| {
            let before = &line[..*at];
            let last = before.chars().next_back();
            !last.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '.'))
                && !before.trim_end().ends_with("fn")
        })
        .count()
}

/// The number of calls, in the non-test code of `contents` (the text of the
/// file at `path`), of a function that the same file imports by name, such as
/// `use std::mem::swap;` and then `swap(a, b)`; the guide wants `mem::swap`.
///
/// A name imported in the file counts as a function when it is called bare
/// somewhere in the file: not after `::` or `.`, not after `fn`, not on an
/// attribute line. Known false positives: a local variable or closure with the
/// same name as an import in the file; a function-like attribute written
/// after other tokens on its line. Known misses: functions called with a
/// turbofish (`name::<T>(..)`), functions passed as values (`map(name)`),
/// functions brought in by a glob, an import in test code called from non-test
/// code (impossible) and macro-generated calls. Functions imported from a
/// module on [`FUNCTION_EXEMPT`] (iced widget and axum route constructors) are
/// not counted.
fn bare_function_calls(path: &str, contents: &str) -> usize {
    if !is_source(path) {
        return 0;
    }
    let lines = non_test_lines(contents);
    let (statements, in_use) = scan_uses(&lines);
    let names: BTreeSet<String> = statements
        .iter()
        .flat_map(|statement| imported_names(&statement.text))
        .collect();
    lines
        .iter()
        .zip(in_use)
        .filter(|&(line, in_use)| !in_use && !is_attribute(line.text.trim()))
        .map(|(line, _)| {
            names
                .iter()
                .map(|name| bare_calls(line.text, name))
                .sum::<usize>()
        })
        .sum()
}

// ---------------------------------------------------------------------------
// Rule 5: uppercase hex literals.
// ---------------------------------------------------------------------------

/// `line` without a trailing `//` comment (one that follows an even number of
/// quotes).
fn without_trailing_comment(line: &str) -> &str {
    let mut from = 0;
    while let Some(offset) = line[from..].find("//") {
        let at = from + offset;
        if line[..at].matches('"').count().is_multiple_of(2) {
            return &line[..at];
        }
        from = at + 1;
    }
    line
}

/// The number of hex literals in `line` with an uppercase digit.
fn uppercase_hex_in_line(line: &str) -> usize {
    line.match_indices("0x")
        .filter(|(at, _)| {
            let before = line[..*at].chars().next_back();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && line[at + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit() || *c == '_')
                    .any(|c| c.is_ascii_uppercase())
        })
        .count()
}

/// The number of hex literals with an uppercase digit (`0xFF`, `0xDEAD_beef`)
/// in the non-test code of `contents`, the text of the file at `path`. The
/// digits are read up to the first character that is not a hex digit or `_`,
/// so a suffix such as `u8` is not part of the number. Known false positives:
/// `0x` followed by uppercase digits inside a string literal (the scan does
/// not parse strings); a trailing `//` comment is dropped only when an even
/// number of quotes precedes it. Known misses: a literal split by a macro.
fn uppercase_hex_literals(path: &str, contents: &str) -> usize {
    if !is_source(path) {
        return 0;
    }
    non_test_lines(contents)
        .iter()
        .map(|line| uppercase_hex_in_line(without_trailing_comment(line.text)))
        .sum()
}

// ---------------------------------------------------------------------------
// The ratchet.
// ---------------------------------------------------------------------------

/// Compares `actual`, the violations per file, with the `allowed` table of
/// `rule` and returns one message per file that differs: more than allowed,
/// or fewer (the entry must come down).
fn ratchet(rule: &str, actual: &BTreeMap<String, usize>, allowed: &[(&str, usize)]) -> Vec<String> {
    let allowed: BTreeMap<&str, usize> = allowed.iter().copied().collect();
    let mut problems = Vec::new();
    for (path, &now) in actual {
        let most = allowed.get(path.as_str()).copied().unwrap_or(0);
        if now > most {
            problems.push(format!(
                "{rule}: {path} has {now}, the list allows {most}; fix the code, \
                 do not raise the list"
            ));
        }
    }
    for (&path, &most) in &allowed {
        let now = actual.get(path).copied().unwrap_or(0);
        if now == 0 {
            problems.push(format!(
                "{rule}: {path} is clean now; remove its entry from the list"
            ));
        } else if now < most {
            problems.push(format!(
                "{rule}: {path} went from {most} to {now}; lower its entry to \
                 (\"{path}\", {now})"
            ));
        }
    }
    problems
}

/// Whether `table` is sorted by path, without duplicates, and every count is
/// positive.
fn table_is_well_formed(table: &[(&str, usize)]) -> bool {
    table.windows(2).all(|pair| pair[0].0 < pair[1].0) && table.iter().all(|(_, count)| *count > 0)
}

#[allow(
    clippy::expect_used,
    reason = "a test helper: a missing repository root or source must fail the test"
)]
fn assert_ratchet(rule: &str, scan: fn(&str, &str) -> usize, allowed: &[(&str, usize)]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files).expect("walk crates/");
    assert!(!files.is_empty(), "no source files found under crates/");
    let mut actual = BTreeMap::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        let contents = std::fs::read_to_string(&file).expect("readable source");
        let count = scan(&relative, &contents);
        if count > 0 {
            actual.insert(relative, count);
        }
    }
    let problems = ratchet(rule, &actual, allowed);
    assert!(
        problems.is_empty(),
        "style ratchet `{rule}` (tables are in crates/sinete/tests/style/allow.rs):\n- {}",
        problems.join("\n- ")
    );
}

#[test]
fn nested_use_does_not_grow() {
    assert_ratchet("nested use", nested_uses, allow::NESTED_USE);
}

#[test]
fn items_in_non_leaf_modules_do_not_grow() {
    assert_ratchet(
        "items in non-leaf modules",
        item_lines,
        allow::NON_LEAF_ITEM_LINES,
    );
}

#[test]
fn glob_imports_do_not_grow() {
    assert_ratchet("glob imports", glob_imports, allow::GLOB_IMPORTS);
}

#[test]
fn bare_function_calls_do_not_grow() {
    assert_ratchet(
        "bare function calls",
        bare_function_calls,
        allow::BARE_CALLS,
    );
}

#[test]
fn uppercase_hex_literals_do_not_grow() {
    assert_ratchet(
        "uppercase hex literals",
        uppercase_hex_literals,
        allow::UPPERCASE_HEX,
    );
}

#[test]
fn allow_lists_are_sorted_unique_and_positive() {
    for (name, table) in [
        ("NESTED_USE", allow::NESTED_USE),
        ("NON_LEAF_ITEM_LINES", allow::NON_LEAF_ITEM_LINES),
        ("GLOB_IMPORTS", allow::GLOB_IMPORTS),
        ("BARE_CALLS", allow::BARE_CALLS),
        ("UPPERCASE_HEX", allow::UPPERCASE_HEX),
    ] {
        assert!(
            table_is_well_formed(table),
            "{name} must be sorted by path, without duplicates, with counts above zero"
        );
    }
}

#[test]
fn exempt_files_exist_and_are_sorted() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (path, reason) in ITEM_EXEMPT {
        assert!(root.join(path).is_file(), "{path} is exempt but missing");
        assert!(!reason.is_empty(), "{path} needs a reason");
    }
    assert!(ITEM_EXEMPT.windows(2).all(|pair| pair[0].0 < pair[1].0));
}

// ---------------------------------------------------------------------------
// Tests of the scanners and of the ratchet, on synthetic text.
// ---------------------------------------------------------------------------

const SRC: &str = "crates/sinete-x/src/a.rs";

#[test]
fn test_code_is_recognised_by_path() {
    for path in [
        "crates/x/tests/a.rs",
        "crates/x/src/tests.rs",
        "crates/x/src/a_tests.rs",
        "crates/x/src/login_tests/pairing.rs",
        "crates/x/src/testing.rs",
        "crates/x/src/test_support.rs",
        "crates/x/src/web_test_support.rs",
    ] {
        assert!(is_test_file(path), "{path}");
        assert!(!is_source(path), "{path}");
    }
    for path in [
        "crates/x/src/a.rs",
        "crates/x/src/latest.rs",
        "crates/x/build.rs",
    ] {
        assert!(!is_test_file(path), "{path}");
    }
    assert!(is_source("crates/x/src/a/b.rs"));
    assert!(!is_source("crates/x/build.rs"));
    assert!(!is_source("crates/db-tests-build.rs"));
}

#[test]
fn nested_use_is_counted() {
    for src in [
        "use std::{io::Read, fs};\n",
        "use std::{\n    fs,\n    io::{self, Read},\n};\n",
        "pub use a::{b, c::d};\n",
        "pub(crate) use a::{b::c};\n",
        "    use std::{fs, io::Read};\n",
    ] {
        assert_eq!(nested_uses(SRC, src), 1, "{src}");
    }
    assert_eq!(
        nested_uses(SRC, "use a::{b::c};\nuse d::{e::f};\nuse g::h;\n"),
        2
    );
}

#[test]
fn flat_use_and_ignored_code_are_not_counted() {
    for src in [
        "use std::{fs, io};\n",
        "use std::io::{self, Read};\n",
        "use std::io;\nuse std::fs;\n",
        "use a::b as c;\n",
        "// use std::{io::Read, fs};\n",
        "/// use std::{io::Read, fs};\n",
        "fn f() { let s = \"use a::{b::c};\"; }\n",
        "#[cfg(test)]\nmod tests {\n    use std::{io::Read, fs};\n}\n",
    ] {
        assert_eq!(nested_uses(SRC, src), 0, "{src}");
    }
    let nested = "use std::{io::Read, fs};\n";
    assert_eq!(nested_uses("crates/x/tests/a.rs", nested), 0);
    assert_eq!(nested_uses("crates/x/src/a_tests.rs", nested), 0);
    assert_eq!(nested_uses("crates/x/build.rs", nested), 0);
}

#[test]
fn items_in_a_non_leaf_module_are_counted() {
    let src = "mod a;\npub mod b;\nuse c::d;\npub use a::A;\n\nfn f() {\n    1;\n}\n";
    assert_eq!(item_lines(SRC, src), 3);
    let src = "mod a;\n#[derive(Debug)]\nstruct S;\nimpl S {}\nconst N: u8 = 1;\n";
    assert_eq!(item_lines(SRC, src), 3);
    let src = "pub(crate) mod a;\npub use a::{\n    A,\n    B,\n};\nfn f() {}\n";
    assert_eq!(item_lines(SRC, src), 1);
}

#[test]
fn leaf_modules_declarations_and_test_code_have_no_item_lines() {
    for src in [
        "fn f() {}\nstruct S;\n",
        "mod a;\npub mod b;\nuse c::d;\npub use a::A;\n#![allow(dead_code)]\n#[cfg(test)]\nmod tests;\n",
        "mod a;\n// fn f() {}\n/// struct S;\n",
        "mod a;\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n",
    ] {
        assert_eq!(item_lines(SRC, src), 0, "{src}");
    }
    assert_eq!(item_lines(SRC, "mod a;\nmod b {\n}\n"), 2);
    let non_leaf = "mod a;\nfn f() {}\n";
    assert_eq!(item_lines("crates/x/tests/a.rs", non_leaf), 0);
    assert_eq!(item_lines("crates/x/src/tests.rs", non_leaf), 0);
}

#[test]
fn exempt_module_files_have_no_item_lines() {
    let non_leaf = "mod a;\nfn main() {}\n";
    assert_eq!(
        item_lines("crates/sinete-agent-ui/src/main.rs", non_leaf),
        0
    );
    assert_eq!(item_lines("crates/sinete-db/src/lib.rs", non_leaf), 0);
    assert_eq!(item_lines("crates/sinete-core/src/lib.rs", non_leaf), 1);
}

#[test]
fn glob_imports_are_counted() {
    for src in [
        "use a::*;\n",
        "use a::b::*;\n",
        "use a::{b, *};\n",
        "pub use a::*;\n",
        "use super::*;\n",
        "use crate::ipc::protocol::*;\n",
        "pub use child::*;\n",
        "#[cfg(test)]\nmod tests {\n    use other::*;\n}\n",
        "#[cfg(test)]\nmod tests {\n    use crate::a::*;\n}\n",
        "mod child;\nuse child::*;\n",
        "use kind::*;\n",
    ] {
        assert_eq!(glob_imports(SRC, src), 1, "{src}");
    }
    assert_eq!(glob_imports("crates/x/tests/a.rs", "use other::*;\n"), 1);
}

#[test]
fn allowed_glob_imports_are_not_counted() {
    for src in [
        "#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
        "#[cfg(test)]\nmod tests {\n    use super::{inner::helper, *};\n}\n",
        "mod child;\npub use child::*;\n",
        "pub mod child;\npub use child::*;\n",
        "fn f() {\n    use Kind::*;\n}\n",
        "fn f() {\n    use Self::*;\n}\n",
        "use std::{io, fs};\n",
        "let area = width * height;\n",
        "// use a::*;\n",
    ] {
        assert_eq!(glob_imports(SRC, src), 0, "{src}");
    }
    assert_eq!(glob_imports("crates/x/tests/a.rs", "use super::*;\n"), 0);
    assert_eq!(
        glob_imports("crates/x/src/a_tests.rs", "use super::*;\n"),
        0
    );
    assert_eq!(
        glob_imports("crates/x/src/tests.rs", "use super::{b, *};\n"),
        0
    );
}

#[test]
fn bare_calls_of_imported_functions_are_counted() {
    for (src, expected) in [
        (
            "use std::mem::swap;\nfn f() {\n    swap(&mut a, &mut b);\n}\n",
            1,
        ),
        (
            "use std::mem::swap;\nfn f() { swap(a, b); swap(c, d); }\n",
            2,
        ),
        (
            "use other::routing::{get, post};\nfn f() { r.route(P, get(a)).route(Q, post(b)); }\n",
            2,
        ),
        ("use a::widget::text;\nfn f() { text(1); }\n", 1),
        (
            "use iced::widget::{button, text};\nuse crate::view::{text as label};\n\
             fn f() { button(1); label(2); }\n",
            1,
        ),
        (
            "use iced::{widget::{column, text}, Element};\nuse crate::text;\nfn f() { column(1); text(2); }\n",
            1,
        ),
        (
            "use std::mem::swap as exchange;\nfn f() { exchange(a, b); swap(c, d); }\n",
            1,
        ),
        ("use a::b::c;\nfn f() { x = (c(1)); y = [c(2)]; }\n", 2),
        (
            "pub use a::b;\nuse crate::{c::d, e};\nfn f() { b(); d(); e(); }\n",
            3,
        ),
    ] {
        assert_eq!(bare_function_calls(SRC, src), expected, "{src}");
    }
}

#[test]
fn framework_constructors_are_not_counted() {
    for src in [
        "use axum::routing::get;\nfn f() { r.route(P, get(a)); }\n",
        "use axum::routing::{get, post};\nfn f() { r.route(P, get(a)).route(Q, post(b)); }\n",
        "use axum::{Router, routing::{get, on}};\nfn f() { get(a); on(b, c); }\n",
        "use axum::routing::{any, delete, patch, put};\nfn f() { any(a); delete(b); patch(c); put(d); }\n",
        "use iced::widget::{button, column, text};\nfn f() { column([text(1), button(2)]); }\n",
        "use iced::widget::{self, scrollable};\nfn f() { scrollable(widget::text(1)); }\n",
        "use iced::widget::canvas::stroke;\nfn f() { stroke(1); }\n",
        "use iced::widget::text as label;\nfn f() { label(1); }\n",
    ] {
        assert_eq!(bare_function_calls(SRC, src), 0, "{src}");
    }
    for module in ["axum::routing", "iced::widget"] {
        assert!(is_exempt_function(&format!("{module}::name")));
        assert!(is_exempt_function(&format!("{module}::sub::name")));
        assert!(!is_exempt_function(module));
        assert!(!is_exempt_function(&format!("{module}_x::name")));
    }
    assert!(!is_exempt_function("axum::extract::get"));
    assert!(!is_exempt_function("iced::window::open"));
}

#[test]
fn exempt_functions_have_reasons_and_are_sorted() {
    assert!(
        FUNCTION_EXEMPT
            .iter()
            .all(|(module, reason)| { module.contains("::") && !reason.is_empty() })
    );
    assert!(FUNCTION_EXEMPT.windows(2).all(|pair| pair[0].0 < pair[1].0));
}

#[test]
fn qualified_calls_and_similar_text_are_not_counted() {
    for src in [
        "use std::mem;\nfn f() { mem::swap(a, b); }\n",
        "use std::fs;\nfn f() { fs::read(p); }\n",
        "use std::mem::swap;\nfn f() { x.swap(a, b); mem::swap(a, b); }\n",
        "use std::mem::swap;\nfn f() { a::swap(b); self::swap(c); }\n",
        "use std::mem::swap;\nfn swap_all() { swap_it(a); }\n",
        "use tracing::info;\nfn f() { info!(\"x\"); }\n",
        "use tracing::instrument;\n#[instrument(skip(a))]\nfn f() {}\n",
        "use a::swap;\nfn swap(a: u8) {}\n",
        "use a::Thing;\nfn f() { Thing(1); }\n",
        "use a::b;\nfn f() { call(b); }\n",
        "fn f() { swap(a, b); }\n",
        "use a::swap;\n// swap(a, b);\n/// swap(a, b);\n",
        "use a::swap;\n#[cfg(test)]\nmod tests {\n    fn t() { swap(a, b); }\n}\n",
        "#[cfg(test)]\nmod tests {\n    use a::swap;\n}\nfn f() { swap(a, b); }\n",
        "use a::swap as _;\nfn f() { swap(a, b); }\n",
    ] {
        assert_eq!(bare_function_calls(SRC, src), 0, "{src}");
    }
    let bare = "use a::swap;\nfn f() { swap(a, b); }\n";
    assert_eq!(bare_function_calls("crates/x/tests/a.rs", bare), 0);
    assert_eq!(bare_function_calls("crates/x/src/a_tests.rs", bare), 0);
}

#[test]
fn uppercase_hex_literals_are_counted() {
    for (src, expected) in [
        ("let a = 0xFF;\n", 1),
        ("let a = 0xDEAD_beef;\n", 1),
        ("let a = 0xFFu8;\n", 1),
        ("let a = 0x1F_u32;\n", 1),
        ("let a = 0xAB; let b = 0xCD;\n", 2),
        ("let a = [0xE0, 0x1c, 0xBA];\n", 2),
        ("Color::from_rgb8(0x1A, 0x2B, 0x3C)\n", 3),
        ("let a = 0xff; // see 0xFF in the spec\n", 0),
    ] {
        assert_eq!(uppercase_hex_literals(SRC, src), expected, "{src}");
    }
}

#[test]
fn lowercase_hex_and_similar_text_are_not_counted() {
    for src in [
        "let a = 0xff;\n",
        "let a = 0xdead_beef;\n",
        "let a = 0xffu8;\n",
        "let a = 0x1_u8;\n",
        "let a = 0x10;\n",
        "let a = 0b1010_1010;\n",
        "let a = 1E3;\n",
        "let a = xx0xFF;\n",
        "let a = a0xFF;\n",
        "// let a = 0xFF;\n",
        "/// 0xFF is the mask\n",
        "let a = 0xff; // 0xFF\n",
        "#[cfg(test)]\nmod tests {\n    fn t() { let a = 0xFF; }\n}\n",
        "println!(\"{:#x}\", a);\n",
    ] {
        assert_eq!(uppercase_hex_literals(SRC, src), 0, "{src}");
    }
    let upper = "let a = 0xFF;\n";
    assert_eq!(uppercase_hex_literals("crates/x/tests/a.rs", upper), 0);
    assert_eq!(uppercase_hex_literals("crates/x/src/a_tests.rs", upper), 0);
}

fn counts(entries: &[(&str, usize)]) -> BTreeMap<String, usize> {
    entries
        .iter()
        .map(|(path, count)| ((*path).to_owned(), *count))
        .collect()
}

#[test]
fn the_ratchet_passes_when_the_table_is_exact() {
    let actual = counts(&[("a.rs", 2), ("b.rs", 1)]);
    assert!(ratchet("rule", &actual, &[("a.rs", 2), ("b.rs", 1)]).is_empty());
    assert!(ratchet("rule", &BTreeMap::new(), &[]).is_empty());
}

#[test]
fn the_ratchet_fails_when_a_file_gains_a_violation() {
    let actual = counts(&[("a.rs", 3)]);
    let problems = ratchet("rule", &actual, &[("a.rs", 2)]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("a.rs has 3"), "{problems:?}");
}

#[test]
fn the_ratchet_fails_for_an_unlisted_file_with_a_violation() {
    let actual = counts(&[("a.rs", 1), ("new.rs", 1)]);
    let problems = ratchet("rule", &actual, &[("a.rs", 1)]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("new.rs has 1"), "{problems:?}");
}

#[test]
fn the_ratchet_fails_when_a_listed_file_is_clean_or_gone() {
    let actual = counts(&[("a.rs", 1)]);
    let problems = ratchet("rule", &actual, &[("a.rs", 1), ("clean.rs", 4)]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("clean.rs is clean now; remove its entry"),
        "{problems:?}"
    );
}

#[test]
fn the_ratchet_fails_when_a_listed_file_improved_but_the_entry_stayed() {
    let actual = counts(&[("a.rs", 2)]);
    let problems = ratchet("rule", &actual, &[("a.rs", 5)]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("lower its entry to (\"a.rs\", 2)"),
        "{problems:?}"
    );
}

#[test]
fn a_malformed_table_is_detected() {
    assert!(table_is_well_formed(&[("a.rs", 1), ("b.rs", 2)]));
    assert!(table_is_well_formed(&[]));
    assert!(!table_is_well_formed(&[("b.rs", 1), ("a.rs", 2)]));
    assert!(!table_is_well_formed(&[("a.rs", 1), ("a.rs", 2)]));
    assert!(!table_is_well_formed(&[("a.rs", 0)]));
}
