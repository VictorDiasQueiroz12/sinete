//! The app's log file on Windows.
//!
//! A release build on Windows has no console (a double-click must not open a
//! black window), so the log goes to `%LOCALAPPDATA%\Sinete\agent-ui.log`
//! when no terminal is attached. The file is size-bounded: a file that is
//! already larger than [`MAX_FILE_BYTES`] at start is moved to
//! `agent-ui.log.1` (replacing the previous one), and one run writes at most
//! [`MAX_RUN_BYTES`] before it drops further lines. The log holds what the
//! app logs to a terminal elsewhere: the version, the start mode, the
//! profile path and setup failures. It never holds the device key, the
//! session token or the proxy password; none of them is ever logged.
//!
//! The file persists, so it gets a stricter filter than a terminal does: see
//! [`directives`].

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// File name of the log.
pub(crate) const LOG_FILE: &str = "agent-ui.log";

/// A log file above this size is rotated at start.
pub(crate) const MAX_FILE_BYTES: u64 = 512 * 1024;

/// One run writes at most this many bytes.
pub(crate) const MAX_RUN_BYTES: u64 = 1024 * 1024;

/// The log file for a person's `%LOCALAPPDATA%`: `<dir>\Sinete\agent-ui.log`.
/// `None` when the variable is unset or empty.
pub(crate) fn log_path(var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    var("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(|dir| PathBuf::from(dir).join("Sinete").join(LOG_FILE))
}

/// Targets (crate names) of the product's own code. Their events follow
/// `RUST_LOG` even in the log file; every other crate is capped at `info`
/// there.
pub(crate) const PRODUCT_TARGETS: [&str; 2] = ["sinete_agent", "sinete_agent_ui"];

/// Levels that are not above `info`, as `tracing` spells them.
const AT_MOST_INFO: [&str; 8] = ["off", "error", "warn", "info", "0", "1", "2", "3"];

fn is_product_target(target: &str) -> bool {
    PRODUCT_TARGETS.iter().any(|product| {
        target == *product
            || target
                .strip_prefix(*product)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

fn cap_at_info(level: &str) -> &str {
    let lowered = level.to_ascii_lowercase();
    AT_MOST_INFO
        .iter()
        .find(|known| **known == lowered)
        .map_or("info", |known| *known)
}

/// The filter directives for `RUST_LOG`'s value `rust_log`.
///
/// On a terminal the operator's value is used as it is (`info` when unset
/// or empty). In the log file, which persists, events from crates other
/// than the product's own ([`PRODUCT_TARGETS`]) are capped at `info`
/// whatever `rust_log` says: at `debug` and `trace` the HTTP and TLS
/// dependencies can record header values and other request detail. A
/// directive for the product's own targets is kept, and a bare level
/// applies to them as it is written. A directive with a span or field part
/// (`[...]`, `{...}`) is dropped in the file.
pub(crate) fn directives(to_file: bool, rust_log: Option<&str>) -> String {
    let value = rust_log.map(str::trim).unwrap_or_default();
    if value.is_empty() {
        return "info".to_owned();
    }
    if !to_file {
        return value.to_owned();
    }
    let mut global = None;
    let mut product = Vec::new();
    let mut other = Vec::new();
    for directive in value.split(',').map(str::trim).filter(|d| !d.is_empty()) {
        if directive.contains(['[', ']', '{', '}']) {
            continue;
        }
        let (target, level) = match directive.split_once('=') {
            Some((target, level)) => (target.trim(), Some(level.trim())),
            None => (directive, None),
        };
        match (level, target) {
            // A bare level: the default for everything.
            (None, bare) if is_level(bare) => global = Some(bare),
            (None, target) if is_product_target(target) => {
                product.push((target, "trace"));
            }
            (None, target) => other.push((target, "info")),
            (Some(level), target) if is_product_target(target) => {
                product.push((target, level));
            }
            (Some(level), target) => other.push((target, cap_at_info(level))),
        }
    }
    let mut parts = Vec::new();
    if let Some(level) = global {
        parts.push(cap_at_info(level).to_owned());
        for name in PRODUCT_TARGETS {
            if !product.iter().any(|(target, _)| *target == name) {
                parts.push(format!("{name}={level}"));
            }
        }
    }
    parts.extend(other.iter().map(|(t, l)| format!("{t}={l}")));
    parts.extend(product.iter().map(|(t, l)| format!("{t}={l}")));
    parts.join(",")
}

fn is_level(text: &str) -> bool {
    matches!(
        text.to_ascii_lowercase().as_str(),
        "off" | "error" | "warn" | "info" | "debug" | "trace" | "0" | "1" | "2" | "3" | "4" | "5"
    )
}

/// Moves `path` to `<path>.1` when it is larger than `max` bytes.
pub(crate) fn rotate_if_large(path: &Path, max: u64) -> io::Result<()> {
    match fs::metadata(path) {
        Ok(meta) if meta.len() > max => {
            let mut previous = path.as_os_str().to_owned();
            previous.push(".1");
            fs::rename(path, previous)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Opens the log for appending, creating its folder and rotating a large
/// file first.
pub(crate) fn open_log(path: &Path) -> io::Result<BoundedLog<File>> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    rotate_if_large(path, MAX_FILE_BYTES)?;
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    Ok(BoundedLog::new(file, MAX_RUN_BYTES))
}

/// A writer that passes at most `budget` bytes on and silently drops the
/// rest, so a runaway log cannot fill the disk.
pub(crate) struct BoundedLog<W> {
    inner: W,
    budget: u64,
}

impl<W> BoundedLog<W> {
    /// Wraps `inner` with a budget of `budget` bytes.
    pub(crate) fn new(inner: W, budget: u64) -> Self {
        Self { inner, budget }
    }
}

impl<W: Write> Write for BoundedLog<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = usize::try_from(self.budget).unwrap_or(usize::MAX);
        let take = buf.len().min(room);
        if take > 0 {
            self.inner.write_all(&buf[..take])?;
            self.budget = self
                .budget
                .saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
        }
        // Report the whole buffer as written: the dropped tail is on purpose.
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sinete-ui-log-{name}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn log_lives_under_local_app_data() {
        let var = |name: &str| {
            (name == "LOCALAPPDATA").then(|| OsString::from(r"C:\Users\ana\AppData\Local"))
        };
        assert_eq!(
            log_path(&var),
            Some(
                PathBuf::from(r"C:\Users\ana\AppData\Local")
                    .join("Sinete")
                    .join("agent-ui.log")
            )
        );
        assert_eq!(log_path(&|_| None), None);
        assert_eq!(log_path(&|_| Some(OsString::new())), None);
    }

    #[test]
    fn writer_drops_what_exceeds_the_budget() {
        let mut sink = Vec::new();
        let mut log = BoundedLog::new(&mut sink, 5);
        assert_eq!(log.write(b"abc").expect("write"), 3);
        assert_eq!(log.write(b"defgh").expect("write"), 5);
        assert_eq!(log.write(b"more").expect("write"), 4);
        log.flush().expect("flush");
        assert_eq!(sink, b"abcde");
    }

    #[test]
    fn large_file_is_rotated_once_and_small_file_is_kept() {
        let dir = scratch("rotate");
        let path = dir.join(LOG_FILE);
        rotate_if_large(&path, 10).expect("missing file is fine");
        fs::write(&path, b"0123456789").expect("write");
        rotate_if_large(&path, 10).expect("not above the limit");
        assert!(path.exists());
        fs::write(&path, b"0123456789A").expect("write");
        rotate_if_large(&path, 10).expect("rotate");
        assert!(!path.exists());
        assert_eq!(
            fs::read(dir.join("agent-ui.log.1")).expect("rotated file"),
            b"0123456789A"
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn open_log_creates_the_folder_and_appends() {
        let dir = scratch("open");
        let path = dir.join("Sinete").join(LOG_FILE);
        for line in [&b"first\n"[..], b"second\n"] {
            let mut log = open_log(&path).expect("open");
            log.write_all(line).expect("write");
            log.flush().expect("flush");
        }
        assert_eq!(fs::read(&path).expect("read"), b"first\nsecond\n");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Runs `emit` under a subscriber filtered by `directives` and returns
    /// what it would have written.
    fn logged(directives: &str, emit: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().expect("sink").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }

        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(directives))
            .with_ansi(false)
            .with_writer(sink.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink.0.lock().expect("sink").clone();
        String::from_utf8(bytes).expect("utf-8")
    }

    fn emit_all() {
        tracing::trace!(target: "sinete_agent::portal", "product-trace");
        tracing::trace!(target: "sinete_agent_ui::app", "ui-trace");
        tracing::debug!(target: "hyper::proto", "dependency-debug");
        tracing::trace!(target: "rustls::client", "dependency-trace");
        tracing::info!(target: "hyper::proto", "dependency-info");
    }

    #[test]
    fn file_with_trace_drops_dependency_detail_and_keeps_the_product() {
        let text = logged(&directives(true, Some("trace")), emit_all);
        assert!(text.contains("product-trace"), "{text}");
        assert!(text.contains("ui-trace"), "{text}");
        assert!(text.contains("dependency-info"), "{text}");
        assert!(!text.contains("dependency-debug"), "{text}");
        assert!(!text.contains("dependency-trace"), "{text}");
    }

    #[test]
    fn file_with_a_dependency_directive_is_still_capped() {
        let value = "debug,hyper=trace,rustls=debug,sinete_agent::portal=trace";
        let text = logged(&directives(true, Some(value)), emit_all);
        assert!(text.contains("product-trace"), "{text}");
        assert!(!text.contains("dependency-debug"), "{text}");
        assert!(!text.contains("dependency-trace"), "{text}");
        assert_eq!(
            directives(true, Some("hyper=trace,rustls")),
            "hyper=info,rustls=info"
        );
    }

    #[test]
    fn terminal_with_trace_keeps_everything() {
        let text = logged(&directives(false, Some("trace")), emit_all);
        for expected in [
            "product-trace",
            "ui-trace",
            "dependency-debug",
            "dependency-trace",
            "dependency-info",
        ] {
            assert!(text.contains(expected), "{expected} missing: {text}");
        }
        assert_eq!(directives(false, Some("hyper=trace")), "hyper=trace");
    }

    #[test]
    fn unset_or_empty_is_info_in_both_destinations() {
        for to_file in [true, false] {
            assert_eq!(directives(to_file, None), "info");
            assert_eq!(directives(to_file, Some("  ")), "info");
        }
        let text = logged(&directives(true, None), emit_all);
        assert!(text.contains("dependency-info"), "{text}");
        assert!(!text.contains("product-trace"), "{text}");
    }

    #[test]
    fn file_directives_cap_only_other_crates() {
        assert_eq!(
            directives(true, Some("trace")),
            "info,sinete_agent=trace,sinete_agent_ui=trace"
        );
        assert_eq!(
            directives(true, Some("warn,sinete_agent_ui=debug")),
            "warn,sinete_agent=warn,sinete_agent_ui=debug"
        );
        // A look-alike name is not the product.
        assert_eq!(
            directives(true, Some("sinete_agentx=trace,sinete_agent::a=debug")),
            "sinete_agentx=info,sinete_agent::a=debug"
        );
        // Span and field directives are dropped in the file.
        assert_eq!(directives(true, Some("hyper[req{h=1}]=trace")), "");
    }
}
