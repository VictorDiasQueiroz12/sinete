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
}
