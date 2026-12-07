//! The agent's own record of what it put in the operating system's store.
//!
//! The record is what lets the next start remove what a crash left behind,
//! even for an installer that cannot list its own certificates. It holds
//! certificate ids only, never a key, a token or a chain.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const FILE: &str = "native-installed.json";
/// The record is never this large; a bigger file is not ours.
const MAX_FILE: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Body {
    ids: BTreeSet<String>,
}

/// The ids of the certificates the agent installed and has not removed.
#[derive(Debug, Clone)]
pub struct Record {
    path: PathBuf,
}

impl Record {
    /// The record inside `dir`. Touches nothing until it is used.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
        }
    }

    /// The recorded ids. A missing, oversized or unreadable record is empty:
    /// the installer's own list is the other source of leftovers.
    #[must_use]
    pub fn read(&self) -> BTreeSet<String> {
        let Ok(metadata) = fs::symlink_metadata(&self.path) else {
            return BTreeSet::new();
        };
        if !metadata.is_file() || metadata.len() > MAX_FILE {
            return BTreeSet::new();
        }
        fs::read(&self.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Body>(&bytes).ok())
            .map(|body| body.ids)
            .unwrap_or_default()
    }

    /// Replaces the record through a new file renamed into place, closed to
    /// other users on Unix.
    ///
    /// # Errors
    ///
    /// The I/O error of the folder or the file.
    pub fn write(&self, ids: &BTreeSet<String>) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec(&Body { ids: ids.clone() })?;
        let temporary = self.path.with_extension("json.new");
        let _ = fs::remove_file(&temporary);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &self.path).inspect_err(|_| {
            let _ = fs::remove_file(&temporary);
        })
    }

    /// Deletes the record. A missing file is fine.
    pub fn clear(&self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use sinete_agent_testkit::tempdir::TempDir;

    use super::*;

    #[test]
    fn a_record_round_trips_and_clears() {
        let dir = TempDir::new("record-round");
        let record = Record::new(dir.path());
        assert!(record.read().is_empty());
        let ids: BTreeSet<String> = ["a".to_owned(), "b".to_owned()].into();
        record.write(&ids).unwrap();
        assert_eq!(record.read(), ids);
        record.clear();
        assert!(record.read().is_empty());
    }

    #[test]
    fn garbage_reads_as_empty() {
        let dir = TempDir::new("record-garbage");
        fs::write(dir.path().join(FILE), b"not json").unwrap();
        assert!(Record::new(dir.path()).read().is_empty());
    }
}
