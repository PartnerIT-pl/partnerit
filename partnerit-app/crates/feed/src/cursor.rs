//! The cursor file: how far each source has been enqueued.
//!
//! One JSON file, `feed-cursor.json`, in the feeder's directory. It is written to a temporary file with mode 0600,
//! synced, renamed over the old one and the directory is synced, so a reader sees the old or the new content, never a
//! part. It holds positions and hashes, never content.
//!
//! ```text
//! {"v":1,
//!  "audit":{"seq":12,"hash":"<hex>","offset":3481,"queued":12},
//!  "beads":{"queued":7,"databases":{"system:<uuid>":{"position":{"seq":4,"ts":"…","issue_id":"…","project_id":"…"}}}},
//!  "kb":{"seq":9,"queued":9},
//!  "registry":{"seq":4,"queued":4}}
//! ```
//!
//! `queued` is the number the queue gave to the last item of that stream that the cursor covers. It is what makes a
//! restart safe, see the crate documentation.

// Windows: used only by Unix code (job-8vg.26).
#[cfg_attr(not(unix), allow(unused_imports))]
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use partnerit_beads::Position;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub(crate) const FILE: &str = "feed-cursor.json";
const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuditCursor {
    /// Sequence number of the last record enqueued (0: none yet).
    pub seq: u64,
    /// Its hash.
    pub hash: Option<String>,
    /// Byte offset of a line at or before that record. Reading starts here; records before the cursor are passed
    /// over, and the one at the cursor is compared with `hash`.
    pub offset: u64,
    pub queued: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BeadsDatabaseCursor {
    pub position: Option<Position>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BeadsCursor {
    pub queued: u64,
    pub databases: BTreeMap<String, BeadsDatabaseCursor>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KbCursor {
    pub seq: u64,
    pub queued: u64,
}

/// The registry of hosts and systems: like the knowledge base, a sequence number of its change list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegistryCursor {
    pub seq: u64,
    pub queued: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Cursors {
    pub v: u32,
    #[serde(default)]
    pub audit: AuditCursor,
    #[serde(default)]
    pub beads: BeadsCursor,
    #[serde(default)]
    pub kb: KbCursor,
    /// Absent in a file of a build without the registry source: a fresh start of that source.
    #[serde(default)]
    pub registry: RegistryCursor,
}

impl Default for Cursors {
    fn default() -> Self {
        Cursors { v: VERSION, audit: AuditCursor::default(), beads: BeadsCursor::default(), kb: KbCursor::default(), registry: RegistryCursor::default() }
    }
}

pub(crate) fn path_in(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

impl Cursors {
    /// Reads the file; a missing file is a fresh start. A file that cannot be read or understood is an error: the
    /// cursors are not guessed (a wrong guess enqueues records twice, and the server would flag the audit chain).
    pub(crate) fn load(dir: &Path) -> Result<Cursors> {
        let path = path_in(dir);
        let bad = |reason: String| Error::CursorFile { path: path.display().to_string(), reason };
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Cursors::default()),
            Err(e) => return Err(bad(e.to_string())),
        };
        let cursors: Cursors = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
        if cursors.v > VERSION {
            return Err(bad(format!("it was made by a newer version (format {})", cursors.v)));
        }
        Ok(cursors)
    }

    pub(crate) fn store(&self, dir: &Path) -> Result<()> {
        let path = path_in(dir);
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(&tmp)?;
        let bytes = serde_json::to_vec_pretty(self).expect("the cursors serialise");
        file.write_all(&bytes).and_then(|()| file.sync_all())?;
        drop(file);
        fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
}
