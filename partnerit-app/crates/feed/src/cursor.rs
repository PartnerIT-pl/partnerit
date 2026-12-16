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
//! The `kb` and `registry` cursors can also have `"held":[[5,7],[12,12]]`: the changes 5 to 7 and 12 were passed over and
//! not sent, because they are about clusters and cloud accounts (see [`Config::hold_other_kinds`](crate::Config)). They
//! are sent as soon as the feeder is opened without that setting. A file with `held` has `v` 2: an older build would
//! drop the list at its next write and never send them, so it has to refuse the file. Without `held` the file is
//! written as version 1, as before.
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
/// The newest version this build reads; 2 only for a file with held changes.
const VERSION: u32 = 2;
const WITHOUT_HELD: u32 = 1;

/// Sequence numbers that were passed over, as sorted ranges that do not touch (first, last).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Held(Vec<(u64, u64)>);

impl Held {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn first(&self) -> Option<u64> {
        self.0.first().map(|r| r.0)
    }

    pub(crate) fn contains(&self, seq: u64) -> bool {
        self.0.iter().any(|&(a, b)| (a..=b).contains(&seq))
    }

    /// Adds `from..=to`, which lie after everything held so far (nothing when `from` is above `to`).
    pub(crate) fn push(&mut self, from: u64, to: u64) {
        if from > to {
            return;
        }
        match self.0.last_mut() {
            Some((_, last)) if *last + 1 == from => *last = to,
            _ => self.0.push((from, to)),
        }
    }

    pub(crate) fn remove(&mut self, seq: u64) {
        let Some(i) = self.0.iter().position(|&(a, b)| (a..=b).contains(&seq)) else { return };
        let (a, b) = self.0.remove(i);
        if seq < b {
            self.0.insert(i, (seq + 1, b));
        }
        if a < seq {
            self.0.insert(i, (a, seq - 1));
        }
    }
}

/// The position in a change list numbered without gaps (the knowledge base's or the registry's).
///
/// Every number up to `seq` is either in the queue or in `held`. That keeps the fold of a restart exact: of the items
/// found in the queue, a number that is missing between two of them is one that was held.
pub(crate) trait ListCursor {
    fn parts(&mut self) -> (&mut u64, &mut Held);

    /// The change `seq` is in the queue.
    fn sent(&mut self, change: u64) {
        let (seq, held) = self.parts();
        if change > *seq {
            held.push(*seq + 1, change - 1);
            *seq = change;
        } else {
            held.remove(change);
        }
    }

    /// The change is passed over for now.
    fn hold(&mut self, change: u64) {
        let (seq, held) = self.parts();
        if change > *seq {
            held.push(*seq + 1, change);
            *seq = change;
        }
    }

    /// The number after which the changes have to be read: `all` includes the held ones.
    fn read_after(&mut self, all: bool) -> u64 {
        let (seq, held) = self.parts();
        held.first().filter(|_| all).map_or(*seq, |f| f - 1)
    }

    /// Whether a change is still to be sent.
    fn waits(&mut self, change: u64) -> bool {
        let (seq, held) = self.parts();
        change > *seq || held.contains(change)
    }
}

impl ListCursor for KbCursor {
    fn parts(&mut self) -> (&mut u64, &mut Held) {
        (&mut self.seq, &mut self.held)
    }
}

impl ListCursor for RegistryCursor {
    fn parts(&mut self) -> (&mut u64, &mut Held) {
        (&mut self.seq, &mut self.held)
    }
}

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
    #[serde(default, skip_serializing_if = "Held::is_empty")]
    pub held: Held,
}

/// The registry of hosts and systems: like the knowledge base, a sequence number of its change list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegistryCursor {
    pub seq: u64,
    pub queued: u64,
    #[serde(default, skip_serializing_if = "Held::is_empty")]
    pub held: Held,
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
        Cursors { v: WITHOUT_HELD, audit: AuditCursor::default(), beads: BeadsCursor::default(), kb: KbCursor::default(), registry: RegistryCursor::default() }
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
        let held = !self.kb.held.is_empty() || !self.registry.held.is_empty();
        let file_content = Cursors { v: if held { VERSION } else { WITHOUT_HELD }, ..self.clone() };
        let bytes = serde_json::to_vec_pretty(&file_content).expect("the cursors serialise");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_numbers_are_ranges_that_split_and_join() {
        let mut c = KbCursor::default();
        c.sent(1);
        c.hold(2);
        c.hold(3);
        c.sent(4);
        // A gap found in the queue after a crash: 5 and 6 were held.
        c.sent(7);
        assert_eq!((c.seq, c.held.0.clone()), (7, vec![(2, 3), (5, 6)]));
        assert_eq!((c.read_after(true), c.read_after(false)), (1, 7));
        assert!(c.waits(2) && c.waits(8) && !c.waits(4));
        c.sent(2);
        c.sent(6);
        assert_eq!(c.held.0, [(3, 3), (5, 5)]);
        c.sent(3);
        c.sent(5);
        assert!(c.held.is_empty() && c.seq == 7);
    }
}
