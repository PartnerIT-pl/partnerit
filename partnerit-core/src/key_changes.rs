//! The pairings and revocations of window keys that the windows have not seen yet: `window_key_changes` in the data
//! directory.
//!
//! Every pairing (made by the core) and every revocation (made by `partnerit-core windows revoke`, with or without a
//! running core) is one JSON line here. Each becomes an audit record (`window_key_paired`, `window_key_revoked`): the
//! core writes the record of its own pairings at once, and those of the command when it next sweeps the file (at its
//! start and every few seconds), since only the core writes its audit log. Each change is also listed in the welcome
//! of the next window that attaches, and it leaves the file with the welcome of a window with another key than the one it
//! is about ([`KeyChanges::take`]), so the window that was just paired cannot clear the notice its person's other window
//! should see. The file is changed under an exclusive lock on `window_key_changes.lock`.
//!
//! A window may hold a copy of the core's refresh token ([`crate::login`]). A revocation, by the command too, therefore
//! leaves a mark in [`COPIES`] until the core's login has made every copy useless ([`KeyChanges::copies_to_retire`]).

use partnerit_link::{KeyChange, WindowKey, MAX_KEY_CHANGES};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The file name in the data directory.
pub const FILE: &str = "window_key_changes";
const LOCK: &str = "window_key_changes.lock";
/// The mark of a revocation after which the copies of the refresh token are still to be made useless.
pub const COPIES: &str = "refresh_token_copies";

/// The audit kinds.
pub const PAIRED: &str = "window_key_paired";
pub const REVOKED: &str = "window_key_revoked";

#[derive(Clone, Serialize, Deserialize)]
struct Line {
    #[serde(flatten)]
    change: KeyChange,
    /// Whether its audit record is written.
    audited: bool,
}

/// The journal of one core.
#[derive(Clone)]
pub struct KeyChanges {
    dir: PathBuf,
}

fn private_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Unix seconds now.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl KeyChanges {
    pub fn in_data_dir(data_dir: &Path) -> KeyChanges {
        KeyChanges { dir: data_dir.to_path_buf() }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    fn change<T>(&self, change: impl FnOnce(&mut Vec<Line>) -> (bool, T)) -> io::Result<T> {
        let lock = private_options().create(true).truncate(false).open(self.dir.join(LOCK))?;
        lock.lock()?;
        let text = match std::fs::read_to_string(self.path()) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let mut lines: Vec<Line> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let (write, out) = change(&mut lines);
        if write {
            let tmp = self.dir.join(format!("{FILE}.new"));
            let _ = std::fs::remove_file(&tmp);
            let mut f = private_options().create_new(true).open(&tmp)?;
            for l in &lines {
                writeln!(f, "{}", serde_json::to_string(l).map_err(io::Error::other)?)?;
            }
            f.sync_all()?;
            std::fs::rename(&tmp, self.path())?;
        }
        let _ = lock.unlock();
        Ok(out)
    }

    /// Adds a change; `audited` says whether its audit record is written already.
    pub fn add(&self, change: KeyChange, audited: bool) -> io::Result<()> {
        if change.event == REVOKED {
            // One line per revocation: the mark differs from the one of an earlier revocation.
            let mut mark = private_options().read(false).write(false).append(true).create(true).open(self.dir.join(COPIES))?;
            writeln!(mark, "{} {}", change.at, change.key)?;
            mark.sync_all()?;
        }
        self.change(|lines| {
            lines.push(Line { change, audited });
            (true, ())
        })
    }

    /// The mark of the revocations after which no copy of the refresh token was retired yet; `None` when there is none.
    pub fn copies_to_retire(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join(COPIES)).ok().filter(|m| !m.is_empty())
    }

    /// Every copy that existed at the time of `mark` is useless now. A revocation made since then keeps the mark.
    pub fn copies_retired(&self, mark: &str) -> io::Result<()> {
        self.change(|_| {
            let path = self.dir.join(COPIES);
            let same = std::fs::read_to_string(&path).is_ok_and(|now| now == mark);
            (false, if same { std::fs::remove_file(&path) } else { Ok(()) })
        })?
    }

    /// Writes the audit record of every change that has none yet (`record` says whether it succeeded); a change whose
    /// record failed stays for the next sweep.
    pub fn sweep(&self, mut record: impl FnMut(&KeyChange) -> bool) -> io::Result<usize> {
        if !self.path().exists() {
            return Ok(0);
        }
        self.change(|lines| {
            let mut done = 0;
            for l in lines.iter_mut().filter(|l| !l.audited) {
                if record(&l.change) {
                    l.audited = true;
                    done += 1;
                }
            }
            (done > 0, done)
        })
    }

    /// The changes to list in the welcome of a window with `key`: the newest [`MAX_KEY_CHANGES`], oldest first. They leave
    /// the file in the same step, except the ones about `key` itself and the ones whose audit record is not written yet, so
    /// no other welcome lists them again. A welcome that does not go out gives them back ([`KeyChanges::give_back`]).
    pub fn take(&self, key: &WindowKey) -> io::Result<Taken> {
        if !self.path().exists() {
            return Ok(Taken::default());
        }
        let key = key.to_text();
        self.change(|lines| {
            let skip = lines.len().saturating_sub(MAX_KEY_CHANGES);
            let shown = lines[skip..].iter().map(|l| l.change.clone()).collect();
            let mut removed = Vec::new();
            let mut at = 0;
            lines.retain(|l| {
                at += 1;
                let goes = at > skip && l.audited && l.change.key != key;
                if goes {
                    removed.push(l.clone());
                }
                !goes
            });
            (!removed.is_empty(), Taken { shown, removed })
        })
    }

    /// Puts back what [`KeyChanges::take`] removed, before the changes made since.
    pub fn give_back(&self, taken: Taken) -> io::Result<()> {
        if taken.removed.is_empty() {
            return Ok(());
        }
        self.change(|lines| {
            lines.splice(0..0, taken.removed);
            (true, ())
        })
    }
}

/// The changes one welcome lists, and those of them that left the file with it.
#[derive(Default)]
pub struct Taken {
    pub shown: Vec<KeyChange>,
    removed: Vec<Line>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_link::WindowKeyPair;

    fn change(event: &str, key: &WindowKey) -> KeyChange {
        KeyChange { event: event.into(), key: key.to_text(), at: now(), window: None, label: None, transport: None, by: "command".into() }
    }

    #[test]
    fn a_change_is_audited_once_and_shown_until_another_window_sees_it() {
        let dir = tempfile::tempdir().unwrap();
        let j = KeyChanges::in_data_dir(dir.path());
        let paired = WindowKeyPair::generate().unwrap().public();
        let other = WindowKeyPair::generate().unwrap().public();
        j.add(change(PAIRED, &paired), true).unwrap();
        j.add(change(REVOKED, &other), false).unwrap();

        let mut fail = true;
        assert_eq!(j.sweep(|_| !std::mem::replace(&mut fail, false)).unwrap(), 0, "a failed record stays unaudited");
        let mut recorded = Vec::new();
        assert_eq!(j.sweep(|c| { recorded.push(c.event.clone()); true }).unwrap(), 1);
        assert_eq!(recorded, [REVOKED]);
        assert_eq!(j.sweep(|_| panic!("nothing left")).unwrap(), 0);

        // The newly paired window sees both, but only the revocation leaves the file.
        let first = j.take(&paired).unwrap();
        assert_eq!(first.shown.len(), 2);
        // Its welcome did not go out: the next one lists both again, in their order.
        j.give_back(first).unwrap();
        let events = |t: &Taken| t.shown.iter().map(|c| c.event.clone()).collect::<Vec<_>>();
        assert_eq!(events(&j.take(&paired).unwrap()).len(), 2);
        // Another window sees the pairing, and no welcome after it lists anything.
        let third = WindowKeyPair::generate().unwrap().public();
        assert_eq!(events(&j.take(&third).unwrap()), [PAIRED]);
        assert!(j.take(&third).unwrap().shown.is_empty());
    }

    #[test]
    fn a_welcome_lists_at_most_the_newest_changes() {
        let dir = tempfile::tempdir().unwrap();
        let j = KeyChanges::in_data_dir(dir.path());
        let keys: Vec<WindowKey> = (0..MAX_KEY_CHANGES + 5).map(|_| WindowKeyPair::generate().unwrap().public()).collect();
        for k in &keys {
            j.add(change(REVOKED, k), true).unwrap();
        }
        let shown = j.take(&WindowKeyPair::generate().unwrap().public()).unwrap().shown;
        assert_eq!(shown.len(), MAX_KEY_CHANGES);
        assert_eq!(shown.last().unwrap().key, keys.last().unwrap().to_text());
    }
}
