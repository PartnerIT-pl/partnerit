//! The window keys a core accepts: `authorized_windows` in its data directory.
//!
//! One key per line, in the text form of `partnerit_link::WindowKey`, as the first field; the rest of the line is the
//! key's label. Empty lines and lines that start with `#` are ignored. A pairing adds a line; `partnerit-core windows
//! revoke` removes one. The file is read again at every check, so a change takes effect at the next link without a
//! restart. A missing or unreadable file accepts no key.
//!
//! Changes are made under an exclusive lock on `authorized_windows.lock` (the core's pairings and the `windows`
//! command may run at once) by writing a new file (mode 0600) and renaming it into place.

use partnerit_link::{WindowKey, WindowKeys};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The file name in the data directory.
pub const FILE: &str = "authorized_windows";
const LOCK: &str = "authorized_windows.lock";

/// One accepted key and its label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: WindowKey,
    pub label: String,
}

/// [`WindowKeys`] backed by the file.
#[derive(Clone)]
pub struct AuthorizedWindows {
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

fn parse(line: &str) -> Option<Entry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (key, label) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    Some(Entry { key: WindowKey::from_text(key)?, label: label.trim().to_string() })
}

impl AuthorizedWindows {
    pub fn in_data_dir(data_dir: &Path) -> AuthorizedWindows {
        AuthorizedWindows { dir: data_dir.to_path_buf() }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// The keys the file lists now (unparsable lines are skipped).
    pub fn keys(&self) -> Vec<WindowKey> {
        self.entries().into_iter().map(|e| e.key).collect()
    }

    /// The keys and their labels.
    pub fn entries(&self) -> Vec<Entry> {
        let Ok(text) = std::fs::read_to_string(self.path()) else { return Vec::new() };
        text.lines().filter_map(parse).collect()
    }

    /// Runs `change` on the file's lines under the lock and writes the result back when it returns `true`.
    fn change<T>(&self, change: impl FnOnce(&mut Vec<String>) -> (bool, T)) -> io::Result<T> {
        let lock = private_options().create(true).truncate(false).open(self.dir.join(LOCK))?;
        lock.lock()?;
        let text = match std::fs::read_to_string(self.path()) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let (write, out) = change(&mut lines);
        if write {
            let tmp = self.dir.join(format!("{FILE}.new"));
            let _ = std::fs::remove_file(&tmp);
            let mut f = private_options().create_new(true).open(&tmp)?;
            for l in &lines {
                writeln!(f, "{l}")?;
            }
            f.sync_all()?;
            std::fs::rename(&tmp, self.path())?;
        }
        let _ = lock.unlock();
        Ok(out)
    }

    /// Adds `key` with `label` (control characters become spaces); `false` when the file lists it already.
    pub fn add(&self, key: &WindowKey, label: &str) -> io::Result<bool> {
        let label: String = label.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        self.change(|lines| {
            if lines.iter().filter_map(|l| parse(l)).any(|e| &e.key == key) {
                return (false, false);
            }
            lines.push(format!("{} {}", key.to_text(), label.trim()).trim_end().to_string());
            (true, true)
        })
    }

    /// Removes the key that is `key_text` or starts with it (at least 8 characters, and only one key may match).
    /// Returns the removed entry; `Ok(None)` when no key matches, an error of kind `InvalidInput` when the text is too
    /// short or names more than one key.
    pub fn revoke(&self, key_text: &str) -> io::Result<Option<Entry>> {
        let key_text = key_text.trim();
        if key_text.len() < 8 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "give the key, or at least its first 8 characters"));
        }
        if !self.path().exists() {
            return Ok(None);
        }
        self.change(|lines| {
            let matching: Vec<Entry> = lines.iter().filter_map(|l| parse(l)).filter(|e| e.key.to_text().starts_with(key_text)).collect();
            match matching.as_slice() {
                [] => (false, Ok(None)),
                [one] => {
                    lines.retain(|l| parse(l).is_none_or(|e| e.key != one.key));
                    (true, Ok(Some(one.clone())))
                }
                _ => (false, Err(io::Error::new(io::ErrorKind::InvalidInput, "more than one key starts with that text; give more of it"))),
            }
        })?
    }
}

impl WindowKeys for AuthorizedWindows {
    fn accepts(&self, key: &WindowKey) -> bool {
        self.keys().iter().any(|k| k == key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_link::WindowKeyPair;

    #[test]
    fn a_key_is_accepted_only_while_the_file_lists_it() {
        let dir = tempfile::tempdir().unwrap();
        let listed = WindowKeyPair::generate().unwrap().public();
        let other = WindowKeyPair::generate().unwrap().public();
        let keys = AuthorizedWindows::in_data_dir(dir.path());
        assert!(!keys.accepts(&listed), "no file, no key");
        std::fs::write(dir.path().join(FILE), format!("# windows\n\n  {} laptop of the test\nnot-a-key\n", listed.to_text())).unwrap();
        assert!(keys.accepts(&listed));
        assert!(!keys.accepts(&other));
        assert_eq!(keys.entries(), vec![Entry { key: listed.clone(), label: "laptop of the test".into() }]);
        std::fs::write(dir.path().join(FILE), format!("{}\n", other.to_text())).unwrap();
        assert!(!keys.accepts(&listed), "a removed key is refused at the next check");
        assert!(keys.accepts(&other));
    }

    #[test]
    fn keys_are_added_and_revoked_and_comments_stay() {
        let dir = tempfile::tempdir().unwrap();
        let keys = AuthorizedWindows::in_data_dir(dir.path());
        std::fs::write(keys.path(), "# kept\n").unwrap();
        let a = WindowKeyPair::generate().unwrap().public();
        let b = WindowKeyPair::generate().unwrap().public();
        assert!(keys.add(&a, "window-a\nsecond line").unwrap());
        assert!(!keys.add(&a, "again").unwrap(), "listed once");
        assert!(keys.add(&b, "").unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(keys.path()).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(keys.entries()[0].label, "window-a second line");
        assert_eq!(keys.revoke("short").unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let removed = keys.revoke(&a.to_text()[..10]).unwrap().unwrap();
        assert_eq!(removed.key, a);
        assert!(!keys.accepts(&a));
        assert!(keys.accepts(&b));
        assert!(keys.revoke(&a.to_text()).unwrap().is_none());
        assert!(std::fs::read_to_string(keys.path()).unwrap().starts_with("# kept\n"));
    }
}
