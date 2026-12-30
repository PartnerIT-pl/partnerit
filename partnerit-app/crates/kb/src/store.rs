//! Files of the knowledge base: the process lock, JSON-lines files appended one batch at a time, documents written
//! atomically, and files renamed atomically (the layout migration).
//!
//! Appends: one batch (all the lines of one run, one note, one set of changes) is one `write` on a file opened for
//! appending, then flushed to disk. A crash can leave a torn last line; when a file is read under the lock, a last
//! line without its newline is cut off, so the next append never continues it. Any other line that is not valid
//! JSON is an error naming the file and the line, and the file is left as it is.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

use crate::error::{Error, Result};

pub(crate) const LOCK_NAME: &str = "kb.lock";
pub(crate) const FACTS: &str = "facts.jsonl";
pub(crate) const NOTES: &str = "notes.jsonl";
pub(crate) const AGENT_FACTS: &str = "agent-facts.jsonl";
pub(crate) const CHANGES: &str = "changes.jsonl";
pub(crate) const DOCUMENT: &str = "ARCHITECTURE.md";

pub(crate) fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io { path: path.to_path_buf(), source }
}

/// Takes the process lock of `root` (creating the directory).
pub(crate) fn lock(root: &Path) -> Result<File> {
    make_dir(root)?;
    let lock_path = root.join(LOCK_NAME);
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path).map_err(io(&lock_path))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(Error::Locked { dir: root.to_path_buf(), lock: lock_path }),
        Err(TryLockError::Error(e)) => Err(io(&lock_path)(e)),
    }
}

/// Creates a directory and its parents, private to the user on Unix.
pub(crate) fn make_dir(dir: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(io(dir))
}

/// Reads a JSON-lines file: every line, in order. A missing file is empty; a torn last line is cut off (see the
/// module).
pub(crate) fn read_lines<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(path)(e)),
    };
    let whole = match bytes.iter().rposition(|b| *b == b'\n') {
        Some(i) => i + 1,
        None => 0,
    };
    if whole < bytes.len() {
        let f = OpenOptions::new().write(true).open(path).map_err(io(path))?;
        f.set_len(whole as u64).map_err(io(path))?;
        f.sync_all().map_err(io(path))?;
    }
    let mut out = Vec::new();
    for (i, line) in bytes[..whole].split(|b| *b == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let v = serde_json::from_slice(line).map_err(|e| Error::Corrupt { path: path.to_path_buf(), line: i + 1, reason: e.to_string() })?;
        out.push(v);
    }
    Ok(out)
}

/// Appends whole lines (each one JSON object, without a newline) in one write, then flushes.
pub(crate) fn append_lines(path: &Path, lines: &[String]) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        make_dir(dir)?;
    }
    let mut buf = String::with_capacity(lines.iter().map(|l| l.len() + 1).sum());
    for l in lines {
        debug_assert!(!l.contains('\n'));
        buf.push_str(l);
        buf.push('\n');
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path).map_err(io(path))?;
    f.write_all(buf.as_bytes()).map_err(io(path))?;
    f.sync_data().map_err(io(path))
}

/// How far a document write goes; `BeforeRename` simulates a crash after the temporary file is complete.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Complete,
    #[cfg(test)]
    BeforeRename,
}

/// Temporary file next to the target (mode 0600 on Unix), flushed, renamed over the target, directory flushed.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], stage: Stage) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    make_dir(dir)?;
    let tmp = tmp_path(path);
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp).map_err(io(&tmp))?;
    f.write_all(bytes).map_err(io(&tmp))?;
    f.sync_all().map_err(io(&tmp))?;
    drop(f);
    #[cfg(test)]
    if stage == Stage::BeforeRename {
        return Ok(());
    }
    let _ = stage;
    fs::rename(&tmp, path).map_err(io(path))?;
    sync_dir(dir);
    Ok(())
}

pub(crate) fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Renames a file within the root (one `rename`, atomic on one file system; an existing target is replaced), creating
/// the target's directory and flushing both directories.
pub(crate) fn rename_file(from: &Path, to: &Path) -> Result<()> {
    if let Some(parent) = to.parent() {
        make_dir(parent)?;
    }
    fs::rename(from, to).map_err(io(from))?;
    if let Some(p) = from.parent() {
        sync_dir(p);
    }
    if let Some(p) = to.parent() {
        sync_dir(p);
    }
    Ok(())
}

/// Removes a file; a missing one is fine. The directory is flushed.
pub(crate) fn remove_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(path)(e)),
    }
    if let Some(p) = path.parent() {
        sync_dir(p);
    }
    Ok(())
}

/// Removes a directory with everything in it; a missing one is fine. Returns whether it was there. The parent is flushed, so
/// that a power failure does not bring it back once the caller went on.
pub(crate) fn remove_dir(dir: &Path) -> Result<bool> {
    match fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !dir.exists() => return Ok(false),
        Err(e) => return Err(io(dir)(e)),
    }
    if let Some(p) = dir.parent() {
        sync_dir(p);
    }
    Ok(true)
}

fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The subdirectories of `dir` whose names `keep` accepts (a missing directory has none).
pub(crate) fn subdirs(dir: &Path, keep: impl Fn(&str) -> bool) -> Result<Vec<(String, PathBuf)>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(dir)(e)),
    };
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry.map_err(io(dir))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().map_err(io(dir))?.is_dir() && keep(&name) {
            out.push((name, entry.path()));
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn torn_last_line_is_cut_and_the_next_append_starts_clean() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.jsonl");
        append_lines(&p, &["{\"a\":1}".into()]).unwrap();
        // A crash in the middle of the next append.
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"a\":2,\"b\"").unwrap();
        drop(f);
        let v: Vec<serde_json::Value> = read_lines(&p).unwrap();
        assert_eq!(v.len(), 1);
        append_lines(&p, &["{\"a\":3}".into()]).unwrap();
        let v: Vec<serde_json::Value> = read_lines(&p).unwrap();
        assert_eq!(v, vec![serde_json::json!({"a":1}), serde_json::json!({"a":3})]);
    }

    #[test]
    fn corrupt_middle_line_is_an_error_and_the_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.jsonl");
        fs::write(&p, "{\"a\":1}\nnot json\n{\"a\":2}\n").unwrap();
        let before = fs::read(&p).unwrap();
        match read_lines::<serde_json::Value>(&p) {
            Err(Error::Corrupt { line, .. }) => assert_eq!(line, 2),
            other => panic!("{other:?}"),
        }
        assert_eq!(fs::read(&p).unwrap(), before);
    }

    #[test]
    fn crash_before_rename_keeps_the_old_document() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(DOCUMENT);
        write_atomic(&p, b"old", Stage::Complete).unwrap();
        write_atomic(&p, b"new", Stage::BeforeRename).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"old");
        assert!(tmp_path(&p).exists());
        write_atomic(&p, b"newer", Stage::Complete).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"newer");
    }
}
