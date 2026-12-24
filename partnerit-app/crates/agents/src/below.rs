//! The folders below one that a launch is about to mark as trusted without a question.
//!
//! The trust that Copilot CLI and Grok Build keep for a folder also counts for what lies below it: Copilot CLI 1.0.129 loads the MCP servers of a
//! repository inside a trusted folder without asking (`copilot mcp list` there). A session can go into such a folder later, so the launch looks at
//! them before it answers the CLI's question for the person.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// More than this is not looked through; then the question stays the person's. A repository of an ordinary size has a few thousand folders and takes
/// some milliseconds. `grok::MORE` and the README name both numbers.
const MAX_FOLDERS: usize = 100_000;
const MAX_TIME: Duration = Duration::from_secs(2);
/// Walks at the same time, those that wait for a mount that does not answer among them. Each holds a thread that nothing can end.
const MAX_WALKS: usize = 32;
/// Reasons that are named; the first ones say enough to ask.
const NAMED: usize = 5;

/// Folders that are not looked into: git's own, and installed packages, which would use up the limit in every project of a web page. A CLI
/// loads the settings of a package only when the session goes into that package.
const PASSED: [&str; 2] = [".git", "node_modules"];

/// Calls `look` for every folder below `top` (not for `top`) that has an entry with one of the names in `signs`; it adds what it finds to the
/// list that is returned. When there is more than this program looks through, `more` with the path of `top` is in the list. `home` is the person's home
/// directory: the folders in it that begin with a dot are those of the person's programs.
/// Symbolic links are not followed. A folder that cannot be listed is passed over: the CLI runs in the same account and cannot read it either.
///
/// Mounted folders are looked into, because the trust counts for them too and nobody could say what lies there. One whose server does not answer holds the
/// call that lists it, without an end. So the walk has a thread of its own, and the caller goes on after the time limit with what was found by then.
pub(crate) fn below(
    top: &Path,
    home: &Path,
    signs: &'static [&'static str],
    more: fn(&Path) -> String,
    look: impl FnMut(&Path, &mut Vec<String>) + Send + 'static,
) -> Vec<String> {
    limited(top, home, signs, more, look, (MAX_FOLDERS, MAX_TIME))
}

fn limited(
    top: &Path,
    home: &Path,
    signs: &'static [&'static str],
    more: fn(&Path) -> String,
    look: impl FnMut(&Path, &mut Vec<String>) + Send + 'static,
    limits: (usize, Duration),
) -> Vec<String> {
    static WALKS: AtomicUsize = AtomicUsize::new(0);
    struct Walk;
    impl Drop for Walk {
        fn drop(&mut self) {
            WALKS.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let walk_of_ours = Walk;
    if WALKS.fetch_add(1, Ordering::Relaxed) >= MAX_WALKS {
        return vec![more(top)];
    }
    let (tx, rx) = channel();
    let (from, home) = (top.to_path_buf(), home.to_path_buf());
    let run = move || {
        let _walk = walk_of_ours;
        let whole = walk(&from, &home, signs, look, limits, &tx);
        // The end is said: a thread that broke off has not looked through everything.
        let _ = tx.send(Err(whole));
    };
    // Dropping `rx` ends the walk at its next find.
    let started = std::thread::Builder::new().name("folders-below".into()).spawn(run);
    // A little more than the walk gives itself, so that its own end comes first.
    let end = Instant::now() + limits.1 + limits.1 / 8;
    let mut found = Vec::new();
    let whole = started.is_ok()
        && loop {
            match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(Ok(reason)) => found.push(reason),
                Ok(Err(whole)) => break whole,
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break false,
            }
        };
    if !whole {
        found.push(more(top));
    }
    found
}

/// Sends what it finds; `false` when a limit ended it.
fn walk(
    top: &Path,
    home: &Path,
    signs: &[&str],
    mut look: impl FnMut(&Path, &mut Vec<String>),
    (max_folders, max_time): (usize, Duration),
    tx: &Sender<Result<String, bool>>,
) -> bool {
    let started = Instant::now();
    // Where the home directory is below `top`, without a look at every folder: no link is followed on the way.
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let home = real(home).strip_prefix(real(top)).map(|below| if below.as_os_str().is_empty() { top.to_path_buf() } else { top.join(below) }).ok();
    let (mut seen, mut named) = (0, 0);
    // The nearest first, so that a limit leaves out what is furthest away.
    let mut queue: VecDeque<PathBuf> = VecDeque::from([top.to_path_buf()]);
    while let Some(dir) = queue.pop_front() {
        seen += 1;
        if seen > max_folders || started.elapsed() > max_time {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let at_home = home.as_ref() == Some(&dir);
        let mut sign = false;
        let mut folders = Vec::new();
        for e in entries.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            // As a file system without case would find them.
            sign |= signs.iter().any(|s| name.eq_ignore_ascii_case(s));
            if e.file_type().is_ok_and(|t| t.is_dir()) && !PASSED.contains(&&*name) && !(at_home && name.starts_with('.')) {
                folders.push(e.path());
            }
        }
        if sign && dir != top && !at_home {
            let mut found = Vec::new();
            look(&dir, &mut found);
            for reason in found {
                named += 1;
                if tx.send(Ok(reason)).is_err() {
                    return false;
                }
            }
            if named >= NAMED {
                break;
            }
        }
        folders.sort();
        queue.extend(folders);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The folders with a sign, below the start only, without packages, links and the folders of programs in the home directory; a limit is a reason.
    #[test]
    fn folders_below_are_found_and_the_walk_has_an_end() {
        let t = tempfile::tempdir().unwrap();
        let top = t.path();
        for d in ["a/b/.github", "c/node_modules/p/.github", ".git/x/.github", "d/.config/.github", ".tool/e/.github"] {
            std::fs::create_dir_all(top.join(d)).unwrap();
        }
        std::fs::write(top.join(".github"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(top.join("a"), top.join("link")).unwrap();
        let run = |home: &Path, folders: usize, time: u64| {
            let limits = (folders, Duration::from_secs(time));
            let from = top.to_path_buf();
            limited(top, home, &[".github"], |_| "more".into(), move |d, found| found.push(d.strip_prefix(&from).unwrap().display().to_string()), limits)
        };
        let nowhere = Path::new("/no such home");
        assert_eq!(run(nowhere, 1000, 60), [".tool/e", "a/b", "d/.config"].map(|p| p.replace('/', std::path::MAIN_SEPARATOR_STR)));
        assert_eq!(run(top, 1000, 60), ["a/b", "d/.config"].map(|p| p.replace('/', std::path::MAIN_SEPARATOR_STR)));
        assert_eq!(run(nowhere, 3, 60), ["more"]);
        assert_eq!(run(nowhere, 1000, 0), ["more"]);
    }

    /// A folder that does not answer, like one of a mount without its server, does not hold the launch; what was found before it stays.
    #[test]
    fn a_folder_that_does_not_answer_does_not_hold_the_caller() {
        let t = tempfile::tempdir().unwrap();
        for d in ["a/.github", "b/.github"] {
            std::fs::create_dir_all(t.path().join(d)).unwrap();
        }
        let started = Instant::now();
        let look = |d: &Path, found: &mut Vec<String>| {
            if d.ends_with("b") {
                std::thread::sleep(Duration::from_secs(20));
            }
            found.push(d.file_name().unwrap().to_string_lossy().into_owned());
        };
        let found = limited(t.path(), Path::new("/no such home"), &[".github"], |_| "more".into(), look, (1000, Duration::from_secs(1)));
        assert_eq!(found, ["a", "more"]);
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }
}
