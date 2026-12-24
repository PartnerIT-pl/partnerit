//! The folders below one that a launch is about to mark as trusted without a question.
//!
//! The trust that Copilot CLI and Grok Build keep for a folder also counts for what lies below it: Copilot CLI 1.0.129 loads the MCP servers of a
//! repository inside a trusted folder without asking (`copilot mcp list` there). A session can go into such a folder later, so the launch looks at
//! them before it answers the CLI's question for the person.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// More than this is not looked through; then the question stays the person's. A repository of an ordinary size has a few thousand folders and takes
/// some milliseconds.
const MAX_FOLDERS: usize = 100_000;
const MAX_TIME: Duration = Duration::from_secs(2);
/// Reasons that are named; the first ones say enough to ask.
const NAMED: usize = 5;

/// Folders that are not looked into: git's own, and installed packages, which would use up the limit in every project of a web page. A CLI
/// loads the settings of a package only when the session goes into that package.
const PASSED: [&str; 2] = [".git", "node_modules"];

/// Calls `look` for every folder below `top` (not for `top`) that has an entry with one of the names in `signs`; it adds what it finds to the
/// list that is returned. When there is more than this program looks through, `more` with the path of `top` is in the list. `home` is the person's home directory: the folders in it that begin with a dot are those of the person's programs.
/// Symbolic links are not followed. A folder that cannot be listed is passed over: the CLI runs in the same account and cannot read it either.
pub(crate) fn below(top: &Path, home: &Path, signs: &[&str], more: fn(&Path) -> String, look: impl FnMut(&Path, &mut Vec<String>)) -> Vec<String> {
    walk(top, home, signs, more, look, (MAX_FOLDERS, MAX_TIME))
}

fn walk(top: &Path, home: &Path, signs: &[&str], more: fn(&Path) -> String, mut look: impl FnMut(&Path, &mut Vec<String>), (max_folders, max_time): (usize, Duration)) -> Vec<String> {
    let started = Instant::now();
    // Where the home directory is below `top`, without a look at every folder: no link is followed on the way.
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let home = real(home).strip_prefix(real(top)).map(|below| if below.as_os_str().is_empty() { top.to_path_buf() } else { top.join(below) }).ok();
    let mut found = Vec::new();
    let mut seen = 0;
    // The nearest first, so that a limit leaves out what is furthest away.
    let mut queue: VecDeque<PathBuf> = VecDeque::from([top.to_path_buf()]);
    while let Some(dir) = queue.pop_front() {
        seen += 1;
        if seen > max_folders || started.elapsed() > max_time {
            found.push(more(top));
            break;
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
            look(&dir, &mut found);
            if found.len() >= NAMED {
                break;
            }
        }
        folders.sort();
        queue.extend(folders);
    }
    found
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
            walk(top, home, &[".github"], |_| "more".into(), |d, found| found.push(d.strip_prefix(top).unwrap().display().to_string()), limits)
        };
        let nowhere = Path::new("/no such home");
        assert_eq!(run(nowhere, 1000, 60), [".tool/e", "a/b", "d/.config"].map(|p| p.replace('/', std::path::MAIN_SEPARATOR_STR)));
        assert_eq!(run(top, 1000, 60), ["a/b", "d/.config"].map(|p| p.replace('/', std::path::MAIN_SEPARATOR_STR)));
        assert_eq!(run(nowhere, 3, 60), ["more"]);
        assert_eq!(run(nowhere, 1000, 0), ["more"]);
    }
}
