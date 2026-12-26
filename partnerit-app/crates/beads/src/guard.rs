//! The check that keeps `bd` away from every database outside the application's data root.
//!
//! `bd` finds a database from the current directory upwards and through environment variables; a database of the
//! owner's installed `bd` has a newer schema than the bundled 1.3.4, and opening it would damage it. So the
//! library never lets `bd` choose: it passes the database explicitly, and before every run it proves with this
//! module that the directory really lies inside the data root.

use std::path::{Component, Path, PathBuf};

use crate::error::{io_err, Error, Result};

/// Canonical form of the data root; creates it when it does not exist. The root must not be the top of a file
/// system.
pub fn prepare_root(root: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(root).map_err(|e| io_err(format!("cannot create the data root {}", root.display()), e))?;
    let canonical = root
        .canonicalize()
        .map_err(|e| io_err(format!("cannot resolve the data root {}", root.display()), e))?;
    if canonical.parent().is_none() {
        return Err(Error::BadRoot { root: canonical, reason: "it is the top of a file system" });
    }
    if !canonical.is_dir() {
        return Err(Error::BadRoot { root: canonical, reason: "it is not a directory" });
    }
    Ok(canonical)
}

/// Resolves `candidate` and proves that it is inside `root` (a canonical path from [`prepare_root`]) without any
/// symbolic link on the way. Returns the resolved path.
///
/// Refused:
/// - any `..` component, even one that would stay inside;
/// - a relative path;
/// - a path whose resolved form differs from its written form below the root, which means that a component is a
///   symbolic link (to the outside or to another database).
///
/// The path may not exist yet; its existing part is resolved and the rest is appended.
pub fn resolve_inside(root: &Path, candidate: &Path) -> Result<PathBuf> {
    let outside = || Error::OutsideRoot { path: candidate.to_path_buf(), root: root.to_path_buf() };
    if !candidate.is_absolute() || candidate.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(outside());
    }
    // Resolve the longest existing ancestor, then append what does not exist yet (that part cannot be a link).
    let mut existing = candidate.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while std::fs::symlink_metadata(&existing).is_err() {
        let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
            return Err(outside());
        };
        tail.push(name);
        if !existing.pop() {
            return Err(outside());
        }
    }
    let mut resolved = existing.canonicalize().map_err(|e| io_err(format!("cannot resolve {}", existing.display()), e))?;
    resolved.extend(tail.into_iter().rev());
    if !resolved.starts_with(root) {
        return Err(outside());
    }
    // Same path written and resolved: no component is a link (the root itself was resolved beforehand).
    let written = root.join(candidate.strip_prefix(root).map_err(|_| outside())?);
    if resolved != written {
        return Err(outside());
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_paths_below_the_root_pass_even_when_they_do_not_exist() {
        let t = tempfile::tempdir().unwrap();
        let root = prepare_root(t.path()).unwrap();
        let p = resolve_inside(&root, &root.join("systems").join("x")).unwrap();
        assert_eq!(p, root.join("systems").join("x"));
    }

    #[test]
    fn dotdot_and_relative_paths_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let root = prepare_root(t.path()).unwrap();
        // As text: `join` itself takes the `..` out of a Windows path that begins with `\\?\`, as the root does.
        let below = |rest: &str| PathBuf::from(format!("{}/{rest}", root.display()).replace('/', std::path::MAIN_SEPARATOR_STR));
        assert!(resolve_inside(&root, &below("systems/../../x")).is_err());
        assert!(resolve_inside(&root, &below("a/../b")).is_err());
        assert!(resolve_inside(&root, Path::new("systems/x")).is_err());
        assert!(resolve_inside(&root, &root.parent().unwrap().join("elsewhere")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_out_of_the_root_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = prepare_root(t.path()).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("systems")).unwrap();
        assert!(matches!(resolve_inside(&root, &root.join("systems").join("x")), Err(Error::OutsideRoot { .. })));
    }
}
