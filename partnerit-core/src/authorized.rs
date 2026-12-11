//! The window keys a core accepts: `authorized_windows` in its data directory.
//!
//! One key per line, in the text form of `partnerit_link::WindowKey`, as the first field; what follows the key on the
//! line (a label) is ignored, and so are empty lines and lines that start with `#`. The file is read again at every
//! check, so a key added or removed takes effect at the next link without a restart. A missing or unreadable file
//! accepts no key. Pairing (adding a key from the window) is a later work package; until then the file is written by
//! hand or by the tests.

use partnerit_link::{WindowKey, WindowKeys};
use std::path::{Path, PathBuf};

/// The file name in the data directory.
pub const FILE: &str = "authorized_windows";

/// [`WindowKeys`] backed by the file.
pub struct AuthorizedWindows {
    path: PathBuf,
}

impl AuthorizedWindows {
    pub fn in_data_dir(data_dir: &Path) -> AuthorizedWindows {
        AuthorizedWindows { path: data_dir.join(FILE) }
    }

    /// The keys the file lists now (unparsable lines are skipped).
    pub fn keys(&self) -> Vec<WindowKey> {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return Vec::new() };
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| l.split_whitespace().next())
            .filter_map(WindowKey::from_text)
            .collect()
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
        std::fs::write(dir.path().join(FILE), format!("{}\n", other.to_text())).unwrap();
        assert!(!keys.accepts(&listed), "a removed key is refused at the next check");
        assert!(keys.accepts(&other));
    }
}
