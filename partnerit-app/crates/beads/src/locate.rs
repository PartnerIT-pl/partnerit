//! Locating and verifying the bundled `bd`.
//!
//! The manifest is embedded in the library at build time, so an installed build cannot be pointed at a different
//! checksum by editing a file next to it. The order of the locations is the one of `partnerit_sidecar::search_roots`. A
//! missing file, an unset checksum and a wrong checksum are errors; there is no "warn and run anyway".

use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use partnerit_sidecar::Manifest;

use crate::error::{io_err, Error, Result};

const MANIFEST: &str = include_str!("../../../sidecars/manifest.json");
/// Name of the issue tracker in the manifest.
const NAME: &str = "bd";

/// The target triple of this build, as the manifest names its platforms. `None` for a platform the manifest does
/// not list (for example Windows on aarch64, which has no `bd` with an embedded database).
pub fn host_triple() -> Option<&'static str> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("x86_64-unknown-linux-gnu")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("aarch64-unknown-linux-gnu")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("x86_64-apple-darwin")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("x86_64-pc-windows-msvc")
    } else {
        None
    }
}

/// An executable of `bd` whose SHA-256 was checked against the manifest.
///
/// Hashing the file takes a while, so it is done once; before every run the library compares the size and the
/// modification time with the values seen at the check and refuses to run a file that changed since.
#[derive(Debug, Clone)]
pub struct VerifiedBd {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

impl VerifiedBd {
    /// Looks for `bd` in the usual places (see `partnerit_sidecar::search_roots`) and verifies it.
    /// `resource_dir` is the resource directory of the installed bundle, when the caller knows it.
    pub fn locate(resource_dir: Option<&Path>) -> Result<Self> {
        let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
        // Only a development build looks into the source tree.
        let source_tree = cfg!(debug_assertions).then(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin"));
        let roots = partnerit_sidecar::search_roots(
            std::env::var_os("PARTNERIT_SIDECAR_DIR"),
            exe_dir.as_deref(),
            resource_dir,
            source_tree.as_deref(),
        );
        Self::locate_in(MANIFEST, host_triple().ok_or(Error::UnsupportedPlatform)?, &roots)
    }

    /// The testable part: manifest text, target triple and the roots to search.
    pub fn locate_in(manifest: &str, triple: &str, roots: &[PathBuf]) -> Result<Self> {
        let manifest = Manifest::from_json(manifest)?;
        let path = partnerit_sidecar::locate_and_verify(&manifest, triple, NAME, roots)?;
        let meta = std::fs::metadata(&path).map_err(|e| io_err(format!("cannot stat {}", path.display()), e))?;
        Ok(Self { path, len: meta.len(), modified: meta.modified().ok() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Fails when the file is not the one that was verified.
    pub(crate) fn recheck(&self) -> Result<()> {
        let meta = std::fs::metadata(&self.path).map_err(|e| io_err(format!("cannot stat {}", self.path.display()), e))?;
        if meta.len() != self.len || meta.modified().ok() != self.modified {
            return Err(Error::BdChanged(self.path.clone()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const T: &str = "x86_64-unknown-linux-gnu";

    fn manifest_for(sha: &str) -> String {
        format!(
            r#"{{"platforms":{{"{T}":[{{"name":"bd","version":"0","url":"u","archive_sha256":"x","binary_path":"bd","binary_sha256":"{sha}"}}]}}}}"#
        )
    }

    fn bin_root(content: &[u8]) -> (tempfile::TempDir, String) {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join(T)).unwrap();
        fs::write(d.path().join(T).join("bd"), content).unwrap();
        let sha = partnerit_sidecar::sha256_of_file(&d.path().join(T).join("bd")).unwrap();
        (d, sha)
    }

    #[test]
    fn a_matching_checksum_passes() {
        let (d, sha) = bin_root(b"bd");
        let v = VerifiedBd::locate_in(&manifest_for(&sha), T, &[d.path().to_path_buf()]).unwrap();
        assert_eq!(v.path(), d.path().join(T).join("bd"));
        v.recheck().unwrap();
    }

    #[test]
    fn a_wrong_or_unset_checksum_and_a_missing_file_are_errors() {
        let (d, _) = bin_root(b"bd");
        let roots = [d.path().to_path_buf()];
        let e = VerifiedBd::locate_in(&manifest_for(&"0".repeat(64)), T, &roots).unwrap_err();
        assert!(matches!(e, Error::Sidecar(partnerit_sidecar::Error::ChecksumMismatch { .. })), "{e}");
        let e = VerifiedBd::locate_in(&manifest_for("TODO"), T, &roots).unwrap_err();
        assert!(matches!(e, Error::Sidecar(partnerit_sidecar::Error::ChecksumNotSet)), "{e}");
        let empty = tempfile::tempdir().unwrap();
        let e = VerifiedBd::locate_in(&manifest_for("x"), T, &[empty.path().to_path_buf()]).unwrap_err();
        assert!(matches!(e, Error::Sidecar(partnerit_sidecar::Error::NotFound { .. })), "{e}");
    }

    #[test]
    fn a_file_replaced_after_the_check_is_refused() {
        let (d, sha) = bin_root(b"bd");
        let v = VerifiedBd::locate_in(&manifest_for(&sha), T, &[d.path().to_path_buf()]).unwrap();
        fs::write(d.path().join(T).join("bd"), b"bd but longer").unwrap();
        assert!(matches!(v.recheck(), Err(Error::BdChanged(_))));
    }

    #[test]
    fn the_embedded_manifest_names_bd_1_3_4_for_this_platform() {
        let m = Manifest::from_json(MANIFEST).unwrap();
        let entry = m.entry(host_triple().unwrap(), NAME).unwrap();
        assert_eq!(entry.version, "1.3.4");
    }
}
