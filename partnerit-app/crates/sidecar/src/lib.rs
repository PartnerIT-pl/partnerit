//! Manifest of the downloaded bundled binaries (today only `bd`) and verification of their SHA-256 checksums. The
//! terminal core is built from this repository (`partnerit-app/sidecars/build-core.sh`) and is not in the manifest.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Value of `sha256` that means the checksum has not been set yet.
pub const CHECKSUM_NOT_SET: &str = "TODO";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read file: {0}")]
    Read(#[from] io::Error),
    #[error("invalid manifest: {0}")]
    Manifest(#[from] serde_json::Error),
    #[error("unknown platform: {0}")]
    UnknownPlatform(String),
    #[error("unknown binary: {0}")]
    UnknownBinary(String),
    #[error("checksum not set")]
    ChecksumNotSet,
    #[error("checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("{name} not found, searched: {}", .searched.join(", "))]
    NotFound { name: String, searched: Vec<String> },
}

/// One binary for one platform.
#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    pub name: String,
    pub version: String,
    /// Download URL of the archive.
    pub url: String,
    /// SHA-256 of the archive as published by the vendor.
    pub archive_sha256: String,
    /// Path of the executable inside the archive.
    pub binary_path: String,
    /// SHA-256 of the executable extracted from the archive.
    pub binary_sha256: String,
}

/// Manifest: platform (target triple) -> list of binaries. A platform with no build of a binary has no entry for it.
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub notes: Vec<String>,
    pub platforms: BTreeMap<String, Vec<Entry>>,
}

impl Manifest {
    pub fn from_json(text: &str) -> Result<Self, Error> {
        Ok(serde_json::from_str(text)?)
    }

    pub fn from_file(path: &Path) -> Result<Self, Error> {
        Self::from_json(&fs::read_to_string(path)?)
    }

    pub fn entry(&self, platform: &str, name: &str) -> Result<&Entry, Error> {
        self.platforms
            .get(platform)
            .ok_or_else(|| Error::UnknownPlatform(platform.to_string()))?
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| Error::UnknownBinary(name.to_string()))
    }

    /// Checks that the downloaded archive has the SHA-256 checksum recorded in the manifest.
    pub fn verify_archive(&self, platform: &str, name: &str, file: &Path) -> Result<(), Error> {
        let entry = self.entry(platform, name)?;
        verify_file(&entry.archive_sha256, file)
    }

    /// Checks that the unpacked executable has the SHA-256 checksum recorded in the manifest.
    pub fn verify_binary(&self, platform: &str, name: &str, file: &Path) -> Result<(), Error> {
        let entry = self.entry(platform, name)?;
        verify_file(&entry.binary_sha256, file)
    }
}

/// Directories to search for the bundled executables, in order; each one is laid out like `sidecars/bin`
/// (`<root>/<target triple>/<binary_path>`). Pure, so the order can be tested.
///
/// 1. `env_override` (`PARTNERIT_SIDECAR_DIR`; for packaging and tests; the checksum still has to match);
/// 2. `<exe_dir>/sidecars/bin`;
/// 3. `<resource_dir>/sidecars/bin` (an installed bundle);
/// 4. `source_tree` (the `sidecars/bin` directory of the source tree, only in a development build).
pub fn search_roots(
    env_override: Option<OsString>,
    exe_dir: Option<&Path>,
    resource_dir: Option<&Path>,
    source_tree: Option<&Path>,
) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(p) = env_override.filter(|p| !p.is_empty()) {
        v.push(PathBuf::from(p));
    }
    if let Some(d) = exe_dir {
        v.push(d.join("sidecars").join("bin"));
    }
    if let Some(d) = resource_dir {
        v.push(d.join("sidecars").join("bin"));
    }
    if let Some(d) = source_tree {
        v.push(d.to_path_buf());
    }
    v
}

/// Finds the executable `name` for `platform` in the first of `roots` that holds it and checks its SHA-256
/// against `manifest`. A missing file, a missing checksum (`TODO`) and a wrong checksum are all errors.
pub fn locate_and_verify(manifest: &Manifest, platform: &str, name: &str, roots: &[PathBuf]) -> Result<PathBuf, Error> {
    let entry = manifest.entry(platform, name)?;
    let candidates: Vec<PathBuf> = roots.iter().map(|r| r.join(platform).join(&entry.binary_path)).collect();
    let Some(path) = candidates.iter().find(|p| p.is_file()) else {
        return Err(Error::NotFound {
            name: name.to_string(),
            searched: candidates.iter().map(|p| p.display().to_string()).collect(),
        });
    };
    manifest.verify_binary(platform, name, path)?;
    Ok(path.clone())
}

fn verify_file(expected: &str, file: &Path) -> Result<(), Error> {
    if expected == CHECKSUM_NOT_SET {
        return Err(Error::ChecksumNotSet);
    }
    let actual = sha256_of_file(file)?;
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(Error::ChecksumMismatch { expected: expected.to_string(), actual })
    }
}

pub fn sha256_of_file(path: &Path) -> Result<String, Error> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)?;
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const PLATFORM: &str = "x86_64-unknown-linux-gnu";

    fn file_with(content: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f.flush().unwrap();
        f
    }

    fn manifest(archive_sha: &str, binary_sha: &str) -> Manifest {
        Manifest::from_json(&format!(
            r#"{{"platforms":{{"{PLATFORM}":[{{"name":"bd","version":"1.3.4","url":"https://example.invalid/bd.tar.gz","archive_sha256":"{archive_sha}","binary_path":"bd","binary_sha256":"{binary_sha}"}}]}}}}"#
        ))
        .unwrap()
    }

    fn repository_manifest() -> Manifest {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/manifest.json");
        Manifest::from_file(&path).unwrap()
    }

    #[test]
    fn correct_checksum_passes() {
        let f = file_with(b"content");
        let sha = sha256_of_file(f.path()).unwrap();
        let m = manifest(&sha, &sha);
        assert!(m.verify_archive(PLATFORM, "bd", f.path()).is_ok());
        assert!(m.verify_binary(PLATFORM, "bd", f.path()).is_ok());
    }

    #[test]
    fn archive_and_binary_are_checked_against_their_own_checksum() {
        let f = file_with(b"content");
        let sha = sha256_of_file(f.path()).unwrap();
        let m = manifest(&sha, "0000");
        assert!(m.verify_archive(PLATFORM, "bd", f.path()).is_ok());
        assert!(matches!(m.verify_binary(PLATFORM, "bd", f.path()), Err(Error::ChecksumMismatch { .. })));
    }

    #[test]
    fn modified_file_fails() {
        let f = file_with(b"content");
        let sha = sha256_of_file(f.path()).unwrap();
        let modified = file_with(b"content!");
        let m = manifest(&sha, &sha);
        let err = m.verify_archive(PLATFORM, "bd", modified.path()).unwrap_err();
        assert!(matches!(err, Error::ChecksumMismatch { .. }));
        let err = m.verify_binary(PLATFORM, "bd", modified.path()).unwrap_err();
        assert!(matches!(err, Error::ChecksumMismatch { .. }));
    }

    #[test]
    fn unknown_platform_is_an_error() {
        let f = file_with(b"x");
        let m = manifest("abc", "abc");
        let err = m.verify_archive("riscv64-unknown-none", "bd", f.path()).unwrap_err();
        assert!(matches!(err, Error::UnknownPlatform(_)));
        let err = m.verify_binary("riscv64-unknown-none", "bd", f.path()).unwrap_err();
        assert!(matches!(err, Error::UnknownPlatform(_)));
    }

    #[test]
    fn unknown_binary_is_an_error() {
        let f = file_with(b"x");
        let m = manifest("abc", "abc");
        let err = m.verify_archive(PLATFORM, "nope", f.path()).unwrap_err();
        assert!(matches!(err, Error::UnknownBinary(_)));
        let err = m.verify_binary(PLATFORM, "nope", f.path()).unwrap_err();
        assert!(matches!(err, Error::UnknownBinary(_)));
    }

    #[test]
    fn todo_checksum_is_an_error() {
        let f = file_with(b"x");
        let m = manifest("TODO", "TODO");
        let err = m.verify_archive(PLATFORM, "bd", f.path()).unwrap_err();
        assert_eq!(err.to_string(), "checksum not set");
        let err = m.verify_binary(PLATFORM, "bd", f.path()).unwrap_err();
        assert_eq!(err.to_string(), "checksum not set");
    }

    #[test]
    fn search_root_order_is_override_exe_resource_source() {
        let r = search_roots(Some("/o".into()), Some(Path::new("/e")), Some(Path::new("/r")), Some(Path::new("/s")));
        assert_eq!(r, ["/o", "/e/sidecars/bin", "/r/sidecars/bin", "/s"].map(PathBuf::from));
        assert!(search_roots(Some("".into()), None, None, None).is_empty());
    }

    #[test]
    fn locate_and_verify_takes_the_first_root_with_the_file_and_checks_it() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        fs::create_dir_all(b.path().join(PLATFORM)).unwrap();
        fs::write(b.path().join(PLATFORM).join("bd"), b"bd").unwrap();
        let sha = sha256_of_file(&b.path().join(PLATFORM).join("bd")).unwrap();
        let roots = [a.path().to_path_buf(), b.path().to_path_buf()];
        let got = locate_and_verify(&manifest(&sha, &sha), PLATFORM, "bd", &roots).unwrap();
        assert_eq!(got, b.path().join(PLATFORM).join("bd"));
        let bad = locate_and_verify(&manifest(&sha, &"0".repeat(64)), PLATFORM, "bd", &roots).unwrap_err();
        assert!(matches!(bad, Error::ChecksumMismatch { .. }));
        let unset = locate_and_verify(&manifest(&sha, "TODO"), PLATFORM, "bd", &roots).unwrap_err();
        assert!(matches!(unset, Error::ChecksumNotSet));
        let missing = locate_and_verify(&manifest(&sha, &sha), PLATFORM, "bd", &roots[..1]).unwrap_err();
        assert!(matches!(missing, Error::NotFound { .. }));
        let unknown = locate_and_verify(&manifest(&sha, &sha), "riscv64-none", "bd", &roots).unwrap_err();
        assert!(matches!(unknown, Error::UnknownPlatform(_)));
    }

    #[test]
    fn repository_manifest_loads() {
        let m = repository_manifest();
        assert_eq!(m.entry(PLATFORM, "bd").unwrap().version, "1.3.4");
        // Windows on aarch64 is not supported: bd has no usable build for it, so the manifest has no such section.
        assert!(matches!(
            m.entry("aarch64-pc-windows-msvc", "bd"),
            Err(Error::UnknownPlatform(_))
        ));
        // Only bd is downloaded: the terminal core is built from this repository.
        assert!(m.platforms.values().flatten().all(|e| e.name == "bd"));
        assert!(m.notes.iter().any(|n| n.contains("Windows on aarch64 is not a supported platform")));
    }

    #[test]
    fn repository_manifest_has_no_placeholder_checksums() {
        let m = repository_manifest();
        for (platform, entries) in &m.platforms {
            for e in entries {
                for (field, value) in [("archive_sha256", &e.archive_sha256), ("binary_sha256", &e.binary_sha256)] {
                    assert_ne!(value, CHECKSUM_NOT_SET, "{platform}/{}: {field} is a placeholder", e.name);
                    assert_eq!(value.len(), 64, "{platform}/{}: {field} is not a SHA-256", e.name);
                    assert!(value.chars().all(|c| c.is_ascii_hexdigit()), "{platform}/{}: {field}", e.name);
                }
                assert!(e.url.starts_with("https://"), "{platform}/{}: url", e.name);
                assert!(!e.binary_path.is_empty(), "{platform}/{}: binary_path", e.name);
            }
        }
    }
}
