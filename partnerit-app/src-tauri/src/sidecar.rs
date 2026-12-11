//! Locating the bundled terminal core, `partnerit-core`.
//!
//! The build step `sidecars/build-core.sh` builds the core from `partnerit-core/` into
//! `sidecars/bin/partnerit-core-<target triple>`. Two places hold it, searched in this order:
//!
//! 1. next to the window's executable: the base `tauri.conf.json` lists it in `bundle > externalBin`, so tauri-build
//!    copies it there in every cargo build (dev builds and tests; the build fails without it);
//! 2. `core/partnerit-core` in the resource directory of the installed bundle: the release overlay of
//!    `scripts/release.sh` takes the core out of `externalBin` and ships it as a resource, so the window's package
//!    does not own `/usr/bin/partnerit-core` and can be installed beside the standalone `partnerit-core` package.
//!
//! Deliberate difference from the downloaded core this replaced, which was checked against a SHA-256 pinned in
//! `sidecars/manifest.json`: no checksum. The core is built from this repository in the same build as the window, and
//! code signing of a macOS or Windows bundle rewrites the executable, so a checksum taken at build time would refuse a
//! signed bundle. `PARTNERIT_SIDECAR_DIR` (the override for `bd`) does not apply to the core, so no environment
//! variable can point a build at another executable.

use crate::error::ApiError;
use serde_json::json;
use std::path::{Path, PathBuf};

fn file_name() -> &'static str {
    if cfg!(windows) { "partnerit-core.exe" } else { "partnerit-core" }
}

/// The core's executable next to `exe` (the window's executable), as tauri-build names it.
pub fn candidate(exe: &Path) -> Option<PathBuf> {
    exe.parent().map(|d| d.join(file_name()))
}

/// The core in the private resource directory of an installed bundle (`<resource dir>/core/partnerit-core`).
pub fn resource_candidate(resource_dir: &Path) -> PathBuf {
    resource_dir.join("core").join(file_name())
}

/// Finds the core: next to the window's executable first, then in the bundle's resource directory
/// (`app.path().resource_dir()`).
pub fn locate(resource_dir: Option<&Path>) -> Result<PathBuf, ApiError> {
    if cfg!(not(unix)) {
        // The core has no Windows implementation yet (ConPTY and a named pipe are not written).
        return Err(ApiError::with("sidecar_unsupported", json!({ "platform": std::env::consts::OS })));
    }
    let exe = std::env::current_exe().map_err(|e| ApiError::with("sidecar_missing", json!({ "detail": e.to_string() })))?;
    locate_from(&exe, resource_dir)
}

/// The testable part.
pub fn locate_from(exe: &Path, resource_dir: Option<&Path>) -> Result<PathBuf, ApiError> {
    let searched: Vec<PathBuf> = candidate(exe).into_iter().chain(resource_dir.map(resource_candidate)).collect();
    match searched.iter().find(|p| p.is_file()) {
        Some(p) => Ok(p.clone()),
        None => Err(ApiError::with("sidecar_missing", json!({ "searched": searched.iter().map(|p| p.display().to_string()).collect::<Vec<_>>() }))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn the_core_is_found_next_to_the_executable() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("partnerit-app");
        let err = locate_from(&exe, None).unwrap_err();
        assert_eq!(err.code, "sidecar_missing");
        assert_eq!(err.data["searched"][0], d.path().join("partnerit-core").display().to_string());
        assert_eq!(err.data["searched"].as_array().unwrap().len(), 1);
        fs::write(d.path().join("partnerit-core"), b"core").unwrap();
        assert_eq!(locate_from(&exe, None).unwrap(), d.path().join("partnerit-core"));
    }

    #[test]
    fn the_core_is_found_in_the_resource_directory_after_the_executable_directory() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        let res = d.path().join("lib").join("partnerit");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(res.join("core")).unwrap();
        let exe = bin.join("partnerit-app");
        let in_res = res.join("core").join("partnerit-core");
        // Nothing yet: the error lists both searched paths, in the search order.
        let err = locate_from(&exe, Some(&res)).unwrap_err();
        assert_eq!(err.code, "sidecar_missing");
        assert_eq!(err.data["searched"], json!([bin.join("partnerit-core").display().to_string(), in_res.display().to_string()]));
        // Only in the resource directory.
        fs::write(&in_res, b"resource core").unwrap();
        assert_eq!(locate_from(&exe, Some(&res)).unwrap(), in_res);
        // Both: the one next to the executable wins.
        fs::write(bin.join("partnerit-core"), b"core").unwrap();
        assert_eq!(locate_from(&exe, Some(&res)).unwrap(), bin.join("partnerit-core"));
    }

    #[test]
    fn this_build_has_the_core_next_to_its_executables() {
        // tauri-build copied the sidecar next to the build's executables (`target/<profile>`); a test binary is
        // deeper (`target/<profile>/deps`, or `target/<profile>/build/<crate>/<hash>/out` with Cargo's newer layout).
        let exe = std::env::current_exe().unwrap();
        let found = exe.ancestors().skip(1).take(6).find(|d| d.join("partnerit-core").is_file());
        assert!(found.is_some(), "no partnerit-core in the directories above {}", exe.display());
    }
}
