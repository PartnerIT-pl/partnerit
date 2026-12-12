//! Locating the core's executable, `partnerit-core`, which the window starts when the account's core is not running.
//!
//! The build step `sidecars/build-core.sh` builds the core from `partnerit-core/` into
//! `sidecars/bin/partnerit-core-<target triple>` (with `.exe` on Windows). Two places hold it, searched in this order:
//!
//! 1. next to the window's executable: the base `tauri.conf.json` lists it in `bundle > externalBin`, so tauri-build
//!    copies it there in every cargo build (dev builds and tests; the build fails without it);
//! 2. `core/partnerit-core` in the resource directory of the installed bundle: the release overlay of
//!    `scripts/release.sh` takes the core out of `externalBin` and ships it as a resource, so the window's package
//!    does not own `/usr/bin/partnerit-core` and can be installed beside the standalone `partnerit-core` package.
//!
//! No checksum: the core is built from this repository in the same build as the window, and code signing of a macOS or
//! Windows bundle rewrites the executable, so a checksum taken at build time would refuse a signed bundle. No
//! environment variable can point the window at another executable.

use crate::error::ApiError;
use serde_json::json;
use std::path::{Path, PathBuf};

pub fn file_name() -> &'static str {
    if cfg!(windows) {
        "partnerit-core.exe"
    } else {
        "partnerit-core"
    }
}

/// Finds the core: next to the window's executable first, then in the bundle's resource directory
/// (`app.path().resource_dir()`).
pub fn locate(resource_dir: Option<&Path>) -> Result<PathBuf, ApiError> {
    let exe = std::env::current_exe().map_err(|e| ApiError::with("sidecar_missing", json!({ "detail": e.to_string() })))?;
    locate_from(&exe, resource_dir)
}

fn locate_from(exe: &Path, resource_dir: Option<&Path>) -> Result<PathBuf, ApiError> {
    let next_to_exe = exe.parent().map(|d| d.join(file_name()));
    let in_resources = resource_dir.map(|r| r.join("core").join(file_name()));
    let searched: Vec<PathBuf> = next_to_exe.into_iter().chain(in_resources).collect();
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
    fn this_build_has_the_core_next_to_its_executables() {
        // tauri-build copied the sidecar next to the build's executables (`target/<profile>`); a test binary is
        // deeper (`target/<profile>/deps`, or `target/<profile>/build/<crate>/<hash>/out` with Cargo's newer layout).
        let exe = std::env::current_exe().unwrap();
        let found = exe.ancestors().skip(1).take(6).find(|d| d.join(file_name()).is_file());
        assert!(found.is_some(), "no partnerit-core in the directories above {}", exe.display());
    }

    #[test]
    fn the_core_is_found_next_to_the_executable_before_the_resource_directory() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        let res = d.path().join("lib").join("partnerit");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(res.join("core")).unwrap();
        let exe = bin.join("partnerit-app");
        let in_res = res.join("core").join(file_name());
        // Nothing yet: the error lists both searched paths, in the search order.
        let err = locate_from(&exe, Some(&res)).unwrap_err();
        assert_eq!(err.code, "sidecar_missing");
        assert_eq!(err.data["searched"], json!([bin.join(file_name()).display().to_string(), in_res.display().to_string()]));
        fs::write(&in_res, b"resource core").unwrap();
        assert_eq!(locate_from(&exe, Some(&res)).unwrap(), in_res);
        fs::write(bin.join(file_name()), b"core").unwrap();
        assert_eq!(locate_from(&exe, Some(&res)).unwrap(), bin.join(file_name()));
    }
}
