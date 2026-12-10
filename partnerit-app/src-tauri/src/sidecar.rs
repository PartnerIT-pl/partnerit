//! Locating the bundled terminal core, `partnerit-core`.
//!
//! The window bundles the core as a Tauri sidecar (`bundle > externalBin` in `tauri.conf.json`). The build step
//! `sidecars/build-core.sh` builds it from `partnerit-core/` into `sidecars/bin/partnerit-core-<target triple>`;
//! tauri-build copies that file next to the window's executable in every cargo build (the build fails without it),
//! and an installer bundle puts it next to the executable too. So the window looks for it there and nowhere else, as
//! for its other helpers.
//!
//! Deliberate difference from the downloaded core this replaced, which was checked against a SHA-256 pinned in
//! `sidecars/manifest.json`: no checksum. The core is built from this repository in the same build as the window, and
//! code signing of a macOS or Windows bundle rewrites the executable, so a checksum taken at build time would refuse a
//! signed bundle. `PARTNERIT_SIDECAR_DIR` (the override for `bd`) does not apply to the core, so no environment
//! variable can point a build at another executable.

use crate::error::ApiError;
use serde_json::json;
use std::path::{Path, PathBuf};

/// The core's executable next to `exe` (the window's executable), as tauri-build and the bundles name it.
pub fn candidate(exe: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) { "partnerit-core.exe" } else { "partnerit-core" };
    exe.parent().map(|d| d.join(name))
}

/// Finds the core next to the window's executable.
pub fn locate() -> Result<PathBuf, ApiError> {
    if cfg!(not(unix)) {
        // The core has no Windows implementation yet (ConPTY and a named pipe are not written).
        return Err(ApiError::with("sidecar_unsupported", json!({ "platform": std::env::consts::OS })));
    }
    let exe = std::env::current_exe().map_err(|e| ApiError::with("sidecar_missing", json!({ "detail": e.to_string() })))?;
    locate_from(&exe)
}

/// The testable part.
pub fn locate_from(exe: &Path) -> Result<PathBuf, ApiError> {
    match candidate(exe) {
        Some(p) if p.is_file() => Ok(p),
        p => Err(ApiError::with("sidecar_missing", json!({ "searched": p.map(|p| vec![p.display().to_string()]).unwrap_or_default() }))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn the_core_is_found_only_next_to_the_executable() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("partnerit-app");
        let err = locate_from(&exe).unwrap_err();
        assert_eq!(err.code, "sidecar_missing");
        assert_eq!(err.data["searched"][0], d.path().join("partnerit-core").display().to_string());
        fs::write(d.path().join("partnerit-core"), b"core").unwrap();
        assert_eq!(locate_from(&exe).unwrap(), d.path().join("partnerit-core"));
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
