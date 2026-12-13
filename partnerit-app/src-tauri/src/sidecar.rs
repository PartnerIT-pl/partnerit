//! Locating the core's executable, `partnerit-core`, which the window starts when the account's core is not running.
//!
//! The core is its own package (`partnerit-core`); the window's packages carry no core. Three places are searched, in
//! this order:
//!
//! 1. next to the window's executable: a development build and the tests find the core that
//!    `sidecars/build-core.sh` built there (the base `tauri.conf.json` lists it in `bundle > externalBin`, so
//!    tauri-build copies it in every cargo build), and the Linux packages put both programs in `/usr/bin`;
//! 2. the fixed places of an installed core, the account's own first: `/usr/bin/partnerit-core` on Linux,
//!    `/usr/local/bin/partnerit-core` on macOS, `%LOCALAPPDATA%\Programs\PartnerIT\partnerit-core.exe` and then
//!    `%ProgramFiles%\PartnerIT\partnerit-core.exe` on Windows (the list the Windows RDP worker searches too,
//!    `rdp_link.rs`);
//! 3. a directory of `PATH`.
//!
//! When none holds it the error names every place searched, and the window shows how to install the core package.
//! No checksum: code signing of a macOS or Windows program rewrites the executable, and the window and the core are
//! released together at the same version, which the link checks when it connects. No environment variable can point
//! the window at another executable.

use crate::error::ApiError;
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub fn file_name() -> &'static str {
    if cfg!(windows) {
        "partnerit-core.exe"
    } else {
        "partnerit-core"
    }
}

/// The fixed places of an installed core on this system, the account's own first.
fn installed_places() -> Vec<PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        let per_user = var("LOCALAPPDATA").map(|d| d.join("Programs").join("PartnerIT").join(file_name()));
        let machine = var("ProgramFiles").map(|d| d.join("PartnerIT").join(file_name()));
        per_user.into_iter().chain(machine).collect()
    } else if cfg!(target_os = "macos") {
        vec![PathBuf::from("/usr/local/bin").join(file_name())]
    } else {
        vec![PathBuf::from("/usr/bin").join(file_name())]
    }
}

/// Finds the core: next to the window's executable, then at the fixed places of an installed core, then on `PATH`.
pub fn locate() -> Result<PathBuf, ApiError> {
    let exe = std::env::current_exe().map_err(|e| ApiError::with("sidecar_missing", json!({ "detail": e.to_string() })))?;
    locate_from(&exe, &installed_places(), std::env::var_os("PATH"))
}

/// A program the core package installs beside the core (for example `partnerit-askpass`): next to the window's
/// executable, else in the directory of the core.
pub fn helper(name: &str) -> PathBuf {
    let next_to_exe = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(name)));
    if let Some(p) = next_to_exe.as_ref().filter(|p| p.is_file()) {
        return p.clone();
    }
    match locate().ok().and_then(|core| core.parent().map(|d| d.join(name))) {
        Some(p) if p.is_file() => p,
        _ => next_to_exe.unwrap_or_else(|| PathBuf::from("/nonexistent").join(name)),
    }
}

/// The testable part.
fn locate_from(exe: &Path, installed: &[PathBuf], path: Option<OsString>) -> Result<PathBuf, ApiError> {
    let next_to_exe = exe.parent().map(|d| d.join(file_name()));
    let on_path = path.iter().flat_map(std::env::split_paths).filter(|d| d.is_absolute()).map(|d| d.join(file_name()));
    let searched: Vec<PathBuf> = next_to_exe.into_iter().chain(installed.iter().cloned()).chain(on_path).collect();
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
    fn the_core_is_found_next_to_the_executable_then_at_the_fixed_places_in_order_then_on_the_path() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        let per_user = d.path().join("home").join("Programs");
        let machine = d.path().join("usr").join("bin");
        let on_path = d.path().join("opt").join("tools");
        for dir in [&bin, &per_user, &machine, &on_path] {
            fs::create_dir_all(dir).unwrap();
        }
        let exe = bin.join("partnerit-app");
        let path = std::env::join_paths([Path::new("relative"), on_path.as_path()]).unwrap();
        let fixed = [per_user.join(file_name()), machine.join(file_name())];
        // Nothing yet: the error lists every searched path, in the search order; a relative PATH entry is not searched.
        let err = locate_from(&exe, &fixed, Some(path.clone())).unwrap_err();
        assert_eq!(err.code, "sidecar_missing");
        assert_eq!(err.data["searched"], json!([bin.join(file_name()), fixed[0].clone(), fixed[1].clone(), on_path.join(file_name())].map(|p| p.display().to_string())));
        // Only on the path.
        fs::write(on_path.join(file_name()), b"core on the path").unwrap();
        assert_eq!(locate_from(&exe, &fixed, Some(path.clone())).unwrap(), on_path.join(file_name()));
        // The later fixed place wins over the path, the earlier (the account's own) over the later.
        fs::write(&fixed[1], b"installed core").unwrap();
        assert_eq!(locate_from(&exe, &fixed, Some(path.clone())).unwrap(), fixed[1]);
        fs::write(&fixed[0], b"the account's core").unwrap();
        assert_eq!(locate_from(&exe, &fixed, Some(path.clone())).unwrap(), fixed[0]);
        // Next to the executable wins over all.
        fs::write(bin.join(file_name()), b"core").unwrap();
        assert_eq!(locate_from(&exe, &fixed, Some(path)).unwrap(), bin.join(file_name()));
    }
}
