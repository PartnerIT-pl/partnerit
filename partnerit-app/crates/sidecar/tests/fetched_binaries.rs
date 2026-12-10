//! Checks the executables downloaded by `sidecars/fetch.sh` against the repository manifest.

use std::path::Path;

use partnerit_sidecar::Manifest;

const PLATFORM: &str = "x86_64-unknown-linux-gnu";

/// Run with `cargo test -p partnerit-sidecar -- --ignored` after `partnerit-app/sidecars/fetch.sh`.
#[test]
#[ignore = "needs the executables downloaded by sidecars/fetch.sh"]
fn fetched_linux_x86_64_binaries_match_manifest() {
    let sidecars = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecars");
    let manifest = Manifest::from_file(&sidecars.join("manifest.json")).unwrap();
    let dir = sidecars.join("bin").join(PLATFORM);
    for name in ["bd"] {
        let entry = manifest.entry(PLATFORM, name).unwrap();
        let file = dir.join(Path::new(&entry.binary_path).file_name().unwrap());
        assert!(
            file.is_file(),
            "{} not found: run partnerit-app/sidecars/fetch.sh first",
            file.display()
        );
        manifest
            .verify_binary(PLATFORM, name, &file)
            .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    }
}
