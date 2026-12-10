fn main() {
    // The terminal core is a sidecar (`bundle > externalBin` in tauri.conf.json): tauri-build copies
    // `sidecars/bin/partnerit-core-<target triple>` next to the executable and fails without it. Say how to make it.
    let target = std::env::var("TARGET").expect("cargo sets TARGET");
    let ext = if target.contains("windows") { ".exe" } else { "" };
    let core = std::path::Path::new("../sidecars/bin").join(format!("partnerit-core-{target}{ext}"));
    println!("cargo:rerun-if-changed={}", core.display());
    if !core.is_file() {
        panic!("the terminal core {} is missing: run partnerit-app/sidecars/build-core.sh {target} first", core.display());
    }
    // The page is embedded in release builds; rebuild when it changes.
    println!("cargo:rerun-if-changed=../ui/dist");
    tauri_build::build()
}
