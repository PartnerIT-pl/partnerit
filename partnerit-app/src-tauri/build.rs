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
    // `generate_context!` embeds `ui/dist` and fails when it is missing, which a fresh checkout or worktree has not built
    // yet (job-y1z). Debug builds and tests do not show the page, so they get an empty placeholder (`dist/` is untracked).
    // A release build gets none: shipping a window without its page must stay a visible build error.
    let dist = std::path::Path::new("../ui/dist");
    if !dist.join("index.html").is_file() && std::env::var("PROFILE").as_deref() != Ok("release") {
        std::fs::create_dir_all(dist).expect("create ui/dist");
        std::fs::write(dist.join("index.html"), "<!doctype html><title>PartnerIT</title>\n").expect("write the placeholder ui/dist/index.html");
    }
    // The page is embedded in release builds; rebuild when it changes.
    println!("cargo:rerun-if-changed=../ui/dist");
    tauri_build::build()
}
