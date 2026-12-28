//! The build script of the window: checks the terminal core and the page, and makes the permission `page-commands`, the
//! one the capability `capabilities/commands.json` grants to the application's own webviews.

use std::collections::BTreeSet;
use std::path::Path;

// The window's own commands (`window_commands!`, `build_commands!`): the list `main.rs` makes its handler from.
include!("src/window_commands.rs");

macro_rules! names {
    ($($command:path),*) => { [$(stringify!($command)),*] };
}

/// Where the core's commands are listed (`partnerit_services::dispatch::COMMANDS`).
const CORE_COMMANDS: &str = "../crates/services/src/dispatch.rs";

/// The commands the core answers before its services see them (`partnerit-core/src/requests.rs`) and the page calls. The
/// core has more of them, which only the window's own code calls; those are not granted to the page.
const CORE_PAGE_COMMANDS: [&str; 2] = ["core_end_all_and_stop", "core_refused_steps_clear"];

/// The commands of `COMMANDS` in the text of `dispatch.rs`. The list is read as text because the services are far too
/// large to build a second time for a build script; a test (`caller.rs`) compares the result with the constant itself.
fn core_commands(source: &str) -> Vec<String> {
    let start = "pub const COMMANDS: &[&str] = &[";
    let list = source.split_once(start).unwrap_or_else(|| panic!("{CORE_COMMANDS} has no `{start}`")).1;
    let list = list.split_once("];").expect("the list of the core's commands ends").0;
    list.lines().flat_map(|l| l.split("//").next().unwrap_or_default().split(',')).map(|c| c.trim().trim_matches('"').to_string()).filter(|c| !c.is_empty()).collect()
}

/// Writes the permission `page-commands`: every command of this build's window and of the core's services, and
/// [`CORE_PAGE_COMMANDS`]. With an application manifest Tauri refuses every other command, and these to every webview no
/// capability grants them to, whether or not `generate_handler!` names them; so the core's commands, which `forward.rs`
/// passes on, have to be here too.
///
/// The file has a second permission, `tab-commands`: the same without what a tab window may not call
/// (`not_for_tab_windows`), for `capabilities/tab-commands.json`.
fn write_page_commands(file: &Path) {
    println!("cargo:rerun-if-changed=src/window_commands.rs");
    println!("cargo:rerun-if-changed={CORE_COMMANDS}");
    let source = std::fs::read_to_string(CORE_COMMANDS).unwrap_or_else(|e| panic!("{CORE_COMMANDS}: {e}"));
    let own = build_commands!(names);
    let mut commands: BTreeSet<String> = own.iter().map(|path| path.rsplit(':').next().unwrap_or(path).trim().to_string()).collect();
    commands.extend(core_commands(&source));
    commands.extend(CORE_PAGE_COMMANDS.map(String::from));
    let permission = |identifier: &str, description: &str, commands: &mut dyn Iterator<Item = &String>| {
        let list: String = commands.map(|c| format!("  \"{c}\",\n")).collect();
        format!("[[permission]]\nidentifier = \"{identifier}\"\ndescription = \"{description}\"\ncommands.allow = [\n{list}]\n")
    };
    let text = [
        permission("page-commands", "The commands of the window and of the core, for the application's own pages", &mut commands.iter()),
        permission("tab-commands", "The commands of a tab in a window of its own", &mut commands.iter().filter(|c| !not_for_tab_windows(c))),
    ]
    .join("\n");
    std::fs::create_dir_all(file.parent().expect("a file in a directory")).expect("create the directory of the permission");
    std::fs::write(file, text).expect("write the permission of the page's commands");
}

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
    let permission = Path::new(&std::env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("page-commands").join("page-commands.toml");
    write_page_commands(&permission);
    // The one permission file instead of `AppManifest::commands`, which writes a file for each of about 270 commands into
    // the source tree. Tauri takes a static pattern; a build script ends right after.
    let pattern: &'static str = Box::leak(permission.to_string_lossy().into_owned().into_boxed_str());
    let attributes = tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().permissions_path_pattern(pattern));
    if let Err(e) = tauri_build::try_build(attributes) {
        println!("{e:#}");
        std::process::exit(1);
    }
}
