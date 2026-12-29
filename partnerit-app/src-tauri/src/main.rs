// No console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! The PartnerIT window: the interface of the cores on its list. It links each core it uses, all at once (`links.rs`,
//! `core_link.rs`), passes the page's commands to the core they name (`forward.rs`), their terminals and desktop views
//! (`terminals.rs`, `views.rs`) and shows their events and questions; the window settings, the theme and the self-test
//! are the window's own (`app_state.rs`, `desktop_theme.rs`, `selftest.rs`).

#[macro_use]
mod window_commands;
mod app_state;
mod approval_notice;
mod caller;
mod clipboard;
mod core_install;
mod core_link;
mod cores;
mod desktop_theme;
mod display_windows;
mod entra_page;
mod entra_return;
mod entra_view;
mod error;
mod files;
mod forward;
mod links;
mod log_file;
mod login_view;
mod logins;
mod mode;
mod page;
mod rdp_link;
mod selftest;
// Test-only direct tool calls of the self-test. Not compiled without the feature.
#[cfg(feature = "ui-selftest")]
mod selftest_tools;
mod settings;
mod sidecar;
mod ssh_link;
mod system_browser;
mod tab_windows;
mod terminals;
mod sso;
mod token_copy;
mod updates;
mod views;
mod window_fit;
mod windows_session;

use std::sync::Arc;
use tauri::{Manager as _, RunEvent};

/// Interface language of the operating system, as `"en"` or `"pl"`.
#[tauri::command]
fn get_locale() -> &'static str {
    partnerit_i18n::detect().as_tag()
}

/// The self-test's private directory (`PARTNERIT_SELFTEST_DIR`), only in a build with the `ui-selftest` feature (also when
/// the page's own check is off, as in the single-instance test).
fn selftest_dir() -> Option<std::path::PathBuf> {
    if !cfg!(feature = "ui-selftest") {
        return None;
    }
    std::env::var_os("PARTNERIT_SELFTEST_DIR").map(std::path::PathBuf::from)
}

/// The core this window links: the account's core for the installed window; a core of its own with explicit
/// directories for a development build (under its private directory) and the self-test (under its directory, the
/// data in `data`, as the tests read it).
fn test_core(iso: mode::Isolation, selftest_dir: Option<&std::path::Path>, user: &str) -> Option<core_link::TestCore> {
    if let Some(dir) = selftest_dir {
        return Some(core_link::TestCore::under(&dir.join("core"), dir.join("data")));
    }
    match iso {
        mode::Isolation::User => None,
        mode::Isolation::Private { selftest } => {
            let base = std::env::temp_dir().join(mode::private_dir_name(selftest, user));
            Some(core_link::TestCore::under(&base.join("core"), base.join("core-data")))
        }
    }
}

/// The handler of the window's own commands and their paths (`forward::handles` sends every other command to the core).
macro_rules! handler {
    ($($command:path),*) => {
        (tauri::generate_handler![$($command),*], [$(stringify!($command)),*])
    };
}

/// Names the type of the window's own command handler (`generate_handler!` alone leaves its argument to inference).
fn typed<F: Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool, const N: usize>((f, names): (F, [&'static str; N])) -> (F, [&'static str; N]) {
    (f, names)
}

/// The bundle identifier of `tauri.conf.json`, the base of the single-instance guard's identifier.
const BUNDLE_IDENTIFIER: &str = "pl.partnerit.app";

/// The identifier of this window's single-instance guard (`mode::instance_id`).
fn instance_id() -> String {
    mode::instance_id(mode::current_isolation(), BUNDLE_IDENTIFIER, std::env::var("PARTNERIT_SELFTEST_DIR").ok().as_deref())
}

/// Shows the main window in front of the others, also when it is minimised.
fn bring_forward(app: &tauri::AppHandle) {
    bring_window_forward(app, tab_windows::MAIN);
}

/// The same for the window `label`.
fn bring_window_forward(app: &tauri::AppHandle, label: &str) {
    if let Some(window) = app.get_webview_window(label) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// One window per user session (job-8vg.27): one window links the account's core at a time, so a second start hands over
/// to the first window, which is shown and focused, and exits. The plugin must come first: it decides before the rest
/// of the set-up runs. On Linux it uses the D-Bus session bus; without one the window starts normally.
fn single_instance(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.plugin(
        tauri_plugin_single_instance::Builder::new()
            .dbus_id(instance_id())
            .callback(|app, argv, _cwd| {
                // The browser's answer of a Microsoft sign-in is no second start by the person: a page that sends a wrong
                // address must not even bring the window to the front.
                if let Some(returned) = entra_return::handed_over(&argv) {
                    entra_view::returned(app, returned);
                    return;
                }
                log_file::window_log!("a second start was handed over to this window");
                bring_forward(app);
            })
            .build(),
    )
}

fn main() {
    // `ssh` of the window's own SSH link runs this executable as `SSH_ASKPASS` (`ssh_link.rs`): with the askpass
    // selector set it answers the one question and exits here, before logging, Tokio and the Tauri builder, and above
    // all before the single-instance plugin, which would otherwise hand the question to the running window and exit.
    // The answer goes to the inherited stdout handle; on Windows the release window is a GUI-subsystem program, which
    // works with `ssh.exe` as long as nothing attaches or allocates a console (docs/spikes/askpass.md, "Windows spike
    // for credential hand-off", B2).
    partnerit_ssh::askpass_mode::run_if_selected();
    // The desktop's start with the address at which a Microsoft sign-in ended in the browser: handed to the running window,
    // and exits here for the same reasons (`entra_return.rs`).
    entra_return::run_if_selected();
    // The executable the endpoint names to `ssh` and expects of its requesters, read once at start (`own_exe`).
    let _ = partnerit_ssh::askpass_mode::own_exe();
    let builder = single_instance(tauri::Builder::default()).plugin(tauri_plugin_dialog::init()).manage(Arc::new(terminals::Subscriptions::default())).manage(Arc::new(views::Views::default())).manage(Arc::new(files::Transfers::default())).manage(Arc::new(tab_windows::TabWindows::default()));
    let (own, own_names) = typed(build_commands!(handler));
    // Only the application's own pages call commands (`caller.rs`). The window's own commands stay in the window; every
    // other command goes to the core.
    let builder = builder.invoke_handler(caller::application_pages_only(move |invoke| {
        if forward::handles(&own_names, invoke.message.command()) {
            forward::invoke(invoke);
            true
        } else {
            own(invoke)
        }
    }));
    let app = builder
        .setup(move |app| {
            let user = std::env::var("USER").unwrap_or_default();
            let iso = mode::current_isolation();
            let selftest_dir = selftest_dir();
            let config_dir = app_state::config_dir(iso, selftest_dir.clone(), app.path().app_config_dir().ok(), std::env::temp_dir(), &user)
                .ok_or("the application's configuration directory is not known")?;

            // The window's own messages also go to `window.log` (`log_file.rs`): started from the menu, standard error is
            // lost.
            if let Some(dir) = log_file::dir(app.handle()) {
                log_file::start(dir, &app.package_info().version.to_string());
            }

            // The desktop theme (Omarchy): reads the palette and watches for a switch; inert on other desktops.
            desktop_theme::start(app.handle(), config_dir.clone());

            // Where display sessions are shown (a tab or a window of their own): the choice per program is kept in the
            // window's settings directory.
            app.manage(display_windows::DisplayPlaces::load(&config_dir));

            // The work mode of the window's settings: the environment, else the settings file (a change restarts the
            // window, so it is read once).
            let work = settings::resolve_work_mode(std::env::var(settings::WORK_MODE_ENV_VAR).ok().as_deref(), &settings::load(&config_dir));
            let emit: core_link::Emit = {
                let app = app.handle().clone();
                Arc::new(move |event, payload| page::emit(&app, event, payload))
            };
            let shared = core_link::Shared::new(emit.clone(), iso, test_core(iso, selftest_dir.as_deref(), &user), &config_dir)
                .map_err(|e| format!("the thread that reads the window key could not be started: {e}"))?;
            app.manage(shared.ssh().clone());
            // Installing the core on another computer from the core wizard: its SSH logins use the window's askpass
            // endpoint, its RDP logons the RDP links' questions.
            app.manage(core_install::Installs::new(emit.clone(), shared.ssh().clone(), shared.rdp().clone(), app.package_info().version.to_string()));
            // The window's and the cores' versions against the newest release (job-q59c). `start` reads the installations only;
            // GitHub is asked by the command `update_check`, when the person presses "Check for updates" (job-3kbw).
            let updates = updates::Updates::new(emit.clone(), &config_dir);
            updates.start();
            app.manage(updates);
            // The Microsoft sign-in of a core's RDP connection: its view closes with the core's question.
            let entra = entra_view::EntraViews::new(emit.clone());
            entra.follow(shared.rdp().prompts());
            app.manage(entra);
            // The RDP connections that open the Windows sessions of WSS-linked cores use the RDP links' questions.
            app.manage(windows_session::WindowsSessions::new(shared.rdp().clone(), emit));
            let links = links::Links::new(shared);
            app.manage(links.clone());
            let controller = app_state::Controller::new(app.handle().clone(), links.clone(), config_dir.clone(), work, iso == mode::Isolation::User);
            app.manage(controller.clone());
            // The operating system's notification that a command waits for approval, before the first link. Its id is the
            // bundle identifier (the installer's shortcut has it), and another one for a development build.
            let app_id = mode::instance_id(iso, BUNDLE_IDENTIFIER, std::env::var("PARTNERIT_SELFTEST_DIR").ok().as_deref());
            app.manage(approval_notice::start(app.handle(), links, controller.clone(), app_id, config_dir));
            controller.start();
            #[cfg(not(target_os = "linux"))]
            if let Some(window) = app.get_webview_window("main") {
                window_fit::fit(&window);
            }
            selftest::setup(app);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to start the PartnerIT application");

    app.run(|handle, event| {
        // Closing the window ends nothing of the core: its sessions and agents go on while no window is attached.
        match event {
            RunEvent::Exit => {
                #[cfg(windows)]
                if let Some(notifier) = handle.try_state::<approval_notice::Notifier>() {
                    notifier.ended();
                }
                selftest::on_exit(handle)
            }
            // The separate windows of display sessions and of tabs belong to the main window: they do not keep the application alive.
            RunEvent::WindowEvent { label, event: tauri::WindowEvent::Destroyed, .. } if label == "main" => {
                if handle.webview_windows().keys().any(|l| l.starts_with(display_windows::LABEL_PREFIX) || l.starts_with(tab_windows::LABEL_PREFIX)) {
                    handle.exit(0);
                }
            }
            RunEvent::WindowEvent { label, event: tauri::WindowEvent::Focused(true), .. } if label == tab_windows::MAIN => {
                handle.state::<Arc<tab_windows::TabWindows>>().focused(&label);
                if let Some(notifier) = handle.try_state::<approval_notice::Notifier>() {
                    notifier.focused();
                }
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_instance_identifier_base_is_the_bundle_identifier() {
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["identifier"], super::BUNDLE_IDENTIFIER);
    }
}
