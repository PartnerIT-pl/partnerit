// No console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! The PartnerIT window: the interface of the cores on its list. It links each core it uses, all at once (`links.rs`,
//! `core_link.rs`), passes the page's commands to the core they name (`forward.rs`), their terminals and desktop views
//! (`terminals.rs`, `views.rs`) and shows their events and questions; the window settings, the theme and the self-test
//! are the window's own (`app_state.rs`, `desktop_theme.rs`, `selftest.rs`).

mod app_state;
mod clipboard;
mod core_install;
mod core_link;
mod cores;
mod desktop_theme;
mod display_windows;
mod error;
mod files;
mod forward;
mod links;
mod login_view;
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
mod terminals;
mod sso;
mod token_copy;
mod updates;
mod views;
#[cfg(any(test, not(target_os = "linux")))]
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

/// The commands of the page; the self-test build adds its test-only ones.
/// The handler of the window's own commands and their paths (`forward::handles` sends every other command to the core).
macro_rules! commands {
    (@list $($command:path),*) => {
        (tauri::generate_handler![$($command),*], [$(stringify!($command)),*])
    };
    ($($extra:path),*) => {
        commands!(@list
            get_locale,
            desktop_theme::desktop_theme_get,
            desktop_theme::desktop_theme_settings,
            desktop_theme::desktop_theme_set_enabled,
            app_state::app_state,
            app_state::login_start,
            app_state::login_cancel,
            app_state::logout,
            app_state::server_url_set,
            app_state::work_mode_set,
            app_state::connect_core_get,
            app_state::connect_core_set,
            app_state::agent_choice_get,
            app_state::agent_choice_set,
            terminals::terminal_subscribe,
            terminals::terminal_ack,
            views::view_shown_note,
            views::rdp_view_open,
            views::rdp_view_ack,
            views::rdp_view_close,
            views::rdp_view_input,
            views::vnc_view_open,
            views::vnc_view_ack,
            views::vnc_view_close,
            views::vnc_view_input,
            views::web_view_open,
            views::web_view_ack,
            views::web_view_close,
            views::web_view_input,
            views::display_view_open,
            views::display_view_ack,
            views::display_view_close,
            views::display_view_input,
            files::files_put,
            files::files_get,
            files::files_cancel,
            display_windows::display_open,
            display_windows::display_move,
            display_windows::display_choice,
            display_windows::display_choice_set,
            display_windows::display_places,
            display_windows::display_tab_closed,
            display_windows::display_window_fit,
            display_windows::display_window_info,
            links::core_question_answer,
            links::core_questions_open,
            ssh_link::ssh_link_prompt_answer,
            ssh_link::ssh_link_prompts_open,
            system_browser::open_in_system_browser,
            clipboard::clipboard_write_text,
            updates::update_status,
            updates::update_core_status,
            updates::update_window_plan,
            updates::update_window_start,
            updates::update_core_start,
            updates::release_notes,
            cores::cores_list,
            cores::cores_detect,
            cores::core_register_wss,
            cores::core_register_ssh,
            cores::core_register_rdp,
            cores::core_set_forwarding,
            cores::core_set_connect_at_start,
            cores::core_set_web_local,
            cores::core_unregister,
            cores::core_activate,
            cores::core_link_retry,
            core_install::core_install_probe,
            core_install::core_install_probe_rdp,
            core_install::core_install_plan,
            core_install::core_install_file,
            core_install::core_install_run,
            core_install::core_install_cancel,
            core_install::core_install_close,
            core_install::core_install_sudo_answer,
            core_install::core_install_view_open,
            core_install::core_install_view_ack,
            core_install::core_install_view_close,
            core_install::core_install_view_input,
            windows_session::windows_session_open,
            windows_session::windows_session_close,
            windows_session::windows_session_cancel,
            windows_session::windows_session_state,
            selftest::selftest_config,
            selftest::selftest_report,
            selftest::selftest_progress,
            selftest::selftest_leftovers,
            selftest::selftest_server_url,
            selftest::selftest_signal
            $(, $extra)*
        )
    };
}

/// Names the type of the window's own command handler (`generate_handler!` alone leaves its argument to inference).
fn typed<F: Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool, const N: usize>((f, names): (F, [&'static str; N])) -> (F, [&'static str; N]) {
    (f, names)
}

/// The bundle identifier of `tauri.conf.json`, the base of the single-instance guard's identifier.
const BUNDLE_IDENTIFIER: &str = "pl.partnerit.app";

/// One window per user session (job-8vg.27): one window links the account's core at a time, so a second start hands over
/// to the first window, which is shown and focused, and exits. The plugin must come first: it decides before the rest
/// of the set-up runs. On Linux it uses the D-Bus session bus; without one the window starts normally.
fn single_instance(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.plugin(
        tauri_plugin_single_instance::Builder::new()
            .dbus_id(mode::instance_id(mode::current_isolation(), BUNDLE_IDENTIFIER, std::env::var("PARTNERIT_SELFTEST_DIR").ok().as_deref()))
            .callback(|app, _argv, _cwd| {
                eprintln!("[PartnerIT] a second start was handed over to this window");
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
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
    // The executable the endpoint names to `ssh` and expects of its requesters, read once at start (`own_exe`).
    let _ = partnerit_ssh::askpass_mode::own_exe();
    let builder = single_instance(tauri::Builder::default()).plugin(tauri_plugin_dialog::init()).manage(Arc::new(terminals::Subscriptions::default())).manage(Arc::new(views::Views::default())).manage(Arc::new(files::Transfers::default()));
    // The commands of the window, and the self-test build's test-only ones; the list is kept on one line because the
    // release check looks for the cfg line just before every line that names the module.
    #[cfg(feature = "ui-selftest")]
    let (own, own_names) = typed(commands!(selftest_tools::selftest_ssh_target, selftest_tools::selftest_rdp_target, selftest_tools::selftest_vnc_target, selftest_tools::selftest_web_target, selftest_tools::selftest_tool_call, selftest_tools::selftest_ssh_state, selftest_tools::selftest_agent_start, selftest_tools::selftest_agent_state, selftest_tools::selftest_pids_alive, selftest_tools::selftest_display_windows, selftest_tools::selftest_display_window_close, selftest_tools::selftest_core_token, selftest_tools::selftest_core_children, selftest_tools::selftest_observe_host, selftest_tools::selftest_link_gap, selftest_tools::selftest_clipboard_last));
    #[cfg(not(feature = "ui-selftest"))]
    let (own, own_names) = typed(commands!());
    // The window's own commands stay in the window; every other command goes to the core.
    let builder = builder.invoke_handler(move |invoke| {
        if forward::handles(&own_names, invoke.message.command()) {
            forward::invoke(invoke);
            true
        } else {
            own(invoke)
        }
    });
    let app = builder
        .setup(move |app| {
            let user = std::env::var("USER").unwrap_or_default();
            let iso = mode::current_isolation();
            let selftest_dir = selftest_dir();
            let config_dir = app_state::config_dir(iso, selftest_dir.clone(), app.path().app_config_dir().ok(), std::env::temp_dir(), &user)
                .ok_or("the application's configuration directory is not known")?;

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
                .map_err(|e| format!("the window key could not be read or made: {e}"))?;
            app.manage(shared.ssh().clone());
            // Installing the core on another computer from the core wizard: its SSH logins use the window's askpass
            // endpoint, its RDP logons the RDP links' questions.
            app.manage(core_install::Installs::new(emit.clone(), shared.ssh().clone(), shared.rdp().clone(), app.package_info().version.to_string()));
            // The window's and the cores' versions against the newest release: one check per start (job-q59c).
            let updates = updates::Updates::new(emit.clone(), &config_dir);
            updates.start();
            app.manage(updates);
            // The RDP connections that open the Windows sessions of WSS-linked cores use the RDP links' questions.
            app.manage(windows_session::WindowsSessions::new(shared.rdp().clone(), emit));
            let links = links::Links::new(shared);
            app.manage(links.clone());
            let controller = app_state::Controller::new(app.handle().clone(), links, config_dir, work, iso == mode::Isolation::User);
            app.manage(controller.clone());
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
            RunEvent::Exit => selftest::on_exit(handle),
            // The separate windows of display sessions belong to the main window: they do not keep the application alive.
            RunEvent::WindowEvent { label, event: tauri::WindowEvent::Destroyed, .. } if label == "main" => {
                if handle.webview_windows().keys().any(|l| l.starts_with(display_windows::LABEL_PREFIX)) {
                    handle.exit(0);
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
