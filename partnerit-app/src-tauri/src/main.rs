// No console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agents;
mod audit_view;
mod auth;
mod browser;
mod pty_host;
mod desktop_theme;
mod desktop_view;
mod error;
mod gate;
mod inbox;
mod kb_view;
mod mode;
mod page;
mod prompts;
mod rdp;
mod rdp_prompts;
mod rdp_view;
mod registry;
mod screen;
mod selftest;
// Test-only login parts (browser opener, token store, timers). Not compiled without the feature.
#[cfg(feature = "ui-selftest")]
mod selftest_login;
// Test-only direct tool calls and SSH isolation of the self-test. Not compiled without the feature.
#[cfg(feature = "ui-selftest")]
mod selftest_tools;
mod services;
mod sessions;
mod settings;
mod sidecar;
mod sync;
mod terminals;
mod tools_status;
mod vnc;
mod vnc_prompts;
mod vnc_view;
mod web;
mod web_prompts;
mod web_view;

use pty_host::Manager;
use gate::Gate;
use services::Services;
use tauri::{Manager as _, RunEvent};

/// Interface language of the operating system, as `"en"` or `"pl"`.
#[tauri::command]
fn get_locale() -> &'static str {
    partnerit_i18n::detect().as_tag()
}

/// The test replacements of the login, or none (always none without the `ui-selftest` feature).
#[cfg(feature = "ui-selftest")]
fn test_replacements() -> Option<auth::Replacements> {
    let o = selftest_login::overrides()?;
    let tuning = o.tuning;
    Some(auth::Replacements { opener: o.opener, store: o.store, tune: std::sync::Arc::new(move |c| tuning.apply(c)), tick: o.tick })
}

/// The self-test's private directory, whether or not the login is replaced (job-sb5: without
/// `PARTNERIT_SELFTEST_BROWSER` the directory used to be ignored and the shared temporary one was used).
#[cfg(feature = "ui-selftest")]
fn test_dir() -> Option<std::path::PathBuf> {
    selftest_login::dir()
}

/// The self-test's adjustments of the services (its `ssh`, its guard wait, its own conversations).
#[cfg(feature = "ui-selftest")]
fn test_hooks() -> services::TestHooks {
    services::TestHooks {
        adjust_ssh: Some(std::sync::Arc::new(selftest_tools::adjust_ssh)),
        adjust_guard_wait: Some(std::sync::Arc::new(selftest_tools::adjust_guard_wait)),
        test_conversation: Some(std::sync::Arc::new(selftest_tools::is_selftest)),
    }
}

#[cfg(not(feature = "ui-selftest"))]
fn test_hooks() -> services::TestHooks {
    services::TestHooks::default()
}

#[cfg(not(feature = "ui-selftest"))]
fn test_replacements() -> Option<auth::Replacements> {
    None
}

#[cfg(not(feature = "ui-selftest"))]
fn test_dir() -> Option<std::path::PathBuf> {
    None
}

/// The commands of the page; the self-test build adds its test-only ones.
macro_rules! commands {
    ($($extra:path),*) => {
        tauri::generate_handler![
            get_locale,
            desktop_theme::desktop_theme_get,
            desktop_theme::desktop_theme_settings,
            desktop_theme::desktop_theme_set_enabled,
            auth::app_state,
            auth::login_start,
            auth::login_cancel,
            auth::logout,
            auth::server_url_set,
            auth::work_mode_set,
            terminals::core_ready,
            terminals::terminal_open,
            terminals::terminal_subscribe,
            terminals::terminal_ack,
            terminals::terminal_input,
            terminals::terminal_resize,
            terminals::terminal_close,
            terminals::terminal_list,
            selftest::selftest_config,
            selftest::selftest_report,
            selftest::selftest_progress,
            selftest::selftest_leftovers,
            selftest::selftest_browser_calls,
            selftest::selftest_server_url,
            selftest::selftest_signal,
            services::prompts_pending,
            services::prompt_answer,
            services::prompt_notice_dismiss,
            services::approvals_pending,
            services::approval_decide,
            tools_status::tools_status,
            tools_status::tools_retry,
            agents::agent_start,
            agents::agents_list,
            sessions::sessions_list,
            sessions::session_pause,
            sessions::session_resume,
            sessions::session_disconnect,
            sessions::session_view,
            rdp::rdp_prompts_pending,
            rdp::rdp_prompt_answer,
            rdp::rdp_session_pause,
            rdp::rdp_session_resume,
            rdp::rdp_session_takeover,
            rdp::rdp_session_disconnect,
            rdp_view::rdp_view_open,
            rdp_view::rdp_view_ack,
            rdp_view::rdp_view_close,
            rdp_view::rdp_view_input,
            vnc::vnc_prompts_pending,
            vnc::vnc_prompt_answer,
            vnc::vnc_session_pause,
            vnc::vnc_session_resume,
            vnc::vnc_session_takeover,
            vnc::vnc_session_disconnect,
            vnc_view::vnc_view_open,
            vnc_view::vnc_view_ack,
            vnc_view::vnc_view_close,
            vnc_view::vnc_view_input,
            web::web_prompts_pending,
            web::web_prompt_answer,
            web::web_session_pause,
            web::web_session_resume,
            web::web_session_takeover,
            web::web_session_disconnect,
            web::web_tabs,
            web::web_user_navigate,
            web::web_user_back,
            web::web_user_tab_select,
            web::web_user_tab_close,
            web::web_user_tab_new,
            web::web_status,
            web::approval_picture,
            web_view::web_view_open,
            web_view::web_view_ack,
            web_view::web_view_close,
            web_view::web_view_input,
            web_view::web_view_resize,
            web_view::web_select_options,
            web_view::web_select_choose,
            web_view::web_dialog_answer,
            audit_view::audit_page,
            audit_view::audit_facets,
            audit_view::audit_verify,
            sync::sync_status,
            sync::sync_send_now,
            registry::registry_lookup_host,
            registry::registry_attach_host,
            registry::registry_systems_list,
            registry::registry_hosts_unassigned,
            registry::registry_system_create,
            registry::registry_host_assign,
            registry::registry_host_unassign,
            kb_view::kb_overview,
            kb_view::kb_document,
            kb_view::kb_notes,
            kb_view::kb_settings_get,
            kb_view::kb_settings_set,
            inbox::incidents_list,
            inbox::incidents_counts,
            inbox::incident_confirm,
            inbox::incident_dismiss
            $(, $extra)*
        ]
    };
}

/// The bundle identifier of `tauri.conf.json`, the base of the single-instance guard's identifier.
const BUNDLE_IDENTIFIER: &str = "pl.partnerit.app";

/// One window per user session (job-8vg.27). The audit log, the incident store, the registry, the knowledge base and the
/// synchronisation queue each take an exclusive lock, so a second window would start without its tools and its audit,
/// and the stored login is shared (a logout in one ends the other's next renewal). A second start therefore hands over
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
    // The services run their tasks on Tauri's runtime, as they did when they were part of this crate.
    partnerit_services::rt::set(tauri::async_runtime::handle().inner().clone());
    let gate = Gate::new(cfg!(feature = "dev-no-login"));
    let builder = single_instance(tauri::Builder::default()).manage(std::sync::Arc::new(Manager::new(std::env::vars_os().collect(), std::path::PathBuf::from("/")))).manage(gate.clone()).manage(std::sync::Arc::new(audit_view::FacetCache::default()));
    // The test-only commands of the self-test; the list is kept on one line because the release check looks for the
    // cfg line just before every line that names the module.
    #[cfg(feature = "ui-selftest")]
    let builder = builder.invoke_handler(commands!(selftest_tools::selftest_ssh_target, selftest_tools::selftest_rdp_target, selftest_tools::selftest_web_target, selftest_tools::selftest_tool_call, selftest_tools::selftest_ssh_state, selftest_tools::selftest_agent_start, selftest_tools::selftest_agent_state, selftest_tools::selftest_pids_alive));
    #[cfg(not(feature = "ui-selftest"))]
    let builder = builder.invoke_handler(commands!());
    let app = builder
        .setup(move |app| {
            let user = std::env::var("USER").unwrap_or_default();
            let platform = app.path().app_config_dir().ok().zip(app.path().app_data_dir().ok());
            let replacements = test_replacements();
            let selftest_dir = test_dir();
            let paths = auth::app_dirs(mode::current_isolation(), selftest_dir, platform, std::env::temp_dir(), &user)
                .ok_or("the application's configuration directory is not known")?;

            // The desktop theme (Omarchy): reads the palette and watches for a switch; inert on other desktops.
            desktop_theme::start(app.handle(), paths.config_dir.clone());

            // The work mode of this process: the environment, else the settings file (a change restarts the application,
            // so it is read once). The development build without login ignores it. The standalone mode records
            // everything in its own subdirectory of the data directory and asks for no login.
            let work = settings::resolve_work_mode(std::env::var(settings::WORK_MODE_ENV_VAR).ok().as_deref(), &settings::load(&paths.config_dir));
            let standalone = !cfg!(feature = "dev-no-login") && work.mode == Some(settings::WorkMode::Standalone);
            if standalone {
                gate.set_standalone();
            }
            let work_dir = if cfg!(feature = "dev-no-login") { paths.data_dir.clone() } else { settings::data_dir_for(work.mode, &paths.data_dir) };

            // Everything ends with the login (the owner's decision: logout, revocation and the end of the offline
            // time end every session). The hooks run in this order: the services first, because they end their SSH
            // sessions in the core, then the terminals, which stop the core.
            let services = Services::new(services::ServicesConfig {
                ui: std::sync::Arc::new(page::WindowUi(app.handle().clone())),
                gate: gate.clone(),
                manager: app.state::<std::sync::Arc<Manager>>().inner().clone(),
                helper_dir: services::helper_dir(),
                core: partnerit_services::core_identity::core_context(&work_dir).unwrap_or_else(|e| {
                    eprintln!("[PartnerIT] the instance id could not be read: {e}");
                    partnerit_services::core_identity::CoreContext {
                        instance: "core-unknown".into(),
                        host: partnerit_services::core_identity::host_name(),
                        account: partnerit_services::core_identity::account_name(),
                    }
                }),
                data_dir: work_dir,
                runtime_dir: services::runtime_dir(mode::current_isolation(), &user),
                resource_dir: app.path().resource_dir().ok(),
                standalone,
                hooks: test_hooks(),
            });
            app.manage(services.clone());
            gate.on_end_all(move |reason| services.on_end_all(reason));
            let handle = app.handle().clone();
            gate.on_end_all(move |_reason| partnerit_services::rt::block_on(handle.state::<std::sync::Arc<Manager>>().end_all()));

            let controller = auth::Controller::new(app.handle().clone(), gate.clone(), paths, replacements, work);
            app.manage(controller.clone());
            controller.start();
            selftest::setup(app);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to start the PartnerIT application");

    app.run(|handle, event| {
        // Closing the window ends the application, and ending the application ends every session. The stored
        // login stays: the next start renews it without the browser (only a logout deletes it).
        if let RunEvent::Exit = event {
            selftest::on_exit(handle);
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
