// The window's own commands: the one list of them. `main.rs` makes the command handler from it, and `build.rs` includes
// this file and makes the permission `page-commands` from it (with the core's commands), so a command cannot be in the
// handler and missing from the permission. Included by the build script: no inner documentation, no `use`, only macros and
// `not_for_tab_windows`, which both use as well.

/// Calls the macro `$with` with the paths of the window's own commands, then `$extra`.
macro_rules! window_commands {
    ($with:ident $(, $extra:path)*) => {
        $with!(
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
            app_state::approval_notifications_get,
            app_state::approval_notifications_set,
            terminals::terminal_subscribe,
            terminals::terminal_ack,
            views::view_shown_note,
            views::rdp_view_open,
            views::rdp_view_ack,
            views::rdp_view_close,
            views::rdp_view_input,
            entra_view::rdp_entra_sign_in,
            entra_view::rdp_entra_browser,
            entra_view::rdp_entra_address,
            entra_view::rdp_entra_paste,
            entra_view::rdp_entra_cancel,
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
            tab_windows::tab_window_state,
            tab_windows::tab_move,
            tab_windows::tab_accept,
            tab_windows::tab_refuse,
            tab_windows::tab_closed,
            tab_windows::tab_name_set,
            tab_windows::tab_window_title,
            tab_windows::tab_window_focus,
            tab_windows::tab_drag,
            tab_windows::tab_drag_here,
            tab_windows::tab_drop,
            tab_windows::question_claim,
            tab_windows::question_release,
            links::core_question_answer,
            links::core_questions_open,
            ssh_link::ssh_link_prompt_answer,
            ssh_link::ssh_link_prompts_open,
            system_browser::open_in_system_browser,
            clipboard::clipboard_write_text,
            clipboard::clipboard_read_text,
            updates::update_status,
            updates::update_check,
            updates::update_core_status,
            updates::update_window_plan,
            updates::update_window_start,
            updates::update_window_restart,
            updates::update_core_start,
            updates::release_notes,
            cores::cores_list,
            cores::window_key,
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
            core_install::core_install_probe_cancel,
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

/// Calls the macro `$with` with the commands of this build; the self-test build adds its test-only ones, kept on one
/// line because the release check looks for the cfg line just before every line that names their module.
#[cfg(feature = "ui-selftest")]
macro_rules! build_commands {
    ($with:ident) => {
        window_commands!($with, selftest_tools::selftest_ssh_target, selftest_tools::selftest_rdp_target, selftest_tools::selftest_vnc_target, selftest_tools::selftest_web_target, selftest_tools::selftest_tool_call, selftest_tools::selftest_ssh_state, selftest_tools::selftest_agent_start, selftest_tools::selftest_agent_state, selftest_tools::selftest_pids_alive, selftest_tools::selftest_display_windows, selftest_tools::selftest_display_window_close, selftest_tools::selftest_core_token, selftest_tools::selftest_core_children, selftest_tools::selftest_observe_host, selftest_tools::selftest_link_gap, selftest_tools::selftest_clipboard_last, selftest_tools::selftest_entra_ask, selftest_tools::selftest_entra_seen, selftest_tools::selftest_entra_browse)
    };
}
#[cfg(not(feature = "ui-selftest"))]
macro_rules! build_commands {
    ($with:ident) => {
        window_commands!($with)
    };
}

/// The commands a tab window (`tab-<n>`) may not call, by `build.rs` (its permission) and `caller.rs` (its check): the
/// login, the work mode, the list of cores and their installation and updates, the questions of a link or a pairing, the end
/// of a whole core, the display windows' own and the self-test's. They are in the main window; a tab needs none of them.
pub fn not_for_tab_windows(command: &str) -> bool {
    const NAMES: &[&str] = &[
        "login_start",
        "login_cancel",
        "logout",
        "server_url_set",
        "work_mode_set",
        "connect_core_set",
        "window_key",
        "core_set_forwarding",
        "core_set_connect_at_start",
        "core_set_web_local",
        "core_unregister",
        "core_question_answer",
        "ssh_link_prompt_answer",
        "core_end_all_and_stop",
        "core_refused_steps_clear",
        "update_check",
        "update_window_plan",
        "update_window_start",
        "update_window_restart",
        "update_core_start",
        "display_window_fit",
        "display_window_info",
    ];
    NAMES.contains(&command) || ["core_install_", "core_register_", "selftest_"].iter().any(|p| command.starts_with(p))
}
