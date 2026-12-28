//! Who may call the window's commands: the application's own pages, that is the webviews `main`, `display-<n>`
//! and `tab-<n>` while they show the page built into the application. A tab window (`tab_windows.rs`) may call only what a tab
//! needs (`not_for_tab_windows` lists the rest). The login view and the Microsoft sign-in view
//! (`entra_view.rs`) show the pages of a server and call nothing.
//!
//! This is the second of two controls that do not depend on each other. The first is Tauri's: the permission
//! `page-commands` (`build.rs`) is granted to the first two only (`capabilities/commands.json`), `tab-commands` to the tab
//! windows (`capabilities/tab-commands.json`), and Tauri refuses the rest before the handler. This one is in front of the handler itself, so a command reaches neither the window nor a
//! core from another webview even if a capability is one day written too widely.

use crate::log_file::window_log;
use crate::window_commands::not_for_tab_windows;
use crate::core_link::PageError;
use tauri::ipc::Invoke;
use tauri::{Manager as _, Runtime, Url};

/// The code of the refusal. The application's own page never sees it.
pub const REFUSED: &str = "caller_not_allowed";

/// Whether `label` is `prefix` and a number.
fn numbered(label: &str, prefix: &str) -> bool {
    label.strip_prefix(prefix).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `label` is a webview of the application's own page: `main`, or `display-` or `tab-` and a number.
fn own_label(label: &str) -> bool {
    label == "main" || numbered(label, crate::display_windows::LABEL_PREFIX) || numbered(label, crate::tab_windows::LABEL_PREFIX)
}

/// Whether the webview `label` may call `command`: a tab window not everything.
fn allowed(label: &str, command: &str) -> bool {
    own_label(label) && !(label.starts_with(crate::tab_windows::LABEL_PREFIX) && not_for_tab_windows(command))
}

/// Whether `url` is a page of the application: its own scheme, or, in a development build, the server of `devUrl`.
fn own_page(url: &Url, dev: Option<&Url>) -> bool {
    // Tauri serves the built page at `http://tauri.localhost` on Windows and at `tauri://localhost` elsewhere.
    let scheme_and_host = if cfg!(windows) { ("http", "tauri.localhost") } else { ("tauri", "localhost") };
    if (url.scheme(), url.host_str().unwrap_or_default()) == scheme_and_host && url.port().is_none() {
        return true;
    }
    dev.is_some_and(|d| (d.scheme(), d.host_str(), d.port_or_known_default()) == (url.scheme(), url.host_str(), url.port_or_known_default()))
}

/// Puts the check in front of a command handler.
pub fn application_pages_only<R: Runtime>(handler: impl Fn(Invoke<R>) -> bool + Send + Sync + 'static) -> impl Fn(Invoke<R>) -> bool + Send + Sync + 'static {
    move |invoke| {
        let webview = invoke.message.webview_ref();
        let config = webview.app_handle().config();
        let dev = config.build.dev_url.as_ref().filter(|_| tauri::is_dev());
        // A webview whose address cannot be read is not known to show the application's page.
        if allowed(webview.label(), invoke.message.command()) && webview.url().is_ok_and(|url| own_page(&url, dev)) {
            return handler(invoke);
        }
        window_log!("a command from the webview {:?} was refused: it does not show a page of the application, or the command is not one of its window", webview.label());
        invoke.resolver.reject(PageError::new(REFUSED));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::{WebviewUrl, WebviewWindow, WebviewWindowBuilder};

    macro_rules! names {
        ($($command:path),*) => { [$(stringify!($command)),*] };
    }

    /// The permission the build script made for this build.
    const PERMISSION: &str = include_str!(concat!(env!("OUT_DIR"), "/page-commands/page-commands.toml"));

    fn granted() -> BTreeSet<String> {
        granted_by("page-commands")
    }

    fn granted_by(identifier: &str) -> BTreeSet<String> {
        let list = PERMISSION.split_once(&format!("identifier = \"{identifier}\"")).unwrap().1.split_once("commands.allow = [").unwrap().1.split_once(']').unwrap().0;
        list.split(',').map(|c| c.trim().trim_matches('"').to_string()).filter(|c| !c.is_empty()).collect()
    }

    const APP: &str = if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" };
    const SERVER: &str = "https://server.example";

    type Reached = Arc<Mutex<Vec<String>>>;

    /// A handler that notes the commands that reach it.
    fn noting(reached: &Reached) -> impl Fn(Invoke<MockRuntime>) -> bool + Send + Sync + 'static {
        let reached = reached.clone();
        move |invoke| {
            reached.lock().unwrap().push(format!("{} {}", invoke.message.webview_ref().label(), invoke.message.command()));
            invoke.resolver.resolve("reached");
            true
        }
    }

    fn webview(app: &tauri::App<MockRuntime>, label: &str, url: &str) -> WebviewWindow<MockRuntime> {
        if let Some(w) = app.get_webview_window(label) {
            return w;
        }
        let at = if url == APP { WebviewUrl::App("index.html".into()) } else { WebviewUrl::External(url.parse().unwrap()) };
        WebviewWindowBuilder::new(app, label, at).build().unwrap()
    }

    /// Calls `command` in `webview`; `origin` is what the request says it comes from.
    fn call(webview: &WebviewWindow<MockRuntime>, command: &str, origin: &str) -> Result<(), String> {
        let request = InvokeRequest { cmd: command.into(), callback: CallbackFn(0), error: CallbackFn(1), url: origin.parse().unwrap(), body: InvokeBody::default(), headers: Default::default(), invoke_key: INVOKE_KEY.to_string() };
        get_ipc_response(webview, request).map(|_| ()).map_err(|e| e.to_string())
    }

    /// The handler's own check, without Tauri's: the mock context has no application manifest, so Tauri passes every
    /// command of a local request on.
    #[test]
    fn the_handler_refuses_every_webview_but_the_application_s_own() {
        let reached = Reached::default();
        let app = mock_builder().invoke_handler(application_pages_only(noting(&reached))).build(mock_context(noop_assets())).unwrap();
        // The login view, also when its request claims the application's origin.
        let login = webview(&app, crate::login_view::LABEL, SERVER);
        for command in ["terminal_open", "approval_decide", "get_locale", "no_such_command"] {
            assert!(call(&login, command, APP).unwrap_err().contains(REFUSED), "{command}");
        }
        let entra = webview(&app, &format!("{}1", crate::entra_view::LABEL_PREFIX), "https://login.example.test");
        for command in ["rdp_entra_sign_in", "rdp_entra_browser", "rdp_entra_address", "rdp_entra_paste", "rdp_prompt_answer", "get_locale"] {
            assert!(call(&entra, command, APP).unwrap_err().contains(REFUSED), "{command}");
        }
        // The login view on a page of the application, and an application's webview that shows another page.
        assert!(call(&webview(&app, "login-2", APP), "terminal_open", APP).unwrap_err().contains(REFUSED));
        assert!(call(&webview(&app, "display-9", SERVER), "terminal_open", APP).unwrap_err().contains(REFUSED));
        assert!(call(&webview(&app, "tab-9", SERVER), "terminal_input", APP).unwrap_err().contains(REFUSED));
        assert!(call(&webview(&app, "tab-x", APP), "terminal_input", APP).unwrap_err().contains(REFUSED));
        // A tab window, with a command that is not a tab's.
        for command in ["logout", "work_mode_set", "core_register_ssh", "core_install_run", "core_end_all_and_stop", "selftest_report"] {
            assert!(call(&webview(&app, "tab-1", APP), command, APP).unwrap_err().contains(REFUSED), "{command}");
        }
        assert_eq!(*reached.lock().unwrap(), Vec::<String>::new(), "nothing reached the handler");
        for label in ["main", "display-1", "tab-1"] {
            call(&webview(&app, label, APP), "terminal_open", APP).unwrap();
        }
        assert_eq!(*reached.lock().unwrap(), ["main terminal_open", "display-1 terminal_open", "tab-1 terminal_open"]);
    }

    /// Tauri's check with the window's real capabilities, without the handler's: a command of the window, one of the
    /// core (which `generate_handler!` does not name) and an unknown one.
    #[test]
    fn the_capabilities_grant_the_commands_to_the_application_s_webviews_only() {
        let reached = Reached::default();
        let app = mock_builder().invoke_handler(noting(&reached)).build(tauri::generate_context!(test = true)).unwrap();
        let login = webview(&app, crate::login_view::LABEL, SERVER);
        for command in ["get_locale", "terminal_open", "approval_decide", "no_such_command"] {
            for origin in [APP, SERVER] {
                assert!(call(&login, command, origin).is_err(), "{command} from {origin}");
            }
        }
        let entra = webview(&app, &format!("{}1", crate::entra_view::LABEL_PREFIX), "https://login.example.test");
        for origin in [APP, "https://login.example.test"] {
            for command in ["rdp_prompt_answer", "rdp_entra_sign_in", "rdp_entra_browser", "rdp_entra_address", "rdp_entra_paste"] {
                assert!(call(&entra, command, origin).is_err(), "{command} from {origin}");
            }
        }
        assert!(call(&webview(&app, "tab-1", APP), "logout", APP).is_err(), "a tab window has the permission tab-commands only");
        assert!(call(&webview(&app, "other-1", APP), "terminal_open", APP).is_err());
        for label in ["main", "display-1", "tab-1"] {
            let own = webview(&app, label, APP);
            assert!(call(&own, "no_such_command", APP).is_err());
            assert!(call(&own, "terminal_open", SERVER).is_err(), "an application's webview with a foreign page");
        }
        assert_eq!(*reached.lock().unwrap(), Vec::<String>::new(), "nothing reached the handler");
        for label in ["main", "display-1", "tab-1"] {
            for command in ["get_locale", "terminal_open", "approval_decide"] {
                call(&webview(&app, label, APP), command, APP).unwrap_or_else(|e| panic!("{label} {command}: {e}"));
            }
        }
        assert_eq!(reached.lock().unwrap().len(), 9);
    }

    #[test]
    fn only_the_labels_and_pages_of_the_application_are_its_own() {
        for label in ["main", "display-1", "display-42", "tab-1", "tab-70"] {
            assert!(own_label(label), "{label}");
        }
        for label in ["login", "entra-1", "", "Main", "main2", "display-", "display-x", "display-1x", "tab-", "tab-x", "tab1", "tab-1 "] {
            assert!(!own_label(label), "{label}");
        }
        let url = |u: &str| Url::parse(u).unwrap();
        let dev = url("http://localhost:5173");
        assert!(own_page(&url(&format!("{APP}/index.html")), None));
        for other in ["https://server.example/", "about:blank", "http://localhost:5173/", "https://tauri.localhost/", "tauri://other/", "http://tauri.localhost:8080/"] {
            assert!(!own_page(&url(other), None), "{other}");
        }
        assert!(own_page(&url("http://localhost:5173/index.html"), Some(&dev)));
        assert!(!own_page(&url("http://localhost:5174/"), Some(&dev)));
    }

    /// The permission is the window's handler and the core's list, and nothing else.
    #[test]
    fn the_permission_lists_the_window_s_and_the_core_s_commands() {
        let own: Vec<String> = build_commands!(names).iter().map(|p| p.rsplit(':').next().unwrap().trim().to_string()).collect();
        let core = partnerit_services::dispatch::COMMANDS.iter().copied().chain([partnerit_core::requests::END_ALL_AND_STOP, partnerit_core::requests::REFUSED_STEPS_CLEAR]).map(str::to_string);
        let expected: BTreeSet<String> = own.into_iter().chain(core).collect();
        assert_eq!(granted(), expected);
        assert!(!cfg!(feature = "ui-selftest") || expected.contains("selftest_tool_call"));
        assert!(cfg!(feature = "ui-selftest") || !expected.contains("selftest_tool_call"), "the self-test's own commands are in no other build");
    }

    /// A tab window has the same commands without the ones of the main window, and every name on that list is a command.
    #[test]
    fn a_tab_window_has_the_commands_of_a_tab_only() {
        let (all, tab) = (granted(), granted_by("tab-commands"));
        assert!(tab.is_subset(&all));
        let without: BTreeSet<&str> = all.difference(&tab).map(String::as_str).collect();
        for command in ["login_start", "logout", "server_url_set", "work_mode_set", "window_key", "core_register_wss", "core_unregister", "core_install_run", "core_question_answer", "ssh_link_prompt_answer", "core_end_all_and_stop", "update_window_start", "display_window_info", "display_window_fit", "selftest_report"] {
            assert!(without.contains(command), "{command}");
        }
        for command in ["app_state", "cores_list", "terminal_subscribe", "terminal_input", "rdp_view_open", "rdp_entra_sign_in", "rdp_entra_browser", "rdp_entra_address", "rdp_entra_paste", "rdp_entra_cancel", "web_files_answer", "files_put", "prompt_answer", "approval_decide", "tab_accept", "question_claim", "clipboard_write_text", "session_pause", "core_activate"] {
            assert!(tab.contains(command), "{command}");
        }
        assert!(without.iter().all(|c| not_for_tab_windows(c)));
    }

    /// Every command the page's sources call is granted; `selftest_…` ones may belong to the self-test build.
    #[test]
    fn every_command_the_page_calls_is_granted() {
        fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                if e.is_dir() {
                    // The preview answers its commands itself; it is not in the window.
                    if e.file_name().is_some_and(|n| n != "preview") {
                        sources(&e, out);
                    }
                } else if e.extension().is_some_and(|x| x == "ts" || x == "vue") {
                    out.push(e);
                }
            }
        }
        let mut files = Vec::new();
        sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui/src"), &mut files);
        let granted = granted();
        let (mut calls, mut missing) = (0, Vec::new());
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for (at, _) in text.match_indices("invoke") {
                let (before, after) = (text[..at].chars().next_back(), &text[at + "invoke".len()..]);
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let Some(arguments) = arguments(after) else { continue };
                let name = arguments.trim_start();
                let quote = name.chars().next().unwrap_or(' ');
                assert!(matches!(quote, '\'' | '"'), "{}: a command name that is not a plain text cannot be checked: invoke({}", file.display(), name.lines().next().unwrap_or_default());
                let name = name[1..].split(quote).next().unwrap();
                calls += 1;
                if !name.starts_with("plugin:") && !name.starts_with("selftest_") && !granted.contains(name) {
                    missing.push(format!("{} ({})", name, file.display()));
                }
            }
        }
        assert!(calls > 200, "the page's calls were found: {calls}");
        assert_eq!(missing, Vec::<String>::new(), "commands the page calls and the permission lacks");
    }

    /// What follows the opening parenthesis of a call, after its type arguments; `None` when it is not a call.
    fn arguments(after: &str) -> Option<&str> {
        if let Some(rest) = after.strip_prefix('(') {
            return Some(rest);
        }
        let types = after.strip_prefix('<')?;
        let (mut depth, mut previous) = (1, ' ');
        for (i, c) in types.char_indices() {
            match c {
                '<' => depth += 1,
                // `=>` of a function type closes nothing.
                '>' if previous != '=' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return types[i + 1..].strip_prefix('(');
            }
            previous = c;
        }
        None
    }
}
