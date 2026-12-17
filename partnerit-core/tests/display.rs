//! Display sessions through the whole core: a window on a local link gives its terminals the person's desktop values
//! of its hello; a window on another link (stated as SSH) gets the person's display session, which the window opens as
//! a desktop view (`view.open`, `kind: "display"`) and "end all" ends. The display session needs TigerVNC's `Xvnc`
//! on this computer; without it the second test checks the refusal the terminal carries and prints SKIP for the rest.
//! The X server picks a free display number itself: nobody's own display is touched.
// X11 display sessions and `sh` terminals: Unix only.
#![cfg(unix)]

mod program;

use partnerit_link::{StreamItem, Transport, ViewItem, ViewMessage, WindowEnd, WindowKeyPair};
use partnerit_services::rt;
use program::*;
use serde_json::{json, Value};
use std::time::Duration;

/// Runs `script` in a terminal of the core and returns what it printed. The program waits for a line of input, so it
/// runs only once the window is attached.
async fn output_of(window: &WindowEnd, script: &str) -> (Value, String) {
    let script = format!("read go; {script}");
    let opened = call(window, "terminal_open", json!({"request": {"argv": ["sh", "-c", script], "cols": 200, "rows": 30}})).await;
    let id = opened["id"].as_str().unwrap().to_string();
    let (_, stream) = window.attach(&serde_json::value::to_raw_value(&json!({"terminal": id})).unwrap()).await.unwrap();
    stream.sender.write(b"go\n").await.unwrap();
    let mut receiver = stream.receiver;
    let mut text = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match receiver.recv().await {
                Some(StreamItem::Data(b)) => text.extend_from_slice(&b),
                Some(StreamItem::Closed(_)) | None => return,
                Some(_) => {}
            }
        }
    })
    .await
    .expect("the program ends");
    (opened, String::from_utf8_lossy(&text).into_owned())
}

#[test]
fn a_local_link_gives_the_terminals_the_persons_desktop_of_its_hello() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let desktop = serde_json::value::to_raw_value(&json!({"DISPLAY": ":77", "XAUTHORITY": "/nonexistent/test-xauth", "LD_PRELOAD": "/tmp/not-taken.so"})).unwrap();
        let (_, window, _questions) = link_as(&socket, &key, Transport::Local, Some(&desktop)).await.unwrap();
        let (opened, out) = output_of(&window, "echo \"D=$DISPLAY X=$XAUTHORITY P=${LD_PRELOAD:-none}\"").await;
        assert!(opened.get("display_unavailable").is_none(), "{opened}");
        assert!(out.contains("D=:77 X=/nonexistent/test-xauth P=none"), "{out:?}");
        assert_eq!(call(&window, "display_sessions", json!(null)).await, json!([]), "a local link starts no display session");
    });
    core.stop();
}

#[test]
fn a_remote_link_gives_the_terminals_the_persons_display_session_which_the_window_views_and_end_all_ends() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let desktop = serde_json::value::to_raw_value(&json!({"DISPLAY": ":0"})).unwrap();
        let (_, window, _questions) = link_as(&socket, &key, Transport::Ssh, Some(&desktop)).await.unwrap();
        let (opened, out) = output_of(&window, "echo \"D=${DISPLAY:-none} X=${XAUTHORITY:-none}\"").await;
        if let Some(why) = opened.get("display_unavailable") {
            assert_eq!(why["code"], "display_source_missing", "{opened}");
            assert!(out.contains("D=none"), "{out:?}");
            println!("SKIP of the display session: {}", why["detail"]);
            return;
        }
        let sessions = call(&window, "display_sessions", json!(null)).await;
        assert_eq!(sessions.as_array().unwrap().len(), 1, "{sessions}");
        assert_eq!(sessions[0]["name"], "display-person");
        // The display session's own display and cookie, never the remote window's desktop values.
        let shown = format!("D={} X=", sessions[0]["display"].as_str().unwrap());
        assert!(out.contains(&shown), "{out:?} / {sessions}");
        assert!(out.contains("/run/display/display-person/xauth"), "{out:?}");

        // The window opens it as a desktop view: the size, then the picture.
        let params = serde_json::value::to_raw_value(&json!({"session": "display-person", "kind": "display"})).unwrap();
        let (result, mut view) = window.view(&params).await.unwrap();
        let result: Value = serde_json::from_str(result.get()).unwrap();
        assert_eq!(result["control"], "user", "{result}");
        assert!(result["width"].as_u64().unwrap() > 0, "{result}");
        let picture = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match view.recv().await {
                    Some(ViewItem::Message(ViewMessage::Binary(b))) => return b,
                    Some(ViewItem::Message(_)) => {}
                    Some(ViewItem::Closed(r)) => panic!("the view closed: {r:?}"),
                    None => panic!("the view ended"),
                }
            }
        })
        .await
        .expect("a picture of the display arrives");
        assert!(picture.len() > 16, "a rectangle with its header");

        let ended = call(&window, "core_end_all", json!(null)).await;
        assert_eq!(ended["display"], 1, "{ended}");
        assert_eq!(call(&window, "display_sessions", json!(null)).await, json!([]));
        view.close();
    });
    core.stop();
}

/// A visibly fake token of the shape a code host issues, assembled at run time so the source holds no such string.
fn fake_token() -> String {
    ["gh", "p_", &"FaKeClIpB0aRd".repeat(3)].concat()
}

#[test]
fn the_persons_clipboard_text_reaches_a_display_session_through_secret_detection_and_the_audit_holds_no_text() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let desktop = serde_json::value::to_raw_value(&json!({"DISPLAY": ":0"})).unwrap();
        let (_, window, _questions) = link_as(&socket, &key, Transport::Ssh, Some(&desktop)).await.unwrap();
        let (opened, _) = output_of(&window, "true").await;
        if let Some(why) = opened.get("display_unavailable") {
            println!("SKIP of the display session: {}", why["detail"]);
            return;
        }
        // Plain text goes; the session takes ASCII as it is.
        let sent = call(&window, "display_clipboard_set", json!({"name": "display-person", "text": "lunch at noon"})).await;
        assert_eq!(sent, json!({"replaced": 0}));
        // A secret is refused with its rule, and what the session copied is readable.
        let token = fake_token();
        let refused = window
            .call("display_clipboard_set", &serde_json::value::to_raw_value(&json!({"name": "display-person", "text": format!("export TOKEN={token}")})).unwrap())
            .await
            .unwrap_err();
        let partnerit_link::CallError::Api { code, data } = refused else { panic!("{refused:?}") };
        assert_eq!(code, "clipboard_secret");
        assert!(data["rule"].as_str().is_some_and(|r| !r.is_empty()), "{data}");
        let got = call(&window, "display_clipboard_get", json!({"name": "display-person"})).await;
        assert!(got.get("text").is_some(), "{got}");
        // A session that is not there.
        let missing = window.call("display_clipboard_set", &serde_json::value::to_raw_value(&json!({"name": "display-none", "text": "x"})).unwrap()).await.unwrap_err();
        assert!(matches!(missing, partnerit_link::CallError::Api { ref code, .. } if code == "session_failed"), "{missing:?}");

        // The records carry the length and the rule, never the text.
        let data_dir = core.data.clone();
        for _ in 0..100 {
            if !records(&data_dir, "clipboard_blocked").is_empty() && !records(&data_dir, "clipboard_set").is_empty() && !records(&data_dir, "clipboard_read").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let blocked = records(&data_dir, "clipboard_blocked");
        assert_eq!(blocked.len(), 1, "{blocked:?}");
        assert_eq!((blocked[0]["data"]["direction"].as_str(), blocked[0]["data"]["category"].as_str()), (Some("to_session"), Some("secret")));
        let set = records(&data_dir, "clipboard_set");
        assert_eq!(set[0]["data"]["length"], json!("lunch at noon".len()), "{set:?}");
        assert_eq!(records(&data_dir, "clipboard_read").len(), 1);
        let whole = std::fs::read_dir(data_dir.join("standalone/audit"))
            .unwrap()
            .flatten()
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect::<String>();
        assert!(!whole.contains(&token) && !whole.contains("lunch at noon"), "no clipboard text is in the audit log");
    });
    core.stop();
}

/// The X program of the test below: this binary run again (`partnerit_display::test_program`).
#[cfg(target_os = "linux")]
#[test]
fn the_x_program_helper() {
    partnerit_display::test_program::run_if_asked();
}

/// job-jqvx: every way an agent ends, with a program that left the agent's session (`setsid`) and has a window. The agent is
/// a stand-in for Claude Code that starts the program and waits.
#[cfg(target_os = "linux")]
#[test]
fn the_person_decides_about_the_programs_of_an_agent_that_ends() {
    use partnerit_display::test_program;
    use partnerit_pty::pty::{Ident, Stop};
    use std::os::unix::fs::PermissionsExt;

    if partnerit_display::find_xvnc(std::env::var_os("PATH").as_deref()).is_none() {
        println!("SKIP: Xvnc (TigerVNC) is not installed on this computer");
        return;
    }
    let home = tempfile::Builder::new().prefix("pc-home-").tempdir_in("/tmp").unwrap();
    let (bin, next, last) = (home.path().join("bin"), home.path().join("next"), home.path().join("last"));
    std::fs::create_dir_all(&bin).unwrap();
    let claude = bin.join("claude");
    let program = test_program::shell_command("", "window", &home.path().join("program.pid"));
    // `next` says whether the agent starts a program; `last` gets the agent's own pid.
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = auth ]; then echo '{{\"loggedIn\":true}}'; exit 0; fi\necho $$ > {last}\nif [ -e {next} ]; then setsid sh -c '{program}' </dev/null >/dev/null 2>&1 & fi\nexec sleep 600\n",
        last = last.display(),
        next = next.display(),
    );
    std::fs::write(&claude, script).unwrap();
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default()));
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link_as(&socket, &key, Transport::Ssh, None).await.unwrap();
        // Starts an agent; with a program, waits until its window is known. The launch and the program.
        let start = async |with_program: bool| {
            let pid_file = home.path().join("program.pid");
            let _ = std::fs::remove_file(&pid_file);
            let _ = std::fs::remove_file(&last);
            let _ = if with_program { std::fs::write(&next, "") } else { std::fs::remove_file(&next) };
            let launch = call(&window, "agent_start", json!({"request": {"cli": "claude", "directory": home.path(), "cols": 80, "rows": 24}})).await;
            let wait = if with_program { pid_file } else { last.clone() };
            let pid = rt::spawn_blocking(move || test_program::wait_pid(&wait)).await.unwrap();
            (launch, Ident::of(pid).unwrap())
        };
        let sessions = async || call(&window, "display_sessions", json!(null)).await;
        let wait_for = async |what: &str, good: &dyn Fn(&Value) -> bool| {
            for _ in 0..200 {
                let s = sessions().await;
                if good(&s) {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("{what}: {}", sessions().await);
        };
        let code = async |command: &str, args: Value| match window.call(command, &serde_json::value::to_raw_value(&args).unwrap()).await {
            Err(partnerit_link::CallError::Api { code, data }) => (code, data),
            other => panic!("{command} did not fail: {other:?}"),
        };

        // No program: nothing to ask, the display ends with the tab.
        let (launch, _) = start(false).await;
        let asked = call(&window, "agent_programs", json!({"terminal": launch["terminal"]})).await;
        assert_eq!(asked["programs"], json!([]), "{asked}");
        assert!(asked["display"].as_str().unwrap().starts_with("display-"), "{asked}");
        call(&window, "terminal_close", json!({"id": launch["terminal"]})).await;
        assert_eq!(sessions().await, json!([]));

        // The answer "end".
        let (launch, program) = start(true).await;
        let asked = call(&window, "agent_programs", json!({"terminal": launch["terminal"]})).await;
        assert_eq!(asked["programs"].as_array().unwrap().len(), 1, "{asked}");
        assert_eq!(asked["programs"][0]["terminal"], json!(null), "{asked}");
        assert_eq!(code("terminal_close", json!({"id": launch["terminal"], "programs": "maybe"})).await.0, "invalid_arguments");
        assert!(program.alive(), "an answer that is none ends nothing");
        call(&window, "terminal_close", json!({"id": launch["terminal"], "programs": "end"})).await;
        assert!(!program.alive());
        assert_eq!(sessions().await, json!([]));

        // The answer "keep", then "end the programs" later.
        let (launch, program) = start(true).await;
        call(&window, "terminal_close", json!({"id": launch["terminal"], "programs": "keep"})).await;
        let s = sessions().await;
        assert_eq!((&s[0]["owner"], &s[0]["left"]["kept"], &s[0]["left"]["cli"]), (&json!("person"), &json!(true), &json!("claude")), "{s}");
        assert_eq!(s[0]["left"]["conversation"], launch["conversation"], "{s}");
        assert!(program.alive());
        let ended = call(&window, "display_programs_decide", json!({"name": s[0]["name"], "decision": "end"})).await;
        assert_eq!(ended, json!({"decision": "end", "programs": 1}));
        assert!(!program.alive());
        let (c, data) = code("display_programs_decide", json!({"name": s[0]["name"], "decision": "end"})).await;
        assert_eq!((c.as_str(), &data["kind"]), ("session_failed", &json!("no_session")));

        // An older page that does not know the question: never a silent end.
        let (launch, program) = start(true).await;
        call(&window, "terminal_close", json!({"id": launch["terminal"]})).await;
        let s = wait_for("the person is not asked", &|s| s[0]["left"]["kept"] == json!(false)).await;
        assert_eq!((&s[0]["owner"], &s[0]["conversation"]), (&json!("conversation"), &launch["conversation"]), "{s}");
        assert!(program.alive());
        call(&window, "display_programs_decide", json!({"name": s[0]["name"], "decision": "end"})).await;
        assert!(!program.alive());

        // The agent is killed: the same question.
        let (_, program) = start(true).await;
        let agent: i32 = std::fs::read_to_string(&last).unwrap().trim().parse().unwrap();
        assert!(Ident::of(agent).unwrap().signal(Stop::Kill));
        let s = wait_for("the person is not asked after a kill", &|s| s[0]["left"]["kept"] == json!(false)).await;
        assert!(program.alive(), "{s}");
        call(&window, "display_programs_decide", json!({"name": s[0]["name"], "decision": "keep"})).await;

        // "End all": the kept program, a running agent's and their displays; counted.
        let (launch, other) = start(true).await;
        let name = call(&window, "agent_programs", json!({"terminal": launch["terminal"]})).await["display"].clone();
        assert_eq!(code("display_programs_decide", json!({"name": name, "decision": "end"})).await.0, "display_not_left");
        let ended = call(&window, "core_end_all", json!(null)).await;
        assert_eq!((&ended["display"], &ended["programs"], &ended["agents"]), (&json!(2), &json!(2), &json!(1)), "{ended}");
        assert!(!program.alive() && !other.alive());

        // The stop of the core (below) ends a kept program too.
        let (launch, program) = start(true).await;
        call(&window, "terminal_close", json!({"id": launch["terminal"], "programs": "keep"})).await;
        // The window closing ends nothing.
        window.close();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(program.alive());
        std::fs::write(home.path().join("program.pid"), program.pid().to_string()).unwrap();
    });
    let kept = Ident::of(test_program::wait_pid(&home.path().join("program.pid"))).unwrap();
    core.stop();
    assert!(!kept.alive(), "a program is left behind by the stop of the core");
}
