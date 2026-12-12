//! The core's login without a server's login page: the standalone mode has no login and no relay; a core of the server
//! mode relays only to its server, refuses work before a login, and keeps the `auth.*` commands to the window's link
//! (the services' command table and an agent's MCP call cannot reach them). The login against a real server is
//! `examples/e2e_login.rs`, run by `partnerit-app/tests/e2e-auth.sh`.

mod program;

use partnerit_core::login::{LoginSettings, RefreshTokenPlace};
use partnerit_link::{CallError, StreamItem, WindowKeyPair};
use partnerit_services::rt;
use program::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn api_code(e: &CallError) -> String {
    match e {
        CallError::Api { code, .. } => code.clone(),
        other => format!("{other:?}"),
    }
}

async fn relay_code(window: &partnerit_link::WindowEnd, params: Value) -> String {
    match window.relay(&serde_json::value::to_raw_value(&params).unwrap()).await {
        Ok(_) => "opened".into(),
        Err(e) => api_code(&e),
    }
}

#[test]
fn a_standalone_core_has_no_login_and_no_relay() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        for command in ["auth.status", "auth.begin", "auth.complete", "auth.logout", "auth.refresh_token"] {
            let e = window.call(command, &raw("{}")).await.unwrap_err();
            assert_eq!(api_code(&e), "standalone", "{command}");
        }
        assert_eq!(relay_code(&window, json!({"target": "server"})).await, "relay_refused");
        // The services run without a login in the standalone mode.
        assert_eq!(call(&window, "tools_status", json!(null)).await["state"], "ready");
    });
    core.stop();
}

#[test]
fn a_server_core_relays_only_to_its_server_and_refuses_work_before_a_login() {
    // The "server": a TCP listener that answers every line it reads with the line in capitals.
    let (server, port) = rt::block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    });
    rt::spawn(async move {
        while let Ok((mut s, _)) = server.accept().await {
            rt::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(n) = s.read(&mut buffer).await {
                    if n == 0 || s.write_all(&buffer[..n].to_ascii_uppercase()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let mut settings = LoginSettings::new(format!("http://127.0.0.1:{port}"), RefreshTokenPlace::Window);
    settings.tick = Duration::from_millis(200);
    let core = Core::start_server(settings);
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        let status = call(&window, "auth.status", json!({})).await;
        assert_eq!(status["mode"], "server", "{status}");
        assert_eq!(status["server"], format!("http://127.0.0.1:{port}"));
        assert_eq!(status["state"], "logged_out");
        assert_eq!(status["refusal"], "not_logged_in");
        assert_eq!(status["refresh_token"], json!({"place": "window", "held": false, "rotation": 0}));
        assert!(status.get("refresh_token").and_then(|t| t.get("token")).is_none());

        // The login gate: no terminal and no tool before a login; the services wait for it.
        let e = window.call("terminal_open", &serde_json::value::to_raw_value(&json!({"request": {"argv": ["true"], "cols": 80, "rows": 24}})).unwrap()).await.unwrap_err();
        assert_eq!(api_code(&e), "not_logged_in");
        assert!(core.program().services().running().is_none());
        let e = window.call("auth.refresh_token", &raw("{}")).await.unwrap_err();
        assert_eq!(api_code(&e), "not_logged_in");
        let e = window.call("auth.complete", &serde_json::value::to_raw_value(&json!({"callback": "http://127.0.0.1:50000/callback?code=c&state=s"})).unwrap()).await.unwrap_err();
        assert_eq!(api_code(&e), "no_login_in_progress");
        let e = window.call("auth.complete", &raw(r#"{"callback": "x", "extra": 1}"#)).await.unwrap_err();
        assert_eq!(api_code(&e), "invalid_arguments");
        let e = window.call("auth.no_such", &raw("{}")).await.unwrap_err();
        assert_eq!(api_code(&e), "unknown_command");

        // The relay: the server's host and port, nothing else.
        let (result, stream) = window.relay(&serde_json::value::to_raw_value(&json!({"target": "server"})).unwrap()).await.expect("a relay to the server opens");
        assert_eq!(result.get(), r#"{"target":"server"}"#);
        let (sender, mut receiver) = (stream.sender, stream.receiver);
        sender.write(b"hello server\n").await.unwrap();
        let mut got = Vec::new();
        while got.len() < 13 {
            match tokio::time::timeout(Duration::from_secs(10), receiver.recv()).await.expect("the server answers") {
                Some(StreamItem::Data(b)) => got.extend_from_slice(&b),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(got, b"HELLO SERVER\n");
        for params in [
            json!({"target": "server", "host": "127.0.0.1", "port": 22}),
            json!({"target": "127.0.0.1:22"}),
            json!({"target": format!("127.0.0.1:{port}")}),
            json!({"session": "s", "host": "127.0.0.1", "port": port}),
            json!({}),
        ] {
            assert_eq!(relay_code(&window, params.clone()).await, "relay_refused", "{params}");
        }
    });
    core.stop();
}

#[test]
fn a_relay_to_a_server_that_does_not_answer_fails_without_a_connection_elsewhere() {
    // A port nobody listens on (bound, then released).
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let core = Core::start_server(LoginSettings::new(format!("http://127.0.0.1:{port}"), RefreshTokenPlace::Window));
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        assert_eq!(relay_code(&window, json!({"target": "server"})).await, "relay_failed");
        // The login cannot begin either: the registration needs the server.
        let e = window.call("auth.begin", &raw("{}")).await.unwrap_err();
        assert_eq!(api_code(&e), "network");
    });
    core.stop();
}

#[test]
fn the_login_commands_are_not_commands_of_the_services() {
    assert!(partnerit_services::dispatch::COMMANDS.iter().all(|c| !c.starts_with("auth")), "the services' command table has no login command");
}

/// An agent's tool call goes through the services' MCP host, which has no login tool: `auth.*` is not reachable.
#[cfg(feature = "test-driver")]
#[test]
fn an_mcp_call_cannot_reach_the_login_commands() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        for tool in ["auth.begin", "auth.status", "auth.refresh_token", "auth_begin"] {
            let r = call(&window, "test_tool_call", json!({"tool": tool, "args": {}})).await;
            assert_eq!(r["is_error"], true, "{tool}: {r}");
            let text = r["text"].as_str().unwrap();
            assert!(!text.contains("oauth2") && !text.contains("refresh_token\":"), "{tool}: {text}");
        }
    });
    core.stop();
}
