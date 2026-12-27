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
        for command in ["auth.status", "auth.begin", "auth.complete", "auth.logout", "auth.refresh_token", "auth.challenge", "auth.delegate", "auth.complete_delegated"] {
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
        assert_eq!(status["renewal_failed"], Value::Null, "no renewal has failed: {status}");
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

/// A core that was configured with a plain http address of another computer, and logged in there, before the rule: it
/// starts, the work goes on with its ticket, and nothing goes to the server.
#[test]
fn a_core_with_a_stored_http_server_works_on_without_the_server() {
    use partnerit_auth::{Clock, SystemClock};
    // Nothing answers under this name; a request would fail as `network`, not as the refusal asserted here.
    let server = "http://server.example.test:3000";
    let dir = fresh_dir();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let mint = fake::Mint::good(server, "partnerit_dev_old", SystemClock.now());
    std::fs::write(data.join("device.json"), json!({ "device_id": "partnerit_dev_old", "server": server, "owner": "user-1" }).to_string()).unwrap();
    std::fs::write(data.join("jwks.json"), fake::jwks_json(&[("k1".into(), fake::signing_key(1))])).unwrap();
    std::fs::write(data.join("ticket.json"), json!({ "access_token": mint.token() }).to_string()).unwrap();
    let mut settings = LoginSettings::new(server, RefreshTokenPlace::Window);
    settings.tick = Duration::from_millis(50);
    let core = Core::start_in(dir, Default::default(), Some(settings));
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        let status = call(&window, "auth.status", json!({})).await;
        assert_eq!((&status["state"], &status["refusal"], &status["renewal_failed"]), (&json!("valid"), &Value::Null, &json!("server_url_insecure")), "{status}");
        let argv = if cfg!(windows) { json!(["cmd.exe", "/d"]) } else { json!(["cat"]) };
        call(&window, "terminal_open", json!({"request": {"argv": argv, "cols": 80, "rows": 24}})).await;
        assert_eq!(core.program().services().server_url(), None, "no synchronisation and no registry requests");
        assert_eq!(relay_code(&window, json!({"target": "server"})).await, "relay_refused");
        for command in ["auth.begin", "auth.challenge"] {
            let e = window.call(command, &raw("{}")).await.unwrap_err();
            assert_eq!(api_code(&e), "server_url_insecure", "{command}");
        }
        // A window cannot write such an address either.
        let e = window.call("core_work_mode_set", &raw(r#"{"mode":"server","server":"http://other.example.test"}"#)).await.unwrap_err();
        assert_eq!(api_code(&e), "work_mode_invalid");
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

/// Single sign-on between two cores of one window, against the in-process fake of the server: core A is signed in
/// interactively with the window's key in the authorization request; core B answers its challenge, the window signs,
/// A delegates, B redeems. Each core has its own device and refresh token; a request A would send without the window's
/// signature is refused by the server.
#[test]
fn a_second_core_is_signed_in_by_delegation_over_the_window_s_links() {
    use partnerit_auth::{Clock, ManualClock, SystemClock};
    let clock = std::sync::Arc::new(ManualClock::new(SystemClock.now()));
    let fake = fake::Fake::start(clock);
    let settings = || {
        let mut s = LoginSettings::new(fake.url.clone(), RefreshTokenPlace::Window);
        s.tick = Duration::from_millis(200);
        s
    };
    fake.state.lock().unwrap().device_id = "dev-a".into();
    let a = Core::start_server(settings());
    let b = Core::start_server(settings());
    let key = WindowKeyPair::generate().unwrap();
    a.list(&key.public());
    b.list(&key.public());
    let (a_socket, b_socket) = (a.socket(), b.socket());
    rt::block_on(async {
        let (_, a_window, _qa) = link(&a_socket, &key).await.unwrap();
        let (_, b_window, _qb) = link(&b_socket, &key).await.unwrap();

        // A: the interactive login, with the window's key added to the authorization request as the login view does.
        let begun = call(&a_window, "auth.begin", json!({})).await;
        let url = url::Url::parse(begun["url"].as_str().unwrap()).unwrap();
        let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
        let code = fake.issue_code_for(&q["client_id"], &q["code_challenge"], Some(&q["redirect_uri"]), Some(&key.public().to_text()));
        let callback = format!("{}?code={code}&state={}", q["redirect_uri"], q["state"]);
        assert_eq!(call(&a_window, "auth.complete", json!({ "callback": callback })).await["state"], "valid");

        // B: not signed in; its challenge registers its device.
        fake.state.lock().unwrap().device_id = "dev-b".into();
        assert_eq!(call(&b_window, "auth.status", json!({})).await["state"], "logged_out");
        let challenge = call(&b_window, "auth.challenge", json!({})).await;
        assert_eq!(challenge["device_id"], "dev-b");
        let code_challenge = challenge["code_challenge"].as_str().unwrap().to_string();

        // Without the window's signature the core passes nothing on: the request needs the signature's fields.
        let e = a_window.call("auth.delegate", &serde_json::value::to_raw_value(&json!({ "client_id": "dev-b", "code_challenge": code_challenge })).unwrap()).await.unwrap_err();
        assert_eq!(api_code(&e), "invalid_arguments");
        // A signature by a key the server never saw at an interactive login (one the core could make) is refused there.
        let now = SystemClock.now();
        let forged = WindowKeyPair::generate().unwrap().sign_delegation("dev-a", "dev-b", &code_challenge, now);
        let body = |s: &partnerit_link::DelegationSignature| json!({ "client_id": "dev-b", "code_challenge": code_challenge, "window_key": s.window_key, "signed_at": s.signed_at, "signature": s.signature });
        let e = a_window.call("auth.delegate", &serde_json::value::to_raw_value(&body(&forged)).unwrap()).await.unwrap_err();
        assert_eq!(api_code(&e), "unknown_window_key");
        assert!(fake.state.lock().unwrap().delegations.is_empty());

        // The window's signature: A delegates, B redeems.
        let signed = key.sign_delegation("dev-a", "dev-b", &code_challenge, now);
        let delegated = call(&a_window, "auth.delegate", body(&signed)).await;
        assert_eq!(delegated["expires_in"], 60);
        let user = call(&a_window, "auth.status", json!({})).await["owner"].clone();
        let status = call(&b_window, "auth.complete_delegated", json!({ "code": delegated["code"], "user": user })).await;
        assert_eq!((status["state"].as_str(), status["device_id"].as_str()), (Some("valid"), Some("dev-b")), "{status}");
        let a_status = call(&a_window, "auth.status", json!({})).await;
        assert_eq!(status["owner"], a_status["owner"], "the same user");
        assert_eq!(status["refresh_token"]["held"], true);
        let token = |s: Value| s["refresh_token"].as_str().unwrap().to_string();
        let (a_token, b_token) = (token(call(&a_window, "auth.refresh_token", json!({})).await), token(call(&b_window, "auth.refresh_token", json!({})).await));
        assert_ne!(a_token, b_token, "each core has its own refresh family");
        assert_eq!(fake.current_refresh_of("dev-b").as_deref(), Some(b_token.as_str()));
        assert_eq!(fake.state.lock().unwrap().delegations, [("dev-a".to_string(), "dev-b".to_string())]);
        // The code is spent.
        let e = b_window.call("auth.complete_delegated", &serde_json::value::to_raw_value(&json!({ "code": delegated["code"] })).unwrap()).await.unwrap_err();
        assert_eq!(api_code(&e), "no_login_in_progress");
    });
    a.stop();
    b.stop();
}

/// Waits until `done`, at most ten seconds.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what}: not in time");
}

/// A window that keeps the copy of the core's refresh token loses it with its key: the core's login goes on with a token
/// that window never sees, with the server away for a while and with the core stopped at the revocation too.
#[test]
fn a_revoked_window_s_copy_of_the_login_is_useless() {
    use partnerit_auth::{Clock, ManualClock, SystemClock};
    let clock = std::sync::Arc::new(ManualClock::new(SystemClock.now()));
    let fake = fake::Fake::start(clock);
    let settings = || {
        let mut s = LoginSettings::new(fake.url.clone(), RefreshTokenPlace::Window);
        s.tick = Duration::from_millis(50);
        s
    };
    let core = Core::start_server(settings());
    let (revoked, kept, third) = (WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap());
    for key in [&revoked, &kept, &third] {
        partnerit_core::authorized::AuthorizedWindows::in_data_dir(&core.data).add(&key.public(), "test").unwrap();
    }
    let (socket, data) = (core.socket(), core.data.clone());
    let current = || fake.current_refresh_of("partnerit_dev_test-device");
    let mark = || data.join(partnerit_core::key_changes::COPIES).exists();
    rt::block_on(async {
        let (_, window, _q) = link(&socket, &revoked).await.unwrap();
        log_in(&window, &fake).await;
        let copy = call(&window, "auth.refresh_token", json!({})).await["refresh_token"].as_str().unwrap().to_string();
        assert_eq!(current().as_deref(), Some(copy.as_str()));

        // The server is away at the revocation: the core tries again.
        fake.set_online(false);
        partnerit_core::admin::revoke(&data, &revoked.public().to_text()).unwrap().expect("a paired key");
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(mark() && current().as_deref() == Some(copy.as_str()));
        let refused = window.call("auth.refresh_token", &raw("{}")).await;
        assert!(refused.is_err(), "the revoked window's link is closed before the token is replaced");
        fake.set_online(true);
        until("the copy is retired", || !mark()).await;
        assert!(current().is_some_and(|t| t != copy));

        // Another window goes on with the login and its new token.
        let (_, window, _q) = link(&socket, &kept).await.unwrap();
        let answer = call(&window, "auth.refresh_token", json!({})).await;
        assert_eq!(current().as_deref(), answer["refresh_token"].as_str());
        assert!(answer["rotation"].as_u64().unwrap() >= 2, "a window that holds a copy sees that it is out of date: {answer}");
        assert_eq!(call(&window, "auth.status", json!({})).await["state"], "valid");
    });

    // The core is stopped when the key is revoked: it holds no token after its start, and retires the copies all the same.
    let dir = core.stop_keeping_dir();
    partnerit_core::admin::revoke(&data, &kept.public().to_text()).unwrap().expect("a paired key");
    assert!(mark() && current().is_some());
    let core = Core::start_in(dir, Default::default(), Some(settings()));
    let socket = core.socket();
    rt::block_on(async {
        until("the copies are retired", || !mark()).await;
        assert_eq!(current(), None);
        let (_, window, _q) = link(&socket, &third).await.unwrap();
        assert_eq!(call(&window, "auth.status", json!({})).await["state"], "valid", "the ticket in force goes on");
        // A window gets the copy of a new login, for the next step.
        log_in(&window, &fake).await;
    });

    // Neither a token nor a ticket after the start: the core cannot make the copy useless, says so, and does it at the next
    // login.
    let copy = current().expect("the new login's token");
    let dir = core.stop_keeping_dir();
    partnerit_core::admin::revoke(&data, &third.public().to_text()).unwrap().expect("a paired key");
    std::fs::remove_file(data.join("ticket.json")).unwrap();
    let last = WindowKeyPair::generate().unwrap();
    partnerit_core::authorized::AuthorizedWindows::in_data_dir(&data).add(&last.public(), "test").unwrap();
    let core = Core::start_in(dir, Default::default(), Some(settings()));
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _q) = link(&socket, &last).await.unwrap();
        let mut said = Value::Null;
        for _ in 0..200 {
            said = call(&window, "auth.status", json!({})).await["revoked_copy"].clone();
            if !said.is_null() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(said, partnerit_core::login::NEEDS_LOGIN);
        assert!(mark() && current().as_deref() == Some(copy.as_str()), "the copy is still valid");
        log_in(&window, &fake).await;
        until("the copy is retired after the login", || !mark()).await;
        assert!(current().is_some_and(|t| t != copy));
        assert!(call(&window, "auth.status", json!({})).await.get("revoked_copy").is_none());
    });
    core.stop();
}

/// The logout record reaches the server before the logout drops the tokens (job-sdw): the last batch of the audit stream
/// comes before the revocation. A server that is away does not hold the logout up.
#[test]
fn the_logout_record_is_uploaded_before_the_tokens_go() {
    use partnerit_auth::{Clock, ManualClock, SystemClock};
    let clock = std::sync::Arc::new(ManualClock::new(SystemClock.now()));
    let fake = fake::Fake::start(clock);
    let mut settings = LoginSettings::new(fake.url.clone(), RefreshTokenPlace::Window);
    settings.tick = Duration::from_millis(200);
    let core = Core::start_server(settings);
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let position = |what: &dyn Fn(&(String, String, String)) -> bool| fake.state.lock().unwrap().requests.iter().rposition(what);
    let is_batch = |r: &(String, String, String)| r.1 == "/api/sync/batch";
    rt::block_on(async {
        let (_, window, _q) = link(&socket, &key).await.unwrap();
        // The code of the waiting login: the one the server's page computes from the same request.
        let begun = call(&window, "auth.begin", json!({})).await;
        let status = call(&window, "auth.status", json!({})).await;
        let expected = partnerit_auth::login_code(&url::Url::parse(begun["url"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!((status["login_waiting"].as_bool(), status["login_code"].as_str()), (Some(true), Some(expected.as_str())));

        log_in(&window, &fake).await;
        assert!(call(&window, "auth.status", json!({})).await.get("login_code").is_none(), "no login waits any more");
        until("the first records are uploaded", || position(&is_batch).is_some()).await;
        let out = call(&window, "auth.logout", json!({})).await;
        assert_eq!(out["server_revoked"], true);
        let status = call(&window, "auth.status", json!({})).await;
        assert_eq!((status["state"].as_str(), status["ended"].as_str()), (Some("logged_out"), Some("logout")));
        let logout = position(&|r| is_batch(r) && r.2.contains("\"kind\":\"logout\"")).expect("the logout record was uploaded");
        let revoked = position(&|r| r.1 == "/api/auth/oauth2/revoke").expect("the token was revoked");
        assert!(logout < revoked, "the record first ({logout}), then the token ({revoked})");

        // The server goes away: the logout still ends, within the limits of the synchronisation.
        log_in(&window, &fake).await;
        until("the services run again", || position(&|r| is_batch(r) && r.2.contains("\"kind\":\"login\"")) > Some(revoked)).await;
        fake.set_online(false);
        let t = std::time::Instant::now();
        assert_eq!(call(&window, "auth.logout", json!({})).await["server_revoked"], false);
        assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
        assert_eq!(call(&window, "auth.status", json!({})).await["state"], "logged_out");
    });
    core.stop();
}

/// An interactive login of the core at the other end of `window`.
async fn log_in(window: &partnerit_link::WindowEnd, fake: &fake::Fake) {
    let begun = call(window, "auth.begin", json!({})).await;
    let url = url::Url::parse(begun["url"].as_str().unwrap()).unwrap();
    let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    let code = fake.issue_code(&q["code_challenge"], &q["redirect_uri"]);
    call(window, "auth.complete", json!({ "callback": format!("{}?code={code}&state={}", q["redirect_uri"], q["state"]) })).await;
}

#[path = "../../partnerit-app/crates/auth/tests/common/mod.rs"]
mod fake;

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
        for tool in ["auth.begin", "auth.status", "auth.refresh_token", "auth_begin", "auth.challenge", "auth.delegate", "auth_delegate", "auth.complete_delegated"] {
            let r = call(&window, "test_tool_call", json!({"tool": tool, "args": {}})).await;
            assert_eq!(r["is_error"], true, "{tool}: {r}");
            let text = r["text"].as_str().unwrap();
            assert!(!text.contains("oauth2") && !text.contains("refresh_token\":"), "{tool}: {text}");
        }
    });
    core.stop();
}
