//! The login of a core against the real server: the driver of the `core-login` phase of
//! `partnerit-app/tests/e2e-auth.sh`. Usage: e2e_login. Environment: E2E_BASE_URL, E2E_WORK, E2E_HELPER (path of
//! `tests/auth/helper.mjs`), E2E_NODE. Every assertion prints one `PASS:` or `FAIL:` line; the exit code is 1 when any
//! failed. Takes about two minutes: the ticket lifetime is 60 s, and a refresh token is out of date for the server only
//! after its reuse interval (60 s) has passed.
//!
//! The core runs in this process (`partnerit_core::Program`, the test driver's `test_tool_call` for the agent's side),
//! keeps its refresh token in memory with a copy in the "window" (this driver), and is reached over its link with a
//! listed window key. The person's part is `helper.mjs login-view`: the server's two steps for the authorization URL
//! the core answered, the redirect caught and handed back through a private file. Neither the code nor a token is
//! printed.

#[path = "../tests/program/mod.rs"]
#[allow(dead_code)]
mod program;

use partnerit_core::login::{LoginSettings, RefreshTokenPlace};
use partnerit_link::{CallError, QuestionEvent, Questions, Secret, StreamItem, WindowEnd, WindowKeyPair};
use partnerit_services::rt;
use program::{call, link, Core};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static FAILURES: AtomicBool = AtomicBool::new(false);

fn check(ok: bool, message: &str) {
    if ok {
        println!("PASS: {message}");
    } else {
        FAILURES.store(true, Ordering::SeqCst);
        println!("FAIL: {message}");
    }
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn helper(args: &[&str]) -> Value {
    let output = Command::new(env("E2E_NODE")).arg(env("E2E_HELPER")).args(args).output().expect("the helper starts");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("helper {} failed: {}", args[0], String::from_utf8_lossy(&output.stderr)))
}

fn settings(memory: Arc<partnerit_auth::MemoryTokenStore>) -> LoginSettings {
    let mut s = LoginSettings::new(env("E2E_BASE_URL"), RefreshTokenPlace::Window);
    s.tick = Duration::from_secs(1);
    s.memory = memory;
    s.adjust = Some(Arc::new(|c: &mut partnerit_auth::AuthConfig| {
        c.leeway_secs = 2;
        c.retry_interval_secs = 2;
        c.offline_grace_secs = 4;
        c.login_timeout = Duration::from_secs(120);
    }));
    s
}

fn code_of(e: &CallError) -> String {
    match e {
        CallError::Api { code, .. } => code.clone(),
        other => format!("{other:?}"),
    }
}

async fn try_call(window: &WindowEnd, command: &str, args: Value) -> Result<Value, String> {
    window.call(command, &serde_json::value::to_raw_value(&args).unwrap()).await.map(|r| serde_json::from_str(r.get()).unwrap()).map_err(|e| code_of(&e))
}

/// `auth.begin`, the login view's steps for `email`, `auth.complete`.
async fn login(window: &WindowEnd, email: &str) -> Result<Value, String> {
    let begun = try_call(window, "auth.begin", json!({})).await?;
    let url = begun["url"].as_str().unwrap_or_default().to_string();
    let file = Path::new(&env("E2E_WORK")).join("core-login-redirect");
    let _ = std::fs::remove_file(&file);
    let file_text = file.to_string_lossy().to_string();
    let email = email.to_string();
    let seen = rt::spawn_blocking(move || helper(&["login-view", &url, &email, &file_text])).await.unwrap();
    if seen["ok"] != true {
        return Err(format!("the login view did not reach the redirect: {seen}"));
    }
    let callback = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&file);
    try_call(window, "auth.complete", json!({ "callback": callback })).await
}

async fn status(window: &WindowEnd) -> Value {
    call(window, "auth.status", json!({})).await
}

/// Polls `auth.status` until `ok` holds, at most `limit`.
async fn wait_status(window: &WindowEnd, limit: Duration, ok: impl Fn(&Value) -> bool) -> Option<Value> {
    let end = Instant::now() + limit;
    loop {
        let s = status(window).await;
        if ok(&s) {
            return Some(s);
        }
        if Instant::now() > end {
            println!("# last status: {}", redact(&s));
            return None;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The status without the user's name (personal data stays out of the log).
fn redact(s: &Value) -> Value {
    let mut s = s.clone();
    if let Some(a) = s.get_mut("account").and_then(Value::as_object_mut) {
        a.remove("name");
    }
    s
}

async fn tool(window: &WindowEnd, name: &str, args: Value) -> (bool, String) {
    let r = call(window, "test_tool_call", json!({ "tool": name, "args": args })).await;
    (r["is_error"] == true, r["text"].as_str().unwrap_or_default().to_string())
}

async fn refresh_token(window: &WindowEnd) -> Option<(Secret, u64)> {
    let r = try_call(window, "auth.refresh_token", json!({})).await.ok()?;
    Some((Secret::new(r["refresh_token"].as_str()?), r["rotation"].as_u64()?))
}

/// Waits for the core's `refresh_token` question and answers it with `copy`.
async fn hand_back(questions: &mut Questions, window: &WindowEnd, copy: &Secret) -> bool {
    let asked = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match questions.recv().await {
                Some(QuestionEvent::Asked(q)) if q.kind == partnerit_core::login::REFRESH_TOKEN_QUESTION => return Some(q),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await
    .ok()
    .flatten();
    let Some(q) = asked else { return false };
    let payload: Value = serde_json::from_str(q.payload.get()).unwrap_or_default();
    check(payload["server"] == env("E2E_BASE_URL").as_str() && payload["device_id"].is_string(), "the question names the server and the device, no token");
    window.answer(&q.id, "provide", Some(copy)).is_ok()
}

fn terminal_alive(list: &Value, id: &str) -> bool {
    list.as_array().is_some_and(|l| l.iter().any(|t| t["id"] == id && t["live"] == true))
}

fn main() {
    let key = WindowKeyPair::generate().unwrap();
    let memory = Arc::new(partnerit_auth::MemoryTokenStore::new());
    let core = Core::start_server(settings(memory.clone()));
    core.list(&key.public());
    let socket: PathBuf = core.socket();

    // ---- core A: the login, the owner, the relay, the gate, the expiry
    let (copy_at_login, copy_current, rotated_at) = rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.expect("the window links");
        let s = status(&window).await;
        check(s["mode"] == "server" && s["state"] == "logged_out" && s["refusal"] == "not_logged_in", "a fresh core of the server mode starts logged out and refuses work");
        let e = try_call(&window, "terminal_open", json!({"request": {"argv": ["true"], "cols": 80, "rows": 24}})).await.err();
        check(e.as_deref() == Some("not_logged_in"), "the login gate refuses a terminal before the login");

        // The relay of the login view: the server's own host and port, nothing else.
        match window.relay(&serde_json::value::to_raw_value(&json!({"target": "server"})).unwrap()).await {
            Ok((_, stream)) => {
                let host = env("E2E_BASE_URL").trim_start_matches("http://").to_string();
                stream.sender.write(format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                let mut receiver = stream.receiver;
                let mut got = Vec::new();
                while let Ok(Some(item)) = tokio::time::timeout(Duration::from_secs(10), receiver.recv()).await {
                    match item {
                        StreamItem::Data(b) => got.extend_from_slice(&b),
                        _ => break,
                    }
                }
                let text = String::from_utf8_lossy(&got);
                check(text.starts_with("HTTP/1.1 200") && text.contains("\"ok\""), "relay.open {target: server} carries bytes to the server and back");
            }
            Err(e) => check(false, &format!("relay.open to the server opened ({})", code_of(&e))),
        }
        let refused = window.relay(&serde_json::value::to_raw_value(&json!({"target": "server", "host": "127.0.0.1", "port": 22})).unwrap()).await.err().map(|e| code_of(&e));
        check(refused.as_deref() == Some("relay_refused"), "a relay to another host is refused");

        // The login.
        let completed = login(&window, "alice@example.invalid").await;
        check(completed.is_ok(), &format!("the login completed: auth.begin, the server's page in the login view, auth.complete ({:?})", completed.as_ref().err()));
        let s = status(&window).await;
        let device = s["device_id"].as_str().unwrap_or_default().to_string();
        let user = s["account"]["user_id"].as_str().unwrap_or_default().to_string();
        check(s["state"] == "valid" && s["refusal"].is_null() && device.starts_with("partnerit_dev_"), "the core holds a valid ticket for its own device");
        check(!user.is_empty() && s["owner"] == user.as_str(), "the first user to log in owns the core");
        check(s["refresh_token"]["place"] == "window" && s["refresh_token"]["held"] == true && s["refresh_token"]["rotation"] == 1, "the refresh token is held in memory, rotation 1");
        let (host, account) = (core.program().core().host.clone(), core.program().core().account.clone());
        let devices = rt::spawn_blocking(|| helper(&["devices"])).await.unwrap();
        let listed = devices.as_array().and_then(|l| l.iter().find(|d| d["id"] == device.as_str())).cloned().unwrap_or_default();
        check(listed["host"] == host.as_str() && listed["account"] == account.as_str() && listed["name"] == format!("{host} ({account})").as_str(), "the device is registered with the core's host and account");

        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if call(&window, "tools_status", json!(null)).await["state"] == "ready" {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        check(ready.is_ok(), "the services start after the login");
        let opened = try_call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", "sleep 600"], "cols": 80, "rows": 24}})).await;
        let terminal = opened.as_ref().ok().and_then(|o| o["id"].as_str()).unwrap_or_default().to_string();
        check(!terminal.is_empty(), "a terminal opens with a valid ticket");

        // The agent's side: the MCP host has no login tool, and a tool passes the gate.
        for name in ["auth.begin", "auth.refresh_token", "auth_logout"] {
            let (is_error, text) = tool(&window, name, json!({})).await;
            check(is_error && !text.contains("oauth2"), &format!("an MCP call of {name} cannot reach the login"));
        }
        let (_, text) = tool(&window, "tmux_ssh_run", json!({"command": "true"})).await;
        check(!text.contains("Refused by the PartnerIT application"), "a tool call passes the login gate with a valid ticket");

        let copy_at_login = refresh_token(&window).await;
        check(copy_at_login.as_ref().is_some_and(|(_, r)| *r == 1), "the window fetches the refresh token over the link (auth.refresh_token)");

        // Another user's login on this core is refused; the owner's login stays.
        let other = login(&window, "erin@example.invalid").await;
        println!("# the login by another user ended with: {:?}", other.as_ref().err());
        check(other.as_ref().err().map(String::as_str) == Some("owner_mismatch"), "a login by another user is refused by the core (owner_mismatch)");
        let s = status(&window).await;
        check(s["account"]["user_id"] == user.as_str() && s["state"] == "valid", "the owner's login stays in force");

        // The owner's renewal goes on (at two thirds of the 60 s ticket): a new rotation for the window.
        let renewed = wait_status(&window, Duration::from_secs(60), |s| s["refresh_token"]["rotation"].as_u64() >= Some(2)).await;
        let rotated_at = Instant::now();
        check(renewed.is_some(), "the core renews in the background and counts the rotation");
        let copy_current = refresh_token(&window).await;
        check(copy_current.as_ref().zip(copy_at_login.as_ref()).is_some_and(|((c, _), (l, _))| c.expose() != l.expose()), "the rotated token differs from the copy taken at the login");

        // Expiry that cannot be renewed: the token leaves the core's memory; the ticket runs out.
        use partnerit_auth::TokenStore;
        memory.delete().unwrap();
        let expired = wait_status(&window, Duration::from_secs(75), |s| !s["refusal"].is_null()).await;
        check(expired.as_ref().is_some_and(|s| s["refusal"] == "login_required" || s["refusal"] == "ticket_expired"), "an expired ticket that cannot be renewed refuses work");
        let (is_error, text) = tool(&window, "tmux_ssh_run", json!({"command": "true"})).await;
        check(is_error && text.contains("Refused by the PartnerIT application"), "a tool call is refused by the login gate after the expiry");
        let list = call(&window, "terminal_list", json!(null)).await;
        check(terminal_alive(&list, &terminal), "the expiry ended no session: the terminal still runs");
        check(core.program().services().running().is_some(), "the expiry ended no session: the services still run");
        (copy_at_login.map(|c| c.0), copy_current.map(|c| c.0), rotated_at)
    });
    let dir = core.stop_keeping_dir();

    // ---- core B: a restart; the window hands back its current copy
    let core = Core::start_in(dir, Default::default(), PathBuf::from("/nonexistent"), Some(settings(Arc::new(partnerit_auth::MemoryTokenStore::new()))));
    rt::block_on(async {
        let (_, window, mut questions) = link(&socket, &key).await.expect("the window links again");
        let answered = match &copy_current {
            Some(copy) => hand_back(&mut questions, &window, copy).await,
            None => false,
        };
        check(answered, "after a restart the core asks the window for its copy of the refresh token");
        let renewed = wait_status(&window, Duration::from_secs(15), |s| s["state"] == "valid" && s["refresh_token"]["held"] == true).await;
        check(renewed.is_some(), "the current copy renews the restarted core's login");
    });
    let dir = core.stop_keeping_dir();

    // ---- core C: a copy one rotation old (past the server's reuse interval) is refused and ends nothing
    let wait = Duration::from_secs(62).saturating_sub(rotated_at.elapsed());
    println!("# waiting {} s for the server's reuse interval of the rotated token", wait.as_secs());
    std::thread::sleep(wait);
    let core = Core::start_in(dir, Default::default(), PathBuf::from("/nonexistent"), Some(settings(Arc::new(partnerit_auth::MemoryTokenStore::new()))));
    rt::block_on(async {
        let (_, window, mut questions) = link(&socket, &key).await.expect("the window links a third time");
        let s = status(&window).await;
        check(s["state"] == "valid", "the restarted core restores the renewed ticket from its cache");
        let opened = try_call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", "sleep 600"], "cols": 80, "rows": 24}})).await;
        let terminal = opened.as_ref().ok().and_then(|o| o["id"].as_str()).unwrap_or_default().to_string();
        let answered = match &copy_at_login {
            Some(copy) => hand_back(&mut questions, &window, copy).await,
            None => false,
        };
        check(answered, "the core asks again after the next restart");
        tokio::time::sleep(Duration::from_secs(5)).await;
        let s = status(&window).await;
        check(s["refresh_token"]["held"] == false && s["state"] == "valid", "a stale copy of the refresh token is refused and not kept; the ticket in force stays");
        check(try_call(&window, "auth.refresh_token", json!({})).await.err().as_deref() == Some("not_logged_in"), "nothing is handed out after the refused copy");
        let list = call(&window, "terminal_list", json!(null)).await;
        check(terminal_alive(&list, &terminal), "the refused copy ended no session");

        // The logout ends everything the core runs.
        let out = try_call(&window, "auth.logout", json!({})).await;
        check(out.is_ok(), &format!("auth.logout answers ({:?})", out.as_ref().err()));
        let s = status(&window).await;
        check(s["state"] == "logged_out" && s["refusal"] == "not_logged_in", "after the logout the core is logged out");
        let list = call(&window, "terminal_list", json!(null)).await;
        check(!terminal_alive(&list, &terminal), "the logout ended the terminal");
        check(core.program().services().running().is_none(), "the logout ended the services");
    });
    core.stop();

    // The script treats a run without this line as aborted, whatever the exit status says.
    println!("DONE: core-login");
    if FAILURES.load(Ordering::SeqCst) {
        std::process::exit(1);
    }
}
