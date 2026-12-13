//! Single sign-on by delegation against the real server: the driver of the `core-sso` phase of
//! `partnerit-app/tests/e2e-auth.sh`. Usage: e2e_sso. Environment: E2E_BASE_URL, E2E_WORK, E2E_HELPER (path of
//! `tests/auth/helper.mjs`), E2E_NODE. Every assertion prints one `PASS:` or `FAIL:` line; the exit code is 1 when any
//! failed; the last line is `DONE: core-sso`.
//!
//! Two cores run in this process (`partnerit_core::Program`), both of the server mode, each reached over its own link
//! with the same window key, as one window uses them. This driver plays the window: it adds its public key to core A's
//! authorization request (the person's part is `helper.mjs login-view`), then signs core B in without typing: B's
//! `auth.challenge`, the window's signature (`WindowKeyPair::sign_delegation`), A's `auth.delegate`, B's
//! `auth.complete_delegated`. Neither the code nor a token is printed.

#[path = "../tests/program/mod.rs"]
#[allow(dead_code)]
mod program;

use partnerit_core::login::{LoginSettings, RefreshTokenPlace};
use partnerit_link::{CallError, WindowEnd, WindowKeyPair};
use partnerit_services::rt;
use program::{call, link, Core};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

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

fn settings() -> LoginSettings {
    let mut s = LoginSettings::new(env("E2E_BASE_URL"), RefreshTokenPlace::Window);
    s.tick = Duration::from_secs(1);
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

/// The window's interactive login on a core: `auth.begin`, the window's key added to the authorization request as the
/// login view adds it, the server's page, `auth.complete`.
async fn login(window: &WindowEnd, email: &str, key: &WindowKeyPair) -> Result<Value, String> {
    let begun = try_call(window, "auth.begin", json!({})).await?;
    let mut url = url::Url::parse(begun["url"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
    let kept: Vec<(String, String)> = url.query_pairs().filter(|(k, _)| k != "window_key").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    url.query_pairs_mut().clear().extend_pairs(kept).append_pair("window_key", &key.public().to_text());
    let file = Path::new(&env("E2E_WORK")).join("core-sso-redirect");
    let _ = std::fs::remove_file(&file);
    let (url, email, file_text) = (url.to_string(), email.to_string(), file.to_string_lossy().to_string());
    let seen = rt::spawn_blocking(move || helper(&["login-view", &url, &email, &file_text])).await.unwrap();
    if seen["ok"] != true {
        return Err(format!("the login view did not reach the redirect: {seen}"));
    }
    let callback = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&file);
    try_call(window, "auth.complete", json!({ "callback": callback })).await
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn delegation(signed: &partnerit_link::DelegationSignature, target: &str, challenge: &str) -> Value {
    json!({ "client_id": target, "code_challenge": challenge, "window_key": signed.window_key, "signed_at": signed.signed_at, "signature": signed.signature })
}

/// The cached ticket of a core: the file `ticket.json` somewhere under its data directory.
fn ticket_file(dir: &Path) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = ticket_file(&path) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|n| n == "ticket.json") {
            return Some(path);
        }
    }
    None
}

fn main() {
    let key = WindowKeyPair::generate().unwrap();
    let a = Core::start_server(settings());
    let b = Core::start_server(settings());
    a.list(&key.public());
    b.list(&key.public());
    let (a_socket, b_socket, a_data) = (a.socket(), b.socket(), a.data.clone());
    rt::block_on(async {
        let (_, a_window, _qa) = link(&a_socket, &key).await.expect("the window links core A");
        let (_, b_window, _qb) = link(&b_socket, &key).await.expect("the window links core B");

        // A: the one interactive login, with the window's key.
        let completed = login(&a_window, "alice@example.invalid", &key).await;
        check(completed.as_ref().is_ok_and(|s| s["state"] == "valid"), &format!("core A signs in interactively with the window's key in the authorization request ({:?})", completed.as_ref().err()));
        let a_status = call(&a_window, "auth.status", json!({})).await;
        let a_device = a_status["device_id"].as_str().unwrap_or_default().to_string();

        // B: not signed in; it answers its device and challenge.
        let s = call(&b_window, "auth.status", json!({})).await;
        check(s["state"] == "logged_out", "core B starts logged out");
        let challenge = try_call(&b_window, "auth.challenge", json!({})).await;
        let (b_device, code_challenge) = match &challenge {
            Ok(c) => (c["device_id"].as_str().unwrap_or_default().to_string(), c["code_challenge"].as_str().unwrap_or_default().to_string()),
            Err(_) => Default::default(),
        };
        check(b_device.starts_with("partnerit_dev_") && b_device != a_device && code_challenge.len() == 43, "core B registers a device of its own and answers its PKCE challenge");

        // What a core can do alone is refused by the server: its ticket without the window's signature, or a signature by
        // a key that was never sent at an interactive login.
        let ticket = ticket_file(&a_data);
        let unsigned = match &ticket {
            Some(file) => {
                let (file, target, cc) = (file.to_string_lossy().to_string(), b_device.clone(), code_challenge.clone());
                rt::spawn_blocking(move || helper(&["delegate-unsigned", &file, &target, &cc])).await.unwrap()
            }
            None => json!({}),
        };
        check(unsigned["status"] == 401 && unsigned["error"] == "signature_required", &format!("a delegation with core A's ticket but no window signature is refused by the server ({unsigned})"));
        let forged = WindowKeyPair::generate().unwrap().sign_delegation(&a_device, &b_device, &code_challenge, now());
        let e = try_call(&a_window, "auth.delegate", delegation(&forged, &b_device, &code_challenge)).await.err();
        check(e.as_deref() == Some("unknown_window_key"), &format!("a signature by a key the server never saw at an interactive login is refused ({e:?})"));
        let mut tampered = key.sign_delegation(&a_device, &b_device, &code_challenge, now());
        tampered.signed_at -= 1;
        let e = try_call(&a_window, "auth.delegate", delegation(&tampered, &b_device, &code_challenge)).await.err();
        check(e.as_deref() == Some("invalid_signature"), &format!("a request that differs from what the window signed is refused ({e:?})"));

        // The agent's side cannot reach the delegation. The MCP tools answer once A's services run after its login.
        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            while call(&a_window, "tools_status", json!(null)).await["state"] != "ready" {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        check(ready.is_ok(), "core A's services start after its login");
        for tool in ["auth.delegate", "auth.challenge", "auth.complete_delegated"] {
            let r = call(&a_window, "test_tool_call", json!({ "tool": tool, "args": {} })).await;
            check(r["is_error"] == true, &format!("an MCP call of {tool} cannot reach the login"));
        }

        // The window's signature: A renews and delegates, B redeems with its verifier.
        let signed = key.sign_delegation(&a_device, &b_device, &code_challenge, now());
        let delegated = try_call(&a_window, "auth.delegate", delegation(&signed, &b_device, &code_challenge)).await;
        check(delegated.as_ref().is_ok_and(|d| d["code"].is_string() && d["expires_in"] == 60), &format!("core A obtains a one-time code for core B ({:?})", delegated.as_ref().err()));
        let code = delegated.map(|d| d["code"].clone()).unwrap_or(Value::Null);
        let b_status = try_call(&b_window, "auth.complete_delegated", json!({ "code": code })).await;
        check(b_status.as_ref().is_ok_and(|s| s["state"] == "valid" && s["device_id"] == b_device.as_str()), &format!("core B is signed in without typing ({:?})", b_status.as_ref().err()));
        let b_status = call(&b_window, "auth.status", json!({})).await;
        check(b_status["owner"] == a_status["owner"] && b_status["account"]["user_id"] == a_status["account"]["user_id"], "core B belongs to the same user as core A");
        let refresh = |s: Result<Value, String>| s.ok().and_then(|v| v["refresh_token"].as_str().map(str::to_string));
        let (a_refresh, b_refresh) = (refresh(try_call(&a_window, "auth.refresh_token", json!({})).await), refresh(try_call(&b_window, "auth.refresh_token", json!({})).await));
        check(a_refresh.is_some() && b_refresh.is_some() && a_refresh != b_refresh, "each core has its own refresh token");
        let e = try_call(&b_window, "auth.complete_delegated", json!({ "code": code })).await.err();
        check(e.as_deref() == Some("no_login_in_progress"), "the code is used once");
        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            while call(&b_window, "tools_status", json!(null)).await["state"] != "ready" {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        check(ready.is_ok(), "core B's services start after the delegated login");

        // The server's record of the delegation, redeemed.
        let (from, to) = (a_device.clone(), b_device.clone());
        let records = rt::spawn_blocking(move || helper(&["delegations", &from, &to])).await.unwrap();
        let record = records.as_array().and_then(|r| r.first()).cloned().unwrap_or_default();
        check(record["kind"] == "device_delegated" && record["from"]["id"] == a_device.as_str() && record["to"]["id"] == b_device.as_str() && record["redeemed_at"].is_string(), "the server holds the device_delegated record from A to B, redeemed");

        // B renews with its own refresh family; A's stays.
        let renewed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let a_ok = call(&a_window, "auth.status", json!({})).await["state"] == "valid";
                let b_ok = call(&b_window, "auth.status", json!({})).await["state"] == "valid";
                if a_ok && b_ok {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        check(renewed.is_ok(), "both cores stay signed in");
    });
    a.stop();
    b.stop();
    println!("DONE: core-sso");
    if FAILURES.load(Ordering::SeqCst) {
        std::process::exit(1);
    }
}
