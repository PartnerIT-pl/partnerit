//! Single sign-on by delegation (`docs/PLAN.md`, "Login and single sign-on", step 4; `PROTOCOL.md` section 5.6): one
//! interactive login signs in every core the window uses.
//!
//! [`sign_in`] runs one delegation over two link ends, whatever holds them: the target core (not signed in) answers its
//! device and PKCE challenge (`auth.challenge`), the window signs the request with its window key, the signed-in core
//! renews its ticket and asks the server for a one-time code (`auth.delegate`), and the target redeems it with its
//! verifier (`auth.complete_delegated`). The delegating core never sees the target's tokens and cannot make the
//! signature. The window names only cores it has paired: the target is the core it linked, the delegating core one of
//! its list of cores.
//!
//! When the window signs a core in ([`needs_sign_in`]): after it linked a core of the server mode that is not signed in,
//! and after a core that keeps its refresh token in memory refused the window's copy (it restarted after a rotation the
//! window had not seen). A new interactive login is needed only when no signed-in core of the same server is left.
//!
//! The window links one core at a time (`cores.rs`), so the delegating core is reached over a helper link that the
//! window opens for the delegation and closes after it (`app_state.rs`); [`sign_in`] takes the two ends as they are, so
//! a window that holds several links at once passes the delegating core's own link instead.

use crate::core_link::PageError;
use partnerit_link::{WindowEnd, WindowKeyPair};
use serde_json::{json, Value};

/// The refusals after which no other delegating core can help: the window key is not accepted for delegations (it was
/// never sent at an interactive login, or the manager revoked it). The person signs in interactively.
pub const KEY_REFUSALS: &[&str] = &["unknown_window_key", "window_key_revoked", "invalid_window_key"];

async fn call(end: &WindowEnd, command: &str, args: Value) -> Result<Value, PageError> {
    let raw = end.call(command, &serde_json::value::to_raw_value(&args).expect("serialises")).await?;
    serde_json::from_str(raw.get()).map_err(|_| PageError::new("parse_error"))
}

fn text<'a>(status: &'a Value, key: &str) -> Option<&'a str> {
    status.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn same_server(a: &Value, b: &Value) -> bool {
    matches!((text(a, "server"), text(b, "server")), (Some(a), Some(b)) if a.trim_end_matches('/') == b.trim_end_matches('/'))
}

/// Whether a core's login status (`auth.status`) is signed in: the server mode with a ticket in force or being renewed.
pub fn signed_in(status: &Value) -> bool {
    status["mode"] == "server" && matches!(text(status, "state"), Some("valid" | "expired_renewing")) && text(status, "device_id").is_some() && text(status, "owner").is_some()
}

/// Whether the window signs the core of this status in by delegation. `copy_refused`: the core keeps its refresh token
/// in memory, the window answered its question for the copy, and the core still holds none (the copy was out of date,
/// or the window had none).
pub fn needs_sign_in(status: &Value, copy_refused: bool) -> bool {
    if status["mode"] != "server" {
        return false;
    }
    match text(status, "state") {
        Some("logged_out" | "login_required") => true,
        Some("valid" | "expired_renewing") => copy_refused && status["refresh_token"]["place"] == "window" && status["refresh_token"]["held"] == false,
        _ => false,
    }
}

/// Seconds since the epoch, for the signature's `signed_at`.
fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Signs the core of `target` in by delegation from the signed-in core of `source`, and answers the target's status.
/// Refused before anything reaches the server: `sso_source_not_signed_in` (the source is not signed in, or works with
/// another server) and `sso_other_owner` (the target belongs to another user). A `stale_signature` is signed again
/// once; every other refusal is the core's or the server's code (`PROTOCOL.md` section 5.6).
pub async fn sign_in(target: &WindowEnd, source: &WindowEnd, key: &WindowKeyPair) -> Result<Value, PageError> {
    let source_status = call(source, "auth.status", Value::Null).await?;
    let target_status = call(target, "auth.status", Value::Null).await?;
    if !signed_in(&source_status) || !same_server(&source_status, &target_status) {
        return Err(PageError::new("sso_source_not_signed_in"));
    }
    if text(&target_status, "owner").is_some_and(|o| Some(o) != text(&source_status, "owner")) {
        return Err(PageError::new("sso_other_owner"));
    }
    let caller = text(&source_status, "device_id").unwrap_or_default().to_string();
    let challenge = call(target, "auth.challenge", Value::Null).await?;
    let (Some(device), Some(code_challenge)) = (text(&challenge, "device_id"), text(&challenge, "code_challenge")) else { return Err(PageError::new("parse_error")) };
    let mut delegated = None;
    for attempt in 0..2 {
        // Signed just before the core sends it: the core renews its ticket first, and the server takes a signature
        // at most a minute old.
        let signed = key.sign_delegation(&caller, device, code_challenge, now());
        let request = json!({ "client_id": device, "code_challenge": code_challenge, "window_key": signed.window_key, "signed_at": signed.signed_at, "signature": signed.signature });
        match call(source, "auth.delegate", request).await {
            Ok(answer) => {
                delegated = Some(answer);
                break;
            }
            Err(e) if e.code == "stale_signature" && attempt == 0 => continue,
            Err(e) => return Err(e),
        }
    }
    let code = delegated.as_ref().and_then(|d| d.get("code")).filter(|c| c.is_string()).cloned().ok_or_else(|| PageError::new("parse_error"))?;
    call(target, "auth.complete_delegated", json!({ "code": code })).await
}

/// The in-process fake of the server's OAuth endpoints, shared with the tests of `partnerit-auth`.
#[cfg(test)]
#[path = "../../crates/auth/tests/common/mod.rs"]
mod fake;

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: &str, place: &str, held: bool) -> Value {
        json!({ "mode": "server", "server": "https://s.example", "state": state, "device_id": "dev-1", "owner": "user-1", "refresh_token": { "place": place, "held": held, "rotation": 0 } })
    }

    #[test]
    fn a_core_is_signed_in_when_it_is_not_or_when_it_refused_the_window_s_copy() {
        assert!(needs_sign_in(&status("logged_out", "window", false), false));
        assert!(needs_sign_in(&status("login_required", "key_store", false), false));
        assert!(!needs_sign_in(&status("valid", "window", false), false), "before the copy was handed back, a missing token is not a refusal");
        assert!(needs_sign_in(&status("valid", "window", false), true), "the copy was refused: the core renews nothing until its ticket runs out");
        assert!(!needs_sign_in(&status("valid", "window", true), true));
        assert!(!needs_sign_in(&status("valid", "key_store", false), true));
        assert!(!needs_sign_in(&json!({ "mode": "standalone" }), true));
    }

    #[test]
    fn only_a_server_core_with_a_ticket_and_an_owner_is_signed_in() {
        assert!(signed_in(&status("valid", "window", true)));
        assert!(signed_in(&status("expired_renewing", "window", true)));
        assert!(!signed_in(&status("login_required", "window", true)));
        let mut no_owner = status("valid", "window", true);
        no_owner["owner"] = Value::Null;
        assert!(!signed_in(&no_owner));
        assert!(same_server(&status("valid", "w", true), &json!({ "server": "https://s.example/" })));
        assert!(!same_server(&status("valid", "w", true), &json!({ "server": "https://other.example" })));
    }

    /// Two cores in this process that accept WSS, both of the server mode against the in-process fake of the server:
    /// the window links both, signs in the first interactively and the second by delegation.
    mod with_two_cores {
        use super::*;
        use crate::cores::tests::with_a_core::TestCore;
        use crate::cores::{link_wss, pair_wss};
        use partnerit_auth::{Clock, ManualClock, SystemClock};
        use partnerit_core::login::{LoginSettings, RefreshTokenPlace};
        use partnerit_link::wss::Target;
        use partnerit_link::WindowHello;
        use partnerit_services::rt;
        use std::collections::HashMap;
        use std::sync::Arc;

        use super::super::fake;

        async fn linked(core: &TestCore, hello: &WindowHello<'_>) -> WindowEnd {
            let target = Target::new("jump.test", "operator");
            let paired = pair_wss(&core.dialer(), &target, &core.code(), hello).await.expect("paired");
            link_wss(&core.dialer(), &target, &paired.authority, hello).await.expect("linked").1
        }

        #[test]
        fn the_window_signs_a_second_core_in_without_typing() {
            let fake = fake::Fake::start(Arc::new(ManualClock::new(SystemClock.now())));
            let login = || {
                let mut s = LoginSettings::new(fake.url.clone(), RefreshTokenPlace::Window);
                s.tick = std::time::Duration::from_millis(200);
                s
            };
            let (a, b) = (TestCore::start_with(Some(&fake.url), Some(login())), TestCore::start_with(Some(&fake.url), Some(login())));
            // Started outside the runtime: a core starts with `block_on`. It registers its device only when asked.
            let c = TestCore::start_with(Some(&fake.url), Some(login()));
            let key = WindowKeyPair::generate().unwrap();
            let hello = WindowHello { id: "w-test", key: &key, resume: None, desktop: None, x11: None };
            rt::block_on(async {
                let (a_end, b_end) = (linked(&a, &hello).await, linked(&b, &hello).await);
                // Nothing to delegate from yet.
                assert_eq!(sign_in(&b_end, &a_end, &key).await.unwrap_err().code, "sso_source_not_signed_in");

                // A: the interactive login; the authorization request carries the window's key, as the login view adds it.
                fake.state.lock().unwrap().device_id = "dev-a".into();
                let url = call(&a_end, "auth.begin", Value::Null).await.unwrap()["url"].as_str().unwrap().to_string();
                let q: HashMap<String, String> = url::Url::parse(&url).unwrap().query_pairs().into_owned().collect();
                let code = fake.issue_code_for(&q["client_id"], &q["code_challenge"], Some(&q["redirect_uri"]), Some(&key.public().to_text()));
                let callback = format!("{}?code={code}&state={}", q["redirect_uri"], q["state"]);
                assert_eq!(call(&a_end, "auth.complete", json!({ "callback": callback })).await.unwrap()["state"], "valid");

                // B, signed in by delegation from A: its own device, the same user, its own refresh family.
                fake.state.lock().unwrap().device_id = "dev-b".into();
                let before = call(&b_end, "auth.status", Value::Null).await.unwrap();
                assert!(needs_sign_in(&before, false));
                let after = sign_in(&b_end, &a_end, &key).await.expect("signed in by delegation");
                assert!(signed_in(&after), "{after}");
                let a_status = call(&a_end, "auth.status", Value::Null).await.unwrap();
                assert_eq!((after["device_id"].as_str(), after["owner"].clone()), (Some("dev-b"), a_status["owner"].clone()));
                assert_eq!(fake.state.lock().unwrap().delegations, [("dev-a".to_string(), "dev-b".to_string())]);
                assert_ne!(fake.current_refresh_of("dev-a"), fake.current_refresh_of("dev-b"));
                assert!(fake.current_refresh_of("dev-b").is_some());

                // A key the server never saw at an interactive login cannot delegate, whichever core asks.
                let other = WindowKeyPair::generate().unwrap();
                fake.state.lock().unwrap().device_id = "dev-c".into();
                let c_end = linked(&c, &hello).await;
                let e = sign_in(&c_end, &a_end, &other).await.unwrap_err();
                assert!(KEY_REFUSALS.contains(&e.code.as_str()), "{e:?}");
                assert_eq!(fake.state.lock().unwrap().delegations.len(), 1, "no code was issued");
            });
        }
    }
}
