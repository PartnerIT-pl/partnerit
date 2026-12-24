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
//! after a core that keeps its refresh token in memory refused the window's copy (it restarted after a rotation the
//! window had not seen), and again whenever another core becomes signed in. A new interactive login is needed only
//! when no linked core of the same server is signed in, and when the core's login was ended on purpose (`logins.rs`: a
//! revocation or a logout, which also say which device and which person a delegation may be for).
//!
//! Both cores are reached over the window's own links to them (`links.rs`, `app_state.rs`): the window opens no other
//! link for a delegation, so it never takes a core over from its own link and raises no `ssh` question of its own.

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

/// What the window knows of the cores of a delegation (`logins::Logins`); each answers a refusal's code.
pub struct Known<'a> {
    /// Whether the target may be signed in as the device it names.
    pub device: &'a (dyn Fn(&str) -> Result<(), &'static str> + Send + Sync),
    /// The person a target without an owner is signed in as, given the owner the source names.
    pub user: &'a (dyn Fn(&str) -> Result<String, &'static str> + Send + Sync),
}

/// Signs the core of `target` in by delegation from the signed-in core of `source`, and answers the target's status.
/// Refused before anything reaches the server: `sso_source_not_signed_in` (the source is not signed in, or works with
/// another server), `sso_other_owner` (the target belongs to another user), `sso_device_of_another_core` (the target
/// names the source's device) and the refusals of `known`. A `stale_signature` is signed again
/// once; every other refusal is the core's or the server's code (`PROTOCOL.md` section 5.6).
///
/// The server issues the code to whoever holds the target's verifier, for any device of the same user, so the device
/// the target names is checked against what the window knows of its cores (job-eqdi, job-f7e2). A target without an owner
/// belongs to the person whose code it redeems, so the window names that person, and the target refuses a code for
/// another one (`owner_mismatch`); a core up to v0.2.11 does not know the name and is not given the code
/// (`sso_core_too_old`).
pub async fn sign_in(target: &WindowEnd, source: &WindowEnd, key: &WindowKeyPair, known: &Known<'_>) -> Result<Value, PageError> {
    let source_status = call(source, "auth.status", Value::Null).await?;
    let target_status = call(target, "auth.status", Value::Null).await?;
    if !signed_in(&source_status) || !same_server(&source_status, &target_status) {
        return Err(PageError::new("sso_source_not_signed_in"));
    }
    if text(&target_status, "owner").is_some_and(|o| Some(o) != text(&source_status, "owner")) {
        return Err(PageError::new("sso_other_owner"));
    }
    let user = match (text(&target_status, "owner"), text(&source_status, "owner")) {
        (None, Some(owner)) => Some((known.user)(owner).map_err(PageError::new)?),
        _ => None,
    };
    if user.as_deref().is_some_and(|u| Some(u) != text(&source_status, "owner")) {
        return Err(PageError::new("sso_other_owner"));
    }
    let caller = text(&source_status, "device_id").unwrap_or_default().to_string();
    let challenge = call(target, "auth.challenge", Value::Null).await?;
    let (Some(device), Some(code_challenge)) = (text(&challenge, "device_id"), text(&challenge, "code_challenge")) else { return Err(PageError::new("parse_error")) };
    if device == caller {
        return Err(PageError::new("sso_device_of_another_core"));
    }
    (known.device)(device).map_err(PageError::new)?;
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
    match user {
        // Every version of the core takes the code alone; the core itself keeps to its owner.
        None => call(target, "auth.complete_delegated", json!({ "code": code })).await,
        Some(user) => call(target, "auth.complete_delegated", json!({ "code": code, "user": user })).await.map_err(|e| if e.code == "invalid_arguments" { PageError::new("sso_core_too_old") } else { e }),
    }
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

        /// What a window that knows both cores answers: any device, the source's owner.
        const KNOWN: Known<'static> = Known { device: &|_| Ok(()), user: &|owner| Ok(owner.to_string()) };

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
            let hello = WindowHello { id: "w-test", key: &key, resume: None, desktop: None };
            rt::block_on(async {
                let (a_end, b_end) = (linked(&a, &hello).await, linked(&b, &hello).await);
                // Nothing to delegate from yet.
                assert_eq!(sign_in(&b_end, &a_end, &key, &KNOWN).await.unwrap_err().code, "sso_source_not_signed_in");

                // A: the interactive login; the authorization request carries the window's key, as the login view adds it.
                fake.state.lock().unwrap().device_id = "dev-a".into();
                let url = call(&a_end, "auth.begin", Value::Null).await.unwrap()["url"].as_str().unwrap().to_string();
                let q: HashMap<String, String> = url::Url::parse(&url).unwrap().query_pairs().into_owned().collect();
                let code = fake.issue_code_for(&q["client_id"], &q["code_challenge"], Some(&q["redirect_uri"]), Some(&key.public().to_text()));
                let callback = format!("{}?code={code}&state={}", q["redirect_uri"], q["state"]);
                assert_eq!(call(&a_end, "auth.complete", json!({ "callback": callback })).await.unwrap()["state"], "valid");

                // B, signed in by delegation from A: its own device, the same user, its own refresh family.
                fake.state.lock().unwrap().device_id = "dev-b".into();
                // B names a device another signed-in core of the window has: no code is asked for.
                let of_another = Known { device: &|d| if d == "dev-b" { Err("sso_device_of_another_core") } else { Ok(()) }, ..KNOWN };
                let e = sign_in(&b_end, &a_end, &key, &of_another).await.unwrap_err();
                assert_eq!(e.code, "sso_device_of_another_core");
                // Nobody but A says who the person is, or A says it is another person than the window knows.
                let unknown = Known { user: &|_| Err("sso_user_unconfirmed"), ..KNOWN };
                assert_eq!(sign_in(&b_end, &a_end, &key, &unknown).await.unwrap_err().code, "sso_user_unconfirmed");
                let another = Known { user: &|_| Ok("user-9".into()), ..KNOWN };
                assert_eq!(sign_in(&b_end, &a_end, &key, &another).await.unwrap_err().code, "sso_other_owner");
                assert!(fake.state.lock().unwrap().delegations.is_empty());
                // The person the window names reaches B: a code that is another person's leaves B without an owner.
                fake.state.lock().unwrap().sub = "user-9".into();
                let e = sign_in(&b_end, &a_end, &key, &KNOWN).await.unwrap_err();
                assert_eq!(e.code, "owner_mismatch");
                let b_status = call(&b_end, "auth.status", Value::Null).await.unwrap();
                assert!(b_status["owner"].is_null() && b_status["device_id"].is_null(), "{b_status}");
                {
                    let mut state = fake.state.lock().unwrap();
                    state.sub = "user-1".into();
                    state.delegations.clear();
                }
                let before = call(&b_end, "auth.status", Value::Null).await.unwrap();
                assert!(needs_sign_in(&before, false));
                let after = sign_in(&b_end, &a_end, &key, &KNOWN).await.expect("signed in by delegation");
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
                let e = sign_in(&c_end, &a_end, &other, &KNOWN).await.unwrap_err();
                assert!(KEY_REFUSALS.contains(&e.code.as_str()), "{e:?}");
                assert_eq!(fake.state.lock().unwrap().delegations.len(), 1, "no code was issued");
            });
        }

        /// The window's own links to both cores (`links.rs`), as the window holds them: the delegation runs over them,
        /// no other link is opened, and the delegating core's renewed refresh token arrives as that core's own `auth`
        /// event on its link, from which the window copies it.
        #[test]
        fn a_delegation_runs_over_the_window_s_links_and_the_source_s_new_token_is_copied_from_its_own_link() {
            use crate::core_link::{Change, Shared, Wanted};
            use crate::links::tests::{dialer_of, pair_and_link, until};
            use crate::links::Links;
            use crate::token_copy::{Place, TokenCopies};
            use std::sync::Mutex;

            let fake = fake::Fake::start(Arc::new(ManualClock::new(SystemClock.now())));
            let login = || {
                let mut s = LoginSettings::new(fake.url.clone(), RefreshTokenPlace::Window);
                s.tick = std::time::Duration::from_millis(200);
                s
            };
            let (a, b) = (TestCore::start_with(Some(&fake.url), Some(login())), TestCore::start_with(Some(&fake.url), Some(login())));
            let key = WindowKeyPair::generate().unwrap();
            let window_key = key.public().to_text();
            let statuses: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
            let seen = statuses.clone();
            let shared = Shared::for_test(Arc::new(|_, _| {}), key, dialer_of(vec![("a.test", a.dialer()), ("b.test", b.dialer())]));
            shared.on_change(Arc::new(move |core, change| {
                if let Change::Auth(status) = change {
                    seen.lock().unwrap().push((core.to_string(), status));
                }
            }));
            let links = Links::new(shared.clone());
            let wanted = Wanted { server: Some(fake.url.clone()), key_store: false };
            let copies = TokenCopies::new(Place::Memory(Mutex::default()), Default::default());
            rt::block_on(async {
                let a_id = pair_and_link(&links, "a.test", &a, &wanted).await;
                let b_id = pair_and_link(&links, "b.test", &b, &wanted).await;
                let (a_link, b_link) = (links.get(&a_id).unwrap(), links.get(&b_id).unwrap());

                // A: the interactive login, over A's link.
                fake.state.lock().unwrap().device_id = "dev-a".into();
                let url = a_link.call_json("auth.begin", Value::Null).await.unwrap()["url"].as_str().unwrap().to_string();
                let q: HashMap<String, String> = url::Url::parse(&url).unwrap().query_pairs().into_owned().collect();
                let code = fake.issue_code_for(&q["client_id"], &q["code_challenge"], Some(&q["redirect_uri"]), Some(&window_key));
                let callback = format!("{}?code={code}&state={}", q["redirect_uri"], q["state"]);
                assert_eq!(a_link.call_json("auth.complete", json!({ "callback": callback })).await.unwrap()["state"], "valid");
                let rotation_of = |core: &str| statuses.lock().unwrap().iter().rev().find(|(c, s)| c == core && signed_in(s)).and_then(|(_, s)| s["refresh_token"]["rotation"].as_u64());
                until("A's signed-in status on its link", || rotation_of(&a_id).is_some()).await;
                let before = rotation_of(&a_id).unwrap();

                // B, signed in by delegation from A over the two links the window holds.
                fake.state.lock().unwrap().device_id = "dev-b".into();
                let after = sign_in(&b_link.link_end().unwrap(), &a_link.link_end().unwrap(), links.shared().key(), &KNOWN).await.expect("signed in by delegation");
                assert!(signed_in(&after), "{after}");
                assert!(a_link.is_linked() && b_link.is_linked(), "no other link took either core over");

                // A renewed its ticket for the delegation: its new token is announced on A's own link.
                until("A's new rotation on its link", || rotation_of(&a_id).is_some_and(|r| r > before)).await;
                let status = statuses.lock().unwrap().iter().rev().find(|(c, _)| *c == a_id).map(|(_, s)| s.clone()).unwrap();
                copies.on_status(&a_link, &status);
                until("the copy of A's new token", || copies.copy_of(&a_id).is_some()).await;
                assert_eq!(copies.copy_of(&a_id).map(|s| s.expose().to_string()), fake.current_refresh_of("dev-a"), "the window holds A's current token");
            });
        }
    }
}
