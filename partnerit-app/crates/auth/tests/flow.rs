//! The login a core runs for its window: `begin` answers the authorization URL, `complete` takes the redirect the login
//! view caught, the owner binding refuses another user, and a copy of the refresh token handed back after a restart is
//! taken only when it is current. Time is the manual clock; the server is the in-process fake.
mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::Rig;
use partnerit_auth::{AuthError, AuthEvent, EndReason, FlowError, MemoryTokenStore, Refusal, Secret, SessionState, TokenStore};

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

fn ended(events: &[AuthEvent]) -> Vec<EndReason> {
    events.iter().filter_map(|e| if let AuthEvent::EndAllSessions { reason } = e { Some(*reason) } else { None }).collect()
}

/// A core's login: begin, the server's page, complete.
fn core_login(rig: &Rig, manager: &partnerit_auth::AuthManager) -> partnerit_auth::Ticket {
    let url = manager.begin().expect("begin answers the authorization URL");
    manager.complete(&rig.redirect_for(&url)).expect("the login completes")
}

#[test]
fn begin_registers_the_core_with_its_host_and_account_and_answers_the_authorization_url() {
    let rig = Rig::new();
    let mut config = rig.config();
    config.device_name = "build-01 (ops)".into();
    config.device_host = Some("build-01\u{7}".into());
    config.device_account = Some(format!("  {}", "o".repeat(200)));
    let manager = rig.manager_with(config);
    let url = manager.begin().unwrap();

    let body: serde_json::Value = serde_json::from_str(&rig.fake.last_body("/api/auth/device/register").unwrap()).unwrap();
    assert_eq!(body["name"], "build-01 (ops)");
    assert_eq!(body["host"], "build-01", "control characters are dropped");
    assert_eq!(body["account"].as_str().unwrap().chars().count(), 128, "the account is clipped to the server's limit");

    assert!(url.starts_with(&format!("{}/api/auth/oauth2/authorize?", rig.fake.url)), "{url}");
    let q = query(&url);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "partnerit_dev_test-device");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"].len(), 43);
    assert_eq!(q["resource"], partnerit_auth::RESOURCE);
    assert!(q["scope"].contains("offline_access"));
    let redirect = url::Url::parse(&q["redirect_uri"]).unwrap();
    assert_eq!((redirect.scheme(), redirect.host_str(), redirect.path()), ("http", Some("127.0.0.1"), "/callback"));
    assert!(redirect.port().is_some_and(|p| p >= 49152), "a random high port: {redirect}");
    assert!(!url.contains("code_verifier"), "the verifier never leaves the core");
    assert_eq!(manager.state(), SessionState::LoggedOut, "nothing changes before the login completes");
}

#[test]
fn complete_takes_the_redirect_and_binds_the_device_to_its_first_user() {
    let rig = Rig::new();
    let manager = rig.manager();
    let ticket = core_login(&rig, &manager);
    assert_eq!(ticket.user_id, "user-1");
    assert_eq!(manager.state(), SessionState::Valid);
    assert!(manager.may_start_work().is_ok());
    assert!(matches!(rig.take_events().as_slice(), [AuthEvent::LoggedIn { .. }]));
    assert!(rig.store.load().unwrap().is_some(), "the refresh token is stored");
    assert_eq!(manager.owner().as_deref(), Some("user-1"));
    let device: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(rig.dir.path().join("data/device.json")).unwrap()).unwrap();
    assert_eq!(device["owner"], "user-1", "the owner is kept with the device");
    assert_eq!(rig.manager().owner().as_deref(), Some("user-1"), "and survives a restart");

    // The login is used once.
    let url = manager.begin().unwrap();
    let callback = rig.redirect_for(&url);
    manager.complete(&callback).unwrap();
    assert_eq!(manager.complete(&callback).unwrap_err(), FlowError::NoLoginInProgress);
    assert_eq!(rig.fake.state.lock().unwrap().registrations, 1, "the device registers once");
}

#[test]
fn a_callback_of_another_address_or_state_is_refused_and_the_login_stays_open() {
    let rig = Rig::new();
    let manager = rig.manager();
    assert_eq!(manager.complete("http://127.0.0.1:50000/callback?code=x&state=y").unwrap_err(), FlowError::NoLoginInProgress);
    let url = manager.begin().unwrap();
    let good = rig.redirect_for(&url);
    let q = query(&url);
    let wrong_state = good.replace(&format!("state={}", q["state"]), "state=another");
    let port = url::Url::parse(&q["redirect_uri"]).unwrap().port().unwrap();
    let wrong_port = good.replace(&format!(":{port}/"), &format!(":{}/", port - 1));
    let wrong_path = good.replace("/callback", "/other");
    let wrong_host = good.replace("127.0.0.1", "localhost");
    for bad in [wrong_state.as_str(), wrong_port.as_str(), wrong_path.as_str(), wrong_host.as_str(), "not a url"] {
        assert_eq!(manager.complete(bad).unwrap_err(), FlowError::NotThisLogin, "{bad}");
    }
    assert_eq!(rig.fake.token_requests(), 0, "nothing was exchanged");
    manager.complete(&good).expect("the right redirect still completes the login");
}

#[test]
fn a_denied_authorization_another_issuer_and_a_late_callback_end_the_login() {
    let rig = Rig::new();
    let manager = rig.manager();

    let q = query(&manager.begin().unwrap());
    let denied = format!("{}?error=access_denied&error_description=%3Cscript%3E&state={}", q["redirect_uri"], q["state"]);
    assert_eq!(manager.complete(&denied).unwrap_err(), FlowError::Auth(AuthError::AuthorizationDenied("access_denied".into())));
    assert_eq!(manager.complete(&denied).unwrap_err(), FlowError::NoLoginInProgress, "the login ended");

    let url = manager.begin().unwrap();
    let other_issuer = format!("{}&iss=https://other.example.invalid", rig.redirect_for(&url));
    assert_eq!(manager.complete(&other_issuer).unwrap_err(), FlowError::Auth(AuthError::IssuerMismatch));

    let url = manager.begin().unwrap();
    let callback = rig.redirect_for(&url);
    rig.clock.advance(11); // the rig's login time limit is ten seconds
    assert_eq!(manager.complete(&callback).unwrap_err(), FlowError::Auth(AuthError::LoginTimeout));
    assert_eq!(rig.fake.token_requests(), 0);
    assert_eq!(manager.state(), SessionState::LoggedOut);
}

#[test]
fn a_login_by_another_user_is_refused_and_its_tokens_are_revoked() {
    let rig = Rig::new();
    let manager = rig.manager();
    core_login(&rig, &manager);
    let owners_token = rig.store.load().unwrap().unwrap().expose().to_string();
    rig.take_events();

    rig.fake.state.lock().unwrap().sub = "user-2".into();
    let url = manager.begin().unwrap();
    assert_eq!(manager.complete(&rig.redirect_for(&url)).unwrap_err(), FlowError::OwnerMismatch);
    // The fake numbers its refresh tokens: the owner got the first, the other user's login the second.
    assert_eq!(rig.fake.state.lock().unwrap().revoked, ["fake-refresh-2"], "the tokens issued for the other user were revoked");
    assert_eq!(rig.store.load().unwrap().unwrap().expose(), owners_token, "the owner's refresh token is untouched");
    assert_eq!(manager.ticket().unwrap().user_id, "user-1");
    assert_eq!(manager.owner().as_deref(), Some("user-1"));
    assert!(rig.take_events().is_empty(), "nothing was announced and nothing ended");
}

#[test]
fn a_cached_ticket_of_another_user_than_the_owner_is_not_used() {
    let rig = Rig::new();
    core_login(&rig, &rig.manager());
    let path = rig.dir.path().join("data/device.json");
    let text = std::fs::read_to_string(&path).unwrap().replace("user-1", "user-9");
    std::fs::write(&path, text).unwrap();
    assert_ne!(rig.manager().state(), SessionState::Valid);
}

#[test]
fn a_copy_handed_back_after_a_restart_renews_when_current_and_is_refused_when_out_of_date() {
    let rig = Rig::new();
    let first = Arc::new(MemoryTokenStore::new());
    let manager = rig.manager_with_store(rig.config(), first.clone());
    core_login(&rig, &manager);
    let copy_at_login = manager.refresh_token().unwrap().unwrap();
    rig.clock.advance(60);
    manager.renew_now().unwrap();
    let current = manager.refresh_token().unwrap().unwrap();
    assert_ne!(current.expose(), copy_at_login.expose(), "the renewal rotated the token");
    drop(manager);
    rig.take_events();

    // The core restarts: its memory is empty, the ticket cache is still valid.
    rig.fake.state.lock().unwrap().reuse_window_open = false;
    let restarted = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    assert_eq!(restarted.state(), SessionState::Valid);
    assert_eq!(restarted.adopt_refresh_token(copy_at_login.clone()).unwrap_err(), FlowError::StaleRefreshToken);
    assert!(rig.take_events().is_empty(), "a stale copy ends nothing");
    assert!(restarted.refresh_token().unwrap().is_none(), "the stale copy is not kept");
    assert_eq!(restarted.state(), SessionState::Valid, "the ticket in force stays");

    let ticket = restarted.adopt_refresh_token(current.clone()).expect("the current copy renews");
    assert_eq!(ticket.user_id, "user-1");
    assert!(matches!(rig.take_events().as_slice(), [AuthEvent::Renewed { .. }]));
    let rotated = restarted.refresh_token().unwrap().unwrap();
    assert_ne!(rotated.expose(), current.expose(), "the copy was rotated at once");
    assert_eq!(restarted.adopt_refresh_token(current).unwrap_err(), FlowError::RefreshTokenHeld, "a copy never replaces a live token");
}

#[test]
fn a_copy_taken_while_the_server_is_away_is_kept_and_dropped_quietly_when_it_proves_out_of_date() {
    let rig = Rig::new();
    let manager = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    core_login(&rig, &manager);
    let stale = manager.refresh_token().unwrap().unwrap();
    rig.clock.advance(60);
    manager.renew_now().unwrap();
    drop(manager);
    rig.fake.state.lock().unwrap().reuse_window_open = false;

    let restarted = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    rig.fake.set_online(false);
    assert!(matches!(restarted.adopt_refresh_token(stale).unwrap_err(), FlowError::Auth(AuthError::Network(_))));
    assert!(restarted.refresh_token().unwrap().is_some(), "the copy is kept for the next attempt");
    rig.fake.set_online(true);
    rig.take_events();
    rig.clock.advance(600);
    restarted.tick();
    let events = rig.take_events();
    assert!(ended(&events).is_empty(), "an out-of-date copy ends nothing: {events:?}");
    assert!(restarted.refresh_token().unwrap().is_none());
}

#[test]
fn a_copy_taken_after_the_ticket_ran_out_while_the_server_is_away_pauses_new_work_and_renews_when_it_is_back() {
    let rig = Rig::new();
    let manager = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    core_login(&rig, &manager);
    let copy = manager.refresh_token().unwrap().unwrap();
    drop(manager);

    // The core restarts after its ticket ran out: its memory is empty, so it comes up logged out.
    rig.clock.advance(3600 + 60);
    rig.fake.set_online(false);
    let restarted = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    assert_eq!(restarted.state(), SessionState::LoggedOut);
    rig.take_events();
    assert!(matches!(restarted.adopt_refresh_token(copy).unwrap_err(), FlowError::Auth(AuthError::Network(_))));
    assert_eq!(restarted.state(), SessionState::ExpiredRenewing, "the copy makes the login one that is being renewed");
    assert_eq!(restarted.may_start_work().unwrap_err(), Refusal::TicketExpired);
    let events = rig.take_events();
    assert!(matches!(events.as_slice(), [AuthEvent::RenewalFailed { will_retry: true, code: "network" }]), "{events:?}");

    rig.fake.set_online(true);
    rig.clock.advance(60);
    restarted.tick();
    assert_eq!(restarted.state(), SessionState::Valid, "the renewal was tried again and succeeded");
    assert!(restarted.may_start_work().is_ok());
    assert!(rig.take_events().iter().any(|e| matches!(e, AuthEvent::Renewed { .. })));
}

#[test]
fn a_copy_for_a_revoked_device_ends_everything() {
    let rig = Rig::new();
    let manager = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    core_login(&rig, &manager);
    let copy = manager.refresh_token().unwrap().unwrap();
    drop(manager);
    rig.take_events();
    rig.fake.state.lock().unwrap().token_override = Some((401, r#"{"error":"invalid_client"}"#.into()));
    let restarted = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    assert!(restarted.adopt_refresh_token(copy).is_err());
    assert_eq!(ended(&rig.take_events()), [EndReason::Revoked]);
    assert_eq!(restarted.state(), SessionState::LoginRequired);
    assert_eq!(restarted.device_id(), None, "the next login registers again");
}

#[test]
fn a_copy_without_a_registered_device_is_refused() {
    let rig = Rig::new();
    let manager = rig.manager();
    assert_eq!(manager.adopt_refresh_token(Secret::new("fake-refresh-0")).unwrap_err(), FlowError::Auth(AuthError::NotLoggedIn));
    assert_eq!(rig.fake.token_requests(), 0);
}
