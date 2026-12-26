//! The session rules: offline use, renewal, the grace time, revocation, rotation and logout. Time is the manual clock.
mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Rig, START};
use partnerit_auth::{Clock, AuthError, AuthEvent, AuthManager, EndReason, FlowError, MemoryTokenStore, Refusal, Secret, SessionState, TokenStore};

const EXP: i64 = START + 3600;
const LEEWAY: i64 = 30;
const GRACE: i64 = 600;

fn refresh_requests(rig: &Rig) -> usize {
    rig.fake.state.lock().unwrap().requests.iter().filter(|(_, p, b)| p == "/api/auth/oauth2/token" && b.contains("grant_type=refresh_token")).count()
}

fn jwks_requests(rig: &Rig) -> usize {
    rig.fake.count("GET", "/api/auth/jwks")
}

fn failed(events: &[AuthEvent]) -> Vec<bool> {
    events.iter().filter_map(|e| if let AuthEvent::RenewalFailed { will_retry, .. } = e { Some(*will_retry) } else { None }).collect()
}

fn ended(events: &[AuthEvent]) -> Vec<EndReason> {
    events.iter().filter_map(|e| if let AuthEvent::EndAllSessions { reason } = e { Some(*reason) } else { None }).collect()
}

// ---- starting offline ----

#[test]
fn an_offline_start_inside_the_validity_gives_valid_from_the_cache_and_after_expiry_it_does_not() {
    let rig = Rig::new();
    rig.login(&rig.manager());
    rig.fake.set_online(false);

    rig.clock.set(EXP - 10);
    let manager = rig.manager();
    assert_eq!(manager.state(), SessionState::Valid);
    assert!(manager.may_start_work().is_ok());

    // the ticket is still accepted for the leeway after `exp`, then no more
    rig.clock.set(EXP + LEEWAY - 1);
    assert!(manager.may_start_work().is_ok());
    rig.clock.set(EXP + LEEWAY);
    assert_eq!(manager.may_start_work().unwrap_err(), Refusal::TicketExpired);

    let late = rig.manager();
    assert_eq!(late.state(), SessionState::ExpiredRenewing, "a start after the expiry is not Valid");
    assert_eq!(late.may_start_work().unwrap_err(), Refusal::TicketExpired);
}

#[test]
fn a_start_after_the_expiry_gets_the_ten_minute_window_from_the_start() {
    let rig = Rig::new();
    rig.login(&rig.manager());
    rig.fake.set_online(false);
    rig.clock.set(EXP + 5 * 3600);
    rig.take_events();
    let manager = rig.manager();
    let begun = rig.clock.now();
    manager.tick();
    assert_eq!(failed(&rig.take_events()), [true]);
    rig.clock.set(begun + GRACE - 1);
    manager.tick();
    assert_eq!(manager.state(), SessionState::ExpiredRenewing);
    rig.clock.set(begun + GRACE);
    manager.tick();
    assert_eq!(manager.state(), SessionState::LoginRequired);
    assert!(rig.store.load().unwrap().is_some(), "network trouble never clears the tokens");
}

#[test]
fn a_cache_that_was_tampered_with_is_dropped_and_the_ticket_is_renewed() {
    let rig = Rig::new();
    rig.login(&rig.manager());
    let path = rig.dir.path().join("data/ticket.json");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace(".", ".x")).unwrap();
    let manager = rig.manager();
    assert_eq!(manager.state(), SessionState::ExpiredRenewing);
    manager.tick();
    assert_eq!(manager.state(), SessionState::Valid);
}

// ---- renewal while the server is reachable ----

#[test]
fn renewal_is_early_enough_and_not_more_often_than_needed() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    let base = refresh_requests(&rig);
    rig.clock.set(START + 599);
    manager.tick();
    assert_eq!(refresh_requests(&rig), base, "not yet due");
    rig.clock.set(START + 600);
    manager.tick();
    assert_eq!(refresh_requests(&rig), base + 1, "renewed at the configured interval");
    manager.tick();
    assert_eq!(refresh_requests(&rig), base + 1, "one renewal per interval");
    assert!(matches!(rig.take_events().last(), Some(AuthEvent::Renewed { .. })));
}

#[test]
fn a_short_ticket_is_renewed_after_two_thirds_of_its_life() {
    let rig = Rig::new();
    rig.fake.state.lock().unwrap().ttl = 60;
    let manager = rig.manager();
    rig.login(&manager);
    let base = refresh_requests(&rig);
    rig.clock.set(START + 39);
    manager.tick();
    assert_eq!(refresh_requests(&rig), base);
    rig.clock.set(START + 40);
    manager.tick();
    assert_eq!(refresh_requests(&rig), base + 1);
    assert_eq!(manager.ticket().unwrap().expires_at, START + 40 + 60);
}

#[test]
fn an_expired_ticket_with_the_server_reachable_renews_silently() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.take_events();
    rig.clock.set(EXP + LEEWAY + 100);
    assert_eq!(manager.may_start_work().unwrap_err(), Refusal::TicketExpired);
    manager.tick();
    assert_eq!(manager.state(), SessionState::Valid);
    assert!(manager.may_start_work().is_ok());
    let events = rig.take_events();
    assert!(matches!(events.as_slice(), [AuthEvent::Renewed { .. }]), "no failure, no login request: {events:?}");
}

#[test]
fn renewal_failures_while_valid_are_reported_and_retried() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.take_events();
    rig.fake.set_online(false);
    rig.clock.set(START + 600);
    manager.tick();
    assert_eq!(failed(&rig.take_events()), [true]);
    assert_eq!(manager.state(), SessionState::Valid);
    manager.tick();
    assert!(rig.take_events().is_empty(), "the retry waits for its interval");
    rig.fake.set_online(true);
    rig.clock.advance(30);
    manager.tick();
    assert!(matches!(rig.take_events().as_slice(), [AuthEvent::Renewed { .. }]));
}

// ---- no server: the ten minutes ----

#[test]
fn without_the_server_new_work_is_refused_after_expiry_and_after_ten_minutes_all_sessions_end() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.take_events();
    rig.fake.set_online(false);

    // up to the expiry the ticket carries the work
    rig.clock.set(EXP + LEEWAY - 1);
    manager.tick();
    assert!(manager.may_start_work().is_ok());
    rig.take_events();

    // the ticket expires; renewal is retried every 30 s for ten minutes
    rig.clock.set(EXP + LEEWAY);
    let start = rig.clock.now();
    let mut attempts = 0;
    for minute in 0..10 {
        rig.clock.set(start + minute * 60);
        manager.tick();
        assert_eq!(manager.state(), SessionState::ExpiredRenewing, "minute {minute}");
        assert_eq!(manager.may_start_work().unwrap_err(), Refusal::TicketExpired, "minute {minute}");
        let events = rig.take_events();
        assert!(ended(&events).is_empty(), "no end of sessions in minute {minute}");
        attempts += failed(&events).len();
        // the second attempt of the minute
        rig.clock.set(start + minute * 60 + 30);
        manager.tick();
        attempts += failed(&rig.take_events()).len();
    }
    assert_eq!(attempts, 20, "an attempt every thirty seconds for ten minutes");

    rig.clock.set(start + GRACE - 1);
    manager.tick();
    assert_eq!(manager.state(), SessionState::ExpiredRenewing);
    rig.take_events();

    rig.clock.set(start + GRACE);
    manager.tick();
    let events = rig.take_events();
    // An expired ticket that cannot be renewed ends no session: new work is refused, what runs goes on.
    assert_eq!(events, [AuthEvent::RenewalFailed { will_retry: false, code: "network" }, AuthEvent::LoginRequired]);
    assert_eq!(manager.state(), SessionState::LoginRequired);
    assert_eq!(manager.may_start_work().unwrap_err(), Refusal::LoginRequired);
    assert!(rig.store.load().unwrap().is_some(), "the tokens stay");
}

#[test]
fn after_the_grace_time_the_server_coming_back_restores_the_session_without_a_password() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.fake.set_online(false);
    rig.clock.set(EXP + LEEWAY);
    manager.tick();
    rig.clock.set(EXP + LEEWAY + GRACE);
    manager.tick();
    assert_eq!(manager.state(), SessionState::LoginRequired);
    rig.take_events();
    // still offline: quiet retries at the renewal interval, no second "end all sessions"
    rig.clock.advance(600);
    manager.tick();
    let events = rig.take_events();
    assert_eq!(failed(&events), [true]);
    assert!(ended(&events).is_empty());
    rig.fake.set_online(true);
    rig.clock.advance(600);
    manager.tick();
    assert_eq!(manager.state(), SessionState::Valid);
    assert!(matches!(rig.take_events().as_slice(), [AuthEvent::Renewed { .. }]));
}

#[test]
fn an_expired_ticket_without_a_refresh_token_asks_for_a_login_at_once() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.store.delete().unwrap();
    rig.take_events();
    rig.clock.set(EXP + LEEWAY);
    manager.tick();
    assert_eq!(rig.take_events(), [AuthEvent::LoginRequired], "no session ends");
    assert_eq!(manager.state(), SessionState::LoginRequired);
}

#[test]
fn a_login_refused_because_the_device_is_revoked_ends_the_login_that_stands() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    assert!(manager.may_start_work().is_ok());
    rig.take_events();
    rig.fake.state.lock().unwrap().token_override = Some((400, r#"{"error":"invalid_client"}"#.into()));
    assert!(rig.try_login(&manager).is_err());
    assert_eq!(manager.device_id(), None);
    assert_eq!(rig.take_events(), [AuthEvent::EndAllSessions { reason: EndReason::Revoked }, AuthEvent::LoginRequired]);
    assert!(rig.store.load().unwrap().is_none());
    assert_eq!(manager.may_start_work(), Err(Refusal::LoginRequired));
    // The next refusal finds nothing to end.
    assert!(rig.try_login(&manager).is_err());
    assert_eq!(rig.take_events(), []);
}

#[test]
fn a_refresh_token_without_a_device_id_asks_for_a_login_instead_of_stalling() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.clock.set(EXP + LEEWAY);
    // a start where device.json is gone but the key store still holds a token
    drop(manager);
    std::fs::remove_file(rig.dir.path().join("data/device.json")).ok();
    let restarted = rig.manager();
    rig.take_events();
    restarted.tick();
    assert_eq!(rig.take_events(), [AuthEvent::LoginRequired]);
    assert_eq!(restarted.state(), SessionState::LoginRequired);
}

// ---- the server says no ----

#[test]
fn a_refused_refresh_token_ends_all_sessions_at_once_and_clears_the_tokens() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.take_events();
    rig.fake.state.lock().unwrap().token_override = Some((400, r#"{"error":"invalid_grant"}"#.into()));
    rig.clock.set(START + 600); // the ticket is still valid: the revocation takes effect at the next renewal
    manager.tick();
    assert_eq!(rig.take_events(), [AuthEvent::EndAllSessions { reason: EndReason::Revoked }, AuthEvent::LoginRequired]);
    assert_eq!(manager.state(), SessionState::LoginRequired);
    assert!(rig.store.load().unwrap().is_none());
    assert!(!rig.dir.path().join("data/ticket.json").exists());
    assert!(manager.ticket().is_none());
    assert_eq!(manager.may_start_work().unwrap_err(), Refusal::LoginRequired);
    assert_eq!(rig.manager().state(), SessionState::LoggedOut, "a restart finds nothing to restore");
}

#[test]
fn a_revoked_device_registers_again_at_the_next_login() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.fake.state.lock().unwrap().token_override = Some((401, r#"{"error":"invalid_client"}"#.into()));
    assert!(manager.renew_now().is_err());
    assert_eq!(manager.device_id(), None);
    assert!(!rig.dir.path().join("data/device.json").exists());
    assert!(!rig.dir.path().join("data/device-key.json").exists(), "the key goes with the device");
    {
        let mut state = rig.fake.state.lock().unwrap();
        state.token_override = None;
        state.device_id = "partnerit_dev_again".into(); // the server never gives a revoked identifier out again
    }
    rig.login(&manager);
    assert_eq!(rig.fake.state.lock().unwrap().registrations, 2);
}

#[test]
fn network_errors_and_server_trouble_never_clear_the_tokens() {
    let cases: [(u16, &str); 6] = [(500, "{}"), (503, "<html>down</html>"), (429, r#"{"error":"rate_limited"}"#), (400, r#"{"error":"invalid_request"}"#), (400, r#"{"error":"invalid_target"}"#), (200, "not json at all")];
    for (status, body) in cases {
        let rig = Rig::new();
        let manager = rig.manager();
        rig.login(&manager);
        rig.take_events();
        rig.fake.state.lock().unwrap().token_override = Some((status, body.to_string()));
        let error = manager.renew_now().unwrap_err();
        assert!(!error.is_revocation(), "{status} {body}: {error}");
        assert!(rig.store.load().unwrap().is_some(), "{status} {body}");
        assert_eq!(manager.state(), SessionState::Valid);
        assert!(ended(&rig.take_events()).is_empty());
    }
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.fake.set_online(false);
    assert!(matches!(manager.renew_now(), Err(AuthError::Network(_))));
    assert!(rig.store.load().unwrap().is_some());
}

#[test]
fn a_refused_connection_is_a_network_error() {
    let rig = Rig::new();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port(); // closed again at once
    let mut config = rig.config();
    config.server_url = format!("http://127.0.0.1:{port}");
    let manager = rig.manager_with(config);
    assert!(matches!(rig.try_login(&manager), Err(FlowError::Auth(AuthError::Network(_)))));
}

// ---- rotation and crashes ----

#[test]
fn the_rotated_refresh_token_is_stored_and_used_by_the_next_process() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    assert_eq!(rig.store.load().unwrap().unwrap().expose(), "fake-refresh-1");
    manager.renew_now().unwrap();
    assert_eq!(rig.store.load().unwrap().unwrap().expose(), "fake-refresh-2");
    let next = rig.manager();
    next.renew_now().unwrap();
    assert_eq!(rig.store.load().unwrap().unwrap().expose(), "fake-refresh-3");
}

/// A store that refuses to save while `fail_save` is set, like a locked key store, or a process that dies at that point.
struct FlakyStore {
    inner: MemoryTokenStore,
    fail_save: AtomicBool,
}

impl TokenStore for FlakyStore {
    fn load(&self) -> Result<Option<Secret>, AuthError> {
        self.inner.load()
    }
    fn save(&self, token: &Secret) -> Result<(), AuthError> {
        if self.fail_save.load(Ordering::SeqCst) {
            return Err(AuthError::Storage("the key store is locked".into()));
        }
        self.inner.save(token)
    }
    fn delete(&self) -> Result<(), AuthError> {
        self.inner.delete()
    }
}

fn flaky_manager(rig: &Rig, store: &Arc<FlakyStore>) -> AuthManager {
    let events = rig.events.clone();
    AuthManager::new(rig.config(), rig.clock.clone(), store.clone(), Arc::new(move |e| events.lock().unwrap().push(e))).unwrap()
}

#[test]
fn a_crash_between_receiving_and_storing_the_rotated_token_is_recovered_inside_the_reuse_window() {
    let rig = Rig::new();
    let store = Arc::new(FlakyStore { inner: MemoryTokenStore::new(), fail_save: AtomicBool::new(false) });
    let first = flaky_manager(&rig, &store);
    rig.login(&first);
    assert_eq!(store.load().unwrap().unwrap().expose(), "fake-refresh-1");

    // the server rotates, then the process dies before the key store took the new token
    store.fail_save.store(true, Ordering::SeqCst);
    first.renew_now().expect("the renewal itself works: the new token is kept in memory");
    assert_eq!(rig.fake.current_refresh().as_deref(), Some("fake-refresh-2"));
    assert_eq!(store.load().unwrap().unwrap().expose(), "fake-refresh-1", "the store still has the old token");
    drop(first); // the crash: the in-memory copy of the new token is gone
    store.fail_save.store(false, Ordering::SeqCst);

    // restart: the first tick presents the old token inside the reuse window and gets the same answer back
    rig.clock.advance(20);
    let second = flaky_manager(&rig, &store);
    second.tick();
    assert_eq!(second.state(), SessionState::Valid);
    assert_eq!(store.load().unwrap().unwrap().expose(), "fake-refresh-2", "the answer of the first rotation was returned again");
    assert_eq!(rig.fake.state.lock().unwrap().refresh_counter, 2, "the server did not rotate a third time");
}

#[test]
fn a_crash_followed_by_a_late_restart_loses_the_session_and_says_so() {
    let rig = Rig::new();
    let store = Arc::new(FlakyStore { inner: MemoryTokenStore::new(), fail_save: AtomicBool::new(false) });
    let first = flaky_manager(&rig, &store);
    rig.login(&first);
    store.fail_save.store(true, Ordering::SeqCst);
    first.renew_now().unwrap();
    drop(first);
    store.fail_save.store(false, Ordering::SeqCst);
    rig.fake.state.lock().unwrap().reuse_window_open = false; // the 60 seconds are over
    let second = flaky_manager(&rig, &store);
    rig.take_events();
    second.tick();
    assert_eq!(ended(&rig.take_events()), [EndReason::Revoked]);
    assert_eq!(second.state(), SessionState::LoginRequired);
}

#[test]
fn a_key_store_that_refuses_to_save_does_not_lose_the_new_token_while_the_application_runs() {
    let rig = Rig::new();
    let store = Arc::new(FlakyStore { inner: MemoryTokenStore::new(), fail_save: AtomicBool::new(false) });
    let manager = flaky_manager(&rig, &store);
    rig.login(&manager);
    store.fail_save.store(true, Ordering::SeqCst);
    manager.renew_now().unwrap();
    manager.renew_now().unwrap(); // uses the token held in memory
    assert_eq!(rig.fake.current_refresh().as_deref(), Some("fake-refresh-3"));
    store.fail_save.store(false, Ordering::SeqCst);
    manager.renew_now().unwrap();
    assert_eq!(store.load().unwrap().unwrap().expose(), "fake-refresh-4");
}

#[test]
fn two_concurrent_renewals_send_one_request() {
    let rig = Rig::new();
    let manager = Arc::new(rig.manager());
    rig.login(&manager);
    let base = refresh_requests(&rig);
    // The server holds the answer until the request has arrived and all four callers are on their way into the
    // renewal: the answer is released by state, not after a guessed time.
    rig.fake.state.lock().unwrap().token_hold = true;
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let results = Arc::new(Mutex::new(vec![]));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (m, r, e) = (manager.clone(), results.clone(), entered.clone());
            std::thread::spawn(move || {
                e.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let result = m.renew_now();
                r.lock().unwrap().push(result);
            })
        })
        .collect();
    while entered.load(std::sync::atomic::Ordering::SeqCst) < 4 || refresh_requests(&rig) == base {
        std::thread::sleep(Duration::from_millis(2));
    }
    rig.fake.state.lock().unwrap().token_hold = false;
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(refresh_requests(&rig) - base, 1);
    let results = results.lock().unwrap();
    assert!(results.iter().all(|r| r.is_ok()) && results.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(rig.take_events().iter().filter(|e| matches!(e, AuthEvent::Renewed { .. })).count(), 1);
}

// ---- keys ----

#[test]
fn an_unknown_kid_makes_the_client_fetch_the_keys_once() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    let before = jwks_requests(&rig);
    {
        // the server rotates its signing key and publishes both
        let mut s = rig.fake.state.lock().unwrap();
        s.keys.push(("k2".into(), common::signing_key(2)));
        s.sign_kid = "k2".into();
    }
    manager.renew_now().unwrap();
    assert_eq!(jwks_requests(&rig), before + 1);
    // the new keys were saved: a restart verifies offline with the new kid
    rig.fake.set_online(false);
    assert_eq!(rig.manager().state(), SessionState::Valid);
}

#[test]
fn a_kid_that_stays_unknown_costs_one_refetch_and_is_then_an_error() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.take_events();
    let before = jwks_requests(&rig);
    {
        // signed with a key the server does not publish
        rig.fake.state.lock().unwrap().sign_kid = "k-unpublished".into();
    }
    let error = manager.renew_now().unwrap_err();
    assert_eq!(jwks_requests(&rig), before + 1, "exactly one refetch");
    assert!(matches!(error, AuthError::Ticket(partnerit_auth::VerifyError::UnknownKey)), "{error}");
    assert_eq!(manager.state(), SessionState::Valid);
}

// ---- logout ----

#[test]
fn logout_revokes_at_the_server_and_deletes_everything_local() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.take_events();
    let outcome = manager.logout().unwrap();
    assert!(outcome.server_revoked);
    let body = rig.fake.last_body("/api/auth/oauth2/revoke").unwrap();
    assert!(body.contains("token=fake-refresh-1") && body.contains("token_type_hint=refresh_token") && body.contains("client_id=partnerit_dev_test-device"), "{body}");
    assert_eq!(rig.fake.current_refresh(), None);
    assert!(rig.store.load().unwrap().is_none());
    assert!(!rig.dir.path().join("data/ticket.json").exists());
    assert_eq!(rig.take_events(), [AuthEvent::EndAllSessions { reason: EndReason::Logout }, AuthEvent::LoggedOut]);
    assert_eq!(manager.state(), SessionState::LoggedOut);
    assert_eq!(manager.may_start_work().unwrap_err(), Refusal::NotLoggedIn);
    assert_eq!(rig.manager().state(), SessionState::LoggedOut);
    assert!(manager.logout().is_ok(), "logging out twice is fine");
}

#[test]
fn logout_works_offline_and_with_a_server_that_has_no_revocation_endpoint() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.fake.state.lock().unwrap().revocation_endpoint = false;
    assert!(!manager.logout().unwrap().server_revoked);
    assert!(rig.store.load().unwrap().is_none());

    rig.login(&manager);
    rig.fake.state.lock().unwrap().revocation_endpoint = true;
    rig.fake.set_online(false);
    assert!(!manager.logout().unwrap().server_revoked);
    assert!(rig.store.load().unwrap().is_none());
    assert_eq!(manager.state(), SessionState::LoggedOut);
}

// ---- secrets ----

#[test]
fn nothing_printable_contains_a_token() {
    let rig = Rig::new();
    let manager = rig.manager();
    let ticket = rig.login(&manager);
    manager.renew_now().unwrap();
    let refresh = rig.store.load().unwrap().unwrap();
    let access = rig.fake.access_token();
    let printed = format!("{manager:?} {ticket:?} {refresh:?} {:?} {:?}", rig.events.lock().unwrap(), Secret::new("hunter2"));
    assert!(!printed.contains(refresh.expose()) && !printed.contains(&access[..30]) && !printed.contains("hunter2"), "{printed}");
    assert!(printed.contains("Secret(hidden)"));
}

// ---- the copies of the refresh token ----

/// What anyone with a copy can do with it: the token request of the device.
fn use_copy(rig: &Rig, copy: &str) -> bool {
    let store = Arc::new(MemoryTokenStore::new());
    store.save(&Secret::new(copy)).unwrap();
    let mut config = rig.config();
    config.data_dir = rig.dir.path().join("copy");
    std::fs::create_dir_all(&config.data_dir).unwrap();
    std::fs::copy(rig.dir.path().join("data/device.json"), config.data_dir.join("device.json")).unwrap();
    AuthManager::new(config, rig.clock.clone(), store, Arc::new(|_| {})).unwrap().renew_now().is_ok()
}

#[test]
fn a_retired_copy_is_useless_and_the_login_goes_on() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    let copy = manager.refresh_token().unwrap().unwrap().expose().to_string();
    rig.take_events();
    assert!(manager.retire_copies().unwrap());
    assert_eq!(rig.take_events(), [AuthEvent::RefreshTokenReplaced], "nothing ends and nobody is asked to log in");
    let held = manager.refresh_token().unwrap().unwrap().expose().to_string();
    assert!(held != copy && held.len() == 32 && held.bytes().all(|b| b.is_ascii_alphabetic()));
    assert!(!use_copy(&rig, &copy), "the copy renews nothing");
    assert!(manager.renew_now().is_ok(), "and trying it ended nothing");
    assert_eq!(manager.state(), SessionState::Valid);
}

#[test]
fn a_lost_answer_or_an_unreachable_server_costs_no_login() {
    for lost in [true, false] {
        let rig = Rig::new();
        let manager = rig.manager();
        rig.login(&manager);
        if lost {
            rig.fake.state.lock().unwrap().retire_answer_lost = true;
        } else {
            rig.fake.set_online(false);
        }
        assert!(manager.retire_copies().is_err());
        rig.fake.set_online(true);
        rig.fake.state.lock().unwrap().retire_answer_lost = false;
        rig.take_events();
        assert!(manager.renew_now().is_ok(), "lost: {lost}");
        assert!(ended(&rig.take_events()).is_empty(), "lost: {lost}");
        // Made again, it also succeeds.
        assert!(manager.retire_copies().unwrap() && manager.renew_now().is_ok(), "lost: {lost}");
    }
    // The answer is lost and the call is made again before any renewal: the same replacement is sent.
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.fake.state.lock().unwrap().retire_answer_lost = true;
    assert!(manager.retire_copies().is_err());
    rig.fake.state.lock().unwrap().retire_answer_lost = false;
    assert!(manager.retire_copies().unwrap() && manager.renew_now().is_ok());
}

#[test]
fn without_a_token_of_its_own_only_the_copies_end() {
    let rig = Rig::new();
    rig.login(&rig.manager());
    let copy = rig.fake.current_refresh().unwrap();
    // A core that restarted with its token in memory: the ticket is still good, the token is gone.
    let restarted = rig.manager_with_store(rig.config(), Arc::new(MemoryTokenStore::new()));
    assert!(!restarted.retire_copies().unwrap());
    assert!(!use_copy(&rig, &copy));
    assert!(restarted.may_start_work().is_ok(), "the ticket in force stays until it runs out");
    rig.clock.set(EXP + LEEWAY);
    restarted.tick();
    assert_eq!(restarted.state(), SessionState::LoginRequired);
    assert!(ended(&rig.take_events()).is_empty());
}

// ---- the server address ----

#[test]
fn a_server_over_http_on_another_computer_is_never_contacted() {
    let rig = Rig::new();
    let mut config = rig.config();
    // The fake's own address under a name that is not this computer's: the refusal comes before any lookup.
    config.server_url = rig.fake.url.replace("127.0.0.1", "server.example.test");
    let manager = rig.manager_with(config);
    assert_eq!(manager.begin().unwrap_err(), FlowError::Auth(AuthError::InsecureServer));
    assert_eq!(manager.challenge().unwrap_err().code(), "server_url_insecure");
    // With a device and a token from the time before the rule, the renewal says the same and keeps both.
    let record = format!(r#"{{"device_id":"partnerit_dev_test-device","server":"{}","owner":"user-1"}}"#, rig.fake.url.replace("127.0.0.1", "server.example.test"));
    std::fs::write(rig.dir.path().join("data/device.json"), record).unwrap();
    rig.store.save(&Secret::new("fake-refresh-old")).unwrap();
    let mut config = rig.config();
    config.server_url = rig.fake.url.replace("127.0.0.1", "server.example.test");
    let manager = rig.manager_with(config);
    assert_eq!(manager.begin().unwrap_err().code(), "server_url_insecure", "also when no request is needed for the login page's address");
    manager.tick();
    assert!(matches!(rig.take_events().last(), Some(AuthEvent::RenewalFailed { will_retry: true, code: "server_url_insecure" })));
    assert!(rig.store.load().unwrap().is_some());
    assert!(rig.fake.state.lock().unwrap().requests.is_empty());
}
