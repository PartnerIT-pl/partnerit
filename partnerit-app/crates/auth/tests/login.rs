//! The interactive login against the fake server and a fake browser.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Behaviour, Rig, TestBrowser, EVIL};
use partnerit_auth::{AuthError, AuthEvent, BrowserOpener, CancelToken, SessionState, TokenStore};

fn try_login(rig: &Rig, behaviour: Behaviour, tweak: impl FnOnce(&mut partnerit_auth::AuthConfig)) -> (Result<partnerit_auth::Ticket, AuthError>, TestBrowser) {
    let mut config = rig.config();
    tweak(&mut config);
    let manager = rig.manager_with(config);
    let browser = TestBrowser::new(&rig.fake, behaviour);
    let result = manager.login(&browser, &CancelToken::new());
    browser.join();
    (result, browser)
}

#[test]
fn a_login_registers_the_device_stores_the_token_and_gives_a_valid_ticket() {
    let rig = Rig::new();
    let manager = rig.manager();
    assert_eq!(manager.state(), SessionState::LoggedOut);
    let ticket = rig.login(&manager);
    assert_eq!(ticket.roles, ["manager", "operator"]);
    assert_eq!(ticket.device_id, "partnerit_dev_test-device");
    assert_eq!(manager.state(), SessionState::Valid);
    assert_eq!(rig.fake.state.lock().unwrap().registrations, 1);
    assert_eq!(rig.store.load().unwrap().unwrap().expose(), "fake-refresh-1");
    assert!(matches!(rig.take_events().as_slice(), [AuthEvent::LoggedIn { .. }]));
    assert!(manager.may_start_work().is_ok());
    // the authorization request carries everything the server requires
    let body = rig.fake.last_body("/api/auth/oauth2/token").unwrap();
    for part in ["grant_type=authorization_code", "client_id=partnerit_dev_test-device", "resource=urn%3Apartnerit%3Aapi", "code_verifier="] {
        assert!(body.contains(part), "token request lacks {part}: {body:.0}");
    }
}

#[test]
fn the_authorization_url_has_pkce_state_resource_and_a_loopback_redirect() {
    let rig = Rig::new();
    let (result, browser) = try_login(&rig, Behaviour::Normal, |_| {});
    result.unwrap();
    let url = browser.opened_url();
    let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(url.path(), "/api/auth/oauth2/authorize");
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "partnerit_dev_test-device");
    assert_eq!(q["scope"], "openid offline_access");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["resource"], "urn:partnerit:api");
    assert!(q["redirect_uri"].starts_with("http://127.0.0.1:") && q["redirect_uri"].ends_with("/callback"));
    assert!(q["state"].len() >= 20 && q["code_challenge"].len() == 43);
}

#[test]
fn a_second_login_registers_nothing_new() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    rig.login(&manager);
    assert_eq!(rig.fake.state.lock().unwrap().registrations, 1);
    // a new process finds the device id on disk
    let again = rig.manager();
    assert_eq!(again.device_id().as_deref(), Some("partnerit_dev_test-device"));
}

#[test]
fn a_callback_with_the_wrong_state_is_refused_and_never_reaches_the_token_endpoint() {
    let rig = Rig::new();
    let manager = rig.manager();
    let browser = Arc::new(TestBrowser::new(&rig.fake, Behaviour::WrongState { then_normal: false }));
    let cancel = CancelToken::new();
    // The login is ended by the cancellation once the listener has answered the stray request: by state, not after a
    // guessed time.
    let (b, c) = (browser.clone(), cancel.clone());
    let watcher = std::thread::spawn(move || {
        while b.pages.lock().unwrap().is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        }
        c.cancel();
    });
    let result = manager.login(&*browser, &cancel);
    watcher.join().unwrap();
    browser.join();
    assert_eq!(result.unwrap_err(), AuthError::LoginCancelled, "the listener keeps waiting: a stray request cannot end a login");
    assert_eq!(rig.fake.token_requests(), 0);
    let pages = browser.pages.lock().unwrap();
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].0, 400);
    assert!(!pages[0].1.contains("evil") && !pages[0].1.contains("script"), "the page must not echo the request");
}

#[test]
fn after_a_wrong_state_the_right_callback_still_completes_the_login() {
    let rig = Rig::new();
    let (result, browser) = try_login(&rig, Behaviour::WrongState { then_normal: true }, |_| {});
    result.unwrap();
    assert_eq!(rig.fake.token_requests(), 1);
    let statuses: Vec<u16> = browser.pages.lock().unwrap().iter().map(|p| p.0).collect();
    assert_eq!(statuses, [400, 200]);
}

#[test]
fn a_callback_on_another_path_or_with_a_foreign_host_header_is_ignored() {
    for behaviour in [Behaviour::WrongPathThenNormal, Behaviour::WrongHostThenNormal] {
        let rig = Rig::new();
        let (result, browser) = try_login(&rig, behaviour, |_| {});
        result.unwrap();
        assert_eq!(rig.fake.token_requests(), 1, "only the valid callback leads to a token request");
        let pages = browser.pages.lock().unwrap();
        assert!(pages[0].0 == 404 || pages[0].0 == 400);
        assert_eq!(pages.last().unwrap().0, 200);
    }
}

#[test]
fn the_time_limit_ends_the_login() {
    let rig = Rig::new();
    let (result, _) = try_login(&rig, Behaviour::Silent, |c| c.login_timeout = Duration::from_millis(300));
    assert_eq!(result.unwrap_err(), AuthError::LoginTimeout);
    assert_eq!(rig.fake.token_requests(), 0);
    assert!(rig.store.load().unwrap().is_none());
}

#[test]
fn a_second_concurrent_login_is_refused_and_cancelling_ends_the_first() {
    let rig = Rig::new();
    let manager = Arc::new(rig.manager());
    let cancel = CancelToken::new();
    let browser = Arc::new(TestBrowser::new(&rig.fake, Behaviour::Silent));
    let (m, c, b) = (manager.clone(), cancel.clone(), browser.clone());
    let first = std::thread::spawn(move || m.login(&*b, &c));
    while browser.opened.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let second = manager.login(&TestBrowser::new(&rig.fake, Behaviour::Silent), &CancelToken::new());
    assert_eq!(second.unwrap_err(), AuthError::LoginInProgress);
    cancel.cancel();
    assert_eq!(first.join().unwrap().unwrap_err(), AuthError::LoginCancelled);
    assert_eq!(rig.fake.token_requests(), 0);
    // the guard is released: a new login works
    rig.login(&manager);
}

#[test]
fn a_callback_from_another_issuer_is_refused() {
    let rig = Rig::new();
    let (result, browser) = try_login(&rig, Behaviour::OtherIssuer, |_| {});
    assert_eq!(result.unwrap_err(), AuthError::IssuerMismatch);
    assert_eq!(rig.fake.token_requests(), 0, "the code of a foreign issuer is never sent anywhere");
    assert!(!browser.pages.lock().unwrap()[0].1.contains("other.example"));
}

#[test]
fn a_denied_authorization_is_reported_without_echoing_the_description() {
    let rig = Rig::new();
    let (result, browser) = try_login(&rig, Behaviour::Denied, |_| {});
    assert_eq!(result.unwrap_err(), AuthError::AuthorizationDenied("access_denied".into()));
    assert_eq!(rig.fake.token_requests(), 0);
    assert!(!browser.pages.lock().unwrap()[0].1.contains(&EVIL[..4]));
}

#[test]
fn the_page_in_the_browser_speaks_the_configured_language() {
    for (locale, expected) in [(partnerit_i18n::Locale::En, "Signed in"), (partnerit_i18n::Locale::Pl, "Zalogowano")] {
        let rig = Rig::new();
        let (result, browser) = try_login(&rig, Behaviour::Normal, |c| c.locale = locale);
        result.unwrap();
        let (status, body) = browser.pages.lock().unwrap()[0].clone();
        assert_eq!(status, 200);
        assert!(body.contains(expected), "{body}");
    }
}

#[test]
fn a_refused_code_exchange_shows_the_error_page_and_stores_nothing() {
    let rig = Rig::new();
    rig.fake.state.lock().unwrap().token_override = Some((400, r#"{"error":"invalid_grant","error_description":"secret-looking text"}"#.into()));
    let (result, browser) = try_login(&rig, Behaviour::Normal, |_| {});
    let error = result.unwrap_err();
    assert_eq!(error, AuthError::Rejected { error: "invalid_grant".into(), status: 400 });
    assert!(!format!("{error:?} {error}").contains("secret-looking"));
    assert!(browser.pages.lock().unwrap()[0].1.contains("Sign-in failed"));
    assert!(rig.store.load().unwrap().is_none());
    assert_eq!(rig.manager().state(), SessionState::LoggedOut);
}

#[test]
fn a_failed_browser_start_is_an_error() {
    struct NoBrowser;
    impl BrowserOpener for NoBrowser {
        fn open(&self, _: &str) -> Result<(), String> {
            Err("no browser installed".into())
        }
    }
    let rig = Rig::new();
    let manager = rig.manager();
    assert_eq!(manager.login(&NoBrowser, &CancelToken::new()).unwrap_err(), AuthError::BrowserOpen("no browser installed".into()));
}

#[cfg(unix)]
#[test]
fn cached_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    let data = rig.dir.path().join("data");
    assert_eq!(std::fs::metadata(&data).unwrap().permissions().mode() & 0o777, 0o700);
    for name in ["device.json", "ticket.json", "jwks.json"] {
        assert_eq!(std::fs::metadata(data.join(name)).unwrap().permissions().mode() & 0o777, 0o600, "{name}");
    }
}

#[test]
fn the_login_without_a_reachable_server_is_a_network_error() {
    let rig = Rig::new();
    rig.fake.set_online(false);
    let manager = rig.manager();
    let result = manager.login(&TestBrowser::new(&rig.fake, Behaviour::Normal), &CancelToken::new());
    assert!(matches!(result, Err(AuthError::Network(_))));
}
