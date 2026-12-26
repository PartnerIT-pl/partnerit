//! The login against the fake server through `begin` and `complete`, the way a core drives it.
mod common;

use common::Rig;
use partnerit_auth::{AuthError, AuthEvent, FlowError, SessionState, TokenStore};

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
fn a_refused_code_exchange_stores_nothing() {
    let rig = Rig::new();
    rig.fake.state.lock().unwrap().token_override = Some((400, r#"{"error":"invalid_grant","error_description":"secret-looking text"}"#.into()));
    let manager = rig.manager();
    let error = rig.try_login(&manager).unwrap_err();
    assert_eq!(error, FlowError::Auth(AuthError::Rejected { error: "invalid_grant".into(), status: 400 }));
    assert!(!format!("{error:?} {error}").contains("secret-looking"));
    assert!(rig.store.load().unwrap().is_none());
    assert_eq!(rig.manager().state(), SessionState::LoggedOut);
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
    for name in ["device.json", "device-key.json", "ticket.json", "jwks.json"] {
        assert_eq!(std::fs::metadata(data.join(name)).unwrap().permissions().mode() & 0o777, 0o600, "{name}");
    }
}

#[test]
fn the_login_without_a_reachable_server_is_a_network_error() {
    let rig = Rig::new();
    rig.fake.set_online(false);
    let manager = rig.manager();
    assert!(matches!(rig.try_login(&manager), Err(FlowError::Auth(AuthError::Network(_)))));
}
