//! Single sign-on by delegation: the target core answers its device and challenge, the window signs, the signed-in core
//! renews and asks the server for a code, the target redeems it with its verifier. Time is the manual clock; the server
//! is the in-process fake, which checks the bearer's age, the window key and the signature as the server does.
mod common;

use std::sync::Arc;

use common::Rig;
use partnerit_auth::{AuthEvent, Challenge, Clock, DelegationRequest, FlowError, MemoryTokenStore, Secret, TokenStore};
use partnerit_link::WindowKeyPair;

fn request(key: &WindowKeyPair, caller: &str, challenge: &Challenge, signed_at: i64) -> DelegationRequest {
    let signed = key.sign_delegation(caller, &challenge.device_id, &challenge.code_challenge, signed_at);
    DelegationRequest { client_id: challenge.device_id.clone(), code_challenge: challenge.code_challenge.clone(), window_key: signed.window_key, signed_at: signed.signed_at, signature: signed.signature }
}

fn refreshes_of(rig: &Rig, client: &str) -> usize {
    rig.fake.state.lock().unwrap().requests.iter().filter(|(_, p, b)| p == "/api/auth/oauth2/token" && b.contains("grant_type=refresh_token") && b.contains(&format!("client_id={client}"))).count()
}

/// The first core (`dev-a`), signed in interactively with the window's key in the authorization request.
fn first_core(rig: &Rig, key: &WindowKeyPair) -> partnerit_auth::AuthManager {
    let a = rig.other_core("a", "dev-a", Arc::new(MemoryTokenStore::new()));
    rig.login_with_window_key(&a, &key.public().to_text());
    a
}

#[test]
fn a_second_core_is_signed_in_without_typing_and_gets_its_own_device_and_refresh_family() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = first_core(&rig, &key);
    let b_store = Arc::new(MemoryTokenStore::new());
    let b = rig.other_core("b", "dev-b", b_store.clone());
    rig.take_events();

    let challenge = b.challenge().expect("the target registers and answers its challenge");
    assert_eq!(challenge.device_id, "dev-b");
    assert_eq!(challenge.code_challenge.len(), 43);
    let renewals = refreshes_of(&rig, "dev-a");
    let delegated = a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).expect("the server issues a code");
    assert_eq!(refreshes_of(&rig, "dev-a"), renewals + 1, "the delegating core renewed its ticket first");
    assert_eq!(delegated.expires_in, 60);
    assert_eq!(rig.fake.state.lock().unwrap().delegations, [("dev-a".to_string(), "dev-b".to_string())]);
    let body = rig.fake.last_body("/api/auth/device/delegate").unwrap();
    assert!(!body.contains("refresh") && !body.contains("access_token"), "the delegation carries no token of either core: {body}");

    let ticket = b.complete_delegated(&delegated.code, None).expect("the target redeems the code with its verifier");
    assert_eq!((ticket.device_id.as_str(), ticket.user_id.as_str()), ("dev-b", "user-1"));
    assert_eq!(b.owner().as_deref(), Some("user-1"), "the delegated login binds the target to the user like a login");
    let redemption = rig.fake.last_body("/api/auth/oauth2/token").unwrap();
    assert!(!redemption.contains("redirect_uri") && redemption.contains("client_id=dev-b") && redemption.contains("resource=urn"), "{redemption}");
    let (a_refresh, b_refresh) = (rig.fake.current_refresh_of("dev-a").unwrap(), rig.fake.current_refresh_of("dev-b").unwrap());
    assert_ne!(a_refresh, b_refresh, "each core has its own refresh family");
    assert_eq!(b_store.load().unwrap().map(|s| s.expose().to_string()), Some(b_refresh));
    assert!(rig.take_events().iter().any(|e| matches!(e, AuthEvent::LoggedIn { ticket } if ticket.device_id == "dev-b")));
    // The delegating core's login goes on, and the target renews with its own family.
    assert!(a.may_start_work().is_ok() && b.may_start_work().is_ok());
    assert!(b.renew_now().is_ok() && a.renew_now().is_ok());
}

#[test]
fn a_delegating_core_with_an_old_ticket_renews_first_so_the_server_takes_it() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = first_core(&rig, &key);
    let b = rig.other_core("b", "dev-b", Arc::new(MemoryTokenStore::new()));
    rig.clock.advance(1000); // the ticket is valid, but far older than the two minutes the server takes
    let challenge = b.challenge().unwrap();
    let delegated = a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).expect("renewed first, the server takes the ticket");
    assert!(b.complete_delegated(&delegated.code, None).is_ok());
}

#[test]
fn the_server_refuses_a_delegation_without_the_window_s_valid_signature() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = first_core(&rig, &key);
    let b = rig.other_core("b", "dev-b", Arc::new(MemoryTokenStore::new()));
    let challenge = b.challenge().unwrap();
    let now = rig.clock.now();
    let refused = |r: DelegationRequest| a.delegate(&r).unwrap_err().code();

    // The core cannot make the signature: its own key is not the window's.
    let core_key = WindowKeyPair::generate().unwrap();
    assert_eq!(refused(request(&core_key, "dev-a", &challenge, now)), "unknown_window_key");
    let mut forged = request(&key, "dev-a", &challenge, now);
    forged.signature = request(&core_key, "dev-a", &challenge, now).signature;
    assert_eq!(refused(forged), "invalid_signature");
    let mut unsigned = request(&key, "dev-a", &challenge, now);
    unsigned.signature = String::new();
    assert_eq!(refused(unsigned), "invalid_signature");
    // Signed for another caller, another target, or too long ago.
    assert_eq!(refused(request(&key, "dev-x", &challenge, now)), "invalid_signature");
    assert_eq!(refused(request(&key, "dev-a", &challenge, now - 120)), "stale_signature");
    let mut own = request(&key, "dev-a", &challenge, now);
    own.client_id = "dev-a".into();
    own.signature = key.sign_delegation("dev-a", "dev-a", &challenge.code_challenge, now).signature;
    assert_eq!(refused(own), "invalid_target");
    assert!(rig.fake.state.lock().unwrap().delegations.is_empty(), "no code was issued");
    assert!(matches!(a.delegate(&request(&core_key, "dev-a", &challenge, now)), Err(FlowError::DelegationRefused("unknown_window_key"))));
}

#[test]
fn a_window_key_never_sent_at_an_interactive_login_cannot_delegate() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = rig.other_core("a", "dev-a", Arc::new(MemoryTokenStore::new()));
    rig.login(&a); // no window_key in the authorization request
    let b = rig.other_core("b", "dev-b", Arc::new(MemoryTokenStore::new()));
    let challenge = b.challenge().unwrap();
    assert_eq!(a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).unwrap_err().code(), "unknown_window_key");
}

#[test]
fn a_core_that_is_not_signed_in_cannot_delegate() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = rig.other_core("a", "dev-a", Arc::new(MemoryTokenStore::new()));
    let challenge = Challenge { device_id: "dev-b".into(), code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into() };
    assert_eq!(a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).unwrap_err().code(), "not_logged_in");
    assert_eq!(rig.fake.count("POST", "/api/auth/device/delegate"), 0);
}

#[test]
fn the_code_is_redeemed_once_with_the_verifier_of_the_last_challenge() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = first_core(&rig, &key);
    let b = rig.other_core("b", "dev-b", Arc::new(MemoryTokenStore::new()));
    assert_eq!(b.complete_delegated(&Secret::new("fake-code"), None).unwrap_err().code(), "no_login_in_progress", "no challenge was made");

    // A code for an earlier challenge: a newer challenge replaced its verifier, so the server refuses it.
    let first = b.challenge().unwrap();
    let delegated = a.delegate(&request(&key, "dev-a", &first, rig.clock.now())).unwrap();
    b.challenge().unwrap();
    assert_eq!(b.complete_delegated(&delegated.code, None).unwrap_err().code(), "rejected");
    assert!(b.may_start_work().is_err(), "nothing was stored");

    // A challenge that waited longer than the login's time limit is refused by the core itself.
    let late = b.challenge().unwrap();
    let delegated = a.delegate(&request(&key, "dev-a", &late, rig.clock.now())).unwrap();
    rig.clock.advance(11);
    assert_eq!(b.complete_delegated(&delegated.code, None).unwrap_err().code(), "login_timeout");
}

#[test]
fn a_delegated_login_of_another_user_than_the_target_s_owner_is_refused() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let b = rig.other_core("b", "dev-b", Arc::new(MemoryTokenStore::new()));
    rig.fake.state.lock().unwrap().sub = "user-2".into();
    rig.login(&b);
    assert!(b.logout().is_ok());
    rig.fake.state.lock().unwrap().sub = "user-1".into();
    let a = first_core(&rig, &key);
    let challenge = b.challenge().unwrap();
    let delegated = a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).unwrap();
    assert!(matches!(b.complete_delegated(&delegated.code, None), Err(FlowError::OwnerMismatch)));
    assert!(b.may_start_work().is_err() && b.owner().as_deref() == Some("user-2"));
}

/// A core without an owner takes only a code for the person the window signs in: nothing of another person's login is
/// kept, the tokens are revoked, and the next login registers a new device (the server bound the old one).
#[test]
fn a_new_core_is_not_bound_to_another_person_than_the_window_signs_in() {
    let rig = Rig::new();
    let key = WindowKeyPair::generate().unwrap();
    let a = first_core(&rig, &key);
    let store = Arc::new(MemoryTokenStore::new());
    let b = rig.other_core("b", "dev-b", store.clone());
    let challenge = b.challenge().unwrap();
    let delegated = a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).unwrap();
    assert!(matches!(b.complete_delegated(&delegated.code, Some("user-2")), Err(FlowError::OwnerMismatch)));
    assert!(b.owner().is_none() && b.device_id().is_none() && b.may_start_work().is_err());
    assert!(store.load().unwrap().is_none());
    assert!(rig.fake.last_body("/api/auth/oauth2/revoke").is_some_and(|r| r.contains("client_id=dev-b")), "the tokens were revoked");
    // The person the window named is signed in as before.
    rig.fake.state.lock().unwrap().device_id = "dev-b2".into();
    let challenge = b.challenge().unwrap();
    assert_eq!(challenge.device_id, "dev-b2");
    let delegated = a.delegate(&request(&key, "dev-a", &challenge, rig.clock.now())).unwrap();
    assert_eq!(b.complete_delegated(&delegated.code, Some("user-1")).unwrap().user_id, "user-1");
    assert_eq!(b.owner().as_deref(), Some("user-1"));
}
