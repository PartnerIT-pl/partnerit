//! The proof that whoever signs in as a device holds it: the key is registered at the first login (or renewal) of an
//! installation, and the device's identifier alone opens nothing afterwards. The fake checks the proof as the server does.
mod common;

use std::sync::Arc;

use common::Rig;
use partnerit_auth::{AuthManager, DelegationRequest, MemoryTokenStore, SessionState, TokenStore};
use partnerit_link::WindowKeyPair;

const TOKEN: &str = "/api/auth/oauth2/token";

fn registered(rig: &Rig, client: &str) -> Option<String> {
    rig.fake.state.lock().unwrap().device_keys.get(client).cloned()
}

/// Another installation that took over the identifier of the rig's device (`device.json`), without its key.
fn impostor(rig: &Rig) -> AuthManager {
    let mut config = rig.config();
    config.data_dir = rig.dir.path().join("impostor");
    std::fs::create_dir_all(&config.data_dir).unwrap();
    std::fs::copy(rig.dir.path().join("data/device.json"), config.data_dir.join("device.json")).unwrap();
    rig.manager_with_store(config, Arc::new(MemoryTokenStore::new()))
}

#[test]
fn a_login_registers_the_device_s_key_and_the_identifier_alone_signs_nobody_in_afterwards() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    let device = manager.device_id().unwrap();
    let key = registered(&rig, &device).expect("the first login registered the key");
    let kept = std::fs::read_to_string(rig.dir.path().join("data/device-key.json")).unwrap();
    let secret = serde_json::from_str::<serde_json::Value>(&kept).unwrap()["secret"].as_str().unwrap().to_string();
    assert!(rig.fake.state.lock().unwrap().requests.iter().all(|(_, _, body)| !body.contains(&secret)), "the secret half is never sent");

    let other = impostor(&rig);
    assert_eq!(other.device_id().as_deref(), Some(device.as_str()));
    assert_eq!(rig.try_login(&other).unwrap_err().code(), "device_refused");
    assert_eq!(registered(&rig, &device), Some(key.clone()), "the registered key stays");
    assert_eq!(other.device_id(), None, "the other installation gives the identifier up");
    rig.fake.state.lock().unwrap().device_id = "partnerit_dev_second".into();
    rig.login(&other);
    assert_eq!(other.device_id().as_deref(), Some("partnerit_dev_second"), "and becomes a device of its own");

    // The device itself signs in again, also after a restart.
    rig.fake.state.lock().unwrap().known.push(device.clone());
    rig.login(&rig.manager());
    assert_eq!(registered(&rig, &device), Some(key));
}

#[test]
fn a_delegated_login_proves_the_device_too() {
    let rig = Rig::new();
    let window = WindowKeyPair::generate().unwrap();
    let a = rig.other_core("a", "dev-a", Arc::new(MemoryTokenStore::new()));
    rig.login_with_window_key(&a, &window.public().to_text());
    let b = rig.other_core("b", "dev-b", Arc::new(MemoryTokenStore::new()));
    let sign_in = |target: &AuthManager| {
        let c = target.challenge().unwrap();
        let s = window.sign_delegation("dev-a", &c.device_id, &c.code_challenge, partnerit_auth::Clock::now(&*rig.clock));
        let code = a.delegate(&DelegationRequest { client_id: c.device_id, code_challenge: c.code_challenge, window_key: s.window_key, signed_at: s.signed_at, signature: s.signature }).unwrap().code;
        target.complete_delegated(&code, None)
    };
    sign_in(&b).expect("the first delegated login");
    let key = registered(&rig, "dev-b").expect("it registered the target's key");
    assert_ne!(registered(&rig, "dev-a"), Some(key.clone()), "every device has a key of its own");
    sign_in(&b).expect("a later one is proved with it");
    std::fs::remove_file(rig.dir.path().join("b/device-key.json")).unwrap();
    assert_eq!(sign_in(&b).unwrap_err().code(), "device_refused", "an installation that lost its key is no longer that device");
    assert_eq!(registered(&rig, "dev-b"), Some(key));
}

#[test]
fn an_installation_from_before_the_keys_registers_its_key_when_it_renews() {
    let rig = Rig::new();
    let manager = rig.manager();
    rig.login(&manager);
    let device = manager.device_id().unwrap();
    // As it was before the update: signed in, no key here and none at the server.
    rig.fake.state.lock().unwrap().device_keys.clear();
    std::fs::remove_file(rig.dir.path().join("data/device-key.json")).unwrap();
    manager.renew_now().unwrap();
    assert!(registered(&rig, &device).is_some());
    // A renewal is never refused for its key: the refresh token is what it proves.
    std::fs::remove_file(rig.dir.path().join("data/device-key.json")).unwrap();
    manager.renew_now().unwrap();
    assert_eq!(manager.state(), SessionState::Valid);
    assert!(rig.store.load().unwrap().is_some());
    assert!(rig.fake.last_body(TOKEN).unwrap().contains("device_signature="));
}
