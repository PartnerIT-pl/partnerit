//! The real key store. Ignored by default: automated runs must not put entries into the owner's key store.
//!
//! `tests/e2e-keystore.sh` runs these against a throwaway Secret Service (gnome-keyring in a private D-Bus session with
//! its own data directory) and against a session without one. To run the first test by hand on a machine whose key
//! store is unlocked (a Secret Service such as gnome-keyring or KWallet on Linux, Credential Manager on Windows,
//! Keychain on macOS):
//!
//!     scripts/run-limited.sh cargo test -p partnerit-auth --test keyring -- --ignored the_key_store_round_trip
//!
//! It writes one entry named `partnerit-test` / `partnerit-auth-selftest` with a visibly fake value and deletes it at
//! the end, also when an assertion fails halfway (the entry is deleted first).
use partnerit_auth::{KeyringTokenStore, Secret, TokenStore};

#[test]
#[ignore = "touches the operating system's key store; run by hand or by tests/e2e-keystore.sh, see the comment at the top of this file"]
fn the_key_store_round_trip() {
    let store = KeyringTokenStore::new("partnerit-test", "partnerit-auth-selftest");
    store.delete().expect("deleting a missing entry is not an error");
    assert!(store.load().expect("loading a missing entry is not an error").is_none());
    store.save(&Secret::new("fake-refresh-token-1")).expect("save");
    store.save(&Secret::new("fake-refresh-token-2")).expect("replacing an entry works");
    let loaded = store.load().expect("load");
    store.delete().expect("delete");
    assert_eq!(loaded.expect("the entry exists").expose(), "fake-refresh-token-2");
    assert!(store.load().unwrap().is_none());
    store.delete().expect("deleting twice is fine");
}

/// What the application relies on when there is no key store (Linux without a Secret Service): `load` fails at once
/// with a `storage` error, so the application keeps the token in memory for the run (`store_for` in
/// `src-tauri/src/auth.rs`). Run only where no Secret Service is reachable (the script does); on a normal desktop it fails.
#[test]
#[ignore = "needs a session without a Secret Service; run by tests/e2e-keystore.sh"]
fn without_a_key_store_every_operation_fails_with_a_storage_error_and_does_not_hang() {
    let store = KeyringTokenStore::new("partnerit-test", "partnerit-auth-selftest");
    let started = std::time::Instant::now();
    let load = store.load().expect_err("no key store: loading fails");
    assert_eq!(load.code(), "storage", "{load}");
    let save = store.save(&Secret::new("fake-refresh-token-1")).expect_err("no key store: saving fails");
    assert_eq!(save.code(), "storage", "{save}");
    let delete = store.delete().expect_err("no key store: deleting fails");
    assert_eq!(delete.code(), "storage", "{delete}");
    assert!(started.elapsed() < std::time::Duration::from_secs(30), "the failure must come promptly, not after a long wait");
    println!("the message without a key store: {load}");
    // The error carries no stored bytes: only a fixed text.
    assert!(!format!("{load}{save}{delete}").contains("fake-refresh-token"));
}
