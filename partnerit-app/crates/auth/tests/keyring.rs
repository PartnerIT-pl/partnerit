//! The real key store. Ignored by default: automated runs must not put entries into the owner's key store.
//!
//! To run it by hand on a machine whose key store is unlocked (a Secret Service such as gnome-keyring or KWallet on
//! Linux, Credential Manager on Windows, Keychain on macOS):
//!
//!     scripts/run-limited.sh cargo test -p partnerit-auth --test keyring -- --ignored
//!
//! It writes one entry named `partnerit-test` / `partnerit-auth-selftest` with a visibly fake value and deletes it at
//! the end, also when an assertion fails halfway (the entry is deleted first).
use partnerit_auth::{KeyringTokenStore, Secret, TokenStore};

#[test]
#[ignore = "touches the operating system's key store; run by hand, see the comment at the top of this file"]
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
