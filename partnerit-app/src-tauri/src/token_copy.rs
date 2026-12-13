//! The window's copies of the refresh tokens of cores that keep theirs in memory (`PROTOCOL.md`, section 5.6; plan,
//! "Login and single sign-on", step 5).
//!
//! A core started with `--refresh-token window` holds its refresh token in memory only. The window keeps a copy per
//! core in the workstation's key store (service `partnerit`, account `refresh-token <device id>`):
//! - every token the server issues raises the core's `rotation` and is announced by the event `auth` (no token in it);
//!   when the rotation differs from the one that core's link last fetched, the window fetches the token over that
//!   link with `auth.refresh_token` and replaces its copy ([`TokenCopies::on_status`]); a new link fetches once. Each
//!   linked core is followed on its own link, so a core that renewed its ticket to sign another core in (`sso.rs`)
//!   announces its new token there like any other rotation;
//! - after a restart the core asks the attached window for its copy with the link question `refresh_token`; the window
//!   answers `provide` with that core's copy as the answer's secret value, or `none` ([`TokenCopies::on_question`]);
//! - the window's logout deletes the copies ([`TokenCopies::forget`]).
//!
//! A core that keeps its token in the key store itself (`place` `key_store`) is left alone. Development builds keep the
//! copies in memory; the self-test keeps them in files of its private directory (`selftest_tools.rs`), so that the
//! next run's window can hand the copy to its new core.

use crate::core_link::CoreLink;
use partnerit_auth::{KeyringTokenStore, MemoryTokenStore, TokenStore};
use partnerit_link::Secret;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

/// The key store's service of the window's entries (the window key's entry is in the same service).
const KEYRING_SERVICE: &str = "partnerit";

/// The key store's account of one core's copy.
pub fn account(device_id: &str) -> String {
    format!("refresh-token {device_id}")
}

/// Where the copies are kept.
pub enum Place {
    /// The workstation's key store (the installed window).
    KeyStore,
    /// Memory, for the life of the process (development builds).
    Memory(Mutex<HashMap<String, Arc<MemoryTokenStore>>>),
    /// A store per device chosen by the caller (the self-test's files).
    #[cfg_attr(not(feature = "ui-selftest"), allow(dead_code))]
    Custom(Box<dyn Fn(&str) -> Box<dyn TokenStore> + Send + Sync>),
}

pub struct TokenCopies {
    place: Place,
    /// By core: the device and the rotation its link fetched last; cleared when the link ends.
    seen: Mutex<BTreeMap<String, (String, u64)>>,
    /// The cores whose token is being fetched.
    fetching: Mutex<BTreeSet<String>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The core's answer to `auth.refresh_token`. The token is moved into a [`Secret`] at once.
#[derive(Deserialize)]
struct Fetched {
    device_id: String,
    rotation: u64,
    refresh_token: String,
}

impl TokenCopies {
    pub fn new(place: Place) -> Arc<TokenCopies> {
        Arc::new(TokenCopies { place, seen: Mutex::default(), fetching: Mutex::default() })
    }

    fn store(&self, device_id: &str) -> Box<dyn TokenStore> {
        match &self.place {
            Place::KeyStore => Box::new(KeyringTokenStore::new(KEYRING_SERVICE, account(device_id))),
            Place::Memory(map) => {
                let store = lock(map).entry(device_id.to_string()).or_insert_with(|| Arc::new(MemoryTokenStore::new())).clone();
                Box::new(Shared(store))
            }
            Place::Custom(make) => make(device_id),
        }
    }

    /// The link of `core` ended or is being made again: its next status fetches the token once more.
    pub fn link_changed(&self, core: &str) {
        lock(&self.seen).remove(core);
    }

    /// A login status of the core of `link` (`auth.status`, the event `auth`): fetches the token over that link when
    /// the core keeps it in memory, holds one, and its rotation is not the one fetched last on the link.
    pub fn on_status(self: &Arc<Self>, link: &Arc<CoreLink>, status: &Value) {
        let token = &status["refresh_token"];
        let (Some(device), Some(rotation)) = (status["device_id"].as_str(), token["rotation"].as_u64()) else { return };
        if token["place"].as_str() != Some("window") || token["held"].as_bool() != Some(true) {
            return;
        }
        let core = link.core_id().to_string();
        if lock(&self.seen).get(&core) == Some(&(device.to_string(), rotation)) || !lock(&self.fetching).insert(core.clone()) {
            return;
        }
        let (me, link) = (self.clone(), link.clone());
        tauri::async_runtime::spawn(async move {
            let fetched = link.call("auth.refresh_token", &serde_json::value::RawValue::from_string("null".into()).expect("valid")).await;
            let outcome = match fetched {
                Ok(raw) => match serde_json::from_str::<Fetched>(raw.get()) {
                    Ok(Fetched { device_id, rotation, refresh_token }) => {
                        let token = Secret::new(refresh_token);
                        match me.store(&device_id).save(&token) {
                            Ok(()) => {
                                lock(&me.seen).insert(core.clone(), (device_id, rotation));
                                Ok(())
                            }
                            Err(e) => Err(format!("the copy could not be kept: {e}")),
                        }
                    }
                    Err(_) => Err("the core's answer has an unexpected shape".to_string()),
                },
                Err(e) => Err(e.code),
            };
            lock(&me.fetching).remove(&core);
            if let Err(e) = outcome {
                eprintln!("[PartnerIT] the refresh token of the core {core} was not copied: {e}");
            }
        });
    }

    /// The core's question `refresh_token` (payload `{server, device_id}`): answers with the copy, or `none`. Whether a
    /// copy was handed back.
    pub fn on_question(&self, link: &CoreLink, id: &str, payload: &Value) -> bool {
        let copy = payload["device_id"].as_str().and_then(|device| match self.store(device).load() {
            Ok(copy) => copy,
            Err(e) => {
                eprintln!("[PartnerIT] the copy of the core's refresh token could not be read: {e}");
                None
            }
        });
        let answered = match &copy {
            Some(token) => link.answer_question_with(id, "provide", Some(token)),
            None => link.answer_question_with(id, "none", None),
        };
        if let Err(e) = answered {
            eprintln!("[PartnerIT] the core's question for its refresh token was not answered: {}", e.code);
            return false;
        }
        copy.is_some()
    }

    /// The copy of `device_id`, for the tests.
    #[cfg(test)]
    pub fn copy_of(&self, device_id: &str) -> Option<Secret> {
        self.store(device_id).load().ok().flatten()
    }

    /// Deletes the copy of `device_id` (the window's logout).
    pub fn forget(&self, device_id: &str) {
        if let Err(e) = self.store(device_id).delete() {
            eprintln!("[PartnerIT] the copy of the core's refresh token could not be deleted: {e}");
        }
        lock(&self.seen).retain(|_, (d, _)| d != device_id);
    }
}

/// A memory store shared by every lookup of one device.
struct Shared(Arc<MemoryTokenStore>);

impl TokenStore for Shared {
    fn load(&self) -> Result<Option<Secret>, partnerit_auth::AuthError> {
        self.0.load()
    }
    fn save(&self, token: &Secret) -> Result<(), partnerit_auth::AuthError> {
        self.0.save(token)
    }
    fn delete(&self) -> Result<(), partnerit_auth::AuthError> {
        self.0.delete()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_core_has_its_own_entry() {
        assert_eq!(account("partnerit_dev_abc"), "refresh-token partnerit_dev_abc");
        let copies = TokenCopies::new(Place::Memory(Mutex::default()));
        copies.store("a").save(&Secret::new("visibly-fake-token-a")).unwrap();
        assert_eq!(copies.store("a").load().unwrap().map(|s| s.expose().to_string()).as_deref(), Some("visibly-fake-token-a"));
        assert!(copies.store("b").load().unwrap().is_none());
        copies.forget("a");
        assert!(copies.store("a").load().unwrap().is_none());
    }
}
