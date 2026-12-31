//! The window's copies of the refresh tokens of cores that keep theirs in memory (`PROTOCOL.md`, section 5.6; plan,
//! "Login and single sign-on", step 5).
//!
//! A core started with `--refresh-token window` holds its refresh token in memory only. The window keeps a copy per
//! core in the workstation's key store (service `partnerit`, account `refresh-token-of-core <core id>`):
//! - every token the server issues raises the core's `rotation` and is announced by the event `auth` (no token in it);
//!   when the rotation differs from the one that core's link last fetched, the window fetches the token over that
//!   link with `auth.refresh_token` and replaces its copy ([`TokenCopies::on_status`]); a new link fetches once. Each
//!   linked core is followed on its own link, so a core that renewed its ticket to sign another core in (`sso.rs`)
//!   announces its new token there like any other rotation;
//! - after a restart the core asks the attached window for its copy with the link question `refresh_token`; the window
//!   answers `provide` with that core's copy as the answer's secret value, or `none` ([`TokenCopies::on_question`]);
//! - the window's logout deletes the copies ([`TokenCopies::forget`]).
//!
//! **Whose copy it is** (job-eqdi). A copy belongs to the core of the window's list whose link brought it, and only that
//! core's link gets it back, replaces it or deletes it. The device id is what a core says about itself, in its status as
//! in its question, so it selects nothing: it is kept inside the copy, and a question that names another device (the core
//! was installed again) gets `none`. Comparing the question with the device the core's last status named would prove
//! nothing, because the core chooses both.
//!
//! **Copies of versions up to v0.2.11** are in entries named after the device (`refresh-token <device id>`). Such a copy is
//! handed to the core that version had recorded with the device in the list of cores (`cores::Entry::device_id`, which
//! nothing writes any more), and moved to the core's own entry. A device recorded for two cores is nobody's: those cores
//! sign in again by delegation or a login. The local core has no entry in the list, so it gets the copy of a device
//! recorded for no core.
//!
//! A core that keeps its token in the key store itself (`place` `key_store`) is left alone. Development builds keep the
//! copies in memory; the self-test keeps them in files of its private directory (`selftest_tools.rs`), so that the
//! next run's window can hand the copy to its new core.

use crate::log_file::window_log;
use crate::cores::LOCAL;
use crate::core_link::CoreLink;
use partnerit_auth::{KeyringTokenStore, MemoryTokenStore, TokenStore};
use partnerit_link::Secret;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

/// The key store's service of the window's entries (the window key's entry is in the same service).
const KEYRING_SERVICE: &str = "partnerit";

/// The key store's account of the copy of the core `core` (its id on the list of cores).
pub fn account(core: &str) -> String {
    format!("refresh-token-of-core {core}")
}

/// The key store's account of a copy a version up to v0.2.11 kept, named after the device. No core id makes this name.
fn old_account(device_id: &str) -> String {
    format!("refresh-token {device_id}")
}

/// What an entry holds: the device the token was issued to, a line end, the token.
fn packed(device_id: &str, token: &Secret) -> Secret {
    let mut text = String::with_capacity(device_id.len() + 1 + token.expose().len());
    text.push_str(device_id);
    text.push('\n');
    text.push_str(token.expose());
    Secret::new(text)
}

/// The token of an entry's `value`, when it was issued to `device_id`.
fn unpacked(value: &Secret, device_id: &str) -> Option<Secret> {
    let (device, token) = value.expose().split_once('\n')?;
    (device == device_id).then(|| Secret::new(token.to_string()))
}

/// Where the copies are kept.
pub enum Place {
    /// The workstation's key store (the installed window).
    KeyStore,
    /// Memory, for the life of the process (development builds).
    Memory(Mutex<HashMap<String, Arc<MemoryTokenStore>>>),
    /// A store per account name chosen by the caller (the self-test's files).
    #[cfg_attr(not(feature = "ui-selftest"), allow(dead_code))]
    Custom(Box<dyn Fn(&str) -> Box<dyn TokenStore> + Send + Sync>),
}

pub struct TokenCopies {
    place: Place,
    /// By core: the device and the rotation its link fetched last; cleared when the link ends.
    seen: Mutex<BTreeMap<String, (String, u64)>>,
    /// The cores whose token is being fetched.
    fetching: Mutex<BTreeSet<String>>,
    /// The devices versions up to v0.2.11 recorded in the list of cores, by core: who gets a copy of that time.
    recorded: Mutex<BTreeMap<String, String>>,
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
    /// `recorded`: the device each core of the list was recorded with by a version up to v0.2.11.
    pub fn new(place: Place, recorded: BTreeMap<String, String>) -> Arc<TokenCopies> {
        Arc::new(TokenCopies { place, seen: Mutex::default(), fetching: Mutex::default(), recorded: Mutex::new(recorded) })
    }

    fn store(&self, account: &str) -> Box<dyn TokenStore> {
        match &self.place {
            Place::KeyStore => Box::new(KeyringTokenStore::new(KEYRING_SERVICE, account)),
            Place::Memory(map) => {
                let store = lock(map).entry(account.to_string()).or_insert_with(|| Arc::new(MemoryTokenStore::new())).clone();
                Box::new(Shared(store))
            }
            Place::Custom(make) => make(account),
        }
    }

    /// Whether a copy of `device_id` from a version up to v0.2.11 belongs to `core`.
    fn owns_old(&self, core: &str, device_id: &str) -> bool {
        let recorded = lock(&self.recorded);
        let mut holders = recorded.iter().filter(|(_, d)| d.as_str() == device_id).map(|(c, _)| c.as_str());
        match holders.next() {
            Some(only) => only == core && holders.next().is_none(),
            None => core == LOCAL,
        }
    }

    /// Keeps the token `core` handed over on its own link, issued to `device_id`.
    fn keep(&self, core: &str, device_id: &str, token: &Secret) -> Result<(), String> {
        if device_id.is_empty() || device_id.chars().any(char::is_control) {
            return Err("the core named no valid device".into());
        }
        self.store(&account(core)).save(&packed(device_id, token)).map_err(|e| e.to_string())?;
        self.drop_old(core, device_id);
        Ok(())
    }

    /// Deletes the copy of `device_id` a version up to v0.2.11 kept for `core`.
    fn drop_old(&self, core: &str, device_id: &str) {
        if !self.owns_old(core, device_id) {
            return;
        }
        if let Err(e) = self.store(&old_account(device_id)).delete() {
            window_log!("an old copy of the core's refresh token could not be deleted: {e}");
        }
    }

    /// The copy of `core` for its device `device_id`.
    fn copy_for(&self, core: &str, device_id: &str) -> Option<Secret> {
        // A read that failed ends here: taken for "no entry", an older version's copy would replace the one that is there.
        let read = |account: &str| {
            self.store(account).load().inspect_err(|e| window_log!("the copy of the core's refresh token could not be read: {e}")).ok()
        };
        if let Some(value) = read(&account(core))? {
            return unpacked(&value, device_id);
        }
        let old = self.owns_old(core, device_id).then(|| read(&old_account(device_id))).flatten().flatten()?;
        if let Err(e) = self.keep(core, device_id, &old) {
            window_log!("the copy of the core's refresh token could not be moved: {e}");
        }
        Some(old)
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
                        match me.keep(&core, &device_id, &token) {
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
                window_log!("the refresh token of the core {core} was not copied: {e}");
            }
        });
    }

    /// The question `refresh_token` of the core of `link` (payload `{server, device_id}`): answers with that core's copy,
    /// or `none`. Whether a copy was handed back.
    pub fn on_question(&self, link: &CoreLink, id: &str, payload: &Value) -> bool {
        let copy = payload["device_id"].as_str().and_then(|device| self.copy_for(link.core_id(), device));
        let answered = match &copy {
            Some(token) => link.answer_question_with(id, "provide", Some(token)),
            None => link.answer_question_with(id, "none", None),
        };
        if let Err(e) = answered {
            window_log!("the core's question for its refresh token was not answered: {}", e.code);
            return false;
        }
        copy.is_some()
    }

    /// The token of the copy of `core`, for the tests.
    #[cfg(test)]
    pub fn copy_of(&self, core: &str) -> Option<Secret> {
        self.store(&account(core)).load().ok().flatten().and_then(|v| v.expose().split_once('\n').map(|(_, t)| Secret::new(t.to_string())))
    }

    /// Deletes the copy of `core` (the window's logout, the core's removal from the list), also one a version up to
    /// v0.2.11 kept. `device_id`: the device the core names, which counts only for such an old copy of its own.
    pub fn forget(&self, core: &str, device_id: Option<&str>) {
        if let Err(e) = self.store(&account(core)).delete() {
            window_log!("the copy of the core's refresh token could not be deleted: {e}");
        }
        let recorded = lock(&self.recorded).get(core).cloned();
        for device in [recorded.as_deref(), device_id].into_iter().flatten() {
            self.drop_old(core, device);
        }
        lock(&self.seen).remove(core);
    }
}

/// A memory store shared by every lookup of one account.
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

    const A: &str = "wss:op@a.example:7443";
    const B: &str = "ssh:op@b.example";

    fn copies(recorded: &[(&str, &str)]) -> Arc<TokenCopies> {
        TokenCopies::new(Place::Memory(Mutex::default()), recorded.iter().map(|(c, d)| (c.to_string(), d.to_string())).collect())
    }

    fn token(t: &str) -> Secret {
        Secret::new(t.to_string())
    }

    fn text(s: Option<Secret>) -> Option<String> {
        s.map(|s| s.expose().to_string())
    }

    #[test]
    fn a_core_gets_replaces_and_deletes_only_its_own_copy() {
        let c = copies(&[]);
        c.keep(LOCAL, "dev-local", &token("visibly-fake-local")).unwrap();
        c.keep(B, "dev-b", &token("visibly-fake-b")).unwrap();
        // The core A names the device of another core: in its question, in the token it hands over, at its logout.
        for theirs in ["dev-local", "dev-b"] {
            assert!(c.copy_for(A, theirs).is_none(), "{theirs}");
            c.keep(A, theirs, &token("visibly-fake-from-a")).unwrap();
            c.forget(A, Some(theirs));
        }
        assert_eq!(text(c.copy_for(LOCAL, "dev-local")).as_deref(), Some("visibly-fake-local"));
        assert_eq!(text(c.copy_for(B, "dev-b")).as_deref(), Some("visibly-fake-b"));
        c.forget(B, None);
        assert!(c.copy_for(B, "dev-b").is_none());
        assert!(c.keep(A, "dev\na", &token("visibly-fake")).is_err(), "a device id is one line");
    }

    #[test]
    fn a_core_that_was_installed_again_starts_without_a_copy_and_gets_its_new_one() {
        let c = copies(&[]);
        c.keep(B, "dev-old", &token("visibly-fake-old")).unwrap();
        assert!(c.copy_for(B, "dev-new").is_none());
        c.keep(B, "dev-new", &token("visibly-fake-new")).unwrap();
        assert_eq!(text(c.copy_for(B, "dev-new")).as_deref(), Some("visibly-fake-new"));
        assert!(c.copy_for(B, "dev-old").is_none(), "one copy per core");
    }

    /// A store whose entry `account(LOCAL)` cannot be read (a locked key store) and is not written.
    #[test]
    fn a_copy_that_cannot_be_read_is_not_replaced_by_an_older_one() {
        struct Locked;
        impl TokenStore for Locked {
            fn load(&self) -> Result<Option<Secret>, partnerit_auth::AuthError> {
                Err(partnerit_auth::AuthError::Storage("locked".into()))
            }
            fn save(&self, _: &Secret) -> Result<(), partnerit_auth::AuthError> {
                panic!("the copy was replaced")
            }
            fn delete(&self) -> Result<(), partnerit_auth::AuthError> {
                panic!("a copy was deleted")
            }
        }
        let old = Arc::new(MemoryTokenStore::new());
        old.save(&token("visibly-fake-old")).unwrap();
        let c = TokenCopies::new(Place::Custom(Box::new(move |name| if name == account(LOCAL) { Box::new(Locked) } else { Box::new(Shared(old.clone())) })), BTreeMap::new());
        assert!(c.copy_for(LOCAL, "dev-local").is_none());
    }

    #[test]
    fn a_copy_of_an_older_version_goes_to_the_core_it_was_recorded_for() {
        let old = |c: &TokenCopies, d: &str| c.store(&old_account(d)).save(&token(&format!("visibly-fake-{d}"))).unwrap();
        let left = |c: &TokenCopies, d: &str| c.store(&old_account(d)).load().unwrap().is_some();
        let c = copies(&[(A, "dev-a"), (B, "dev-b")]);
        ["dev-a", "dev-b", "dev-local"].iter().for_each(|d| old(&c, d));
        for (core, device) in [(A, "dev-b"), (A, "dev-local"), (LOCAL, "dev-a"), ("ssh:op@new.example", "dev-local")] {
            assert!(c.copy_for(core, device).is_none(), "{core} {device}");
            c.forget(core, Some(device));
        }
        assert!(!left(&c, "dev-a") && left(&c, "dev-b") && left(&c, "dev-local"), "forgetting A deleted A's old copy and no other");
        for (core, device) in [(B, "dev-b"), (LOCAL, "dev-local")] {
            for _ in 0..2 {
                assert_eq!(text(c.copy_for(core, device)), Some(format!("visibly-fake-{device}")), "the first link after the update, and the next");
            }
            assert!(!left(&c, device), "moved to the core's own entry");
        }
        // The core handed its token over before it ever asked: the old copy is gone too.
        let c = copies(&[(A, "dev-a")]);
        old(&c, "dev-a");
        c.keep(A, "dev-a", &token("visibly-fake-newer")).unwrap();
        assert!(!left(&c, "dev-a"));
        // Recorded for two cores: whose it is cannot be told.
        let c = copies(&[(A, "dev-b"), (B, "dev-b")]);
        old(&c, "dev-b");
        assert!([A, B, LOCAL].iter().all(|core| c.copy_for(core, "dev-b").is_none()));
    }
}
