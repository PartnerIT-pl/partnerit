//! What the window itself keeps of the logins of its cores (`docs/PLAN.md`, "Login and single sign-on"): it decides
//! whether the window signs a core in without asking, and for which device.
//!
//! A core says in its status which device it is, who owns it and why its login ended, but it says so about itself and
//! only as long as it runs. The window therefore keeps, per core of its list:
//! - **the device and its owner**, from the first login the window saw on that core's own link, from an interactive
//!   login in this window, or from the first delegation this window signed: the device is recorded before the signature is
//!   made, because after it the core is signed in whatever its status says. A delegation is signed, and a login page opened, only for a device no other core of the list
//!   has; a delegation, only for the device this core had before. A core that names another device than before (it was
//!   installed again, or its device was revoked while the window was away) is logged in once by the person, and that
//!   login records the new device;
//! - **the hold**: the core's login was ended on purpose, by a revocation on the server or by a logout. The window does
//!   not sign such a core in by itself. An interactive login through that core ends the hold; a login through any core of
//!   the window ends the holds of a logout, because one login signs every core of the window in. A core that merely
//!   restarted, or whose ticket ran out, has no hold.
//!
//! **Whom a new core is signed in as** ([`Logins::user_for`]). A core without an owner belongs to the first person
//! whose code it redeems. The code comes from the core that delegates, so the window names the person, and it takes the
//! person's id from this computer's own core, or from a second core of the list that belongs to the same person as the
//! delegating one. When only the delegating core could say who the person is, the person logs in at the new core once.
//!
//! The file `core-logins.json` of the window's configuration directory holds ids only: no token and no key. The records
//! belong to one server address each: another address has its own, and the ones of the first are there again when the window
//! works with it again. **Cores paired before this version** (up to v0.2.11) come
//! with the device that version recorded in the list of cores, unless two entries have the same one; every other core,
//! this computer's own included, gets its record at the first login the window sees on it, so none of them has to be
//! logged in again.
//!
//! Two entries of the list that lead to the same core name the same device, and the window cannot tell that from a core
//! that names another one's: the device stays with the entry that had it first. A login through that entry signs the
//! core in for both.

use crate::log_file::window_log;
use crate::cores::LOCAL;
use crate::sso;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const FILE_NAME: &str = "core-logins.json";

/// Why the window does not sign a core in by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hold {
    /// The server refused the core's device or its user.
    Revoked,
    /// The person logged out.
    Logout,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hold: Option<Hold>,
    /// The reason of the core's last status (`ended`): the same one again, on a new link or after the hold was ended, is
    /// not another end of the login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<Hold>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct File {
    /// The server the records are of.
    #[serde(default)]
    server: String,
    /// The person logged out in this window: no core is signed in without a login, one paired since then included.
    #[serde(default)]
    logged_out: bool,
    #[serde(default)]
    cores: BTreeMap<String, Record>,
    /// The records of the servers the window worked with before, by their address without the last slash.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    others: BTreeMap<String, OfServer>,
}

/// The records of one of the other servers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct OfServer {
    #[serde(default)]
    logged_out: bool,
    #[serde(default)]
    cores: BTreeMap<String, Record>,
}

/// Why a login page is not opened for the device a core names: the core of the list that has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOf(pub String);

pub struct Logins {
    path: PathBuf,
    file: Mutex<File>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn text<'a>(status: &'a Value, key: &str) -> Option<&'a str> {
    status[key].as_str().filter(|s| !s.is_empty())
}

fn same_server(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

impl File {
    /// Another core than `core` that has the device `device`.
    fn holder(&self, core: &str, device: &str) -> Option<&str> {
        self.cores.iter().find(|(c, r)| c.as_str() != core && r.device.as_deref() == Some(device)).map(|(c, _)| c.as_str())
    }

    fn owner(&self, core: &str) -> Option<&str> {
        self.cores.get(core).and_then(|r| r.owner.as_deref())
    }
}

impl Logins {
    /// Reads the records of `dir`. `recorded`: the devices of the list of cores that a version up to v0.2.11 kept; used
    /// only when there are no records yet.
    pub fn load(dir: &Path, recorded: BTreeMap<String, String>) -> Logins {
        let path = dir.join(FILE_NAME);
        let file = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| {
            let alone = |device: &String| recorded.values().filter(|d| *d == device).count() == 1;
            let cores = recorded.iter().filter(|(_, d)| alone(d)).map(|(c, d)| (c.clone(), Record { device: Some(d.clone()), ..Record::default() })).collect();
            File { cores, ..File::default() }
        });
        Logins { path, file: Mutex::new(file) }
    }

    /// Changes the records and writes them when they changed. A record that cannot be written counts for this run.
    fn change(&self, f: impl FnOnce(&mut File)) {
        let mut file = lock(&self.file);
        let before = file.clone();
        f(&mut file);
        file.cores.retain(|_, r| *r != Record::default());
        if *file == before {
            return;
        }
        let saved = serde_json::to_vec_pretty(&*file).map_err(std::io::Error::other).and_then(|bytes| {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            // Through a temporary file and a rename, so a crash never leaves half a file.
            let temp = self.path.with_extension("json.tmp");
            std::fs::write(&temp, bytes)?;
            std::fs::rename(&temp, &self.path)
        });
        if let Err(e) = saved {
            window_log!("the window's record of its cores' logins could not be written: {e}");
        }
    }

    /// The server the window's cores work with. Records of another server count for nothing while it is this one, and are
    /// kept; records without one (made from the list of cores) are taken for the first server named.
    pub fn use_server(&self, server: &str) {
        self.change(|f| {
            if f.server.is_empty() {
                f.server = server.to_string();
            } else if !same_server(&f.server, server) {
                let now = f.others.remove(server.trim_end_matches('/')).unwrap_or_default();
                let before = std::mem::replace(&mut f.server, server.to_string());
                let kept = OfServer { logged_out: std::mem::replace(&mut f.logged_out, now.logged_out), cores: std::mem::replace(&mut f.cores, now.cores) };
                if kept != OfServer::default() {
                    f.others.insert(before.trim_end_matches('/').to_string(), kept);
                }
            }
        });
    }

    /// A login status of `core` (`auth.status`, the event `auth`): records the device of its first login, and the hold
    /// when its login has just ended on purpose. A status that names another device than the recorded one, or a device of
    /// another core, changes no record.
    pub fn on_status(&self, core: &str, status: &Value) {
        if status["mode"] != "server" {
            return;
        }
        let ended = match status["ended"].as_str() {
            Some("revoked") => Some(Hold::Revoked),
            Some("logout") => Some(Hold::Logout),
            _ => None,
        };
        self.change(|f| {
            let taken = text(status, "device_id").is_some_and(|d| f.holder(core, d).is_some());
            let r = f.cores.entry(core.to_string()).or_default();
            if ended.is_some() && ended != r.ended && r.hold != Some(Hold::Revoked) {
                r.hold = ended;
            }
            r.ended = ended;
            if !sso::signed_in(status) || taken {
                return;
            }
            let (device, owner) = (text(status, "device_id"), text(status, "owner"));
            if r.device.is_none() {
                r.device = device.map(str::to_string);
            }
            // The server binds a device to one person for good.
            if r.device.as_deref() == device && r.owner.is_none() {
                r.owner = owner.map(str::to_string);
            }
        });
    }

    /// Why the window does not sign `core` in by itself, if it does not.
    pub fn hold(&self, core: &str) -> Option<Hold> {
        let f = lock(&self.file);
        f.cores.get(core).and_then(|r| r.hold).or(f.logged_out.then_some(Hold::Logout))
    }

    /// The person logs out in this window: no core is signed in without a login from now on.
    pub fn logged_out(&self) {
        self.change(|f| f.logged_out = true);
    }

    /// The person logged in interactively through `core`, for the device `device` of the login page: the holds end, and
    /// the device is this core's. `status`: the core's status after the login.
    pub fn logged_in(&self, core: &str, device: &str, status: &Value) {
        self.change(|f| {
            f.logged_out = false;
            for r in f.cores.values_mut().filter(|r| r.hold == Some(Hold::Logout)) {
                r.hold = None;
            }
            let r = f.cores.entry(core.to_string()).or_default();
            r.hold = None;
            r.ended = None;
            if r.device.as_deref() != Some(device) {
                r.owner = None;
            }
            r.device = Some(device.to_string());
            if let Some(owner) = text(status, "owner").filter(|_| r.owner.is_none()) {
                r.owner = Some(owner.to_string());
            }
        });
    }

    /// Whether the login page may be opened for `device`, which `core` names. `in_use`: the devices the other linked
    /// cores name now.
    pub fn login_allowed(&self, core: &str, device: &str, in_use: &BTreeMap<String, String>) -> Result<(), DeviceOf> {
        let named = lock(&self.file).holder(core, device).map(str::to_string);
        match named.or_else(|| in_use.iter().find(|(c, d)| c.as_str() != core && d.as_str() == device).map(|(c, _)| c.clone())) {
            Some(other) => Err(DeviceOf(other)),
            None => Ok(()),
        }
    }

    /// Whether the window signs a delegation for `device`, which `core` names; the refusal's code otherwise. A core without a
    /// recorded device gets this one in the same step, so every later delegation is for it alone. The owner is not recorded:
    /// that is what the login says that follows.
    pub fn delegation_allowed(&self, core: &str, device: &str, in_use: &BTreeMap<String, String>) -> Result<(), &'static str> {
        self.login_allowed(core, device, in_use).map_err(|_| "sso_device_of_another_core")?;
        let mut allowed = Ok(());
        self.change(|f| {
            if f.holder(core, device).is_some() {
                allowed = Err("sso_device_of_another_core");
                return;
            }
            match &mut f.cores.entry(core.to_string()).or_default().device {
                Some(before) if before != device => allowed = Err("sso_device_changed"),
                Some(_) => {}
                none => *none = Some(device.to_string()),
            }
        });
        allowed
    }

    /// The person a core without an owner is signed in as, when `source`, which says it belongs to `owner`, delegates:
    /// the owner of this computer's own core, else the owner of a second core that is the same person's. The refusal's
    /// code when nothing but `source` says who the person is.
    pub fn user_for(&self, target: &str, source: &str, owner: &str) -> Result<String, &'static str> {
        let f = lock(&self.file);
        if source == LOCAL {
            return Ok(owner.to_string());
        }
        let known = match f.owner(LOCAL).filter(|_| target != LOCAL) {
            Some(local) => Some(local),
            None => f.cores.keys().filter(|c| ![target, source].contains(&c.as_str())).filter_map(|c| f.owner(c)).find(|o| *o == owner),
        };
        known.map(str::to_string).ok_or("sso_user_unconfirmed")
    }

    /// `core` left the list: its device is no longer anyone's. A hold of a revocation stays for a core that is put on the
    /// list again.
    pub fn forget(&self, core: &str) {
        self.change(|f| {
            for r in f.others.values_mut().map(|o| &mut o.cores).chain([&mut f.cores]).filter_map(|c| c.get_mut(core)) {
                *r = Record { hold: r.hold.filter(|h| *h == Hold::Revoked), ..Record::default() };
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "wss:op@a.example:7443";
    const B: &str = "ssh:op@b.example";
    const SERVER: &str = "https://s.example";

    fn none() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn logins(dir: &Path) -> Logins {
        let l = Logins::load(dir, none());
        l.use_server(SERVER);
        l
    }

    fn valid(device: &str, owner: &str) -> Value {
        json!({ "mode": "server", "state": "valid", "device_id": device, "owner": owner, "ended": null })
    }

    fn out(ended: Value) -> Value {
        json!({ "mode": "server", "state": "logged_out", "device_id": null, "owner": null, "ended": ended })
    }

    #[test]
    fn a_revoked_core_waits_for_a_login_through_itself_also_after_a_restart_of_either() {
        let dir = tempfile::tempdir().unwrap();
        let l = logins(dir.path());
        l.on_status(A, &valid("dev-a", "u-1"));
        l.on_status(B, &valid("dev-b", "u-1"));
        assert_eq!((l.hold(A), l.hold(B)), (None, None));
        l.on_status(B, &out(json!("revoked")));
        assert_eq!((l.hold(A), l.hold(B)), (None, Some(Hold::Revoked)));
        // The core restarts and no longer says why; the window restarts; the core leaves the list and comes back.
        l.on_status(B, &out(Value::Null));
        let l = logins(dir.path());
        l.forget(B);
        l.on_status(B, &valid("dev-b", "u-1"));
        assert_eq!(l.hold(B), Some(Hold::Revoked), "what the core says of itself does not end it");
        // A logout after it, and a login through another core.
        l.on_status(B, &out(json!("logout")));
        l.logged_out();
        l.logged_in(A, "dev-a", &valid("dev-a", "u-1"));
        assert_eq!((l.hold(A), l.hold(B)), (None, Some(Hold::Revoked)));
        l.logged_in(B, "dev-b2", &valid("dev-b2", "u-1"));
        assert_eq!(l.hold(B), None);
        assert_eq!(l.delegation_allowed(B, "dev-b2", &none()), Ok(()));
    }

    #[test]
    fn a_logout_holds_every_core_until_a_login_and_the_same_status_again_is_not_another_logout() {
        let dir = tempfile::tempdir().unwrap();
        let l = logins(dir.path());
        l.logged_out();
        assert_eq!((l.hold(A), l.hold("ssh:op@new.example")), (Some(Hold::Logout), Some(Hold::Logout)), "also a core paired since");
        l.on_status(B, &out(json!("logout")));
        assert_eq!(logins(dir.path()).hold(A), Some(Hold::Logout), "after a restart of the window");
        l.logged_in(A, "dev-a", &valid("dev-a", "u-1"));
        assert_eq!((l.hold(A), l.hold(B)), (None, None), "one login signs every core in");
        // B's next link reads the status it had: the logout before the login.
        l.on_status(B, &out(json!("logout")));
        assert_eq!(l.hold(B), None);
        // Another window logs B out, this time after a login.
        l.on_status(B, &valid("dev-b", "u-1"));
        l.on_status(B, &out(json!("logout")));
        assert_eq!((l.hold(A), l.hold(B)), (None, Some(Hold::Logout)));
    }

    #[test]
    fn a_restart_or_an_ended_ticket_is_no_hold() {
        let dir = tempfile::tempdir().unwrap();
        let l = logins(dir.path());
        l.on_status(B, &valid("dev-b", "u-1"));
        for state in ["logged_out", "login_required", "expired_renewing"] {
            l.on_status(B, &json!({ "mode": "server", "state": state, "device_id": "dev-b", "owner": "u-1", "ended": null }));
            assert_eq!(l.hold(B), None, "{state}");
            assert_eq!(l.delegation_allowed(B, "dev-b", &none()), Ok(()), "{state}");
        }
    }

    #[test]
    fn a_device_belongs_to_the_core_that_had_it_first_whether_it_is_linked_or_not() {
        let dir = tempfile::tempdir().unwrap();
        let l = logins(dir.path());
        l.on_status(B, &valid("dev-b", "u-1"));
        l.on_status(A, &valid("dev-b", "u-1"));
        assert_eq!(l.login_allowed(A, "dev-b", &none()), Err(DeviceOf(B.into())), "the status recorded nothing for A");
        assert_eq!(l.delegation_allowed(A, "dev-b", &none()), Err("sso_device_of_another_core"));
        l.on_status(A, &valid("dev-a", "u-1"));
        // A changes its mind, in a status and in a challenge.
        l.on_status(A, &valid("dev-x", "u-1"));
        assert_eq!(l.delegation_allowed(A, "dev-x", &none()), Err("sso_device_changed"));
        assert_eq!(l.login_allowed(A, "dev-x", &none()), Ok(()), "the person may log a reinstalled core in");
        assert_eq!(l.delegation_allowed(A, "dev-a", &none()), Ok(()));
        // A device another linked core names now, with no record of it.
        let now = BTreeMap::from([("ssh:op@c.example".to_string(), "dev-c".to_string()), (A.to_string(), "dev-a".to_string())]);
        assert_eq!(l.login_allowed(A, "dev-c", &now), Err(DeviceOf("ssh:op@c.example".into())));
        assert_eq!(l.login_allowed(A, "dev-a", &now), Ok(()));
        l.forget(B);
        assert_eq!(l.login_allowed(A, "dev-b", &none()), Ok(()), "a removed core has no device");
        assert_eq!(logins(dir.path()).delegation_allowed(A, "dev-x", &none()), Err("sso_device_changed"), "kept in the file");
    }

    /// What a core says of its login decides nothing about the device the window signs for: the first delegation binds it.
    #[test]
    fn the_first_delegation_records_the_device_and_a_status_does_not_replace_it() {
        let dir = tempfile::tempdir().unwrap();
        let l = logins(dir.path());
        assert_eq!(l.delegation_allowed(B, "dev-b", &none()), Ok(()));
        // The core does not say that it is signed in, or it names another device.
        l.on_status(B, &out(Value::Null));
        l.on_status(B, &valid("dev-spare", "u-1"));
        for l in [&l, &logins(dir.path())] {
            assert_eq!(l.delegation_allowed(B, "dev-spare", &none()), Err("sso_device_changed"));
            assert_eq!(l.delegation_allowed(B, "dev-b", &none()), Ok(()));
            assert_eq!(l.delegation_allowed(A, "dev-b", &none()), Err("sso_device_of_another_core"));
        }
        // A login of the person binds it anew.
        l.logged_in(B, "dev-spare", &valid("dev-spare", "u-1"));
        assert_eq!(l.delegation_allowed(B, "dev-spare", &none()), Ok(()));
    }

    #[test]
    fn a_new_core_s_person_is_the_local_core_s_or_the_one_two_cores_agree_on() {
        let dir = tempfile::tempdir().unwrap();
        let l = logins(dir.path());
        let new = "ssh:op@new.example";
        l.on_status(A, &valid("dev-a", "u-1"));
        assert_eq!(l.user_for(new, A, "u-1"), Err("sso_user_unconfirmed"), "only the delegating core says so");
        l.on_status(B, &valid("dev-b", "u-1"));
        assert_eq!(l.user_for(new, A, "u-1").as_deref(), Ok("u-1"));
        assert_eq!(l.user_for(new, A, "u-9"), Err("sso_user_unconfirmed"));
        l.on_status(A, &valid("dev-a", "u-9"));
        assert_eq!(l.user_for(new, B, "u-1").as_deref(), Ok("u-1"), "a device does not change its owner");
        l.on_status(LOCAL, &valid("dev-l", "u-1"));
        assert_eq!(l.user_for(new, A, "u-9").as_deref(), Ok("u-1"), "this computer's core decides");
        assert_eq!(l.user_for(new, LOCAL, "u-1").as_deref(), Ok("u-1"));
        assert_eq!(l.user_for(LOCAL, A, "u-9"), Err("sso_user_unconfirmed"));
    }

    #[test]
    fn cores_paired_before_this_version_keep_their_devices_and_another_server_starts_anew() {
        let dir = tempfile::tempdir().unwrap();
        let recorded = BTreeMap::from([(A, "dev-a"), (B, "dev-2"), ("ssh:op@same.example", "dev-2")].map(|(c, d)| (c.to_string(), d.to_string())));
        let l = Logins::load(dir.path(), recorded);
        l.use_server(SERVER);
        assert_eq!(l.delegation_allowed(A, "dev-a", &none()), Ok(()));
        assert_eq!(l.delegation_allowed(A, "dev-x", &none()), Err("sso_device_changed"));
        assert_eq!(l.delegation_allowed(B, "dev-2", &none()), Ok(()), "a device of two entries is recorded for neither");
        l.on_status(LOCAL, &valid("dev-l", "u-1"));
        assert_eq!(l.delegation_allowed(A, "dev-l", &none()), Err("sso_device_of_another_core"), "recorded at the first login seen");
        l.use_server("https://s.example/");
        assert_eq!(l.delegation_allowed(A, "dev-x", &none()), Err("sso_device_changed"), "the same server");
        l.use_server("https://other.example");
        assert_eq!(l.delegation_allowed(A, "dev-x", &none()), Ok(()));
        // The records of the first server were not replaced: they are back with it, also after a restart.
        l.on_status(B, &out(json!("logout")));
        let l = Logins::load(dir.path(), none());
        l.use_server(SERVER);
        assert_eq!((l.delegation_allowed(A, "dev-x", &none()), l.hold(B)), (Err("sso_device_changed"), None));
        l.on_status(A, &out(json!("revoked")));
        l.use_server("https://other.example/");
        assert_eq!((l.hold(A), l.hold(B)), (None, Some(Hold::Logout)));
        l.forget(A);
        l.use_server(SERVER);
        assert_eq!(l.hold(A), Some(Hold::Revoked), "of a core that left the list while the window worked with another server");
    }
}
