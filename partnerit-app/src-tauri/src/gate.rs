//! The two interfaces that the rest of the application uses to follow the login.
//!
//! 1. **May work start now?** [`Gate::may_start_work`]: call it before opening a terminal and, later, before every
//!    tool call of an agent (SSH, RDP, VNC, ...). It answers from the login state and the clock, without the network.
//!    A refusal is an [`ApiError`] whose code the page translates (`errors.<code>`) and whose English text goes to an
//!    agent. A command that is already running is not stopped by a refusal: it finishes, and only new work is refused
//!    (the plan, assumption 2). Other crates cannot depend on this window crate, so the window hands them the check as
//!    a closure: [`Gate::checker`].
//!
//! 2. **End every session now.** [`Gate::on_end_all`] registers a hook that is called when the login ends: logout, the
//!    server revoked the user or the device, the offline time ran out, the ticket expired with nothing to renew it.
//!    Every component that owns sessions (the terminals, later SSH, RDP, VNC and the agents) registers one and ends
//!    what it owns. The hooks run in registration order on the thread that noticed the end, after the login state
//!    has already changed, so [`Gate::may_start_work`] refuses new work while they run. A hook must be quick or bounded
//!    and must not call back into the login manager.

use crate::error::ApiError;
use partnerit_auth::{AuthManager, EndReason};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// A closure other packages keep: `Ok` when work may start now.
pub type WorkCheck = Arc<dyn Fn() -> Result<(), ApiError> + Send + Sync>;
/// A hook for "end every session now".
pub type EndAllHook = Arc<dyn Fn(EndReason) + Send + Sync>;

pub struct Gate {
    /// The development build without login and the standalone work mode let everything through.
    allow_all: AtomicBool,
    auth: RwLock<Option<Arc<AuthManager>>>,
    hooks: Mutex<Vec<EndAllHook>>,
    /// The server address the login manager uses (the synchronisation talks to the same server).
    server_url: RwLock<Option<String>>,
}

impl Gate {
    pub fn new(allow_all: bool) -> Arc<Gate> {
        Arc::new(Gate { allow_all: AtomicBool::new(allow_all), auth: RwLock::new(None), hooks: Mutex::new(Vec::new()), server_url: RwLock::new(None) })
    }

    /// May a new piece of work (a terminal, a tool call) start now?
    pub fn may_start_work(&self) -> Result<(), ApiError> {
        if self.allows_all() {
            return Ok(());
        }
        match self.auth.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(auth) => auth.may_start_work().map(|_| ()).map_err(|refusal| ApiError::new(refusal.code())),
            None => Err(ApiError::new("login_required")),
        }
    }

    /// The check as a closure, for packages that cannot name this type.
    pub fn checker(self: &Arc<Gate>) -> WorkCheck {
        let gate = self.clone();
        Arc::new(move || gate.may_start_work())
    }

    /// The logged-in account as (user id, device id), from the current ticket; `None` without a login.
    pub fn account(&self) -> Option<(String, String)> {
        let auth = self.auth.read().unwrap_or_else(|e| e.into_inner()).clone()?;
        auth.ticket().map(|t| (t.user_id, t.device_id))
    }

    /// The server address of the login in force, if there is a usable one.
    pub fn server_url(&self) -> Option<String> {
        self.server_url.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn set_server_url(&self, url: Option<String>) {
        *self.server_url.write().unwrap_or_else(|e| e.into_inner()) = url;
    }

    /// True in the development build without login and in the standalone work mode.
    pub fn allows_all(&self) -> bool {
        self.allow_all.load(Ordering::SeqCst)
    }

    /// The standalone work mode (decided once at the start, before any work): nothing asks for a login.
    pub fn set_standalone(&self) {
        self.allow_all.store(true, Ordering::SeqCst);
    }

    /// Registers a hook for "end every session now". Hooks cannot be removed: they live as long as the application.
    pub fn on_end_all(&self, hook: impl Fn(EndReason) + Send + Sync + 'static) {
        self.hooks.lock().unwrap_or_else(|e| e.into_inner()).push(Arc::new(hook));
    }

    /// Called by the login controller when `partnerit-auth` says that every session must end.
    pub(crate) fn end_all(&self, reason: EndReason) {
        let hooks: Vec<EndAllHook> = self.hooks.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for hook in hooks {
            hook(reason);
        }
    }

    /// The login manager the check asks. Replaced when the server address changes.
    pub(crate) fn set_auth(&self, auth: Option<Arc<AuthManager>>) {
        *self.auth.write().unwrap_or_else(|e| e.into_inner()) = auth;
    }
}

/// The English text an agent gets when the login gate refuses its tool call (the page translates the code instead).
pub fn refusal_for_agent(e: &ApiError) -> String {
    let why = match e.code {
        "login_required" | "not_logged_in" => "the user is not logged in to the partnerit application",
        "ticket_expired" => "the user's login has expired and is being renewed",
        _ => "the application does not allow new work right now",
    };
    format!("Refused by the partnerit application: {why} ({}). Nothing was run. Tell the user; new work can start after the login is valid again.", e.code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_auth::{AuthConfig, EventSink, ManualClock, MemoryTokenStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn manager(dir: &std::path::Path) -> Arc<AuthManager> {
        // An address that is never contacted: these tests only look at the state kept in memory.
        let config = AuthConfig::new("http://127.0.0.1:9", dir);
        let sink: EventSink = Arc::new(|_| {});
        Arc::new(AuthManager::new(config, Arc::new(ManualClock::new(1_000)), Arc::new(MemoryTokenStore::new()), sink).unwrap())
    }

    #[test]
    fn without_a_login_manager_work_is_refused() {
        let gate = Gate::new(false);
        assert_eq!(gate.may_start_work().unwrap_err().code, "login_required");
    }

    #[test]
    fn a_logged_out_manager_refuses_with_its_own_code() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Gate::new(false);
        gate.set_auth(Some(manager(dir.path())));
        assert_eq!(gate.may_start_work().unwrap_err().code, "not_logged_in");
        assert_eq!((gate.checker())().unwrap_err().code, "not_logged_in");
    }

    #[test]
    fn the_agent_is_told_why_in_english_with_the_code() {
        let text = refusal_for_agent(&ApiError::new("not_logged_in"));
        assert!(text.contains("not logged in") && text.contains("(not_logged_in)") && text.contains("Nothing was run"), "{text}");
        assert!(refusal_for_agent(&ApiError::new("ticket_expired")).contains("expired"));
    }

    #[test]
    fn the_development_gate_lets_work_through() {
        assert!(Gate::new(true).may_start_work().is_ok());
    }

    #[test]
    fn the_standalone_work_mode_lets_work_through_without_a_login() {
        let gate = Gate::new(false);
        assert!(gate.may_start_work().is_err());
        gate.set_standalone();
        assert!(gate.may_start_work().is_ok() && gate.allows_all());
        assert_eq!(gate.account(), None);
    }

    #[test]
    fn every_registered_hook_is_called_in_order_with_the_reason() {
        let gate = Gate::new(false);
        let calls = Arc::new(Mutex::new(Vec::new()));
        for name in ["terminals", "ssh"] {
            let calls = calls.clone();
            gate.on_end_all(move |reason| calls.lock().unwrap().push((name, reason)));
        }
        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        gate.on_end_all(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        });
        gate.end_all(EndReason::Revoked);
        assert_eq!(*calls.lock().unwrap(), vec![("terminals", EndReason::Revoked), ("ssh", EndReason::Revoked)]);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }
}
