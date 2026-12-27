//! The pseudo-terminals of this program: the pseudo-terminal library (`partnerit-pty`) runs in the same process as the
//! services, and the services reach it through a [`Client`] over an in-process stream ([`InProcessTransport`]). There
//! is no second process and no socket between them; the protocol is the one of `partnerit-core/PROTOCOL.md`.
//!
//! [`Manager`] owns the library's core and the one client; [`Terminals`] is the client together with the terminals a
//! window has open on it (one attach per terminal lives in `Term` for the life of the terminal).

use crate::error::ApiError;
use crate::terminals::Term;
use partnerit_core_client::{Client, ClientOptions, InProcessTransport};
use partnerit_pty::server::Core as PtyCore;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Value of the `owner` label on every terminal the services make.
pub const OWNER: &str = "partnerit-core";

/// The client of the pseudo-terminals and the terminals a window has open on it.
pub struct Terminals {
    pub client: Client,
    /// The library itself: a device's console is a terminal without a program, which no request of a client can open.
    pub pty: Arc<PtyCore>,
    terms: Mutex<HashMap<String, Arc<Term>>>,
}

impl Terminals {
    pub fn term(&self, id: &str) -> Result<Arc<Term>, ApiError> {
        self.terms.lock().unwrap().get(id).cloned().ok_or_else(|| ApiError::new("terminal_not_found"))
    }
    pub fn insert(&self, id: String, t: Arc<Term>) {
        self.terms.lock().unwrap().insert(id, t);
    }
    pub fn remove(&self, id: &str) -> Option<Arc<Term>> {
        self.terms.lock().unwrap().remove(id)
    }
}

#[derive(Clone)]
enum Phase {
    Starting,
    Ready(Arc<Terminals>),
    /// The pseudo-terminals cannot be used: the program is ending.
    Failed(ApiError),
}

/// The pseudo-terminals of this process.
pub struct Manager {
    pty: Arc<PtyCore>,
    phase: watch::Sender<Phase>,
    /// Serialises connecting and ending.
    lifecycle: tokio::sync::Mutex<()>,
}

impl Manager {
    /// The pseudo-terminal library with the environment and working directory its programs start with (each terminal
    /// adds its own variables on top). Runs on the services' runtime ([`crate::rt`]). Nothing is connected until
    /// [`Manager::start`].
    pub fn new(env: Vec<(OsString, OsString)>, cwd: PathBuf) -> Manager {
        let _runtime = crate::rt::handle().enter();
        Manager { pty: PtyCore::with_environment(env, cwd), phase: watch::Sender::new(Phase::Starting), lifecycle: tokio::sync::Mutex::new(()) }
    }

    /// The library's core (the program serves nothing else of it; the tests read its run id).
    pub fn pty(&self) -> &Arc<PtyCore> {
        &self.pty
    }

    /// Connects the services' client to the pseudo-terminals in this process. Harmless to call again.
    pub async fn start(&self) -> Result<Arc<Terminals>, ApiError> {
        let _turn = self.lifecycle.lock().await;
        if let Phase::Ready(t) = &*self.phase.borrow() {
            return Ok(t.clone());
        }
        if let Phase::Failed(e) = &*self.phase.borrow() {
            return Err(e.clone());
        }
        let pty = self.pty.clone();
        let transport = InProcessTransport::new(move |d| {
            crate::rt::spawn(pty.clone().serve_connection(d.read, d.write));
        });
        match Client::connect(Arc::new(transport), OWNER, ClientOptions::default()).await {
            Ok(client) => {
                let t = Arc::new(Terminals { client, pty: self.pty.clone(), terms: Mutex::new(HashMap::new()) });
                self.phase.send_replace(Phase::Ready(t.clone()));
                Ok(t)
            }
            Err(e) => {
                let e = ApiError::from(e);
                self.phase.send_replace(Phase::Failed(e.clone()));
                Err(e)
            }
        }
    }

    /// Waits until the pseudo-terminals are connected or have failed.
    pub async fn ready(&self) -> Result<Arc<Terminals>, ApiError> {
        let mut rx = self.phase.subscribe();
        loop {
            match &*rx.borrow_and_update() {
                Phase::Ready(c) => return Ok(c.clone()),
                Phase::Failed(e) => return Err(e.clone()),
                Phase::Starting => {}
            }
            if rx.changed().await.is_err() {
                return Err(ApiError::new("core_disconnected"));
            }
        }
    }

    /// The pseudo-terminals if they are connected right now.
    pub fn core_now(&self) -> Result<Arc<Terminals>, ApiError> {
        match &*self.phase.borrow() {
            Phase::Ready(c) => Ok(c.clone()),
            Phase::Failed(e) => Err(e.clone()),
            Phase::Starting => Err(ApiError::new("core_starting")),
        }
    }

    /// Ends every terminal the services made and forgets the window's terminals; new terminals can be opened after it
    /// (the end of a login: the login gate refuses them until the next one).
    pub async fn end_all(&self) {
        let _turn = self.lifecycle.lock().await;
        let Ok(t) = self.core_now() else { return };
        t.terms.lock().unwrap().clear();
        match t.client.list_owned(false).await {
            Ok(live) => {
                for term in live {
                    crate::terminals::discard(&t, &term.address).await;
                }
            }
            Err(e) => eprintln!("[PartnerIT] the terminals could not be listed to end them: {e}"),
        }
    }

    /// The end of the program: every program of every pseudo-terminal ends (the library's own shutdown: hangup, then
    /// terminate and kill a second apart, then the programs' sessions are swept), and nothing can be opened after it.
    pub async fn shutdown(&self) {
        let _turn = self.lifecycle.lock().await;
        self.phase.send_replace(Phase::Failed(ApiError::new("core_stopped")));
        self.pty.shutdown().await;
    }

    /// How many terminals the services made are still running (the tests' and the self-test's check that nothing is
    /// left).
    pub async fn live_terminals(&self) -> usize {
        match self.core_now() {
            Ok(t) => t.client.list_owned(false).await.map(|l| l.len()).unwrap_or(0),
            Err(_) => 0,
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use partnerit_core_client::{AttachOptions, Output, RunSpec};
    use std::collections::BTreeMap;
    use std::time::Duration;

    #[test]
    fn a_program_runs_on_the_pseudo_terminals_of_this_process_and_ends_with_them() {
        let env = vec![(OsString::from("PATH"), OsString::from("/usr/bin:/bin")), (OsString::from("PARTNERIT_X"), OsString::from("dropped"))];
        let manager = Manager::new(env, PathBuf::from("/"));
        crate::rt::block_on(async {
            assert_eq!(manager.core_now().err().map(|e| e.code), Some("core_starting"));
            let t = manager.start().await.expect("the in-process client connects");
            assert!(Arc::ptr_eq(&t, &manager.ready().await.unwrap()));
            let spec = RunSpec {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo \"in-process ${PARTNERIT_X:-clean} $PATH\"; sleep 30".into()],
                cwd: None,
                env: BTreeMap::new(),
                labels: BTreeMap::new(),
                size: Some((80, 24)),
                name: None,
            };
            let term = t.client.run(spec).await.unwrap();
            let (_attached, mut sub) = t.client.attach(&term.address, AttachOptions::new(80, 24)).await.unwrap();
            let mut seen = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !String::from_utf8_lossy(&seen).contains("in-process clean /usr/bin:/bin") {
                match tokio::time::timeout_at(deadline, sub.recv()).await {
                    Ok(Some(Output::Data(b) | Output::Repaint(b))) => seen.extend(b),
                    other => panic!("no output: {other:?} after {:?}", String::from_utf8_lossy(&seen)),
                }
            }
            assert_eq!(manager.live_terminals().await, 1);
            manager.end_all().await;
            assert_eq!(manager.live_terminals().await, 0, "the end of a login ends every terminal");
            assert!(manager.core_now().is_ok(), "new terminals can be opened after it");
            manager.shutdown().await;
            assert_eq!(manager.core_now().err().map(|e| e.code), Some("core_stopped"));
        });
    }
}
