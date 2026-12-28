//! The sessions of the application, and the events of their lives.
//!
//! The library writes no audit records: the application's audit belongs to the layer that knows who asked (the window
//! or an agent's tool call). [`SessionObserver`] is the hook for it: it hears every connect, resize, drive answer and
//! end, with the reason.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::connect::{connect_with, ConnectInfo, ConnectOptions, SignIn};
use crate::credentials::{CredentialAnswer, CredentialRequest, CredentialSource};
use crate::drive::DriveStatus;
use crate::entra::{EntraAnswer, EntraRequest, EntraTarget};
use crate::error::{ConnectError, EndReason};
use crate::session::Session;
use crate::target::Target;
use crate::trust::TrustDecision;

/// What happened to a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Connected (and, without NLA, logged on). Carries the server name and the certificate fingerprint.
    Connected { info: ConnectInfo },
    /// The desktop size changed (after [`Session::resize`] or a server's reactivation).
    Resized { width: u16, height: u16 },
    /// The server accepted or refused the drive.
    Drive(DriveStatus),
    /// The session ended. Reported once per session, for sessions that were reported as connected.
    Disconnected { reason: EndReason, after: Duration },
}

/// Hears session events. Called from the session's task: keep it short and do not block.
pub trait SessionObserver: Send + Sync {
    fn event(&self, session: u64, event: &Event);
}

/// The observer of [`crate::connect`]: hears nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoObserver;

impl SessionObserver for NoObserver {
    fn event(&self, _session: u64, _event: &Event) {}
}

/// The sessions of the application, so that all of them can be ended at once (logout, window close).
pub struct Manager {
    sessions: Mutex<BTreeMap<u64, Arc<Session>>>,
    observer: Arc<dyn SessionObserver>,
}

impl std::fmt::Debug for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager").field("sessions", &self.ids()).finish()
    }
}

impl Default for Manager {
    fn default() -> Manager {
        Manager::new(Arc::new(NoObserver))
    }
}

impl Manager {
    pub fn new(observer: Arc<dyn SessionObserver>) -> Manager {
        Manager { sessions: Mutex::new(BTreeMap::new()), observer }
    }

    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// [`crate::connect`] with this manager's observer; the session is kept until it ends or [`Manager::end_all`].
    /// Reconnecting after an end is the caller's decision.
    pub async fn connect(
        &self,
        target: &Target,
        options: &ConnectOptions,
        credentials: &dyn CredentialSource<CredentialRequest, CredentialAnswer>,
        trust: &dyn TrustDecision,
    ) -> Result<Arc<Session>, ConnectError> {
        self.keep(target, options, SignIn::Password(credentials), trust).await
    }

    /// [`crate::connect_entra`] with this manager's observer, as [`Manager::connect`].
    pub async fn connect_entra(
        &self,
        target: &Target,
        options: &ConnectOptions,
        entra: &EntraTarget,
        source: &dyn CredentialSource<EntraRequest, EntraAnswer>,
        trust: &dyn TrustDecision,
    ) -> Result<Arc<Session>, ConnectError> {
        self.keep(target, options, SignIn::Entra(entra, source), trust).await
    }

    async fn keep(&self, target: &Target, options: &ConnectOptions, sign_in: SignIn<'_>, trust: &dyn TrustDecision) -> Result<Arc<Session>, ConnectError> {
        let session = Arc::new(connect_with(target, options, sign_in, trust, Arc::clone(&self.observer)).await?);
        let mut map = self.map();
        map.retain(|_, s| s.end_reason().is_none());
        map.insert(session.id(), Arc::clone(&session));
        Ok(session)
    }

    pub fn get(&self, id: u64) -> Option<Arc<Session>> {
        self.map().get(&id).cloned()
    }

    /// The sessions that have not ended.
    pub fn list(&self) -> Vec<Arc<Session>> {
        let mut map = self.map();
        map.retain(|_, s| s.end_reason().is_none());
        map.values().cloned().collect()
    }

    fn ids(&self) -> Vec<u64> {
        self.map().keys().copied().collect()
    }

    /// Ends every session at once (keys released, shutdown requested, sockets closed) for the caller's `code` and
    /// `reason` ([`EndReason::Application`]). Returns the number of sessions that were still running.
    pub async fn end_all(&self, code: &'static str, reason: &str) -> usize {
        let sessions: Vec<Arc<Session>> = std::mem::take(&mut *self.map()).into_values().collect();
        let running = sessions.iter().filter(|s| s.end_reason().is_none()).count();
        let mut set = tokio::task::JoinSet::new();
        for s in sessions {
            let reason = EndReason::Application { code, text: reason.to_owned() };
            set.spawn(async move { s.end(reason).await });
        }
        while set.join_next().await.is_some() {}
        running
    }
}
