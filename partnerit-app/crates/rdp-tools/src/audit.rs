//! Audit records of the RDP sessions: the counterpart of `log_event` of `rdp.sh` in the application's chained log
//! (`partnerit-audit`). Custom kinds go as `Event::Unknown` (the writer redacts every string in them):
//!
//! | kind | the original's label | data |
//! |---|---|---|
//! | `rdp_connect` | `POŁĄCZENIE` | session, target, account, domain |
//! | `rdp_certificate_prompt`, `rdp_password_prompt` | — | session, fingerprint, changed, chain_valid, outcome (never the password) |
//! | `rdp_connected` | `WYNIK połączono` | session, target, server name, certificate fingerprint, NLA, TLS, desktop; for the person's own session also `opened_by: "user"`, by, host id, host_differs |
//! | `rdp_connect_failed` | `WYNIK połączenie nieudane` | session, target, reason |
//! | `session_opened` / `session_closed` | `EKRAN-START` / `ROZŁĄCZONO`, `EKRAN-STOP` | transport `rdp`, reason |
//! | `rdp_resized`, `rdp_drive` | — | desktop size; the drive's status |
//! | `rdp_input_blocked` | `BLOKADA` | session, tool, category, rule; the text only when it is not a secret |
//! | `rdp_exec_sent`, `rdp_exec_result`, `rdp_exec_timeout` | `EXEC`, `WYNIK-EXEC`, `LIMIT` | session, job, command, exit code |
//! | `rdp_worker` | `WORKER` | session, what happened, generation |
//! | `rdp_paused`, `rdp_resumed` | `PAUZA`, `WZNOWIENIE` | session, by whom |
//! | `rdp_put` | `PUT` | session, file name, size |
//! | `lease_acquired` / `lease_released` / `lease_taken_over` | `PRZEJĘCIE`, `ZWOLNIENIE` | (typed events) |
//! | `rdp_lease_refused` | `ODMOWA` | session, holder (8 characters) |
//!
//! The input itself (coordinates, key names, the length of typed text) is in the tool call's record, written by the
//! registry with [`crate::guard::summarise_args`]: one record per call, as the brief asks. Every record carries the
//! acting conversation and the session key `rdp-<uid>`.

use partnerit_audit::{Event, Writer};
use partnerit_rdp::{Event as RdpEvent, SessionObserver};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub(crate) use partnerit_desktop_tools::ctx::{event, record, record_with};

/// What audit records and incidents of one session need: `partnerit_desktop_tools::DesktopCtx` with the transport
/// [`partnerit_desktop_tools::Transport::Rdp`] (session key `rdp-<uid>`). Moved there in work package 3.2.
pub type RdpCtx = partnerit_desktop_tools::DesktopCtx;

/// The session observer of the RDP layer: the session events of `partnerit-rdp` (connected with the certificate's
/// fingerprint, resized, the drive's answer, ended with the reason) as audit records. Events of a session not bound
/// yet (the connect is still returning) wait and are written when it is bound.
pub struct AuditObserver {
    audit: Arc<Writer>,
    bound: Mutex<HashMap<u64, Arc<RdpCtx>>>,
    /// Fields added to a session's `rdp_connected` record (the person's own session: `opened_by`, job-w646.5).
    extra: Mutex<HashMap<u64, serde_json::Value>>,
    pending: Mutex<HashMap<u64, Vec<RdpEvent>>>,
}

impl AuditObserver {
    pub fn new(audit: Arc<Writer>) -> Arc<AuditObserver> {
        Arc::new(AuditObserver { audit, bound: Mutex::new(HashMap::new()), extra: Mutex::new(HashMap::new()), pending: Mutex::new(HashMap::new()) })
    }

    /// Binds `partnerit-rdp`'s session `rdp_id` to its audit context and writes what it reported so far.
    /// As [`AuditObserver::bind`], with fields added to the session's `rdp_connected` record (an object; `Null` adds
    /// nothing).
    pub(crate) fn bind_with(&self, rdp_id: u64, ctx: Arc<RdpCtx>, extra: serde_json::Value) {
        if extra.is_object() {
            self.extra.lock().unwrap_or_else(|p| p.into_inner()).insert(rdp_id, extra);
        }
        self.bind(rdp_id, ctx);
    }

    pub(crate) fn bind(&self, rdp_id: u64, ctx: Arc<RdpCtx>) {
        let earlier = {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            self.bound.lock().unwrap_or_else(|p| p.into_inner()).insert(rdp_id, ctx.clone());
            pending.remove(&rdp_id).unwrap_or_default()
        };
        for e in earlier {
            self.write(rdp_id, &ctx, &e);
        }
    }

    pub(crate) fn unbind(&self, rdp_id: u64) {
        self.bound.lock().unwrap_or_else(|p| p.into_inner()).remove(&rdp_id);
        self.extra.lock().unwrap_or_else(|p| p.into_inner()).remove(&rdp_id);
        self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&rdp_id);
    }

    fn write(&self, rdp_id: u64, ctx: &RdpCtx, e: &RdpEvent) {
        match e {
            RdpEvent::Connected { info } => {
                event(&self.audit, ctx, Event::SessionOpened { transport: "rdp".into() });
                let mut data = json!({
                    "target": info.target.label(), "server_name": info.server_name, "fingerprint": info.fingerprint.hex(),
                    "nla": info.nla, "tls": info.tls_version, "desktop": format!("{}x{}", info.desktop.0, info.desktop.1),
                    "trust": format!("{:?}", info.trust), "retries": info.retries.len(),
                });
                let extra = self.extra.lock().unwrap_or_else(|p| p.into_inner()).remove(&rdp_id);
                if let (Some(d), Some(serde_json::Value::Object(x))) = (data.as_object_mut(), extra) {
                    d.extend(x);
                }
                record(&self.audit, ctx, "rdp_connected", data);
            }
            RdpEvent::Resized { width, height } => record(&self.audit, ctx, "rdp_resized", json!({"desktop": format!("{width}x{height}")})),
            RdpEvent::Drive(status) => record(&self.audit, ctx, "rdp_drive", json!({"status": format!("{status:?}")})),
            RdpEvent::Disconnected { reason, after } => {
                event(&self.audit, ctx, Event::SessionClosed { reason: reason.message() });
                record(&self.audit, ctx, "rdp_ended", json!({"reason": reason.message(), "after_s": after.as_secs()}));
            }
        }
    }
}

impl SessionObserver for AuditObserver {
    fn event(&self, session: u64, e: &RdpEvent) {
        let ctx = self.bound.lock().unwrap_or_else(|p| p.into_inner()).get(&session).cloned();
        match ctx {
            Some(c) => self.write(session, &c, e),
            None => self.pending.lock().unwrap_or_else(|p| p.into_inner()).entry(session).or_default().push(e.clone()),
        }
    }
}
