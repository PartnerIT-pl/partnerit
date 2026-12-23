//! What the web tools' rows say about the restarts and the failures of the core's own forwards (job-kti1).
//!
//! The knowledge layer runs the forwards (`partnerit-kb-tools`' `kube_forward`, `ssm_forward`, `iap_forward` and
//! `bastion_forward`) and writes their `*_forward_restarted` and `*_forward_failed` records, but the forward it returns has
//! no way to ask for either. So the records are followed as they are written ([`Writer::observe`]); they carry codes, not
//! sentences.

use partnerit_audit::{Event, Writer};
use partnerit_desktop_tools::Fail;
use partnerit_kb_tools::kube_forward::{RESTARTS, RESTART_WINDOW};
use partnerit_web_tools::tunnel::{TunnelRestarts, FAILURE_CODE};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// One limit for the four kinds: a row does not have to know which it is.
const _: () = {
    use partnerit_kb_tools::{bastion_forward as b, iap_forward as i, ssm_forward as s};
    assert!(s::RESTARTS == RESTARTS && i::RESTARTS == RESTARTS && b::RESTARTS == RESTARTS);
    assert!(s::RESTART_WINDOW.as_secs() == RESTART_WINDOW.as_secs() && i::RESTART_WINDOW.as_secs() == RESTART_WINDOW.as_secs() && b::RESTART_WINDOW.as_secs() == RESTART_WINDOW.as_secs());
};

/// The kinds of forwards, as their records begin.
const KINDS: [&str; 4] = ["kube", "ssm", "iap", "bastion"];

#[derive(Default)]
struct Seen {
    /// By session and local port: an earlier forward of the same session's name has another port.
    restarts: HashMap<(String, u16), TunnelRestarts>,
    /// The code of the last open that failed, by session, until its opener takes it.
    failures: HashMap<String, String>,
}

/// The restarts and failures seen in one audit log.
#[derive(Default)]
pub struct TunnelWatch(Mutex<Seen>);

impl TunnelWatch {
    /// Follows the records of `audit` for as long as the returned value lives.
    pub fn on(audit: &Writer) -> Arc<TunnelWatch> {
        let watch = Arc::new(TunnelWatch::default());
        let weak = Arc::downgrade(&watch);
        audit.observe(move |e| {
            if let (Some(w), Event::Unknown { kind, data }) = (weak.upgrade(), e) {
                w.record(kind, data);
            }
        });
        watch
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn record(&self, kind: &str, data: &serde_json::Value) {
        let Some(what) = KINDS.iter().find_map(|k| kind.strip_prefix(k)?.strip_prefix("_forward_")) else { return };
        let Some(session) = data["session"].as_str().map(str::to_string) else { return };
        let reason = data["reason"].as_str().unwrap_or_default().to_string();
        let port = data["local_port"].as_u64().and_then(|p| u16::try_from(p).ok());
        match (what, port) {
            ("failed", _) => {
                self.lock().failures.insert(session, reason);
            }
            ("restarted", Some(port)) => {
                let count = data["restarts"].as_u64().unwrap_or(1).min(RESTARTS as u64) as u32;
                let at_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                self.lock().restarts.insert((session, port), TunnelRestarts { count, limit: RESTARTS as u32, window_secs: RESTART_WINDOW.as_secs(), reason, at_ms });
            }
            _ => {}
        }
    }

    /// The restarts of the forward of `session` on `port`, for as long as the returned value lives.
    pub(crate) fn follow(self: &Arc<Self>, session: &str, port: u16) -> Followed {
        Followed { watch: self.clone(), key: (session.to_string(), port) }
    }

    /// `f`, the failure of an open for `session`, with the code of its record.
    pub(crate) fn with_code(&self, session: &str, f: Fail) -> Fail {
        match self.lock().failures.remove(session) {
            Some(code) if is_code(&code) => f.with(FAILURE_CODE, json!(code)),
            _ => f,
        }
    }
}

/// The restarts of one forward; forgotten with it.
pub(crate) struct Followed {
    watch: Arc<TunnelWatch>,
    key: (String, u16),
}

impl Followed {
    pub(crate) fn restarts(&self) -> Option<TunnelRestarts> {
        self.watch.lock().restarts.get(&self.key).cloned()
    }
}

impl Drop for Followed {
    fn drop(&mut self) {
        self.watch.lock().restarts.remove(&self.key);
    }
}

fn is_code(s: &str) -> bool {
    !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The code of a forward's end from the knowledge layer's own two sentences (`<command> ended 4 times within 120 s
/// (<code>)`, `<command> ended (<code>) and could not be started again (<code>): <message>`), and why it is final: the last
/// end's code, or the failed start's, which can be another one (a pod replaced, then a login that had expired). Anything
/// else is `ended`. The end-to-end tests of the forwards fail when the sentences change.
pub(crate) fn end_code(ended: Option<String>) -> (&'static str, Option<String>) {
    let text = ended.unwrap_or_default();
    let (code, from) = if let Some((_, start)) = text.split_once(") and could not be started again") {
        ("restart_failed", start)
    } else if text.contains(" times within ") {
        ("restarts_exhausted", text.as_str())
    } else {
        return ("ended", None);
    };
    let cause = from.split_once('(').and_then(|(_, r)| r.split_once(')')).map(|(c, _)| c.to_string()).filter(|c| is_code(c));
    (code, cause)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_and_failures_are_read_from_the_records() {
        let w = Arc::new(TunnelWatch::default());
        let f = w.follow("ai-panel", 40001);
        assert_eq!(f.restarts(), None);
        w.record("ssm_forward_restarted", &json!({"session": "ai-panel", "local_port": 40001, "reason": "login_expired", "restarts": 2}));
        w.record("ssm_forward_restarted", &json!({"session": "ai-panel", "local_port": 40002, "reason": "ended", "restarts": 1}));
        w.record("ssh_forward_failed", &json!({"session": "ai-panel", "reason": "x"}));
        let r = f.restarts().unwrap();
        assert_eq!((r.count, r.limit, r.window_secs, r.reason.as_str()), (2, 3, 120, "login_expired"));
        drop(f);
        assert_eq!(w.follow("ai-panel", 40001).restarts(), None, "forgotten with the forward");
        w.record("bastion_forward_failed", &json!({"session": "ai-panel", "reason": "bastion_not_allowed"}));
        let fail = || Fail::new(1, "forward_failed", "m");
        assert_eq!(w.with_code("ai-panel", fail()).data[FAILURE_CODE], "bastion_not_allowed");
        assert!(w.with_code("ai-panel", fail()).data.get(FAILURE_CODE).is_none(), "once");
    }

    #[test]
    fn the_end_of_a_forward_is_a_code() {
        let of = |s: &str| end_code(Some(s.to_string()));
        assert_eq!(of("aws ssm start-session ended 4 times within 120 s (login_expired)"), ("restarts_exhausted", Some("login_expired".into())));
        assert_eq!(of("kubectl port-forward ended (failed) and could not be started again (login_expired): the login (of this context) has expired"), ("restart_failed", Some("login_expired".into())), "why it could not be started, not why it ended before");
        assert_eq!(of("closed by the agent"), ("ended", None));
        assert_eq!(end_code(None), ("ended", None));
    }
}
