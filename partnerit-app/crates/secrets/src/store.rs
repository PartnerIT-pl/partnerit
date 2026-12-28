//! The incident store: every incident of one device with its state, kept in a file, so that the incident inbox of the
//! window survives a restart (work package 5.5).
//!
//! The store is an [`IncidentSink`]. It remembers the incident, writes its audit event the way [`AuditSink`] does, and
//! tells the listener (the window's inbox) that something changed. A person's decision is applied with
//! [`IncidentStore::decide`]: only an open incident can be confirmed or dismissed ([`DecideError::State`] is the library's
//! [`StateError`]). [`IncidentStore::reopen`] takes a decision back, and then the incident can be decided again.
//!
//! Repeats are merged by identifier, the way the occurrence count of an [`Incident`] merges the repeats of one carrier:
//! an incident that arrives again under the identifier of a stored one adds its `occurrences` to it and changes nothing
//! else (the first occurrence's location, its state and its audit event stay). Two incidents with different
//! identifiers are never merged: the identifier is what the synchronisation and the person's decision refer to.
//!
//! # The file
//!
//! One JSON document, `{"v":1,"incidents":[...]}`, in the path the caller names (the window uses
//! `<data directory>/incidents/<device id>.json`). It is written to a temporary file with mode 0600, synced and renamed
//! over the old one, so a reader sees the old or the new content, never a part. The file holds exactly what
//! [`Incident`] holds, so it never contains a detected secret, a part of it, its length or an unkeyed hash of it (its
//! excerpt is redacted, `evidence.rs`), and it adds nothing of its own. A file that cannot be read or understood is a [`StoreError`] at [`IncidentStore::open`]: the store does
//! not guess, and does not overwrite it.

//!
//! The incidents of one carrier are written together ([`IncidentSink::record_all`]). The store keeps the newest [`MAX_STORED`]:
//! every change writes the whole file, so it must not grow without an end. A new incident then takes the place of the oldest one
//! that is decided, and of the oldest open one only when none is. The audit log keeps the record of each.
//!
//! # The original text
//!
//! The store also holds the [`Evidence`] of the open incidents, in memory and apart from what is written: the newest
//! [`crate::MAX_HELD`] of this run. It goes when the person decides, when the login ends ([`IncidentStore::drop_evidence`])
//! and with the process; a decision taken back does not bring it back.

// Windows: used only by Unix code (job-8vg.26).
#[cfg_attr(not(unix), allow(unused_imports))]
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use partnerit_audit::Writer;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::evidence::{Detected, Evidence, Gone, Holder};
use crate::incident::{Incident, State, StateError};
use crate::sink::{AuditSink, IncidentSink};

const VERSION: u32 = 1;

/// Incidents kept in the file.
pub const MAX_STORED: usize = 2000;

/// The kind of an incident's state, to filter by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateKind {
    Open,
    Confirmed,
    Dismissed,
}

impl StateKind {
    pub fn of(state: &State) -> StateKind {
        match state {
            State::Open => StateKind::Open,
            State::Confirmed { .. } => StateKind::Confirmed,
            State::Dismissed { .. } => StateKind::Dismissed,
        }
    }
}

/// What a person decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Confirm,
    Dismiss,
}

/// The store could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    pub path: String,
    pub reason: String,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the incident file {} cannot be used: {}", self.path, self.reason)
    }
}

impl std::error::Error for StoreError {}

/// A decision that was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideError {
    /// No incident has this identifier.
    NotFound,
    /// The incident is already confirmed or dismissed.
    State(StateError),
    /// The decision to take back is not there: the incident is open, or it was decided again since.
    Changed,
}

impl std::fmt::Display for DecideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecideError::NotFound => f.write_str("there is no incident with this identifier"),
            DecideError::State(e) => e.fmt(f),
            DecideError::Changed => f.write_str("the incident does not have this decision any more"),
        }
    }
}

impl std::error::Error for DecideError {}

#[derive(Deserialize)]
struct FileBody {
    v: u32,
    incidents: Vec<Incident>,
}

/// [`FileBody`] as it is written, without a copy of the incidents.
#[derive(Serialize)]
struct FileOf<'a> {
    v: u32,
    incidents: &'a [Incident],
}

struct Inner {
    incidents: Vec<Incident>,
}

type Listener = Arc<dyn Fn() + Send + Sync>;

pub struct IncidentStore {
    path: PathBuf,
    inner: Mutex<Inner>,
    /// Apart from `inner`, so that nothing which writes the incidents has it at hand. Locked after `inner`.
    evidence: Mutex<Holder>,
    audit: Option<AuditSink>,
    listener: RwLock<Option<Listener>>,
    write_failures: AtomicU64,
}

impl IncidentStore {
    /// Opens the store in `path` (the file is created at the first incident). With `audit`, every new incident also
    /// writes its `secret_detected` record, as [`AuditSink`] does.
    pub fn open(path: impl AsRef<Path>, audit: Option<Arc<Writer>>) -> Result<IncidentStore, StoreError> {
        let path = path.as_ref().to_path_buf();
        let bad = |reason: String| StoreError { path: path.display().to_string(), reason };
        let incidents = match fs::read(&path) {
            Ok(bytes) => {
                let body: FileBody = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
                if body.v > VERSION {
                    return Err(bad(format!("it was made by a newer version (format {})", body.v)));
                }
                body.incidents
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(bad(e.to_string())),
        };
        Ok(IncidentStore {
            path,
            inner: Mutex::new(Inner { incidents }),
            evidence: Mutex::default(),
            audit: audit.map(AuditSink::new),
            listener: RwLock::new(None),
            write_failures: AtomicU64::new(0),
        })
    }

    /// The listener is called after every change (a new incident, a merged repeat, a decision), on the thread that
    /// made it and without a lock held. It must not block for long.
    pub fn set_listener(&self, listener: impl Fn() + Send + Sync + 'static) {
        *self.listener.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(listener));
    }

    pub fn clear_listener(&self) {
        *self.listener.write().unwrap_or_else(|p| p.into_inner()) = None;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn holder(&self) -> std::sync::MutexGuard<'_, Holder> {
        self.evidence.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The original text of an incident, or why there is none.
    pub fn evidence(&self, id: &str) -> Result<Evidence, Gone> {
        self.holder().get(id)
    }

    /// Notes that the person looked at the original text (`looked`), or that this could not be recorded, and returns what was
    /// noted before: one look is recorded per incident.
    pub fn note_look(&self, id: &str, looked: bool) -> bool {
        self.holder().set_looked(id, looked)
    }

    /// The login ended: the original texts go, and none is held until [`IncidentStore::hold_evidence`]. Sessions that still
    /// close can report more incidents.
    pub fn drop_evidence(&self) {
        self.holder().close();
    }

    /// A login began. A new store holds from the start.
    pub fn hold_evidence(&self) {
        self.holder().open();
    }

    fn notify(&self) {
        let listener = self.listener.read().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(l) = listener {
            l();
        }
    }

    /// The incidents newest first (by the time they were detected; equal times keep the later arrival first),
    /// optionally only those in one state.
    pub fn list(&self, only: Option<StateKind>) -> Vec<Incident> {
        let inner = self.lock();
        let mut out: Vec<(usize, &Incident)> =
            inner.incidents.iter().enumerate().filter(|(_, i)| only.is_none_or(|k| StateKind::of(&i.state) == k)).collect();
        out.sort_by(|(ai, a), (bi, b)| b.detected_at.cmp(&a.detected_at).then(bi.cmp(ai)));
        out.into_iter().map(|(_, i)| i.clone()).collect()
    }

    pub fn get(&self, id: &str) -> Option<Incident> {
        self.lock().incidents.iter().find(|i| i.id == id).cloned()
    }

    pub fn len(&self) -> usize {
        self.lock().incidents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many incidents wait for a decision.
    pub fn open_count(&self) -> usize {
        self.lock().incidents.iter().filter(|i| i.state == State::Open).count()
    }

    /// How many times the file could not be written (the incidents are still held in memory and written again with the
    /// next change).
    pub fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }

    /// The person decides on an open incident. Returns the incident as it is now. A second decision is
    /// [`DecideError::State`]: the first one has to be taken back before.
    pub fn decide(&self, id: &str, decision: Decision, by: &str, at: OffsetDateTime) -> Result<Incident, DecideError> {
        let decided = {
            let mut inner = self.lock();
            let i = inner.incidents.iter_mut().find(|i| i.id == id).ok_or(DecideError::NotFound)?;
            match decision {
                Decision::Confirm => i.confirm(by, at),
                Decision::Dismiss => i.dismiss(by, at),
            }
            .map_err(DecideError::State)?;
            let decided = i.clone();
            self.holder().decided(id);
            self.persist(&inner);
            decided
        };
        self.notify();
        Ok(decided)
    }

    /// A prompt with the values of these incidents was sent to the model, as the person named beside each allowed
    /// ([`Incident::send_with_consent`]). The state stays. Returns the incidents that changed, as they are now.
    pub fn sent_with_consent(&self, incidents: &[(String, String)], at: OffsetDateTime) -> Vec<Incident> {
        let changed: Vec<Incident> = {
            let mut inner = self.lock();
            let mut changed = Vec::new();
            for (id, by) in incidents {
                if let Some(i) = inner.incidents.iter_mut().find(|i| i.id == *id) {
                    if i.send_with_consent(by, at) {
                        changed.push(i.clone());
                    }
                }
            }
            if !changed.is_empty() {
                self.persist(&inner);
            }
            changed
        };
        if !changed.is_empty() {
            self.notify();
        }
        changed
    }

    /// Takes back the decision made at `decided_at` and returns the incident, open again, with that decision. The time
    /// names the decision the person saw: in a second window of the same core somebody may have taken it back and decided
    /// again since, and that newer decision must not go with it ([`DecideError::Changed`]).
    pub fn reopen(&self, id: &str, decided_at: &str) -> Result<(Incident, State), DecideError> {
        let reopened = {
            let mut inner = self.lock();
            let i = inner.incidents.iter_mut().find(|i| i.id == id).ok_or(DecideError::NotFound)?;
            if i.state.decided_at() != Some(decided_at) {
                return Err(DecideError::Changed);
            }
            let undone = i.reopen().ok_or(DecideError::Changed)?;
            let reopened = (i.clone(), undone);
            self.persist(&inner);
            reopened
        };
        self.notify();
        Ok(reopened)
    }

    /// Writes the file; a failure is counted and not fatal, because the incident already exists in the application.
    fn persist(&self, inner: &Inner) {
        if self.write(inner).is_err() {
            self.write_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn write(&self, inner: &Inner) -> std::io::Result<()> {
        let tmp = self.path.with_extension(format!("tmp{}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        // Owner-only, as the audit log. On Windows the file inherits the ACL of its directory (the per-user data
        // directory).
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let body = serde_json::to_vec_pretty(&FileOf { v: VERSION, incidents: &inner.incidents }).expect("incidents serialise");
        let result = (|| {
            let mut file = opts.open(&tmp)?;
            file.write_all(&body)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &self.path)?;
            #[cfg(unix)]
            if let Some(dir) = self.path.parent() {
                if let Ok(d) = File::open(dir) {
                    let _ = d.sync_all();
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

impl IncidentSink for IncidentStore {
    fn record(&self, incident: Incident) {
        self.record_detected(incident.into());
    }

    fn record_detected(&self, detected: Detected) {
        self.record_all(vec![detected]);
    }

    fn record_all(&self, detected: Vec<Detected>) {
        if detected.is_empty() {
            return;
        }
        let mut new = Vec::new();
        {
            let mut inner = self.lock();
            for Detected { incident, evidence } in detected {
                match inner.incidents.iter_mut().find(|i| i.id == incident.id) {
                    Some(stored) => stored.occurrences = stored.occurrences.saturating_add(incident.occurrences),
                    None => {
                        self.holder().put(&incident.id, evidence);
                        inner.incidents.push(incident.clone());
                        new.push(incident);
                    }
                }
            }
            let over = inner.incidents.len().saturating_sub(MAX_STORED);
            if over > 0 {
                let decided = inner.incidents.iter().filter(|i| i.state != State::Open).count();
                let (mut decided, mut open) = (over.min(decided), over.saturating_sub(decided));
                inner.incidents.retain(|i| {
                    let left = if i.state == State::Open { &mut open } else { &mut decided };
                    let goes = *left > 0;
                    if goes {
                        *left -= 1;
                        self.holder().forget(&i.id);
                    }
                    !goes
                });
            }
            self.persist(&inner);
        }
        if let Some(audit) = &self.audit {
            new.into_iter().for_each(|i| audit.record(i));
        }
        self.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incident::{Occurrence, Origin, Route, Where, Who, REACH_UNKNOWN};
    use crate::RedactionContext;
    use partnerit_audit::{SystemClock, WriterConfig};

    /// A visibly fake token, assembled at run time.
    fn fake_token() -> String {
        ["gh", "p_", &"FaKe0ExAmPlE1q7W9z2X".repeat(2)[..36]].concat()
    }

    /// The consent changes where the secret got to and nothing else, once, and a file without it reads as before.
    #[test]
    fn a_value_sent_with_consent_is_noted_once_and_leaves_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.json");
        let store = IncidentStore::open(&path, None).unwrap();
        for id in ["inc-1", "inc-2"] {
            store.record(incident(id).0);
        }
        store.decide("inc-2", Decision::Confirm, "user-fake", OffsetDateTime::now_utc()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("sent_with_consent"));
        let sent = |by: &str| store.sent_with_consent(&[("inc-1".into(), by.into()), ("inc-2".into(), by.into()), ("inc-none".into(), by.into())], OffsetDateTime::now_utc());
        let changed = sent("user-fake");
        assert_eq!(changed.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["inc-1", "inc-2"]);
        assert!(sent("user-other").is_empty(), "the first time stays");
        let again = IncidentStore::open(&path, None).unwrap();
        for (id, state) in [("inc-1", StateKind::Open), ("inc-2", StateKind::Confirmed)] {
            let i = again.get(id).unwrap();
            assert_eq!((i.reached.model, i.sent_with_consent.as_ref().unwrap().by.as_str(), StateKind::of(&i.state)), (partnerit_audit::Reach::Yes, "user-fake", state));
        }
    }

    fn incident(id: &str) -> (Incident, String) {
        let token = fake_token();
        let mut ctx = RedactionContext::with_key([5; 32]);
        let r = ctx.redact(&format!("export TOKEN={token}\n"));
        let hit = r.hits.first().expect("the fake token is detected");
        let o = Occurrence {
            id: id.into(),
            who: Who { user: Some("user-fake".into()), conversation: None },
            where_: Where { system: None, host: Some("host-fake".into()), session: Some("ai-fake".into()) },
            at: OffsetDateTime::now_utc(),
            route: Route::ToolResult,
            origin: Origin::ToolCall { tool: "tmux_ssh_run".into(), call_id: "call-1".into() },
            field: Some("output".into()),
            reached: REACH_UNKNOWN,
        };
        (Incident::from_hit(hit, o), token)
    }

    fn store_in(dir: &Path) -> IncidentStore {
        IncidentStore::open(dir.join("incidents.json"), None).unwrap()
    }

    #[test]
    fn incidents_and_their_decisions_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.record(incident("inc-1").0);
        store.record(incident("inc-2").0);
        assert_eq!((store.len(), store.open_count()), (2, 2));
        let decided = store.decide("inc-1", Decision::Confirm, "alice", OffsetDateTime::now_utc()).unwrap();
        assert!(matches!(&decided.state, State::Confirmed { by, .. } if by == "alice"));
        drop(store);

        let store = store_in(dir.path());
        assert_eq!((store.len(), store.open_count()), (2, 1));
        assert!(matches!(store.get("inc-1").unwrap().state, State::Confirmed { .. }));
        assert_eq!(store.get("inc-2").unwrap().state, State::Open);
        assert_eq!(store.list(Some(StateKind::Open)).len(), 1);
        assert_eq!(store.list(None).len(), 2);
        assert_eq!(store.list(Some(StateKind::Dismissed)).len(), 0);
    }

    #[test]
    fn a_decision_is_applied_once_by_a_named_user() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.record(incident("inc-1").0);
        store.decide("inc-1", Decision::Dismiss, "alice", OffsetDateTime::now_utc()).unwrap();
        assert_eq!(store.decide("inc-1", Decision::Confirm, "bob", OffsetDateTime::now_utc()), Err(DecideError::State(StateError)));
        assert_eq!(store.decide("inc-1", Decision::Dismiss, "bob", OffsetDateTime::now_utc()), Err(DecideError::State(StateError)));
        assert!(matches!(store.get("inc-1").unwrap().state, State::Dismissed { by, .. } if by == "alice"));
        assert_eq!(store.decide("inc-9", Decision::Confirm, "bob", OffsetDateTime::now_utc()), Err(DecideError::NotFound));
    }

    #[test]
    fn a_decision_is_taken_back_once_and_can_be_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.record(incident("inc-1").0);
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(1_796_724_000 + s).unwrap();
        assert_eq!(store.reopen("inc-1", ""), Err(DecideError::Changed), "an open incident has nothing to take back");
        let first = store.decide("inc-1", Decision::Dismiss, "alice", at(0)).unwrap().state;
        let seen = first.decided_at().unwrap().to_string();
        let (now, undone) = store.reopen("inc-1", &seen).unwrap();
        assert_eq!((now.state, undone, store.open_count()), (State::Open, first, 1));
        assert_eq!(store_in(dir.path()).get("inc-1").unwrap().state, State::Open, "also after a restart");
        assert_eq!(store.reopen("inc-1", &seen), Err(DecideError::Changed), "twice is once");
        // Somebody decided again: the undo of the earlier decision, still on a screen, does not touch it.
        store.decide("inc-1", Decision::Confirm, "bob", at(5)).unwrap();
        assert_eq!(store.reopen("inc-1", &seen), Err(DecideError::Changed));
        assert!(matches!(store.get("inc-1").unwrap().state, State::Confirmed { .. }));
        assert_eq!(store.reopen("inc-9", &seen), Err(DecideError::NotFound));
    }

    #[test]
    fn a_repeat_under_the_same_identifier_adds_its_count_and_changes_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let (mut first, _) = incident("inc-1");
        first.occurrences = 2;
        store.record(first.clone());
        let (mut again, _) = incident("inc-1");
        again.occurrences = 3;
        again.rule = "text.secret.other".into();
        store.record(again);
        let (other, _) = incident("inc-2");
        store.record(other);
        assert_eq!(store.len(), 2);
        let stored = store.get("inc-1").unwrap();
        assert_eq!(stored.occurrences, 5);
        assert_eq!(stored.rule, first.rule, "the first occurrence is kept");
        assert_eq!(store_in(dir.path()).get("inc-1").unwrap().occurrences, 5);
    }

    #[test]
    fn the_file_is_private_and_holds_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let (i, token) = incident("inc-1");
        store.record(i);
        let path = dir.path().join("incidents.json");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"rule\"") && text.contains("inc-1"));
        assert!(!text.contains(&token) && !text.contains(&token[4..]), "the file holds the secret");
        assert!(text.contains("[REDACTED:"), "the marker is there instead");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no temporary file is left");
    }

    #[test]
    fn a_file_that_cannot_be_understood_is_an_error_and_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("incidents.json");
        fs::write(&path, b"{ not json").unwrap();
        let e = IncidentStore::open(&path, None).err().expect("an error");
        assert!(e.to_string().contains("cannot be used"), "{e}");
        assert_eq!(fs::read(&path).unwrap(), b"{ not json");
        fs::write(&path, br#"{"v":99,"incidents":[]}"#).unwrap();
        assert!(IncidentStore::open(&path, None).err().unwrap().reason.contains("newer"));
    }

    #[test]
    fn a_new_incident_writes_its_audit_record_once_and_the_listener_hears_every_change() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        let writer = Arc::new(
            Writer::open(&log, WriterConfig { device_id: "device-fake".into() }, Arc::new(crate::AuditRedactor), Arc::new(SystemClock)).unwrap(),
        );
        let store = IncidentStore::open(dir.path().join("incidents.json"), Some(writer.clone())).unwrap();
        let changes = Arc::new(AtomicU64::new(0));
        let c = changes.clone();
        store.set_listener(move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        store.record(incident("inc-1").0);
        store.record(incident("inc-1").0);
        store.decide("inc-1", Decision::Confirm, "alice", OffsetDateTime::now_utc()).unwrap();
        assert_eq!(changes.load(Ordering::SeqCst), 3);
        let lines = fs::read_to_string(&log).unwrap();
        assert_eq!(lines.lines().filter(|l| l.contains("\"kind\":\"secret_detected\"")).count(), 1, "{lines}");
        assert!(!lines.contains(&fake_token()));
    }

    #[test]
    fn the_incidents_of_one_result_are_one_write_and_one_change() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let changes = Arc::new(AtomicU64::new(0));
        let seen = changes.clone();
        store.set_listener(move || {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        let of = |ids: std::ops::Range<usize>| ids.map(|n| incident(&format!("inc-{n}")).0.into()).collect::<Vec<Detected>>();
        store.record_all(of(0..100));
        // One of the same result again under its identifier adds its count.
        store.record_all(of(99..101));
        store.record_all(Vec::new());
        assert_eq!((store.len(), changes.load(Ordering::Relaxed)), (101, 2));
        let again = store_in(dir.path());
        assert_eq!((again.len(), again.get("inc-99").unwrap().occurrences), (101, 2));
    }

    #[test]
    fn the_store_keeps_a_bounded_number_the_decided_ones_go_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let one = incident("x").0;
        let of = |ids: std::ops::Range<usize>| ids.map(|n| Incident { id: format!("inc-{n}"), ..one.clone() }.into()).collect::<Vec<Detected>>();
        store.record_all(of(0..MAX_STORED));
        for id in ["inc-5", "inc-7"] {
            store.decide(id, Decision::Dismiss, "alice", OffsetDateTime::now_utc()).unwrap();
        }
        let has = |n: usize| store.get(&format!("inc-{n}")).is_some();
        store.record_all(of(MAX_STORED..MAX_STORED + 1));
        assert_eq!((store.len(), has(0), has(5), has(7)), (MAX_STORED, true, false, true));
        store.record_all(of(MAX_STORED + 1..MAX_STORED + 3));
        assert_eq!((store.len(), has(0), has(1), has(7), has(MAX_STORED + 2)), (MAX_STORED, false, true, false, true));
        assert_eq!(store_in(dir.path()).len(), MAX_STORED);
    }
}
