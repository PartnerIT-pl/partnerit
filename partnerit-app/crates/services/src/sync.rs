//! The window's side of the synchronisation (work package 5.5): the queue of one device, the feeder that puts the audit
//! log, the Beads journals, the knowledge-base change list and the registry of hosts and systems into it, the uploader that sends it to the server, and the status the page shows.
//!
//! One `Arc<Queue>` is shared by the feeder, the uploader and the incident sink (`QueueSink`). The queue directory is
//! `<data directory>/sync/<device id>/queue`, the feeder's cursor file is in `<data directory>/sync/<device id>/feed`.
//! The device id is the one in the login ticket, which the server registered; the audit source uses the same.
//!
//! Start order ([`SyncRun::start`]): the queue is opened, then the feeder is opened (it folds items a crashed run left
//! in the queue into its cursors: this must come before anything is uploaded or pruned, or the folded items would be
//! gone and their sources enqueued a second time), and only then do the two threads start, the feeder's loop and the
//! uploader. Stop order ([`SyncRun::stop`]): the feeder's loop ends, a last pump takes what the audit log gained
//! meanwhile (the services call this after the SSH sessions ended, so their closing records are in it), the uploader is
//! given a short time to send what is waiting while the server answers, then it stops; unsent items stay in the queue
//! for the next login of the same device.
//!
//! The uploader gets its access token from the login: the window's renewal writes the current one to the login's
//! ticket file (`ticket.json` in the data directory, the offline cache of `partnerit-auth`); [`TicketFileTokens`] reads it. There
//! is no second renewal path: when the server refuses the token, the source returns the file's token only if it changed,
//! else it reports that the token has not been renewed yet and the uploader tries again later. No token is logged; the
//! source remembers the last one it gave only to tell a renewed token apart.

use crate::error::ApiError;
use crate::server_deleted::ServerDeletions;
use crate::services::Services;
use partnerit_beads::Beads;
use partnerit_feed::partnerit_kb::Kb;
use partnerit_feed::partnerit_systems::Registry;
use partnerit_feed::{AuditSource, Feeder, QueueSink, Report, Sources, Stop};
use partnerit_secrets::IncidentSink;
use partnerit_sync::{Config as UploadConfig, Control, Event, Halt, HttpTransport, Queue, State, TokenSource, Uploader};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The event that carries the synchronisation status to the page.
pub const EVENT: &str = "sync";
/// How long the feeder's loop waits when nothing is waiting in the sources.
const FEED_INTERVAL: Duration = Duration::from_millis(500);
/// Timeout of one request to the server (the stop of the uploader waits for a request in flight at most this long).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
/// The longest the stop waits for the server to take what is waiting.
const FLUSH_LIMIT: Duration = Duration::from_secs(4);
/// The longest the stop waits for a thread to end.
const JOIN_LIMIT: Duration = Duration::from_secs(8);
/// Warnings kept for the page.
const KEPT_WARNINGS: usize = 20;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn epoch_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The access token of the login, from the file `partnerit-auth` keeps it in.
pub struct TicketFileTokens {
    path: PathBuf,
    last: Mutex<Option<String>>,
}

impl TicketFileTokens {
    pub fn new(data_dir: &Path) -> TicketFileTokens {
        TicketFileTokens { path: data_dir.join("ticket.json"), last: Mutex::new(None) }
    }

    fn read(&self) -> Option<String> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        v.get("access_token").and_then(|t| t.as_str()).filter(|t| !t.is_empty()).map(str::to_string)
    }
}

impl TokenSource for TicketFileTokens {
    fn access_token(&self, fresh: bool) -> Result<String, String> {
        let token = self.read().ok_or_else(|| "there is no login ticket on this workstation".to_string())?;
        let mut last = lock(&self.last);
        if fresh && last.as_deref() == Some(token.as_str()) {
            return Err("the login has not been renewed since the server refused its access token".to_string());
        }
        *last = Some(token.clone());
        Ok(token)
    }
}

/// What the server and the sources reported, kept for the status.
#[derive(Default)]
struct Shared {
    /// Source of the feeder -> what stopped it (its error, in English; never a secret).
    source_errors: BTreeMap<&'static str, String>,
    /// The last warnings of the feeder, in English.
    warnings: Vec<String>,
    /// What the server reported about items (a conflict, a rejected item, a chain break), by kind.
    notices: BTreeMap<&'static str, String>,
    /// The token source had no token the last time.
    token_missing: Option<String>,
    /// The last time the server took anything, kept here because the uploader's own memory restarts with it.
    last_success: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamView {
    pub stream: &'static str,
    pub queued: u64,
    pub acked: u64,
    pub pending: u64,
    pub blocked: bool,
}

/// Something wrong that the page explains in words: `kind` is translated (`sync.problem.<kind>`), `detail` is the
/// library's English text, shown as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub kind: &'static str,
    pub stream: Option<String>,
    pub detail: String,
}

/// The status of the synchronisation as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyncView {
    /// `stopped` (no services), `disabled` (the standalone work mode: nothing is queued or sent; the page hides the
    /// indicator), `up_to_date`, `sending`, `offline`, `halted`, `problem`.
    pub state: &'static str,
    /// With `halted`: `device_revoked`, `user_disabled` or `unauthorized`.
    pub halt: Option<String>,
    /// Items waiting in the queue, all streams.
    pub pending: u64,
    pub streams: Vec<StreamView>,
    /// The last time the server took items, milliseconds since 1970.
    pub last_success_ms: Option<u64>,
    pub problems: Vec<Problem>,
    pub warnings: Vec<String>,
}

impl SyncView {
    pub fn stopped() -> SyncView {
        SyncView { state: "stopped", halt: None, pending: 0, streams: Vec::new(), last_success_ms: None, problems: Vec::new(), warnings: Vec::new() }
    }

    /// The standalone work mode: there is no synchronisation at all.
    pub fn disabled() -> SyncView {
        SyncView { state: "disabled", ..SyncView::stopped() }
    }
}

type Slot = Mutex<Option<JoinHandle<()>>>;

fn join_bounded(slot: &Slot, what: &str) {
    let Some(handle) = lock(slot).take() else { return };
    let end = Instant::now() + JOIN_LIMIT;
    while !handle.is_finished() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(25));
    }
    if handle.is_finished() {
        let _ = handle.join();
    } else {
        eprintln!("[PartnerIT] the {what} did not stop in time");
    }
}

/// The running synchronisation of one login.
pub struct SyncRun {
    queue: Arc<Queue>,
    feeder: Arc<Feeder>,
    /// The sink the incident routes use: the queue first, then the incident store.
    pub sink: Arc<QueueSink>,
    transport: Arc<HttpTransport>,
    tokens: Arc<TicketFileTokens>,
    uploader: Mutex<Arc<Uploader>>,
    shared: Arc<Mutex<Shared>>,
    deletions: Option<ServerDeletions>,
    feed_stop: Stop,
    feed_thread: Slot,
    upload_thread: Slot,
    /// Serialises the restart of the uploader (send now) with the stop.
    turn: Mutex<()>,
    stopped: AtomicBool,
}

pub struct SyncParts<'a> {
    pub data_dir: &'a Path,
    /// The directory name for the device (see `services::file_name_of`).
    pub device_dir: String,
    pub device_id: String,
    pub server_url: String,
    pub audit_path: PathBuf,
    pub beads: Option<Beads>,
    /// Where an incident goes after the queue.
    pub inner_sink: Arc<dyn IncidentSink>,
    /// The knowledge base and the registry of hosts and systems, when they are open: their change lists are the
    /// `kb` and `registry` sources.
    pub kb: Option<Arc<Kb>>,
    pub registry: Option<Arc<Registry>>,
    /// Told about systems that were deleted on the server; `None` without a registry.
    pub deletions: Option<ServerDeletions>,
    /// The device's queue, opened by the caller (it waits for the previous login's handle to be released).
    pub queue: Arc<Queue>,
}

fn uploader_config() -> UploadConfig {
    // The default backoff reaches a minute; a window that was offline should notice the server within a few seconds.
    UploadConfig { backoff_max: Duration::from_secs(10), ..UploadConfig::default() }
}

fn new_uploader(queue: &Arc<Queue>, transport: &Arc<HttpTransport>, tokens: &Arc<TicketFileTokens>, shared: &Arc<Mutex<Shared>>, deletions: &Option<ServerDeletions>) -> Arc<Uploader> {
    let (shared, deletions) = (shared.clone(), deletions.clone());
    Arc::new(Uploader::new(queue.clone(), transport.clone(), tokens.clone(), uploader_config(), move |event| match (event, &deletions) {
        (Event::SystemsDeleted { systems }, Some(d)) => d.deleted(&systems),
        (event, _) => note_event(&shared, event),
    }))
}

fn note_event(shared: &Mutex<Shared>, event: Event) {
    let mut s = lock(shared);
    match event {
        Event::TokenUnavailable { error } => s.token_missing = Some(error),
        Event::Conflict { stream, number, .. } => {
            s.notices.insert("conflict", format!("{stream} item {number} differs from what the server stored under that number"));
        }
        Event::ItemRejected { stream, number, rule } => {
            s.notices.insert("rejected", format!("{stream} item {number}: the server refused its content (rule {rule})"));
        }
        Event::ChainBreak { numbers } => {
            s.notices.insert("chain_break", format!("the server found {} audit record(s) that do not continue the hash chain", numbers.len()));
        }
        Event::Unrepairable { stream, server_acked, .. } => {
            s.notices.insert("unrepairable", format!("{stream}: the server holds up to number {server_acked} and the queue cannot repair it"));
        }
        Event::ItemTooLarge { stream, number } => {
            s.notices.insert("too_large", format!("{stream} item {number} is larger than the server accepts"));
        }
        Event::BatchRefused { stream, status, code, .. } => {
            s.notices.insert("refused", format!("{stream}: the server refused a batch ({status} {code})"));
        }
        Event::Offline { .. } | Event::Online | Event::Halted(_) | Event::SystemsDeleted { .. } => {}
    }
}

fn note_report(shared: &Mutex<Shared>, report: &Report) {
    let mut s = lock(shared);
    s.source_errors.clear();
    for (source, error) in report.errors() {
        let name = match source {
            partnerit_feed::Source::Audit => "audit",
            partnerit_feed::Source::Beads => "beads",
            partnerit_feed::Source::Kb => "kb",
            partnerit_feed::Source::Registry => "registry",
        };
        s.source_errors.insert(name, error.to_string());
    }
    for w in report.warnings() {
        // A pruned journal is routine maintenance after an acknowledgement, not something for the user to act on.
        if matches!(w, partnerit_feed::Warning::JournalPruned { .. }) {
            continue;
        }
        let text = w.to_string();
        if !s.warnings.contains(&text) {
            if s.warnings.len() >= KEPT_WARNINGS {
                s.warnings.remove(0);
            }
            s.warnings.push(text);
        }
    }
}

fn kb_to_send<T>(kb: Option<T>, registry_open: bool) -> Option<T> {
    if kb.is_some() && !registry_open {
        eprintln!("[PartnerIT] the registry of hosts and systems is not open: the knowledge base is not sent to the server until it is");
    }
    kb.filter(|_| registry_open)
}

impl SyncRun {
    /// Opens the feeder (before anything is uploaded) and starts the two threads.
    pub fn start(parts: SyncParts<'_>) -> Result<Arc<SyncRun>, String> {
        let queue = parts.queue;
        let dir = parts.data_dir.join("sync").join(&parts.device_dir);
        // The registry says which records are clusters and cloud accounts, and their facts wait until the server knows
        // those kinds (job-iwj4.4). Without it nothing tells them from hosts, so the knowledge base waits as well.
        let kb = kb_to_send(parts.kb, parts.registry.is_some());
        let sources = Sources { audit: Some(AuditSource { path: parts.audit_path, device_id: parts.device_id }), beads: parts.beads, kb, registry: parts.registry };
        // Before the uploader exists: a restart folds the items a crashed run left in the queue into the cursors.
        let feeder = Arc::new(Feeder::open(dir.join("feed"), queue.clone(), sources).map_err(|e| format!("the feeder could not be opened: {e}"))?);
        let transport = Arc::new(HttpTransport::new(&parts.server_url, REQUEST_TIMEOUT).map_err(|e| format!("the connection to the server could not be prepared: {e}"))?);
        let tokens = Arc::new(TicketFileTokens::new(parts.data_dir));
        let shared = Arc::new(Mutex::new(Shared::default()));
        let sink = Arc::new(QueueSink::new(queue.clone(), parts.inner_sink));
        let uploader = new_uploader(&queue, &transport, &tokens, &shared, &parts.deletions);
        let run = Arc::new(SyncRun {
            queue,
            feeder,
            sink,
            transport,
            tokens,
            uploader: Mutex::new(uploader),
            shared,
            deletions: parts.deletions,
            feed_stop: Stop::new(),
            feed_thread: Mutex::new(None),
            upload_thread: Mutex::new(None),
            turn: Mutex::new(()),
            stopped: AtomicBool::new(false),
        });
        *lock(&run.feed_thread) = Some(run.spawn_feeder());
        *lock(&run.upload_thread) = Some(run.spawn_uploader());
        Ok(run)
    }

    fn spawn_feeder(&self) -> JoinHandle<()> {
        let feeder = self.feeder.clone();
        let stop = self.feed_stop.clone();
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            while !stop.is_stopped() {
                let report = feeder.pump_all();
                note_report(&shared, &report);
                if report.more() && report.errors().is_empty() {
                    continue;
                }
                let until = Instant::now() + FEED_INTERVAL;
                while Instant::now() < until && !stop.is_stopped() {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        })
    }

    fn spawn_uploader(&self) -> JoinHandle<()> {
        let uploader = lock(&self.uploader).clone();
        std::thread::spawn(move || {
            let _ = uploader.run();
        })
    }

    fn uploader(&self) -> Arc<Uploader> {
        lock(&self.uploader).clone()
    }

    /// The status for the page.
    pub fn view(&self) -> SyncView {
        let Ok(status) = self.uploader().status() else {
            return SyncView { problems: vec![Problem { kind: "queue", stream: None, detail: "the queue could not be read".into() }], ..SyncView::stopped() };
        };
        let mut shared = lock(&self.shared);
        if let Some(t) = status.streams.iter().filter_map(|s| s.last_success).max() {
            if shared.last_success.is_none_or(|old| t > old) {
                shared.last_success = Some(t);
            }
        }
        let pending = status.streams.iter().map(|s| s.pending).sum();
        let mut problems = Vec::new();
        for (source, text) in &shared.source_errors {
            problems.push(Problem { kind: "source", stream: Some((*source).to_string()), detail: text.clone() });
        }
        for s in status.streams.iter().filter(|s| s.blocked) {
            problems.push(Problem { kind: "blocked", stream: Some(s.stream.as_str().to_string()), detail: s.last_error.clone().unwrap_or_default() });
        }
        for (kind, text) in &shared.notices {
            problems.push(Problem { kind, stream: None, detail: text.clone() });
        }
        if let Some(t) = &shared.token_missing {
            if status.streams.iter().any(|s| s.last_error.is_some()) {
                problems.push(Problem { kind: "token", stream: None, detail: t.clone() });
            }
        }
        let failures = self.sink.failure_count();
        if failures > 0 {
            problems.push(Problem { kind: "incident_queue", stream: Some("incidents".into()), detail: format!("{failures} incident item(s) could not be put into the queue") });
        }
        let (state, halt) = match &status.state {
            State::Halted(h) => (
                "halted",
                Some(match h {
                    Halt::DeviceRevoked => "device_revoked".to_string(),
                    Halt::UserDisabled => "user_disabled".to_string(),
                    Halt::Unauthorized { .. } => "unauthorized".to_string(),
                }),
            ),
            State::Offline => ("offline", None),
            _ if !problems.is_empty() => ("problem", None),
            _ if pending > 0 => ("sending", None),
            _ => ("up_to_date", None),
        };
        SyncView {
            state,
            halt,
            pending,
            streams: status
                .streams
                .iter()
                .map(|s| StreamView { stream: s.stream.as_str(), queued: s.queued, acked: s.acked, pending: s.pending, blocked: s.blocked })
                .collect(),
            last_success_ms: shared.last_success.map(epoch_ms),
            problems,
            warnings: shared.warnings.clone(),
        }
    }

    /// Takes what the sources hold now and, when the uploader is waiting out an offline or halted state, starts it again
    /// at once.
    pub fn send_now(&self) {
        let report = self.feeder.pump_all();
        note_report(&self.shared, &report);
        let _turn = lock(&self.turn);
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        let waiting = matches!(self.uploader().status().map(|s| s.state), Ok(State::Offline | State::Halted(_)));
        if waiting {
            self.uploader().control().stop();
            join_bounded(&self.upload_thread, "uploader");
            *lock(&self.uploader) = new_uploader(&self.queue, &self.transport, &self.tokens, &self.shared, &self.deletions);
            *lock(&self.upload_thread) = Some(self.spawn_uploader());
        }
    }

    /// The last bytes: see the module documentation.
    pub fn stop(&self) {
        let _turn = lock(&self.turn);
        self.stopped.store(true, Ordering::SeqCst);
        self.feed_stop.stop();
        join_bounded(&self.feed_thread, "feeder");
        let report = self.feeder.pump_all();
        note_report(&self.shared, &report);
        let end = Instant::now() + FLUSH_LIMIT;
        while Instant::now() < end {
            let view = self.view();
            if view.pending == 0 || matches!(view.state, "offline" | "halted") || !view.problems.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let control: Control = self.uploader().control();
        control.stop();
        join_bounded(&self.upload_thread, "uploader");
    }
}

// ---- commands of the page

/// The status of the synchronisation (the page reads it once, then follows `sync`).
pub fn sync_status(services: &Arc<Services>) -> Result<SyncView, ApiError> {
    let r = services.require_login()?;
    Ok(r.sync_view())
}

/// "Send now": the sources are read at once and a waiting uploader tries again.
pub async fn sync_send_now(services: &Arc<Services>) -> Result<SyncView, ApiError> {
    let r = services.require_login()?;
    let Some(sync) = r.sync_run() else { return Ok(r.sync_view()) };
    let run = sync.clone();
    crate::rt::spawn_blocking(move || run.send_now()).await.map_err(|_| ApiError::new("unknown"))?;
    let view = r.sync_view();
    crate::ui::emit(&**services.ui(), EVENT, view.clone());
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_the_registry_the_knowledge_base_waits() {
        assert_eq!(kb_to_send(Some("kb"), true), Some("kb"));
        assert_eq!(kb_to_send(Some("kb"), false), None, "a cluster's facts could not be told from a host's");
        assert_eq!(kb_to_send(None::<&str>, true), None);
    }
}
