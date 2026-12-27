//! The feeder: owns the cursors and pumps the sources into the queue.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use partnerit_beads::Beads;
use partnerit_kb::Kb;
use partnerit_systems::Registry;
use partnerit_sync::{Queue, Stream};
use serde_json::Value;

use crate::{
    audit::{self, AuditSource},
    beads,
    cursor::{Cursors, ListCursor},
    error::{Error, Result, Warning},
    kb, registry,
};

/// The sources the application has. A source that is `None` is not pumped (and not reported).
#[derive(Default)]
pub struct Sources {
    pub audit: Option<AuditSource>,
    pub beads: Option<Beads>,
    pub kb: Option<Arc<Kb>>,
    /// The registry of hosts and systems. The knowledge base names its records only by their id, so without the registry
    /// the changes of `kb` about clusters and accounts cannot be told from those about hosts: a caller that has a
    /// registry and could not open it must leave `kb` out too while [`Config::hold_other_kinds`] is on.
    pub registry: Option<Arc<Registry>>,
}

/// Bounds of one pump call: the most items one source enqueues per call (for Beads, per database). A source with
/// more waiting reports `more`, and [`Feeder::run`] calls again at once.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub audit_batch: usize,
    pub beads_batch: usize,
    pub kb_batch: usize,
    pub registry_batch: usize,
    /// Keep back what is about clusters and cloud accounts (their records, placements, scopes and marks in the registry;
    /// their facts, notes and documents in the knowledge base). Off by default since the server folds these kinds (package
    /// 3b, job-iwj4.8): it is for a core that must not send them (a test, or a core pointed at a server that predates them: such a
    /// server keeps the items and folds them after its upgrade, so holding is not needed for that either). What is
    /// kept back is remembered in the cursor file and is sent by the first feeder that is opened with `false`, so a core that
    /// held them before this default changed sends them with its next start and nobody has to do anything else.
    pub hold_other_kinds: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { audit_batch: 200, beads_batch: 200, kb_batch: 200, registry_batch: 200, hold_other_kinds: false }
    }
}

/// The sources a feeder pumps (the fourth, the incidents, is [`crate::QueueSink`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Audit,
    Beads,
    Kb,
    Registry,
}

/// What one pump of one source did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceReport {
    /// Items put into the queue.
    pub enqueued: u64,
    pub warnings: Vec<Warning>,
    /// What stopped the source. The items before it are in the queue and recorded.
    pub error: Option<Error>,
    /// The batch limit stopped the source: call again.
    pub more: bool,
    pub(crate) last_number: u64,
}

/// What one [`Feeder::pump_all`] did; `None` for a source the feeder does not have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub audit: Option<SourceReport>,
    pub beads: Option<SourceReport>,
    pub kb: Option<SourceReport>,
    pub registry: Option<SourceReport>,
}

impl Report {
    pub fn enqueued(&self) -> u64 {
        self.parts().map(|r| r.enqueued).sum()
    }

    pub fn more(&self) -> bool {
        self.parts().any(|r| r.more)
    }

    pub fn errors(&self) -> Vec<(Source, &Error)> {
        [(Source::Audit, &self.audit), (Source::Beads, &self.beads), (Source::Kb, &self.kb), (Source::Registry, &self.registry)]
            .into_iter()
            .filter_map(|(s, r)| r.as_ref().and_then(|r| r.error.as_ref()).map(|e| (s, e)))
            .collect()
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Warning> {
        self.parts().flat_map(|r| r.warnings.iter())
    }

    fn parts(&self) -> impl Iterator<Item = &SourceReport> {
        [&self.audit, &self.beads, &self.kb, &self.registry].into_iter().flatten()
    }
}

/// Stops [`Feeder::run`] from another thread.
#[derive(Clone, Default)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    pub fn new() -> Stop {
        Stop::default()
    }

    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

type CrashHook = Box<dyn Fn(Source) -> bool + Send + Sync>;

pub struct Feeder {
    dir: PathBuf,
    queue: Arc<Queue>,
    sources: Sources,
    config: Config,
    cursors: Mutex<Cursors>,
    /// Warnings of the start (items found in the queue), given out with the first report of their source.
    startup: Mutex<Vec<(Source, Warning)>>,
    /// Sources whose items were pruned from the queue before the fold (see [`Error::PrunedBeforeFold`]): they enqueue
    /// nothing and report the error on every pump.
    blocked: Vec<(Source, Error)>,
    crash_hook: Mutex<Option<CrashHook>>,
    /// The queue number of the `beads` stream up to which the acknowledged journal records were pruned (this run only:
    /// after a restart the retained acknowledged items are folded again, which prunes nothing that is not due).
    beads_pruned: Mutex<u64>,
}

impl Feeder {
    /// Opens the feeder with its state in `dir` (created). It reads the cursor file and then moves the cursors over
    /// every item that the queue holds beyond what the cursors record: those were enqueued by a run that ended before
    /// it could write the cursor file, and enqueuing them again would store them twice on the server.
    ///
    /// The feeder must be the only producer of the `audit`, `beads`, `kb` and `registry` streams of the queue.
    pub fn open(dir: impl AsRef<Path>, queue: Arc<Queue>, sources: Sources) -> Result<Feeder> {
        Feeder::open_with(dir, queue, sources, Config::default())
    }

    pub fn open_with(dir: impl AsRef<Path>, queue: Arc<Queue>, sources: Sources, config: Config) -> Result<Feeder> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let mut cursors = Cursors::load(&dir)?;
        let mut startup = Vec::new();
        let before = cursors.clone();
        let blocked = reconcile(&queue, &mut cursors, &mut startup)?;
        if cursors != before {
            cursors.store(&dir)?;
        }
        Ok(Feeder { dir, queue, sources, config, cursors: Mutex::new(cursors), startup: Mutex::new(startup), blocked, crash_hook: Mutex::new(None), beads_pruned: Mutex::new(0) })
    }

    pub fn queue(&self) -> &Arc<Queue> {
        &self.queue
    }

    /// For tests: `hook(source)` is called after a source enqueued its items and before the cursor file is written.
    /// When it returns `true`, the pump ends as if the process had died there: the cursors in memory and in the file
    /// stay as they were, and the pump returns [`Error::Injected`]. A hook may also end the process.
    #[doc(hidden)]
    pub fn set_crash_hook(&self, hook: impl Fn(Source) -> bool + Send + Sync + 'static) {
        *self.crash_hook.lock().unwrap_or_else(|p| p.into_inner()) = Some(Box::new(hook));
    }

    fn pump(&self, source: Source) -> Option<SourceReport> {
        let present = match source {
            Source::Audit => self.sources.audit.is_some(),
            Source::Beads => self.sources.beads.is_some(),
            Source::Kb => self.sources.kb.is_some(),
            Source::Registry => self.sources.registry.is_some(),
        };
        if let Some((_, e)) = self.blocked.iter().find(|(s, _)| *s == source) {
            return present.then(|| SourceReport { error: Some(e.clone()), ..SourceReport::default() });
        }
        let mut cursors = self.cursors.lock().unwrap_or_else(|p| p.into_inner());
        let saved = cursors.clone();
        let mut rep = SourceReport::default();
        match source {
            Source::Audit => audit::pump(&self.queue, self.sources.audit.as_ref()?, &mut cursors.audit, self.config.audit_batch, &mut rep),
            Source::Beads => {
                let mut pruned = self.beads_pruned.lock().unwrap_or_else(|p| p.into_inner());
                let gone = self.sources.registry.as_ref().map(|r| r.deleted_on_server()).unwrap_or_default();
                beads::pump(&self.queue, self.sources.beads.as_ref()?, &gone, &mut cursors.beads, self.config.beads_batch, &mut pruned, &mut rep)
            }
            Source::Kb => kb::pump(&self.queue, self.sources.kb.as_ref()?, self.sources.registry.as_ref(), &mut cursors.kb, self.config.kb_batch, self.config.hold_other_kinds, &mut rep),
            Source::Registry => registry::pump(&self.queue, self.sources.registry.as_ref()?, &mut cursors.registry, self.config.registry_batch, self.config.hold_other_kinds, &mut rep),
        }
        let crash = self.crash_hook.lock().unwrap_or_else(|p| p.into_inner()).as_ref().is_some_and(|h| rep.enqueued > 0 && h(source));
        if crash {
            *cursors = saved;
            rep.error = Some(Error::Injected);
            return Some(rep);
        }
        // Whatever was enqueued is recorded, also when the source stopped on an error halfway.
        if *cursors != saved {
            if let Err(e) = cursors.store(&self.dir) {
                rep.error.get_or_insert(e);
            }
        }
        let mut startup = self.startup.lock().unwrap_or_else(|p| p.into_inner());
        let (mine, rest): (Vec<_>, Vec<_>) = startup.drain(..).partition(|(s, _)| *s == source);
        *startup = rest;
        rep.warnings.splice(0..0, mine.into_iter().map(|(_, w)| w));
        Some(rep)
    }

    /// Enqueues the audit records after the cursor (at most one batch). `None`: no audit source.
    pub fn pump_audit(&self) -> Option<SourceReport> {
        self.pump(Source::Audit)
    }

    /// Enqueues the journal events (or full exports) of the Beads databases (at most one batch each).
    pub fn pump_beads(&self) -> Option<SourceReport> {
        self.pump(Source::Beads)
    }

    /// Enqueues the knowledge-base changes after the cursor (at most one batch).
    pub fn pump_kb(&self) -> Option<SourceReport> {
        self.pump(Source::Kb)
    }

    /// Enqueues the registry changes after the cursor (at most one batch).
    pub fn pump_registry(&self) -> Option<SourceReport> {
        self.pump(Source::Registry)
    }

    /// One pump of every source. A source that fails does not stop the others.
    pub fn pump_all(&self) -> Report {
        Report { audit: self.pump_audit(), beads: self.pump_beads(), kb: self.pump_kb(), registry: self.pump_registry() }
    }

    /// Pumps until `stop`: at once again while a source has more, else after `interval`. `on_report` sees every
    /// report that did something or found something (items, warnings or errors).
    pub fn run(&self, interval: Duration, stop: &Stop, mut on_report: impl FnMut(&Report)) {
        while !stop.is_stopped() {
            let report = self.pump_all();
            if report.enqueued() > 0 || report.warnings().next().is_some() || !report.errors().is_empty() {
                on_report(&report);
            }
            if report.more() && report.errors().is_empty() {
                continue;
            }
            let until = Instant::now() + interval;
            while Instant::now() < until && !stop.is_stopped() {
                thread::sleep(Duration::from_millis(50).min(interval));
            }
        }
    }
}

const FOLD_PAGE: usize = 500;

/// Folds the queue items beyond `cursors.*.queued` into the cursors. A stream whose items beyond the cursor are no
/// longer all in the queue (pruned after the upload) is returned as blocked, with its cursor left as it was: the
/// folded identity is unknown, so feeding it could enqueue the source's items a second time.
fn reconcile(queue: &Queue, cursors: &mut Cursors, startup: &mut Vec<(Source, Warning)>) -> Result<Vec<(Source, Error)>> {
    let mut blocked = Vec::new();
    for (stream, source) in [(Stream::Audit, Source::Audit), (Stream::Beads, Source::Beads), (Stream::Kb, Source::Kb), (Stream::Registry, Source::Registry)] {
        let recorded = match source {
            Source::Audit => cursors.audit.queued,
            Source::Beads => cursors.beads.queued,
            Source::Kb => cursors.kb.queued,
            Source::Registry => cursors.registry.queued,
        };
        let queued = queue.counts_of(stream)?.queued;
        if queued < recorded {
            return Err(Error::QueueReplaced { stream: stream.as_str(), queued, recorded });
        }
        let mut at = recorded;
        let mut folded = 0u64;
        let mut work = cursors.clone();
        let mut pruned = None;
        while at < queued {
            let page = queue.items_after(stream, at, FOLD_PAGE)?;
            // Numbers are consecutive, so a first item that is not `at + 1` (or no item at all) means the ones in
            // between were pruned (acknowledged and kept past the retention) before they could be read.
            if page.first().map(|i| i.number) != Some(at + 1) {
                pruned = Some(page.first().map(|i| i.number));
                break;
            }
            for item in page {
                at = item.number;
                folded += 1;
                let Ok(payload) = serde_json::from_str::<Value>(&item.payload) else { continue };
                match source {
                    Source::Audit => fold_audit(&mut work, &payload),
                    Source::Beads => beads::fold(&mut work.beads, &payload),
                    Source::Kb => {
                        if let Some(seq) = payload.get("seq").and_then(Value::as_u64) {
                            work.kb.sent(seq);
                        }
                    }
                    Source::Registry => {
                        if let Some(seq) = payload.get("seq").and_then(Value::as_u64) {
                            work.registry.sent(seq);
                        }
                    }
                }
            }
        }
        if let Some(oldest) = pruned {
            blocked.push((source, Error::PrunedBeforeFold { stream: stream.as_str(), recorded, oldest }));
            continue;
        }
        match source {
            Source::Audit => work.audit.queued = queued,
            Source::Beads => work.beads.queued = queued,
            Source::Kb => work.kb.queued = queued,
            Source::Registry => work.registry.queued = queued,
        }
        *cursors = work;
        if folded > 0 {
            startup.push((source, Warning::Recovered { stream: stream.as_str(), items: folded }));
        }
    }
    Ok(blocked)
}

fn fold_audit(cursors: &mut Cursors, payload: &Value) {
    let (Some(seq), Some(hash)) = (payload.get("seq").and_then(Value::as_u64), payload.get("hash").and_then(Value::as_str)) else { return };
    if seq > cursors.audit.seq {
        cursors.audit.seq = seq;
        cursors.audit.hash = Some(hash.to_string());
        // `offset` stays where it was: reading starts there and passes over the records up to `seq`.
    }
}
