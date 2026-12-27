//! The periodic refresh of the systems this core's hosts are attached to (job-4lj.76), and of the workspaces of the
//! organisation (design `workspaces.md`, section 3.6).
//!
//! Each pass asks the server for the workspaces first ([`partnerit_feed::refresh_workspaces`]; it needs no attached system, and
//! an older server answers 404, which is not a failure), then for the systems. When the download changed the tree or the
//! workspace of a system, the page is told once (`workspaces-changed`, `workspaces.rs`); a pass that finds nothing new sends
//! nothing.
//!
//! An attach (`registry_attach_host`) copies what the server knows into this core once: the cores that reached the machine
//! (`reachable_from`), the facts and notes of its other collectors and the agents' facts of other cores. Later changes
//! reach this core only when something downloads the system again, so a connection another core made after the attach, or
//! a fact an agent recorded there, stayed invisible until a new attach. This task repeats the download for every system
//! that has a local host placed in it ([`partnerit_feed::refresh_system`]: one request per system, idempotent, nothing
//! uploaded again).
//!
//! Where it lives: in the services of one login, next to the synchronisation, started with it and ended with it. It
//! therefore runs only in the server work mode (the standalone mode has no server), only while somebody is logged in (the
//! token is the login's ticket; the services end with the login) and only when the synchronisation started (the server
//! address is known and the login has a device).
//!
//! When it runs: not at once (a login starts many things, and the first pass of every core of an organisation would
//! land on the server in the same minute): the first pass comes [`Schedule::first`] after the start plus a
//! delay derived from the device identifier, so cores that start together do not stay together. Then every
//! [`Schedule::interval`]. The data is advisory and changes slowly (a connection from another core, an agent's note), so
//! ten minutes is a cheap compromise. The systems of one pass are asked [`Schedule::spacing`] apart. An answer that means
//! the server cannot be asked now (offline, no token, a refusal) ends the pass at once and doubles the wait up to
//! [`Schedule::max`]; the first success brings it back to the interval. A refusal about one system (the server dropped
//! it, its description fails a check) does not slow the others and is logged once per message.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use partnerit_feed::partnerit_kb::Kb;
use partnerit_feed::partnerit_systems::Registry;
use partnerit_feed::{refresh_system, refresh_workspaces, AttachError};
use partnerit_sync::{RegistryClient, TokenSource};

use crate::rt;
use crate::services::Services;
use crate::sync::TicketFileTokens;

/// The timing of the refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// The wait before the first pass, to which a share of [`Schedule::jitter`] is added.
    pub first: Duration,
    /// The longest extra wait before the first pass.
    pub jitter: Duration,
    /// The wait between passes while the server answers.
    pub interval: Duration,
    /// The longest wait after failures.
    pub max: Duration,
    /// The pause between two systems of one pass.
    pub spacing: Duration,
}

impl Schedule {
    pub const DEFAULT: Schedule = Schedule {
        first: Duration::from_secs(120),
        jitter: Duration::from_secs(60),
        interval: Duration::from_secs(600),
        max: Duration::from_secs(3600),
        spacing: Duration::from_secs(2),
    };

    /// The wait before the first pass for the device: [`Schedule::first`] plus a share of [`Schedule::jitter`] that
    /// depends on the device identifier only, so a restart does not move it.
    pub fn first_wait(&self, device: &str) -> Duration {
        // FNV-1a: a fixed hash, not the process's random one.
        let mut h: u64 = 0xcbf29ce484222325;
        for b in device.bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
        }
        let ms = self.jitter.as_millis() as u64;
        self.first + Duration::from_millis(if ms == 0 { 0 } else { h % ms })
    }

    /// The wait after a pass that went from `current`: the interval after a success, else twice the wait, at most
    /// [`Schedule::max`] and at least the interval.
    pub fn next_wait(&self, current: Duration, ok: bool) -> Duration {
        if ok {
            self.interval
        } else {
            current.saturating_mul(2).clamp(self.interval, self.max.max(self.interval))
        }
    }
}

/// The wait before the first pass and between two passes of a test core (`serve --test-login-tuning refresh=<seconds>`).
#[cfg(feature = "test-driver")]
static TEST_INTERVAL: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();

#[cfg(feature = "test-driver")]
pub fn set_test_interval(interval: Duration) {
    let _ = TEST_INTERVAL.set(interval);
}

/// The schedule of this core: [`Schedule::DEFAULT`], unless a test core was given its own interval.
fn schedule() -> Schedule {
    #[cfg(feature = "test-driver")]
    if let Some(interval) = TEST_INTERVAL.get() {
        return Schedule { first: *interval, jitter: Duration::ZERO, interval: *interval, max: *interval, spacing: Duration::ZERO };
    }
    Schedule::DEFAULT
}

/// What a pass found out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pass {
    /// The server could be asked (a refusal about one system does not change this).
    pub ok: bool,
    /// Systems that were refreshed.
    pub systems: usize,
    /// Facts, notes and agents' facts new to this core.
    pub added: usize,
    /// Messages not logged before.
    pub messages: Vec<String>,
    /// The workspaces of the organisation that the server gave changed something here: the page is told
    /// ([`crate::workspaces::EVENT`]).
    pub workspaces_changed: bool,
    /// Systems the server says were deleted there: `(system, deleted_at)`.
    pub deleted: Vec<(String, String)>,
    /// Systems that were marked so and that the server has again.
    pub back: Vec<String>,
}

const OFFLINE: &str = "the server cannot be asked now";

/// One pass over the systems that have a local host: the blocking work of the task, also called by the tests.
/// `cancel` is checked between systems; `logged` holds the messages already logged.
#[allow(clippy::too_many_arguments)]
pub fn pass(client: &RegistryClient, tokens: &dyn TokenSource, registry: &Registry, kb: &Kb, by: &str, spacing: Duration, cancel: &AtomicBool, logged: &mut BTreeSet<String>) -> Pass {
    let mut systems: BTreeSet<String> = registry.hosts().into_iter().flat_map(|h| h.systems).map(|s| s.to_ascii_lowercase()).collect();
    // A copy of a system that was deleted on the server is asked about without a host too: the server may have it again.
    systems.extend(registry.deleted_on_server());
    let mut result = Pass { ok: true, systems: 0, added: 0, messages: Vec::new(), workspaces_changed: false, deleted: Vec::new(), back: Vec::new() };
    let mut note = |result: &mut Pass, m: String| {
        if logged.insert(m.clone()) {
            result.messages.push(m);
        }
    };
    // The workspaces first, also when no system is attached: the tree is the organisation's, and a system that arrives later
    // finds its place at once. An older server has none and answers 404, which is not a failure.
    match refresh_workspaces(client, tokens, registry) {
        Ok(changed) => result.workspaces_changed = changed,
        Err(AttachError::NotKnownNow(reason)) => {
            result.ok = false;
            note(&mut result, format!("{OFFLINE}: {reason}"));
            return result;
        }
        Err(other) => note(&mut result, format!("workspaces: {other}")),
    }
    for (n, system) in systems.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        if n > 0 {
            std::thread::sleep(spacing);
        }
        match refresh_system(client, tokens, registry, kb, system, by) {
            Ok(r) => {
                result.systems += 1;
                result.added += r.added;
                if r.back {
                    result.back.push(system.clone());
                }
            }
            // A system of this registry that the server does not hold (made here, not yet synchronised, or dropped).
            Err(AttachError::UnknownSystem(_)) => {}
            Err(AttachError::DeletedOnServer { system, deleted_at }) => result.deleted.push((system, deleted_at)),
            Err(AttachError::NotKnownNow(reason)) => {
                result.ok = false;
                note(&mut result, format!("{OFFLINE}: {reason}"));
                break;
            }
            Err(other) => note(&mut result, format!("system {system}: {other}")),
        }
    }
    if result.ok {
        // A success ends a series of failures: the next failure is worth a line again.
        logged.retain(|m| !m.starts_with(OFFLINE));
    }
    result
}

/// The loop: waits, runs `step`, applies the schedule. Returns only when the task is aborted.
pub async fn run<F, Fut>(schedule: Schedule, device: &str, mut step: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Pass>,
{
    let mut wait = schedule.first_wait(device);
    loop {
        tokio::time::sleep(wait).await;
        let result = step().await;
        for m in &result.messages {
            eprintln!("[PartnerIT] registry refresh: {m}");
        }
        wait = schedule.next_wait(wait, result.ok);
    }
}

/// The registry's client, made and dropped off the runtime's threads. `RegistryClient` is a blocking HTTP client
/// with a runtime of its own, and tokio refuses to make or drop a runtime on a thread that runs async tasks: the
/// refresh starts from the login's async handler and its task is dropped when the services end.
struct OffRuntime(Option<RegistryClient>);

impl OffRuntime {
    fn make(url: String) -> Result<OffRuntime, partnerit_sync::TransportError> {
        std::thread::spawn(move || RegistryClient::new(&url, partnerit_feed::REMOTE_TIMEOUT))
            .join()
            .unwrap_or_else(|_| Err(partnerit_sync::TransportError::Network("the HTTP client could not be created".into())))
            .map(|c| OffRuntime(Some(c)))
    }
}

impl std::ops::Deref for OffRuntime {
    type Target = RegistryClient;
    fn deref(&self) -> &RegistryClient {
        self.0.as_ref().expect("the client is present until the drop")
    }
}

impl Drop for OffRuntime {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            std::thread::spawn(move || drop(client));
        }
    }
}

/// Sets the flag when the task is dropped (the services ended), so a pass in progress stops between two systems.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Starts the refresh for the login of `services`; `None` where it does not apply (the standalone work mode, no server
/// address, no client). The caller aborts the task when the services end.
pub fn start(services: &Services, deletions: crate::server_deleted::ServerDeletions, kb: Arc<Kb>, device: &str) -> Option<tokio::task::JoinHandle<()>> {
    if services.is_standalone() {
        return None;
    }
    let url = services.server_url()?;
    let client = match OffRuntime::make(url) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("[PartnerIT] the registry refresh did not start: {e}");
            return None;
        }
    };
    let tokens = Arc::new(TicketFileTokens::new(services.data_dir()));
    let by = services.user_label();
    let device = device.to_string();
    let ui = services.ui().clone();
    let registry = deletions.registry.clone();
    let schedule = schedule();
    Some(rt::spawn(async move {
        let cancel = Arc::new(AtomicBool::new(false));
        let _guard = CancelOnDrop(cancel.clone());
        let logged = Arc::new(Mutex::new(BTreeSet::new()));
        run(schedule, &device, || {
            let (client, tokens, registry, kb, by, cancel, logged, ui, deletions) = (client.clone(), tokens.clone(), registry.clone(), kb.clone(), by.clone(), cancel.clone(), logged.clone(), ui.clone(), deletions.clone());
            async move {
                let blocking = rt::spawn_blocking(move || {
                    let mut seen = logged.lock().unwrap_or_else(|p| p.into_inner());
                    let result = pass(&client, &*tokens, &registry, &kb, &by, schedule.spacing, &cancel, &mut seen);
                    deletions.deleted(&result.deleted);
                    result.back.iter().for_each(|s| deletions.back(s));
                    result
                });
                let result = blocking.await.unwrap_or(Pass { ok: true, systems: 0, added: 0, messages: Vec::new(), workspaces_changed: false, deleted: Vec::new(), back: Vec::new() });
                if result.workspaces_changed {
                    crate::ui::emit(&*ui, crate::workspaces::EVENT, ());
                }
                result
            }
        })
        .await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The login's handler starts the refresh on a runtime thread and the services' end drops it there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_client_is_made_and_dropped_on_a_runtime_thread() {
        let client = OffRuntime::make("http://127.0.0.1:9".into()).expect("a client");
        let task = tokio::spawn(async move {
            let _held = Arc::new(client);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    use std::sync::atomic::AtomicUsize;

    const FAST: Schedule = Schedule {
        first: Duration::from_millis(10),
        jitter: Duration::from_millis(0),
        interval: Duration::from_millis(20),
        max: Duration::from_millis(80),
        spacing: Duration::from_millis(0),
    };

    struct Token;
    impl TokenSource for Token {
        fn access_token(&self, _fresh: bool) -> Result<String, String> {
            Ok("test-only-fake-access".into())
        }
    }

    #[test]
    fn the_first_pass_waits_and_the_device_moves_it_within_the_jitter() {
        let s = Schedule::DEFAULT;
        let a = s.first_wait("device-a");
        let b = s.first_wait("device-b");
        assert!(a >= s.first && a < s.first + s.jitter && b >= s.first && b < s.first + s.jitter);
        assert_ne!(a, b, "two devices do not start together");
        assert_eq!(a, s.first_wait("device-a"), "the same device always gets the same wait");
    }

    #[test]
    fn failures_double_the_wait_up_to_the_maximum_and_a_success_resets_it() {
        let s = Schedule::DEFAULT;
        let mut w = s.interval;
        let mut seen = Vec::new();
        for _ in 0..5 {
            w = s.next_wait(w, false);
            seen.push(w.as_secs());
        }
        assert_eq!(seen, [1200, 2400, 3600, 3600, 3600]);
        assert_eq!(s.next_wait(w, true), s.interval);
        assert_eq!(s.next_wait(Duration::from_secs(1), false), s.interval, "never below the interval");
    }

    #[tokio::test]
    async fn the_loop_waits_runs_and_backs_off_after_a_failure() {
        let calls = Arc::new(AtomicUsize::new(0));
        let times = Arc::new(Mutex::new(Vec::new()));
        let start = std::time::Instant::now();
        let (c, t) = (calls.clone(), times.clone());
        let task = tokio::spawn(run(FAST, "device-x", move || {
            let (c, t) = (c.clone(), t.clone());
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst);
                t.lock().unwrap().push(start.elapsed());
                // Two failures, then success.
                Pass { ok: n >= 2, systems: 0, added: 0, messages: Vec::new(), workspaces_changed: false, deleted: Vec::new(), back: Vec::new() }
            }
        }));
        tokio::time::sleep(Duration::from_millis(400)).await;
        task.abort();
        let t = times.lock().unwrap().clone();
        assert!(t.len() >= 4, "{t:?}");
        assert!(t[0] >= Duration::from_millis(10), "the first pass is not immediate: {t:?}");
        // Waits: 10 ms first; after the failure 20 (twice, not below the interval), then 40, then the interval after the success.
        assert!(t[1] - t[0] >= Duration::from_millis(20), "{t:?}");
        assert!(t[2] - t[1] >= Duration::from_millis(40), "{t:?}");
        assert!(t[3] - t[2] >= Duration::from_millis(20) && t[3] - t[2] < Duration::from_millis(60), "after a success the wait is the interval again: {t:?}");
    }

    #[test]
    fn an_unreachable_server_ends_the_pass_with_one_message_and_logs_it_once() {
        use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:Zm9vYmFyYmF6cXV4ZmFrZWZpbmdlcnByaW50MDAwMDE").unwrap();
        let host = match registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() {
            Observation::New { host } => host,
            o => panic!("{o:?}"),
        };
        let system = "5e5e5e5e-0000-4000-8000-000000000001";
        registry.adopt_system(system, "Billing", "bil", &[], "user-a").unwrap();
        registry.assign(&host.id, system).unwrap();
        // Nothing listens on port 9 of the loopback.
        let client = RegistryClient::new("http://127.0.0.1:9", Duration::from_millis(500)).unwrap();
        let cancel = AtomicBool::new(false);
        let mut logged = BTreeSet::new();
        let first = pass(&client, &Token, &registry, &kb, "user-a", Duration::ZERO, &cancel, &mut logged);
        assert!(!first.ok && first.systems == 0 && first.messages.len() == 1, "{first:?}");
        let second = pass(&client, &Token, &registry, &kb, "user-a", Duration::ZERO, &cancel, &mut logged);
        assert!(!second.ok && second.messages.is_empty(), "the same failure is not logged again: {second:?}");
        // A registry with no host in a system asks no system, but the workspaces are asked first: the unreachable server is
        // the same failure, logged once.
        let empty = Registry::open(&dir.path().join("systems2")).unwrap();
        let none = pass(&client, &Token, &empty, &kb, "user-a", Duration::ZERO, &cancel, &mut logged);
        assert!(!none.ok && none.systems == 0 && none.messages.is_empty() && !none.workspaces_changed, "{none:?}");
    }

    /// A stand-in of the server that answers every request with `status` and `body`, and counts the requests it got.
    fn stand_in(status: u16, body: String) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with("GET /api/sync/registry/workspaces "), "{line}");
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line.trim_end().is_empty() {
                        break;
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = write!(stream, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            }
        });
        (base, count)
    }

    #[test]
    fn the_pass_downloads_the_workspaces_first_and_says_when_something_changed() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let (system, workspace) = ("5e5e5e5e-0000-4000-8000-000000000001", "7a7a7a7a-0000-4000-8000-000000000001");
        registry.adopt_system(system, "Billing", "bil", &[], "user-a").unwrap();
        let body = serde_json::json!({
            "v": 1,
            "workspaces": [{"workspace_id": workspace, "name": "Production", "parent_id": null, "name_at": "2026-12-16T10:00:00.000Z", "parent_at": "2026-12-16T10:00:00.000Z",
                            "created_at": "2026-12-16T10:00:00.000Z", "created_by": "user-b"}],
            "deleted": [],
            "systems": [{"system_id": system, "workspace_id": workspace, "at": "2026-12-16T10:01:00.000Z"}],
            "truncated": false
        })
        .to_string();
        let (base, requests) = stand_in(200, body);
        let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
        let (cancel, mut logged) = (AtomicBool::new(false), BTreeSet::new());
        let first = pass(&client, &Token, &registry, &kb, "user-a", Duration::ZERO, &cancel, &mut logged);
        assert!(first.ok && first.workspaces_changed && first.systems == 0, "{first:?}");
        assert_eq!(registry.workspaces().iter().map(|w| w.name.as_str()).collect::<Vec<_>>(), ["Production"]);
        assert_eq!(crate::workspaces::Places::of(&registry).system(system).as_deref(), Some(workspace), "the system found its workspace");
        // The same answer again changes nothing, so nothing is announced.
        let second = pass(&client, &Token, &registry, &kb, "user-a", Duration::ZERO, &cancel, &mut logged);
        assert!(second.ok && !second.workspaces_changed, "{second:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_server_without_workspaces_is_not_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let (base, _) = stand_in(404, r#"{"error":"not_found"}"#.to_string());
        let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
        let (cancel, mut logged) = (AtomicBool::new(false), BTreeSet::new());
        let r = pass(&client, &Token, &registry, &kb, "user-a", Duration::ZERO, &cancel, &mut logged);
        assert!(r.ok && !r.workspaces_changed && r.messages.is_empty(), "{r:?}");
    }
}
