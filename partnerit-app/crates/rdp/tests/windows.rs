//! The RDP client library against the Windows 11 test VM (job-yd4.3): the owner's libvirt machine `win11`, named in
//! `CLAUDE.md` ("Windows test host"). Not a container, so normal test runs skip it: the test is `#[ignore]`d and, when run
//! with `--ignored`, prints SKIP unless `PARTNERIT_RDP_WIN_HOST` names the machine.
//!
//! ```sh
//! PARTNERIT_RDP_WIN_HOST=$(virsh -c qemu:///system domifaddr win11 | awk '/ipv4/ {sub("/.*", "", $4); print $4}') \
//!   cargo test -p partnerit-rdp --test windows -- --ignored --nocapture
//! ```
//!
//! Environment: `PARTNERIT_RDP_WIN_HOST` (required), `PARTNERIT_RDP_WIN_PORT` (3389), `PARTNERIT_RDP_WIN_USER` (`User`),
//! `PARTNERIT_RDP_WIN_PASSWORD` (the VM's test password, see below), `PARTNERIT_RDP_WIN_CONNECTS` (connections in the
//! series, 10), `PARTNERIT_RDP_WIN_OUT` (a directory for the first frame as PPM; none by default).
//!
//! What it checks, in order (the spike's findings it revisits are in `docs/spikes/rdp.md`):
//! 1. The first connection with no pin: the VM's certificate is self-signed, so the trust decision is asked about an
//!    unknown certificate (no chain); accepted, it is remembered. NLA (CredSSP) on the aws-lc-rs provider.
//! 2. A series of connections with the pin (no question): per connection the time to connect, the automatic retries
//!    (TLS record errors, spike pitfall 15), the time until the session is usable (the whole desktop and the drive
//!    accepted, pitfall 19) and whether the picture is more than one colour. A connection that is not usable is ended
//!    and the next one follows with growing pauses (5, 10, 20, 30 s, at most 4 minutes), as the spike's connect loop
//!    did; the test records how long the server took to serve a connection normally again. Every connection of the
//!    series must end up served.
//! 3. Resize on the first connection of the series: [`Session::resize`] returns once the request was written, and
//!    the new size arrives after that.
//! 4. A different pin: the certificate is asked about as changed (`known` is the old pin); refused, the connection
//!    fails with `CertificateChanged` and no credentials are asked for.
//!
//! `windows_idle_session_and_a_dead_peer` (its own run, `--exact`: one session per account) keeps a session nobody works in for
//! 45 s and uses it then (job-klg8). `PARTNERIT_RDP_WIN_CUT` is a shell command that cuts the network between the test and the VM
//! without a word to either; the session must then end as lost. Cut in a container of the test, so that nothing changes at
//! the VM. Libvirt lets no other Docker network in, so the container is on the VM's own:
//!
//! ```sh
//! docker network create -d macvlan --subnet 192.168.122.0/24 --gateway 192.168.122.1 -o parent=virbr0 partnerit-win-net
//! docker run --rm --cap-add NET_ADMIN --network partnerit-win-net --ip 192.168.122.250 -v <the test program>:/t:ro \
//!   -e PARTNERIT_RDP_WIN_HOST=<address> -e PARTNERIT_RDP_WIN_CUT='ip link set eth0 arp off;
//!     ip neigh replace <address> lladdr 02:00:00:00:00:99 dev eth0 nud permanent; ip link set eth0 address 02:00:00:00:00:98' \
//!   archlinux /t --ignored --nocapture --exact windows_idle_session_and_a_dead_peer
//! docker network rm partnerit-win-net
//! ```
//!
//! Every log line of every crate, at DEBUG, is scanned for the password (plain, hex, UTF-16).
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_rdp::{
    ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Credentials, DriveOptions,
    DriveStatus, EndReason, Event, Fingerprint, Manager, Secret, Session, SessionObserver, Target, TrustAnswer, TrustDecision, TrustFuture,
    TrustOutcome, TrustQuestion,
};

/// The VM's test password. Owner's decision of 2026-12-11: it may be written in the tests, because the VM exists only
/// for this project and holds no personal data. `PARTNERIT_RDP_WIN_PASSWORD` overrides it.
const DEFAULT_PASSWORD: &str = "testtest";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn password() -> String {
    env("PARTNERIT_RDP_WIN_PASSWORD").unwrap_or_else(|| DEFAULT_PASSWORD.to_owned())
}

// ---------------------------------------------------------------------------------------------------------------
// Log scanning (as tests/xrdp.rs)

static LOG_LINES: AtomicUsize = AtomicUsize::new(0);
static LOG_HITS: AtomicUsize = AtomicUsize::new(0);
/// Hits in `sspi`'s own DEBUG lines: at DEBUG, sspi 0.23 logs the input of `encrypt_message`, and in CredSSP that is
/// the plaintext TSCredentials (account and password, UTF-16) before encryption. Found on 2026-12-11 (job-yd4.3); the
/// application installs no tracing subscriber, so the line is never written there. Counted apart and reported.
static SSPI_HITS: AtomicUsize = AtomicUsize::new(0);

fn needles(password: &str) -> Vec<String> {
    let utf8 = password.as_bytes();
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    vec![
        password.to_owned(),
        String::from_utf8_lossy(&utf16).into_owned(),
        hex(utf8),
        hex(utf8).to_uppercase(),
        hex(&utf16),
        hex(&utf16).to_uppercase(),
    ]
}

struct Scan {
    needles: Arc<Vec<String>>,
    buf: Vec<u8>,
}

impl std::io::Write for Scan {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Scan {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.buf);
        for line in text.lines() {
            LOG_LINES.fetch_add(1, Ordering::Relaxed);
            if self.needles.iter().any(|n| line.contains(n.as_str())) && line.contains(" DEBUG ") && line.contains("sspi::") {
                SSPI_HITS.fetch_add(1, Ordering::Relaxed);
            } else if self.needles.iter().any(|n| line.contains(n.as_str())) {
                LOG_HITS.fetch_add(1, Ordering::Relaxed);
                // The line with every form of the password masked, so the place of the leak can be found.
                let mut masked = line.to_owned();
                for (i, n) in self.needles.iter().enumerate() {
                    masked = masked.replace(n.as_str(), &format!("<PASSWORD-FORM-{i}>"));
                }
                let at = masked.find("<PASSWORD-FORM-").unwrap_or(0);
                let from = masked.floor_char_boundary(at.saturating_sub(300));
                let to = masked.ceil_char_boundary((at + 200).min(masked.len()));
                eprintln!("PASSWORD FOUND in a log line of {} bytes: {} ... {}", line.len(), &masked[..masked.ceil_char_boundary(120.min(masked.len()))], &masked[from..to]);
            } else if (line.contains("partnerit_rdp") && !line.contains(" DEBUG ")) || line.contains(" WARN ") || line.contains(" ERROR ") {
                eprintln!("{line}");
            }
        }
    }
}

struct ScanMaker(Arc<Vec<String>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ScanMaker {
    type Writer = Scan;
    fn make_writer(&'a self) -> Scan {
        Scan { needles: Arc::clone(&self.0), buf: Vec::new() }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Scripted trust, credentials and observer

struct TestTrust {
    store: Mutex<BTreeMap<String, Fingerprint>>,
    answer: Mutex<TrustAnswer>,
    asked: AtomicUsize,
    last: Mutex<Option<TrustQuestion>>,
}

impl TestTrust {
    fn new() -> TestTrust {
        TestTrust {
            store: Mutex::new(BTreeMap::new()),
            answer: Mutex::new(TrustAnswer::Accept),
            asked: AtomicUsize::new(0),
            last: Mutex::new(None),
        }
    }
}

impl TrustDecision for TestTrust {
    fn known(&self, target: &Target) -> Result<Option<Fingerprint>, String> {
        Ok(self.store.lock().unwrap().get(&target.label()).copied())
    }
    fn ask(&self, question: TrustQuestion) -> TrustFuture {
        self.asked.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap() = Some(question);
        let answer = *self.answer.lock().unwrap();
        Box::pin(async move { answer })
    }
    fn remember(&self, target: &Target, fingerprint: &Fingerprint) {
        self.store.lock().unwrap().insert(target.label(), *fingerprint);
    }
}

struct TestCreds {
    user: String,
    password: String,
    asked: AtomicUsize,
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for TestCreds {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let c = Credentials { username: self.user.clone(), domain: None, password: Secret::new(self.password.clone()) };
        Box::pin(async move { CredentialAnswer::Provided(c) })
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<(u64, Instant, Event)>>);

impl SessionObserver for Events {
    fn event(&self, session: u64, event: &Event) {
        self.0.lock().unwrap().push((session, Instant::now(), event.clone()));
    }
}

impl Events {
    fn of(&self, id: u64) -> Vec<(Instant, Event)> {
        self.0.lock().unwrap().iter().filter(|(s, _, _)| *s == id).map(|(_, t, e)| (*t, e.clone())).collect()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers

fn step(s: &str) {
    println!("---- {s}");
    let _ = std::io::stdout().flush();
}

fn options(share: &Path) -> ConnectOptions {
    ConnectOptions { desktop: (1280, 800), drive: Some(DriveOptions::new(share)), ..ConnectOptions::default() }
}

/// Distinct colours in a sample of the frame: one or two means a black (or flat) picture.
fn colours(s: &Session) -> usize {
    let f = s.frame();
    let mut seen = std::collections::HashSet::new();
    for px in f.rgba.as_chunks::<4>().0.iter().step_by(7) {
        seen.insert([px[0], px[1], px[2]]);
    }
    seen.len()
}

fn save_ppm(s: &Session, path: &Path) {
    let f = s.frame();
    let mut ppm = format!("P6 {} {} 255\n", f.width, f.height).into_bytes();
    ppm.extend(f.rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[0], p[1], p[2]]));
    if let Err(e) = std::fs::write(path, ppm) {
        println!("note the frame could not be saved to {}: {e}", path.display());
    }
}

/// One connection of the series, as recorded.
#[derive(Debug, Default)]
struct Row {
    attempt: usize,
    connect_ms: u128,
    tls: String,
    retries: Vec<String>,
    ready_ms: Option<u128>,
    missing: Option<String>,
    colours: usize,
    error: Option<String>,
}

impl Row {
    fn line(&self) -> String {
        let mut s = format!("attempt {:>2}: ", self.attempt);
        if let Some(e) = &self.error {
            s.push_str(&format!("connect FAILED after {} ms: {e}", self.connect_ms));
            return s;
        }
        s.push_str(&format!("connected in {} ms ({}), retries {:?}", self.connect_ms, self.tls, self.retries));
        match (&self.ready_ms, &self.missing) {
            (Some(ms), _) => s.push_str(&format!(", usable after {ms} ms, {} colours", self.colours)),
            (None, Some(m)) => s.push_str(&format!(", NOT usable: {m} ({} colours)", self.colours)),
            _ => {}
        }
        s
    }
}

struct Ctx {
    target: Target,
    user: String,
    password: String,
    share: tempfile::TempDir,
    trust: TestTrust,
    events: Arc<Events>,
    manager: Manager,
}

impl Ctx {
    fn creds(&self) -> TestCreds {
        TestCreds { user: self.user.clone(), password: self.password.clone(), asked: AtomicUsize::new(0) }
    }

    /// One connection, judged by the "served normally" condition (`wait_ready` with the drive). The session stays
    /// open when it is usable.
    async fn one(&self, attempt: usize, ready_wait: Duration) -> (Row, Option<Arc<Session>>) {
        let mut row = Row { attempt, ..Row::default() };
        let creds = self.creds();
        let t0 = Instant::now();
        let r = self.manager.connect(&self.target, &options(self.share.path()), &creds, &self.trust).await;
        row.connect_ms = t0.elapsed().as_millis();
        let s = match r {
            Ok(s) => s,
            Err(e) => {
                row.error = Some(format!("{e:?}"));
                return (row, None);
            }
        };
        let info = s.info();
        row.tls = format!("{} {}", info.tls_version, info.tls_cipher);
        row.retries = info.retries.iter().map(|e| format!("{e:?}")).collect();
        assert!(info.nla, "the Windows VM authenticates with NLA (CredSSP)");
        let t1 = Instant::now();
        match s.wait_ready(ready_wait).await {
            Ok(r) => {
                row.ready_ms = Some(t1.elapsed().as_millis());
                assert_eq!(r.drive, DriveStatus::Accepted);
                // The whole desktop has been painted; give a black picture a moment to become the real one.
                let start = Instant::now();
                while colours(&s) <= 2 && start.elapsed() < Duration::from_secs(5) {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                row.colours = colours(&s);
                (row, Some(s))
            }
            Err(e) => {
                row.missing = Some(e.message());
                row.colours = colours(&s);
                s.disconnect().await;
                (row, None)
            }
        }
    }

    /// Connects until a connection is served normally, with the spike's growing pauses. Returns the rows and the
    /// usable session (or none after `limit`).
    async fn until_served(&self, first_attempt: usize, limit: Duration) -> (Vec<Row>, Option<Arc<Session>>, Duration) {
        let pauses = [5u64, 10, 20, 30];
        let start = Instant::now();
        let mut rows = Vec::new();
        let mut attempt = first_attempt;
        loop {
            let (row, s) = self.one(attempt, Duration::from_secs(60)).await;
            println!("     {}", row.line());
            let fatal = row.error.as_deref().is_some_and(|e| e.contains("Certificate") || e.contains("Authentication") || e.contains("Account"));
            rows.push(row);
            if s.is_some() || fatal {
                return (rows, s, start.elapsed());
            }
            if start.elapsed() >= limit {
                return (rows, None, start.elapsed());
            }
            let pause = pauses[(attempt - first_attempt).min(pauses.len() - 1)];
            println!("     not served: next attempt in {pause} s");
            tokio::time::sleep(Duration::from_secs(pause)).await;
            attempt += 1;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Scenarios

async fn first_connection(c: &Ctx) {
    step("first connection: no pin, the self-signed certificate is asked about");
    let (rows, s, took) = c.until_served(0, Duration::from_secs(240)).await;
    let s = s.unwrap_or_else(|| panic!("no usable connection within {} s: {:?}", took.as_secs(), rows.iter().map(Row::line).collect::<Vec<_>>()));
    let info = s.info();
    assert_eq!(c.trust.asked.load(Ordering::SeqCst), 1, "asked once, also across retries");
    let q = c.trust.last.lock().unwrap().clone().expect("the question");
    assert_eq!(q.known, None, "an unknown host");
    assert!(!q.chain_valid, "the VM's certificate has no chain to the system's roots");
    assert_eq!(q.presented, info.fingerprint);
    assert_eq!(info.trust, TrustOutcome::AcceptedNew);
    assert_eq!(c.trust.known(&c.target), Ok(Some(info.fingerprint)), "the accepted certificate is remembered");
    println!(
        "ok   asked about an unknown certificate (subject {:?}, chain valid: {}), accepted and pinned: {}; NLA {}, {} {}",
        q.subject, q.chain_valid, info.fingerprint, info.nla, info.tls_version, info.tls_cipher
    );
    if let Some(dir) = env("PARTNERIT_RDP_WIN_OUT") {
        let path = Path::new(&dir).join("windows-first-frame.ppm");
        save_ppm(&s, &path);
        println!("     first frame saved to {}", path.display());
    }
    s.disconnect().await;
}

/// Resize on a fresh connection: `resize` returns when the request was sent; the answer (the new size) comes after.
async fn resize(c: &Ctx, s: &Session) {
    step("resize: the answer arrives after the request was sent");
    let start = Instant::now();
    while !s.can_resize() {
        assert!(start.elapsed() < Duration::from_secs(60), "Display Control not ready 60 s after connect");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let ready_after = start.elapsed();
    let target = if s.size() == (1024, 768) { (1280, 800) } else { (1024, 768) };
    let t_call = Instant::now();
    s.resize(u32::from(target.0), u32::from(target.1)).await.expect("resize");
    let t_sent = Instant::now();
    let size_at_return = s.size();
    let start = Instant::now();
    while s.size() != target {
        assert!(start.elapsed() < Duration::from_secs(20), "the desktop was not resized to {target:?} (size {:?})", s.size());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let resized_at = c
        .events
        .of(s.id())
        .into_iter()
        .find_map(|(t, e)| matches!(e, Event::Resized { width, height } if (width, height) == target).then_some(t))
        .expect("Resized event");
    assert_ne!(size_at_return, target, "the new size was there before the request was sent");
    assert!(resized_at >= t_sent, "the Resized event came before resize() returned");
    println!(
        "ok   Display Control ready {} ms after the session was usable; resize() held and sent in {} ms; the new size {}x{} arrived {} ms after it was sent",
        ready_after.as_millis(),
        t_sent.duration_since(t_call).as_millis(),
        target.0,
        target.1,
        resized_at.duration_since(t_sent).as_millis()
    );
}

async fn series(c: &Ctx, n: usize) -> Vec<Row> {
    step(&format!("series of {n} connections with the pin"));
    let asked_before = c.trust.asked.load(Ordering::SeqCst);
    let mut all = Vec::new();
    let mut attempt = 1;
    for i in 0..n {
        let (rows, s, took) = c.until_served(attempt, Duration::from_secs(240)).await;
        attempt += rows.len();
        let unserved = rows.iter().filter(|r| r.ready_ms.is_none()).count();
        if unserved > 0 {
            println!("     connection {} served after {} unserved attempts, {} s after the first", i + 1, unserved, took.as_secs());
        }
        all.extend(rows);
        let s = s.unwrap_or_else(|| panic!("connection {} of the series: no usable connection within {} s", i + 1, took.as_secs()));
        assert_eq!(s.info().trust, TrustOutcome::Known);
        if i == 0 {
            resize(c, &s).await;
        }
        s.disconnect().await;
        // Alternate a quick reconnect with a pause, as the spike's proposed experiment does.
        tokio::time::sleep(if i % 2 == 0 { Duration::from_millis(500) } else { Duration::from_secs(10) }).await;
    }
    assert_eq!(c.trust.asked.load(Ordering::SeqCst), asked_before, "no question with the pin");
    let tls_errors: usize = all.iter().flat_map(|r| &r.retries).filter(|e| e.contains("TlsRecordError")).count();
    let failed = all.iter().filter(|r| r.error.is_some()).count();
    let unusable = all.iter().filter(|r| r.error.is_none() && r.ready_ms.is_none()).count();
    let flat = all.iter().filter(|r| r.ready_ms.is_some() && r.colours <= 2).count();
    let ready: Vec<u128> = all.iter().filter_map(|r| r.ready_ms).collect();
    let connect: Vec<u128> = all.iter().filter(|r| r.error.is_none()).map(|r| r.connect_ms).collect();
    println!(
        "ok   series: {} attempts for {n} served connections; TLS record errors retried automatically: {tls_errors}; connect failures: {failed}; connected but not usable: {unusable}; usable with a flat picture: {flat}; connect ms min/max {:?}/{:?}; usable after ms min/max {:?}/{:?}",
        all.len(),
        connect.iter().min(),
        connect.iter().max(),
        ready.iter().min(),
        ready.iter().max()
    );
    all
}

async fn changed_certificate(c: &Ctx) {
    step("a different pin: asked as changed, refused");
    let presented = c.trust.known(&c.target).unwrap().expect("pinned");
    let other = Fingerprint([0x42; 32]);
    c.trust.store.lock().unwrap().insert(c.target.label(), other);
    *c.trust.answer.lock().unwrap() = TrustAnswer::Reject;
    let asked = c.trust.asked.load(Ordering::SeqCst);
    let creds = c.creds();
    let err = c.manager.connect(&c.target, &options(c.share.path()), &creds, &c.trust).await.expect_err("a changed certificate must be refused");
    assert_eq!(err, ConnectError::CertificateChanged { known: other, presented });
    assert_eq!(c.trust.asked.load(Ordering::SeqCst), asked + 1, "asked once");
    let q = c.trust.last.lock().unwrap().clone().unwrap();
    assert_eq!((q.known, q.presented), (Some(other), presented), "the question names the old pin and the new certificate");
    assert_eq!(creds.asked.load(Ordering::SeqCst), 0, "no credentials for a changed certificate");
    println!("ok   asked as changed (chain valid: {}), refused: {err}", q.chain_valid);
    c.trust.store.lock().unwrap().insert(c.target.label(), presented);
    *c.trust.answer.lock().unwrap() = TrustAnswer::Accept;
}

/// With `PARTNERIT_RDP_WIN_TYPING=1` (and `PARTNERIT_RDP_WIN_OUT`): the worker's Run line typed into Win+R three ways,
/// each saved as a frame and cancelled with Esc (nothing runs). Found on 2026-12-11: the line typed as one batch of
/// Unicode events reached the Run dialog as `powershellile`.
async fn typing_experiment(c: &Ctx, out: &Path) {
    use partnerit_rdp::{Combo, Key, TextMode};
    const LINE: &str = r"powershell -ExecutionPolicy Bypass -WindowStyle Minimized -File \\tsclient\ai\agent.ps1";
    step("typing experiment: the Run line typed three ways");
    let (_, s, _) = c.until_served(0, Duration::from_secs(240)).await;
    let s = s.expect("a usable connection");
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (name, how) in [("unicode-batch", 0), ("scancodes-batch", 1), ("unicode-per-char", 2)] {
        s.key_combo(&Combo::win_r()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        match how {
            0 => s.type_text(LINE, TextMode::Unicode).await.unwrap(),
            1 => s.type_text(LINE, TextMode::UsScancodes).await.unwrap(),
            _ => {
                for ch in LINE.chars() {
                    s.type_text(&ch.to_string(), TextMode::Unicode).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        save_ppm(&s, &out.join(format!("typing-{name}.ppm")));
        s.key_press(Key::Esc).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        println!("ok   typed {name}");
    }
    s.disconnect().await;
}

/// The Start menu opens and closes, so the session takes input and paints.
async fn works(s: &Session) -> bool {
    use partnerit_rdp::Key;
    let picture = s.frame().rgba.clone();
    s.key_press(Key::LeftWin).await.expect("the key is sent");
    let t = Instant::now();
    let changed = loop {
        let now = s.frame().rgba.clone();
        let different = now.as_chunks::<4>().0.iter().zip(picture.as_chunks::<4>().0).filter(|(a, b)| a != b).count();
        if different > 50_000 {
            break true;
        }
        if t.elapsed() > Duration::from_secs(15) {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    s.key_press(Key::Esc).await.expect("the key is sent");
    changed
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_idle_session_and_a_dead_peer() {
    let Some(host) = env("PARTNERIT_RDP_WIN_HOST") else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST is not set");
        return;
    };
    let events = Arc::new(Events::default());
    let c = Ctx {
        target: Target::new(&host, 3389).expect("target"),
        user: env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into()),
        password: password(),
        share: tempfile::tempdir().unwrap(),
        trust: TestTrust::new(),
        events: events.clone(),
        manager: Manager::new(events),
    };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let (_, s, took) = c.until_served(0, Duration::from_secs(240)).await;
        let s = s.unwrap_or_else(|| panic!("no usable connection within {} s", took.as_secs()));
        step("nobody works in the session for 45 s");
        let ended = tokio::time::timeout(Duration::from_secs(45), s.wait_ended()).await;
        assert!(ended.is_err(), "the idle session ended: {ended:?}");
        assert!(works(&s).await, "the session takes input after the idle time");
        println!("ok   45 s without input, and it works on");
        let Some(cut) = env("PARTNERIT_RDP_WIN_CUT") else {
            println!("SKIP: the dead peer (PARTNERIT_RDP_WIN_CUT is not set)");
            s.disconnect().await;
            return;
        };
        step("the peer is gone without a word");
        let out = std::process::Command::new("sh").args(["-ec", &cut]).output().expect("sh");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let t = Instant::now();
        let reason = tokio::time::timeout(Duration::from_secs(60), s.wait_ended()).await.expect("a dead peer was not noticed within 60 s");
        println!("ok   noticed after {} s: {}", t.elapsed().as_secs(), reason.message());
        assert!(matches!(reason, EndReason::ConnectionLost(_)), "{reason:?}");
    });
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_end_to_end() {
    let Some(host) = env("PARTNERIT_RDP_WIN_HOST") else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST is not set");
        return;
    };
    let port: u16 = env("PARTNERIT_RDP_WIN_PORT").map(|p| p.parse().expect("PARTNERIT_RDP_WIN_PORT")).unwrap_or(3389);
    let n: usize = env("PARTNERIT_RDP_WIN_CONNECTS").map(|p| p.parse().expect("PARTNERIT_RDP_WIN_CONNECTS")).unwrap_or(10);
    let password = password();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(ScanMaker(Arc::new(needles(&password))))
        .try_init();
    tracing::debug!(target: "scan_check", "{}", password);
    assert_eq!(LOG_HITS.swap(0, Ordering::SeqCst), 1, "the log scanner must see the password");

    let events = Arc::new(Events::default());
    let c = Ctx {
        target: Target::new(&host, port).expect("target"),
        user: env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into()),
        password,
        share: tempfile::tempdir().unwrap(),
        trust: TestTrust::new(),
        events: events.clone(),
        manager: Manager::new(events),
    };
    std::fs::write(c.share.path().join("readme.txt"), "PartnerIT test drive\r\n").unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let started = Instant::now();
    rt.block_on(async {
        if env("PARTNERIT_RDP_WIN_TYPING").as_deref() == Some("1") {
            let out = env("PARTNERIT_RDP_WIN_OUT").expect("PARTNERIT_RDP_WIN_OUT for the typing experiment");
            *c.trust.answer.lock().unwrap() = TrustAnswer::Accept;
            typing_experiment(&c, Path::new(&out)).await;
            return;
        }
        first_connection(&c).await;
        let rows = series(&c, n).await;
        changed_certificate(&c).await;
        println!("summary of the series:");
        for r in &rows {
            println!("     {}", r.line());
        }
    });
    drop(rt);
    let lines = LOG_LINES.load(Ordering::SeqCst);
    let hits = LOG_HITS.load(Ordering::SeqCst);
    let sspi = SSPI_HITS.load(Ordering::SeqCst);
    println!(
        "whole run {} s; log lines scanned: {lines}, lines with the password: {hits}; sspi's own DEBUG lines with it (upstream, see SSPI_HITS): {sspi}",
        started.elapsed().as_secs()
    );
    assert_eq!(hits, 0, "the password appeared in {hits} log lines");
}
