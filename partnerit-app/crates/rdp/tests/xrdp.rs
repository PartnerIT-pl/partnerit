//! The RDP client library against a local xrdp container (`tests/xrdp/` of the application).
//!
//! The container is named `partnerit-rdp-test-<pid>`, published on 127.0.0.1 only (a random port), has a visibly fake account,
//! and is removed when the test ends. The scenarios run in order in one test: a second connection takes over the
//! session of the first, so they cannot run in parallel. Without docker the test prints SKIP and passes.
//!
//! Every log line of every crate, at TRACE, is scanned for the password (plain, hex, UTF-16).
//!
//! Linux only: it reads `/proc/self` for the leak checks and makes symbolic links.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_rdp::{
    connect, Scancode, AuthEvidence, Combo, ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest,
    CredentialSource, Credentials, DriveOptions, DriveStatus, EndReason, Event, Fingerprint, Key, Manager, MouseButton,
    Secret, Session, SessionObserver, Target, TextMode, TrustAnswer, TrustDecision, TrustFuture, TrustOutcome,
    TrustQuestion,
};

const IMAGE: &str = "partnerit-rdp-xrdp:test";
const USER: &str = "tester";
/// The fake password of the test image (`tests/xrdp/Dockerfile`).
const PASSWORD: &str = "test-only-fake-password";
const WRONG_PASSWORD: &str = "wrong-fake-password-xyz";
const MOUNT: &str = "/home/tester/thinclient_drives/ai";

// ---------------------------------------------------------------------------------------------------------------
// Log scanning

static LOG_LINES: AtomicUsize = AtomicUsize::new(0);
static LOG_HITS: AtomicUsize = AtomicUsize::new(0);

fn needles() -> Vec<String> {
    let utf8 = PASSWORD.as_bytes();
    let utf16: Vec<u8> = PASSWORD.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let dec = |b: &[u8]| b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
    vec![
        PASSWORD.to_owned(),
        String::from_utf8_lossy(&utf16).into_owned(),
        hex(utf8),
        hex(utf8).to_uppercase(),
        hex(&utf16),
        hex(&utf16).to_uppercase(),
        dec(&utf8[..10]),
        dec(&utf16[..20]),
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
            if self.needles.iter().any(|n| line.contains(n.as_str())) {
                LOG_HITS.fetch_add(1, Ordering::Relaxed);
                // Not printed: the line holds the password.
                eprintln!("PASSWORD FOUND in a log line of {} bytes", line.len());
            } else if line.contains("partnerit_rdp") || line.contains(" WARN ") || line.contains(" ERROR ") {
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
// The container

fn docker_sync(args: &[&str]) -> std::io::Result<std::process::Output> {
    std::process::Command::new("docker").args(args).stdin(Stdio::null()).output()
}

struct Container {
    name: String,
    port: u16,
}

impl Drop for Container {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = docker_sync(&["rm", "-fv", &self.name]);
    }
}

impl Container {
    fn start() -> Result<Container, String> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/xrdp");
        let dir = dir.to_str().ok_or("path")?;
        let out = docker_sync(&["build", "-q", "-t", IMAGE, dir]).map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("docker build: {}", String::from_utf8_lossy(&out.stderr)));
        }
        let name = format!("partnerit-rdp-test-{}", std::process::id());
        let _ = docker_sync(&["rm", "-fv", &name]);
        let out = docker_sync(&[
            "run", "-d", "--name", &name, "--device", "/dev/fuse", "--cap-add", "SYS_ADMIN", "-p", "127.0.0.1::3389", IMAGE,
        ])
        .map_err(|e| e.to_string())?;
        let mut c = Container { name, port: 0 };
        if !out.status.success() {
            return Err(format!("docker run: {}", String::from_utf8_lossy(&out.stderr)));
        }
        let out = docker_sync(&["port", &c.name, "3389/tcp"]).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        let port = text
            .lines()
            .filter_map(|l| l.strip_prefix("127.0.0.1:"))
            .find_map(|p| p.trim().parse::<u16>().ok())
            .ok_or_else(|| format!("no 127.0.0.1 port in {text:?}"))?;
        c.port = port;
        Ok(c)
    }

    /// The container's address on docker's own network of this computer.
    fn address(&self) -> String {
        let out = docker_sync(&["inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", &self.name]).expect("docker inspect");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    async fn exec(&self, user: bool, script: &str) -> (i32, String) {
        let mut args: Vec<String> = vec!["exec".into()];
        if user {
            let display = self.display().await.unwrap_or_else(|| ":10".into());
            for a in [
                "-u",
                USER,
                "-e",
                &format!("DISPLAY={display}"),
                "-e",
                "XAUTHORITY=/home/tester/.Xauthority",
                "-e",
                "HOME=/home/tester",
                "-e",
                "LANG=en_US.UTF-8",
                "-w",
                "/home/tester",
            ] {
                args.push(a.to_owned());
            }
        }
        args.extend([self.name.clone(), "sh".into(), "-c".into(), script.to_owned()]);
        docker(&args).await
    }

    async fn root(&self, script: &str) -> (i32, String) {
        self.exec(false, script).await
    }

    async fn user(&self, script: &str) -> (i32, String) {
        self.exec(true, script).await
    }

    async fn display(&self) -> Option<String> {
        let args = ["exec", &self.name, "sh", "-c", "tail -n1 /tmp/partnerit-rdp/session.log 2>/dev/null"].map(str::to_owned);
        let (_, out) = docker(&args).await;
        out.split_whitespace().find_map(|w| w.strip_prefix("DISPLAY=")).map(str::to_owned)
    }
}

async fn docker(args: &[String]) -> (i32, String) {
    {
        let fut = tokio::process::Command::new("docker").args(args).stdin(Stdio::null()).kill_on_drop(true).output();
        match tokio::time::timeout(Duration::from_secs(30), fut).await {
            Ok(Ok(out)) => {
                let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
                s.push_str(&String::from_utf8_lossy(&out.stderr));
                (out.status.code().unwrap_or(-1), s)
            }
            Ok(Err(e)) => (-1, e.to_string()),
            Err(_) => (-1, "docker exec timed out".into()),
        }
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
    password: &'static str,
    asked: AtomicUsize,
}

impl TestCreds {
    fn new(password: &'static str) -> TestCreds {
        TestCreds { password, asked: AtomicUsize::new(0) }
    }
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for TestCreds {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let c = Credentials { username: USER.into(), domain: None, password: Secret::new(self.password) };
        Box::pin(async move { CredentialAnswer::Provided(c) })
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<(u64, Event)>>);

impl SessionObserver for Events {
    fn event(&self, session: u64, event: &Event) {
        self.0.lock().unwrap().push((session, event.clone()));
    }
}

impl Events {
    fn of(&self, id: u64) -> Vec<Event> {
        self.0.lock().unwrap().iter().filter(|(s, _)| *s == id).map(|(_, e)| e.clone()).collect()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Process resources

fn sockets() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|d| {
            d.filter_map(Result::ok)
                .filter(|e| std::fs::read_link(e.path()).is_ok_and(|l| l.to_string_lossy().starts_with("socket:")))
                .count()
        })
        .unwrap_or(0)
}

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").map(|d| d.count()).unwrap_or(0)
}

#[derive(Debug, Clone, Copy)]
struct Baseline {
    sockets: usize,
    threads: usize,
}

/// Waits (up to 15 s) until no session task runs and the sockets and threads are back to the baseline.
async fn assert_nothing_left(what: &str, base: Baseline) {
    let start = Instant::now();
    loop {
        let (t, s, th) = (partnerit_rdp::live_session_tasks(), sockets(), threads());
        if t == 0 && s <= base.sockets && th <= base.threads {
            println!("ok   {what}: no session task, sockets {s} (baseline {}), threads {th} (baseline {})", base.sockets, base.threads);
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{what}: left behind: {t} session tasks, {s} sockets (baseline {}), {th} threads (baseline {})",
            base.sockets,
            base.threads
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers

fn options(share: Option<&Path>) -> ConnectOptions {
    ConnectOptions {
        desktop: (1280, 800),
        drive: share.map(DriveOptions::new),
        logon_timeout: Duration::from_secs(20),
        ..ConnectOptions::default()
    }
}

async fn poll<T>(max: Duration, mut f: impl AsyncFnMut() -> Option<T>) -> Option<T> {
    let start = Instant::now();
    loop {
        if let Some(v) = f().await {
            return Some(v);
        }
        if start.elapsed() >= max {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn step(s: &str) {
    println!("---- {s}");
    let _ = std::io::stdout().flush();
}

fn unique(tag: &str) -> String {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() % 1_000_000_000;
    format!("partnerit-{tag}-{n}")
}

async fn raw_key_releases(c: &Container) -> usize {
    let (_, out) = c.root("grep -c RawKeyRelease /tmp/partnerit-rdp/xi2.log 2>/dev/null").await;
    out.trim().parse().unwrap_or(0)
}

/// A held key is released by `pause_input` (the same release the session sends before it disconnects), and input is
/// refused while paused.
async fn release_on_pause(c: &Container, s: &Session) {
    step("release all keys on pause");
    let before = raw_key_releases(c).await;
    s.key(Scancode::new(0x2A), true).await.expect("left shift down");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let held = raw_key_releases(c).await;
    assert_eq!(held, before, "no release while the key is held");
    s.pause_input().await.expect("pause");
    let after = poll(Duration::from_secs(5), async || {
        let n = raw_key_releases(c).await;
        (n > held).then_some(n)
    })
    .await
    .expect("the held key was not released by pause_input");
    assert_eq!(s.key(Scancode::new(0x2A), true).await, Err(partnerit_rdp::SessionError::InputPaused));
    s.resume_input();
    println!("ok   held key released on pause: raw key releases {held} -> {after}; input refused while paused");
}

async fn raw_button_presses(c: &Container) -> usize {
    let (_, out) = c.root("grep -c RawButtonPress /tmp/partnerit-rdp/xi2.log 2>/dev/null").await;
    out.trim().parse().unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------
// Scenarios

/// Typed text reaches the terminal: a command typed into the xterm writes a marker file.
async fn typing(c: &Container, s: &Session) {
    step("typing");
    let ok = poll(Duration::from_secs(40), async || {
        let mark = unique("typed");
        // Focus the terminal, clear a half-typed line, type a command.
        s.click(MouseButton::Left, 300, 200).await.ok()?;
        s.key_combo(&Combo::new(&[partnerit_rdp::Modifier::Ctrl], Key::Char('u'))).await.ok()?;
        s.type_text(&format!("echo {mark} > /tmp/partnerit-rdp/typed.txt\n"), TextMode::Unicode).await.ok()?;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let (_, out) = c.root("cat /tmp/partnerit-rdp/typed.txt 2>/dev/null").await;
        (out.trim() == mark).then_some(mark)
    })
    .await;
    let mark = ok.expect("typed text never arrived in the terminal");
    println!("ok   typed text arrived: {mark}");
}

/// A click is seen by the X server (a raw button press) at the position the client moved to.
async fn mouse(c: &Container, s: &Session) {
    step("mouse");
    let before = raw_button_presses(c).await;
    s.click(MouseButton::Left, 321, 234).await.expect("click");
    let after = poll(Duration::from_secs(10), async || {
        let n = raw_button_presses(c).await;
        (n > before).then_some(n)
    })
    .await
    .expect("the click was not seen in the session");
    let (_, loc) = c.user("xdotool getmouselocation").await;
    assert!(loc.contains("x:321 y:234"), "pointer position in the session: {loc}");
    assert_eq!((s.pointer().x, s.pointer().y), (321, 234));
    println!("ok   click seen: raw button presses {before} -> {after}, pointer at 321,234");
}

async fn clipboard(c: &Container, s: &Session) {
    step("clipboard");
    let to_session = format!("{} za\u{17c}\u{f3}\u{142}\u{107} \u{20ac}", unique("clip-in"));
    s.set_clipboard_text(&to_session).await.expect("set clipboard");
    let got = poll(Duration::from_secs(20), async || {
        let (code, out) = c.user("timeout 10 xclip -o -selection clipboard").await;
        (code == 0 && out == to_session).then_some(out)
    })
    .await;
    assert!(got.is_some(), "client text was not pasted in the session");
    println!("ok   client -> session clipboard text intact");

    let to_client = format!("{} \u{105}\u{119} \u{1F600}", unique("clip-out"));
    let quoted = format!("'{}'", to_client.replace('\'', r"'\''"));
    let (code, out) = c.user(&format!("printf '%s' {quoted} | xclip -i -selection clipboard >/dev/null 2>&1; echo done")).await;
    assert_eq!((code, out.trim()), (0, "done"));
    let got = poll(Duration::from_secs(20), async || match s.clipboard_text(Duration::from_secs(5)).await {
        Ok(Some(t)) if t == to_client => Some(t),
        _ => None,
    })
    .await;
    assert!(got.is_some(), "session text was not received by the client");
    println!("ok   session -> client clipboard text intact");

    let too_big = "x".repeat(partnerit_rdp::DEFAULT_CLIPBOARD_LIMIT + 1);
    assert!(matches!(s.set_clipboard_text(&too_big).await, Err(partnerit_rdp::SessionError::TooLarge { .. })));
}

async fn drive(c: &Container, s: &Session, share: &Path, outside: &Path) {
    step("drive");
    assert_eq!(s.drive_status(), DriveStatus::Accepted);
    // Host -> session. New names every run: xrdp caches attributes for 5 s.
    let host_name = format!("{}.txt", unique("from-host"));
    std::fs::write(share.join(&host_name), "content from the host\n").unwrap();
    let seen = poll(Duration::from_secs(30), async || {
        let (code, out) = c.user(&format!("cat {MOUNT}/{host_name}")).await;
        (code == 0 && out == "content from the host\n").then_some(())
    })
    .await;
    assert!(seen.is_some(), "the host's file did not appear in the session");
    println!("ok   host file read in the session");

    // Session -> host.
    let session_name = format!("{}.txt", unique("from-session"));
    let (code, out) = c.user(&format!("echo 'written in the session' > {MOUNT}/{session_name} && echo done")).await;
    assert_eq!((code, out.trim()), (0, "done"), "write through the drive");
    let seen = poll(Duration::from_secs(15), async || {
        std::fs::read_to_string(share.join(&session_name)).ok().filter(|t| t == "written in the session\n")
    })
    .await;
    assert!(seen.is_some(), "the session's file did not reach the host");
    println!("ok   session file written to the host directory");

    // Escapes: symbolic links in the shared directory that point outside it.
    let (code, out) = c.user(&format!("cat {MOUNT}/escape-dir/outside.txt; cat {MOUNT}/escape-file; ls {MOUNT}/escape-dir/")).await;
    assert!(!out.contains("outside-content"), "content outside the shared directory was read: {out}");
    assert_ne!(code, 0, "reading through the links must fail: {out}");
    let (_, _) = c.user(&format!("echo overwritten > {MOUNT}/escape-file; echo x > {MOUNT}/escape-dir/new.txt")).await;
    assert_eq!(std::fs::read_to_string(outside.join("outside.txt")).unwrap(), "outside-content\n");
    assert!(!outside.join("new.txt").exists(), "a file was created outside the shared directory");
    println!("ok   escapes through symbolic links refused ({})", out.lines().next().unwrap_or("").trim());
}

async fn image(s: &Session) {
    step("image");
    let distinct = |f: &partnerit_rdp::Frame| {
        let mut colours = std::collections::HashSet::new();
        for px in f.rgba.as_chunks::<4>().0.iter().step_by(7) {
            colours.insert([px[0], px[1], px[2]]);
        }
        colours.len()
    };
    // The X session draws its terminal a moment after the logon: wait for it.
    let start = Instant::now();
    let f = loop {
        let f = s.frame();
        assert_eq!((f.width, f.height), (1280, 800), "frame size");
        assert_eq!(f.rgba.len(), 1280 * 800 * 4);
        if distinct(&f) > 8 {
            break f;
        }
        if start.elapsed() > Duration::from_secs(30) {
            let path = std::env::temp_dir().join(format!("partnerit-rdp-blank-frame-{}.ppm", std::process::id()));
            let mut ppm = format!("P6 {} {} 255\n", f.width, f.height).into_bytes();
            ppm.extend(f.rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[0], p[1], p[2]]));
            let _ = std::fs::write(&path, ppm);
            panic!("the frame stayed blank ({} colours, first pixel {:?}); saved to {}", distinct(&f), &f.rgba[..4], path.display());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        if start.elapsed().as_secs().is_multiple_of(5) {
            let _ = s.request_redraw().await;
        }
    };
    let colours = distinct(&f);
    let mut stream = s.damage();
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("first update").expect("stream");
    assert_eq!(first.regions.len(), 1);
    assert_eq!((first.regions[0].width, first.regions[0].height), (1280, 800), "first update is the whole desktop");
    println!("ok   frame 1280x800 with {colours} colours after {} ms; damage stream starts with the whole desktop", start.elapsed().as_millis());
}

async fn resize(c: &Container, s: &Session, events: &Events) {
    step("resize");
    let ready = poll(Duration::from_secs(30), async || s.can_resize().then_some(())).await;
    assert!(ready.is_some(), "Display Control channel not ready 30 s after connect");
    // Right after the connection: the library holds the request until the session has settled (xrdp crashed on an
    // immediate one).
    s.resize(1024, 768).await.expect("resize");
    let done = poll(Duration::from_secs(15), async || (s.size() == (1024, 768)).then_some(())).await;
    if done.is_none() {
        let (_, log) = c.root("tail -n 40 /var/log/xrdp.log; tail -n 15 /var/log/xrdp-sesman.log").await;
        panic!("the desktop was not resized (size {:?}, end {:?}); xrdp log:\n{log}", s.size(), s.end_reason());
    }
    assert!(events.of(s.id()).contains(&Event::Resized { width: 1024, height: 768 }), "Resized event");
    let (_, out) = c.user("xdpyinfo | grep dimensions").await;
    assert!(out.contains("1024x768"), "session display: {out}");
    s.wait_ready(Duration::from_secs(20)).await.expect("ready after resize");
    assert_eq!(s.frame().width, 1024);
    println!("ok   resized to 1024x768 (session: {})", out.trim());
}

async fn run(c: &Container, base: Baseline) {
    let target = Target::new("127.0.0.1", c.port).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let share = tmp.path().join("share");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("outside.txt"), "outside-content\n").unwrap();
    std::os::unix::fs::symlink(&outside, share.join("escape-dir")).unwrap();
    std::os::unix::fs::symlink(outside.join("outside.txt"), share.join("escape-file")).unwrap();
    let trust = TestTrust::new();

    // 1. First connection: unknown certificate, accepted by the scripted decision.
    step("connect: unknown certificate");
    let creds = TestCreds::new(PASSWORD);
    let t0 = Instant::now();
    let s = connect(&target, &options(Some(&share)), &creds, &trust).await.expect("first connection");
    let info = s.info();
    println!(
        "ok   connected in {} ms: nla {}, {} {}, {}, server {:?}, trust {:?}, desktop {:?}, retries {}",
        t0.elapsed().as_millis(),
        info.nla,
        info.tls_version,
        info.tls_cipher,
        info.fingerprint,
        info.server_name,
        info.trust,
        info.desktop,
        info.retries.len()
    );
    assert_eq!(info.trust, TrustOutcome::AcceptedNew);
    assert_eq!(trust.asked.load(Ordering::SeqCst), 1, "asked once");
    let q = trust.last.lock().unwrap().clone().unwrap();
    assert_eq!((q.known, q.presented, q.subject.as_deref()), (None, info.fingerprint, Some("partnerit-rdp-xrdp")));
    assert_eq!(creds.asked.load(Ordering::SeqCst), 1, "credentials asked once");
    assert!(s.logged_on());
    let ready = s.wait_ready(Duration::from_secs(60)).await.expect("usable");
    println!("ok   usable: {ready:?}");
    image(&s).await;
    // Damage from the server, without a redraw request: subscribe, take the initial whole desktop, drain, then type.
    let mut stream = s.damage();
    stream.next().await.expect("initial update");
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(300), stream.next()).await {}
    typing(c, &s).await;
    let update = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("no damage after typing")
        .expect("stream ended");
    assert!(!update.regions.is_empty());
    let r = &update.regions[0];
    assert_eq!(r.rgba.len(), usize::from(r.width) * usize::from(r.height) * 4);
    println!("ok   damage after typing without a redraw request: {} regions, first {r:?}", update.regions.len());
    drop(stream);
    mouse(c, &s).await;
    release_on_pause(c, &s).await;
    clipboard(c, &s).await;
    drive(c, &s, &share, &outside).await;
    step("disconnect");
    // A key held at disconnect: the session releases it before it ends the connection. (xrdp may also release keys
    // of a client that went away, so this alone does not prove the client did; `release_on_pause` does.)
    s.key(Scancode::new(0x2A), true).await.expect("left shift down");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = raw_key_releases(c).await;
    let t = Instant::now();
    let reason = s.disconnect().await;
    assert_eq!(reason, EndReason::ClientDisconnect);
    assert!(t.elapsed() < Duration::from_secs(3), "disconnect took {:?}", t.elapsed());
    let released = poll(Duration::from_secs(5), async || {
        let n = raw_key_releases(c).await;
        (n > held).then_some(n)
    })
    .await;
    assert!(released.is_some(), "the key held at disconnect stayed down in the session");
    println!("ok   disconnected in {} ms; the held key was released", t.elapsed().as_millis());
    drop(s);
    assert_nothing_left("after disconnect", base).await;

    // 2. The stored fingerprint: no question. Through the manager, ended with end_all.
    step("connect: known certificate, through the manager");
    let events = Arc::new(Events::default());
    let manager = Manager::new(events.clone());
    let creds = TestCreds::new(PASSWORD);
    let s = manager.connect(&target, &options(None), &creds, &trust).await.expect("second connection");
    assert_eq!(s.info().trust, TrustOutcome::Known);
    assert_eq!(trust.asked.load(Ordering::SeqCst), 1, "no question with the stored fingerprint");
    assert!(matches!(events.of(s.id()).first(), Some(Event::Connected { .. })), "Connected event");
    assert_eq!(s.drive_status(), DriveStatus::NotConfigured);
    s.wait_ready(Duration::from_secs(60)).await.expect("usable");
    resize(c, &s, &events).await;
    step("end_all");
    let t = Instant::now();
    assert_eq!(manager.end_all("login_ended", "test logout").await, 1);
    assert!(t.elapsed() < Duration::from_secs(3), "end_all took {:?}", t.elapsed());
    assert_eq!(s.end_reason(), Some(EndReason::Application { code: "login_ended", text: "test logout".into() }));
    let ev = events.of(s.id());
    assert!(
        matches!(ev.last(), Some(Event::Disconnected { reason: EndReason::Application { text: r, .. }, .. }) if r == "test logout"),
        "Disconnected event: {ev:?}"
    );
    assert!(manager.list().is_empty());
    println!("ok   end_all in {} ms", t.elapsed().as_millis());
    drop(s);
    assert_nothing_left("after end_all", base).await;

    // 3. A different stored fingerprint: refused as changed, no credentials asked.
    step("connect: changed certificate");
    let presented = *trust.store.lock().unwrap().get(&target.label()).unwrap();
    let other = Fingerprint([0x42; 32]);
    trust.store.lock().unwrap().insert(target.label(), other);
    *trust.answer.lock().unwrap() = TrustAnswer::Reject;
    let creds = TestCreds::new(PASSWORD);
    let err = connect(&target, &options(None), &creds, &trust).await.expect_err("changed certificate must be refused");
    assert_eq!(err, ConnectError::CertificateChanged { known: other, presented });
    assert_eq!(creds.asked.load(Ordering::SeqCst), 0, "no credentials for a changed certificate");
    println!("ok   refused: {err}");
    trust.store.lock().unwrap().insert(target.label(), presented);
    assert_nothing_left("after the changed certificate", base).await;

    // 4. Wrong password: xrdp has no NLA and shows its own login screen, so the client sees no logon.
    step("connect: wrong password");
    let creds = TestCreds::new(WRONG_PASSWORD);
    let t = Instant::now();
    let err = connect(&target, &options(Some(&share)), &creds, &trust).await.expect_err("wrong password must fail");
    assert_eq!(err, ConnectError::AuthenticationFailed { evidence: AuthEvidence::NoLogonWithin(Duration::from_secs(20)) });
    println!("ok   refused after {} ms: {err}", t.elapsed().as_millis());
    assert_nothing_left("after the wrong password", base).await;

    // 5. Nobody works in the session for longer than the idle probe and the time that used to be given for its answer
    // (20 + 10 s): the server is well, so the session stays (job-klg8). The connection goes to the container's own
    // address, past docker's proxy on 127.0.0.1, which would acknowledge for a peer that is gone.
    step("an idle session stays");
    let direct = Target::new(&c.address(), 3389).unwrap();
    let creds = TestCreds::new(PASSWORD);
    *trust.answer.lock().unwrap() = TrustAnswer::Accept;
    let s = connect(&direct, &options(None), &creds, &trust).await.expect("connection for the idle session");
    s.wait_ready(Duration::from_secs(60)).await.expect("usable");
    let ended = tokio::time::timeout(Duration::from_secs(45), s.wait_ended()).await;
    assert!(ended.is_err(), "the idle session ended: {ended:?}");
    typing(c, &s).await;
    println!("ok   45 s without input, and it works on");

    // 6. The peer dies without a word (its network goes): noticed while nobody works in the session.
    step("a dead peer is noticed");
    let out = docker_sync(&["network", "disconnect", "bridge", &c.name]).expect("docker");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let t = Instant::now();
    let reason = tokio::time::timeout(Duration::from_secs(60), s.wait_ended()).await.expect("a dead peer was not noticed within 60 s");
    assert!(matches!(reason, EndReason::ConnectionLost(_)), "{reason:?}");
    println!("ok   noticed after {} s: {}", t.elapsed().as_secs(), reason.message());
    drop(s);
    assert_nothing_left("after the dead peer", base).await;
}

#[test]
fn xrdp_end_to_end() {
    if docker_sync(&["info", "--format", "{{.ServerVersion}}"]).map(|o| !o.status.success()).unwrap_or(true) {
        println!("SKIP: docker is not available");
        return;
    }
    let needles = Arc::new(needles());
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(ScanMaker(needles))
        .try_init();
    // Make sure the scanner sees what it should: a synthetic line with the password is counted, then subtracted.
    tracing::trace!(target: "scan_check", "{}", PASSWORD);
    assert_eq!(LOG_HITS.swap(0, Ordering::SeqCst), 1, "the log scanner must see the password");

    let container = Container::start().expect("container");
    println!("container {} on 127.0.0.1:{}", container.name, container.port);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        // Wait for xrdp, then take the baseline after the first docker exec (tokio's process driver opens a socket).
        let up = poll(Duration::from_secs(20), async || {
            tokio::net::TcpStream::connect(("127.0.0.1", container.port)).await.ok().map(|_| ())
        })
        .await;
        assert!(up.is_some(), "xrdp did not listen");
        let (_, v) = container.root("xrdp --version | head -n1").await;
        println!("xrdp: {}", v.trim());
        tokio::time::sleep(Duration::from_secs(1)).await;
        let base = Baseline { sockets: sockets(), threads: threads() };
        println!("baseline: {base:?}");
        run(&container, base).await;
    });
    drop(rt);
    let lines = LOG_LINES.load(Ordering::SeqCst);
    let hits = LOG_HITS.load(Ordering::SeqCst);
    println!("log lines scanned: {lines}, lines with the password: {hits}");
    assert!(lines > 1000, "too few log lines to mean anything: {lines}");
    assert_eq!(hits, 0, "the password appeared in {hits} log lines");
}
