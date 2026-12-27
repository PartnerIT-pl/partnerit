//! The VNC client library against a local TigerVNC container (`tests/vnc/` of the application).
//!
//! The container is named `partnerit-vnc-test-<pid>`, published on 127.0.0.1 only (random ports), has a visibly fake VNC
//! password built into the image, and is removed when the test ends. Port 5901 is a session with VNC authentication
//! (window manager, one xterm, an input logger, clipboard synchronisation); port 5902 is a bare screen with
//! `SecurityTypes None`. The scenarios run in order in one test. Without docker the test prints SKIP and passes.
//!
//! Every log line of every crate, at TRACE, is scanned for the password (whole, its first 8 bytes, hex).
//!
//! Linux only: it reads `/proc/self` for the leak checks.
#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_vnc::{
    connect, Combo, ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialKind, CredentialRequest,
    CredentialSource, Credentials, EndReason, Event, Key, Manager, Modifier, MouseButton, Secret, Security, Session,
    SessionError, SessionObserver, Target,
};

const IMAGE: &str = "partnerit-vnc-tigervnc:test";
/// The fake password of the test image (`tests/vnc/Dockerfile`). The server uses its first 8 bytes, `test-onl`.
const PASSWORD: &str = "test-only-fake-vnc-pw";
const WRONG_PASSWORD: &str = "wrong-fake-vnc-password";

// ---------------------------------------------------------------------------------------------------------------
// Log scanning

static LOG_LINES: AtomicUsize = AtomicUsize::new(0);
static LOG_HITS: AtomicUsize = AtomicUsize::new(0);

fn needles() -> Vec<String> {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let dec = |b: &[u8]| b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
    let (whole, prefix) = (PASSWORD.as_bytes(), &PASSWORD.as_bytes()[..8]);
    vec![
        PASSWORD.to_owned(),
        String::from_utf8_lossy(prefix).into_owned(),
        hex(whole),
        hex(whole).to_uppercase(),
        hex(prefix),
        hex(prefix).to_uppercase(),
        dec(prefix),
        format!("{prefix:?}"),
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
            } else if line.contains("partnerit_vnc") || line.contains(" WARN ") || line.contains(" ERROR ") {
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
    port_auth: u16,
    port_none: u16,
}

impl Drop for Container {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = docker_sync(&["rm", "-f", &self.name]);
    }
}

fn host_port(name: &str, container_port: &str) -> Result<u16, String> {
    let out = docker_sync(&["port", name, container_port]).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|l| l.strip_prefix("127.0.0.1:"))
        .find_map(|p| p.trim().parse::<u16>().ok())
        .ok_or_else(|| format!("no 127.0.0.1 port for {container_port} in {text:?}"))
}

impl Container {
    fn start() -> Result<Container, String> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vnc");
        let dir = dir.to_str().ok_or("path")?;
        let out = docker_sync(&["build", "-q", "-t", IMAGE, dir]).map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("docker build: {}", String::from_utf8_lossy(&out.stderr)));
        }
        let name = format!("partnerit-vnc-test-{}", std::process::id());
        let _ = docker_sync(&["rm", "-f", &name]);
        let out = docker_sync(&["run", "-d", "--name", &name, "-p", "127.0.0.1::5901", "-p", "127.0.0.1::5902", IMAGE])
            .map_err(|e| e.to_string())?;
        let mut c = Container { name, port_auth: 0, port_none: 0 };
        if !out.status.success() {
            return Err(format!("docker run: {}", String::from_utf8_lossy(&out.stderr)));
        }
        c.port_auth = host_port(&c.name, "5901/tcp")?;
        c.port_none = host_port(&c.name, "5902/tcp")?;
        Ok(c)
    }

    async fn exec(&self, user: bool, script: &str) -> (i32, String) {
        let mut args: Vec<String> = vec!["exec".into()];
        if user {
            for a in ["-u", "tester", "-e", "DISPLAY=:1", "-e", "HOME=/home/tester", "-e", "LANG=en_US.UTF-8"] {
                args.push(a.to_owned());
            }
        }
        args.extend([self.name.clone(), "sh".into(), "-c".into(), script.to_owned()]);
        let fut = tokio::process::Command::new("docker").args(&args).stdin(Stdio::null()).kill_on_drop(true).output();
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

    async fn root(&self, script: &str) -> (i32, String) {
        self.exec(false, script).await
    }

    async fn user(&self, script: &str) -> (i32, String) {
        self.exec(true, script).await
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Scripted credentials and observer

struct TestCreds {
    password: Option<&'static str>,
    asked: AtomicUsize,
}

impl TestCreds {
    fn new(password: Option<&'static str>) -> TestCreds {
        TestCreds { password, asked: AtomicUsize::new(0) }
    }
}

impl CredentialSource<CredentialRequest, CredentialAnswer> for TestCreds {
    fn credentials(&self, request: CredentialRequest) -> CredentialFuture {
        self.asked.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.kind, CredentialKind::Password);
        let answer = match self.password {
            Some(p) => CredentialAnswer::Provided(Credentials { username: None, password: Secret::new(p) }),
            None => CredentialAnswer::Cancel,
        };
        Box::pin(async move { answer })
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
        let (t, s, th) = (partnerit_vnc::live_session_tasks(), sockets(), threads());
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

async fn count_in_xi2(c: &Container, what: &str) -> usize {
    let (_, out) = c.root(&format!("grep -c {what} /tmp/partnerit-vnc/xi2.log 2>/dev/null")).await;
    out.trim().parse().unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------
// Scenarios

/// `blank_ok`: the bare screen of the server without a session is one flat colour.
async fn image(s: &Session, width: u16, height: u16, blank_ok: bool) {
    step("image");
    let (w, h) = s.wait_ready(Duration::from_secs(20)).await.expect("the whole desktop was not painted");
    assert_eq!((w, h), (width, height));
    let f = s.frame();
    assert_eq!((f.width, f.height), (width, height));
    assert_eq!(f.rgba.len(), usize::from(width) * usize::from(height) * 4);
    assert!(f.rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 255), "alpha is 255 everywhere");
    let mut colours = std::collections::BTreeSet::new();
    for p in f.rgba.as_chunks::<4>().0 {
        colours.insert([p[0], p[1], p[2]]);
        if colours.len() > 8 {
            break;
        }
    }
    assert!(blank_ok || colours.len() > 1, "the frame is one flat colour");
    println!("ok   frame {width}x{height}, RGBA, alpha 255, not blank ({}+ colours)", colours.len());
}

/// Typed text reaches the terminal: a command typed into the xterm writes a file. The text has upper case letters,
/// shifted symbols and non-ASCII characters (Latin-2 and the euro sign, which go by the `0x01000000 + code point` rule).
async fn typing(c: &Container, s: &Session) {
    step("typing");
    let ok = poll(Duration::from_secs(40), async || {
        let mark = unique("typed");
        let text = format!("{mark} Zażółć ŁÓDŹ A!@#$%^&*() ~|{{}} €");
        // Focus the terminal, clear a half-typed line, type a command.
        s.click(MouseButton::Left, 300, 200).await.ok()?;
        s.key_combo(&Combo::new(&[Modifier::Ctrl], Key::Char('u'))).await.ok()?;
        s.type_text(&format!("printf %s '{text}' > /tmp/partnerit-vnc/typed.txt\n")).await.ok()?;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let (_, out) = c.root("cat /tmp/partnerit-vnc/typed.txt 2>/dev/null").await;
        if out != text {
            eprintln!("typed text arrived as {out:?}, wanted {text:?}");
        }
        (out == text).then_some(text)
    })
    .await;
    let text = ok.expect("typed text never arrived in the terminal as typed");
    println!("ok   typed text arrived intact: {text}");
}

/// A click and a wheel notch are seen by the X server.
async fn mouse(c: &Container, s: &Session) {
    step("mouse");
    let before = count_in_xi2(c, "RawButtonPress").await;
    s.click(MouseButton::Left, 321, 234).await.expect("click");
    let after = poll(Duration::from_secs(10), async || {
        let n = count_in_xi2(c, "RawButtonPress").await;
        (n > before).then_some(n)
    })
    .await
    .expect("the click was not seen in the session");
    let (_, loc) = c.user("xdotool getmouselocation").await;
    assert!(loc.contains("x:321 y:234"), "pointer position in the session: {loc}");
    assert_eq!((s.pointer().x, s.pointer().y), (321, 234));
    s.wheel(120).await.expect("wheel");
    let wheel = poll(Duration::from_secs(10), async || {
        let n = count_in_xi2(c, "RawButtonPress").await;
        (n > after).then_some(n)
    })
    .await
    .expect("the wheel notch was not seen in the session");
    println!("ok   click seen: raw button presses {before} -> {after}, pointer at 321,234; wheel notch seen ({wheel})");
    assert!(s.pointer().shape.is_some(), "the server sent a cursor shape");
}

/// A held key is released by `pause_input`, and input is refused while paused.
async fn release_on_pause(c: &Container, s: &Session) {
    step("release all keys on pause");
    let before = count_in_xi2(c, "RawKeyRelease").await;
    s.key(0xFFE1, true).await.expect("shift down");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let held = count_in_xi2(c, "RawKeyRelease").await;
    assert_eq!(held, before, "no release while the key is held");
    s.pause_input().await.expect("pause");
    let after = poll(Duration::from_secs(5), async || {
        let n = count_in_xi2(c, "RawKeyRelease").await;
        (n > held).then_some(n)
    })
    .await
    .expect("the held key was not released by pause_input");
    assert_eq!(s.key(0xFFE1, true).await, Err(SessionError::InputPaused));
    assert_eq!(s.click(MouseButton::Left, 10, 10).await, Err(SessionError::InputPaused));
    s.resume_input();
    s.key_press(Key::Shift).await.expect("input works after resume");
    println!("ok   held key released on pause: raw key releases {held} -> {after}; input refused while paused");
}

async fn clipboard(c: &Container, s: &Session) {
    step("clipboard");
    let to_server = format!("{} 'quotes' and: punctuation!", unique("clip-in"));
    let sent = s.set_clipboard_text(&to_server).await.expect("set clipboard");
    assert_eq!((sent.bytes, sent.replaced), (to_server.len(), 0));
    let got = poll(Duration::from_secs(10), async || {
        let (_, out) = c.user("xclip -o -selection clipboard 2>/dev/null").await;
        (out == to_server).then_some(out)
    })
    .await;
    assert!(got.is_some(), "the server's clipboard never got the text");
    println!("ok   clipboard to the server: {to_server:?}");

    // Outside ASCII: replaced and reported, not failed.
    let sent = s.set_clipboard_text("za\u{17c}\u{f3}\u{142}\u{107} \u{20ac}").await.expect("non-ASCII clipboard");
    assert_eq!((sent.bytes, sent.replaced), ("za???? ?".len(), 5));
    let got = poll(Duration::from_secs(10), async || {
        let (_, out) = c.user("xclip -o -selection clipboard 2>/dev/null").await;
        (out == "za???? ?").then_some(out)
    })
    .await;
    assert!(got.is_some(), "the replaced text did not arrive");
    println!("ok   non-ASCII characters replaced with '?' and counted ({})", sent.replaced);

    let version = s.clipboard_text().unwrap().map(|t| t.version).unwrap_or(0);
    let from_server = unique("clip-out");
    let (code, out) = c.user(&format!("printf %s '{from_server}' | xclip -selection clipboard -i >/dev/null 2>&1")).await;
    assert_eq!(code, 0, "{out}");
    let t = s.wait_clipboard(version, Duration::from_secs(10)).await.expect("the server's text did not arrive");
    assert_eq!((t.text.as_str(), t.lossy), (from_server.as_str(), false));
    println!("ok   clipboard from the server: {:?}", t.text);
    let too_big = "x".repeat(2 * 1024 * 1024);
    assert_eq!(
        s.set_clipboard_text(&too_big).await,
        Err(SessionError::TooLarge { limit: partnerit_vnc::DEFAULT_CLIPBOARD_LIMIT })
    );
}

async fn resize(c: &Container, s: &Session, events: &Events) {
    step("resize by the server");
    let (code, out) = c.user("xrandr -s 1920x1080").await;
    assert_eq!(code, 0, "xrandr: {out}");
    let done = poll(Duration::from_secs(15), async || (s.size() == (1920, 1080)).then_some(())).await;
    assert!(done.is_some(), "the desktop size was not followed (size {:?}, end {:?})", s.size(), s.end_reason());
    assert!(events.of(s.id()).contains(&Event::Resized { width: 1920, height: 1080 }), "Resized event");
    let (w, h) = s.wait_ready(Duration::from_secs(20)).await.expect("ready after the resize");
    assert_eq!((w, h), (1920, 1080));
    assert_eq!(s.frame().rgba.len(), 1920 * 1080 * 4);
    println!("ok   server resized to 1920x1080: followed, reported, repainted");
    let (code, out) = c.user("xrandr -s 1024x768").await;
    assert_eq!(code, 0, "xrandr: {out}");
    poll(Duration::from_secs(15), async || (s.size() == (1024, 768)).then_some(())).await.expect("size back");
}

async fn run(c: &Container, base: Baseline) {
    let auth = Target::new("127.0.0.1", c.port_auth).unwrap();
    let none = Target::new("127.0.0.1", c.port_none).unwrap();
    let opts = ConnectOptions::default();

    // 1. Connect with the password from the scripted source, through the manager (so the observer hears it).
    step("connect: VNC authentication");
    let events = Arc::new(Events::default());
    let manager = Manager::new(events.clone());
    let creds = TestCreds::new(Some(PASSWORD));
    let t0 = Instant::now();
    let s = manager.connect(&auth, &opts, &creds).await.expect("connection");
    let info = s.info();
    println!("ok   connected in {} ms: {info:?}", t0.elapsed().as_millis());
    assert_eq!(creds.asked.load(Ordering::SeqCst), 1, "credentials asked once");
    assert_eq!((info.width, info.height), (1024, 768));
    assert_eq!(info.server_name, "partnerit-vnc-test");
    assert_eq!(info.security, Security::VncAuth);
    assert!(info.password_truncated, "the password is longer than 8 bytes");
    assert!(info.shared);
    assert!(matches!(events.of(s.id()).first(), Some(Event::Connected { info: i }) if *i == info), "Connected event first");
    image(&s, 1024, 768, false).await;

    // Damage from the server, without a redraw request: subscribe, take the initial whole desktop, drain, then type.
    let mut stream = s.damage();
    let first = stream.next().await.expect("initial update");
    assert_eq!((first.width, first.height), (1024, 768));
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(500), stream.next()).await {}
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
    resize(c, &s, &events).await;

    step("disconnect");
    // A key held at disconnect is released before the connection closes. (TigerVNC releases the keys of a client
    // that went away by itself, so this alone cannot show it; `release_on_pause` shows the release itself.)
    s.key(0xFFE1, true).await.expect("shift down");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = count_in_xi2(c, "RawKeyRelease").await;
    let t = Instant::now();
    assert_eq!(s.disconnect().await, EndReason::ClientDisconnect);
    assert!(t.elapsed() < Duration::from_secs(3), "disconnect took {:?}", t.elapsed());
    let released = poll(Duration::from_secs(5), async || (count_in_xi2(c, "RawKeyRelease").await > held).then_some(())).await;
    assert!(released.is_some(), "the key held at disconnect stayed down in the session");
    assert_eq!(s.key(0xFFE1, true).await, Err(SessionError::Ended(EndReason::ClientDisconnect)));
    println!("ok   disconnected in {} ms; the held key was released", t.elapsed().as_millis());
    let ev = events.of(s.id());
    assert!(matches!(ev.last(), Some(Event::Disconnected { reason: EndReason::ClientDisconnect, .. })), "{ev:?}");
    drop(s);
    assert_nothing_left("after disconnect", base).await;

    // 2. end_all through the manager.
    step("end_all");
    let s = manager.connect(&auth, &opts, &creds).await.expect("second connection");
    assert_eq!(manager.list().len(), 1);
    assert!(manager.get(s.id()).is_some());
    s.wait_ready(Duration::from_secs(20)).await.expect("ready");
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

    // 3. Wrong password.
    step("connect: wrong password");
    let creds = TestCreds::new(Some(WRONG_PASSWORD));
    let err = connect(&auth, &opts, &creds).await.expect_err("wrong password must fail");
    assert!(matches!(err, ConnectError::AuthenticationFailed { .. }), "{err:?}");
    assert_eq!(creds.asked.load(Ordering::SeqCst), 1);
    println!("ok   refused: {err}");
    assert_nothing_left("after the wrong password", base).await;

    // 4. Cancelled prompt.
    step("connect: cancelled prompt");
    let creds = TestCreds::new(None);
    let err = connect(&auth, &opts, &creds).await.expect_err("cancel");
    assert_eq!(err, ConnectError::Cancelled);
    println!("ok   {err}");
    assert_nothing_left("after the cancelled prompt", base).await;

    // 5. The server without authentication: no credentials asked; an exclusive (not shared) connection.
    step("connect: SecurityTypes None");
    let creds = TestCreds::new(Some(PASSWORD));
    let o = ConnectOptions { shared: false, ..ConnectOptions::default() };
    let s = manager.connect(&none, &o, &creds).await.expect("connection without authentication");
    assert_eq!(creds.asked.load(Ordering::SeqCst), 0, "a server without authentication is not asked for a password");
    let info = s.info();
    assert_eq!((info.security, info.password_truncated, info.shared), (Security::None, false, false));
    assert_eq!((info.width, info.height), (800, 600));
    image(&s, 800, 600, true).await;
    println!("ok   connected without credentials: {info:?}");

    // 6. A session that ends on its own reports why: the server process is stopped inside the container.
    step("the server goes away");
    let (code, out) = c.root("pkill -f 'Xtigervnc [:]2'").await;
    assert_eq!(code, 0, "{out}");
    let reason = tokio::time::timeout(Duration::from_secs(10), s.wait_ended()).await.expect("the end was not noticed");
    assert_eq!(reason, EndReason::ConnectionClosed);
    println!("ok   the session ended by itself: {reason}");
    let mut stream = s.damage();
    while stream.next().await.is_some() {}
    assert!(matches!(events.of(s.id()).last(), Some(Event::Disconnected { reason: EndReason::ConnectionClosed, .. })));
    drop(s);
    manager.end_all("login_ended", "cleanup").await;
    assert_nothing_left("after the server went away", base).await;
}

#[test]
fn tigervnc_end_to_end() {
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
    // Make sure the scanner sees what it should: synthetic lines with the password (whole and its first 8 bytes) are
    // counted, then subtracted.
    tracing::trace!(target: "scan_check", "{}", PASSWORD);
    tracing::trace!(target: "scan_check", "{}", &PASSWORD[..8]);
    assert_eq!(LOG_HITS.swap(0, Ordering::SeqCst), 2, "the log scanner must see the password");

    let container = Container::start().expect("container");
    println!("container {} on 127.0.0.1:{} (authenticated) and :{} (none)", container.name, container.port_auth, container.port_none);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let up = poll(Duration::from_secs(30), async || {
            let (_, out) = container.root("cat /tmp/partnerit-vnc/session.log 2>/dev/null").await;
            out.contains("session start").then_some(())
        })
        .await;
        assert!(up.is_some(), "the VNC session did not start");
        let (_, v) = container.root("dpkg-query -W -f='${Package} ${Version}' tigervnc-standalone-server").await;
        println!("server: {}", v.trim());
        // The session needs a moment to open the terminal and the logger.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let base = Baseline { sockets: sockets(), threads: threads() };
        println!("baseline: {base:?}");
        run(&container, base).await;
    });
    drop(rt);
    let lines = LOG_LINES.load(Ordering::SeqCst);
    let hits = LOG_HITS.load(Ordering::SeqCst);
    println!("log lines scanned: {lines}, lines with the password: {hits}");
    assert!(lines > 100, "too few log lines to mean anything: {lines}");
    assert_eq!(hits, 0, "the password appeared in {hits} log lines");
}
