//! The core on Windows: ConPTY terminals, the named pipe and the parent pipe. Started the way the application starts
//! it (a pipe as standard input, `--pipe` with a name of its own) and driven with the application's client library.
//! The other integration tests are Unix-only (`/proc`, process groups, Unix sockets).
#![cfg(windows)]

use partnerit_client::{AttachOptions, Client, ClientOptions, Error, HistoryPolicy, NamedPipeTransport, Output, RunSpec, Subscription};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(30);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn pipe_name() -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!(r"\\.\pipe\partnerit-core-test-{}-{}-{nanos}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed))
}

fn core_command(pipe: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_partnerit-core"));
    c.arg("--pipe").arg(pipe).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::inherit()).creation_flags(CREATE_NO_WINDOW);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("PARTNERIT_") {
            c.env_remove(k);
        }
    }
    c
}

struct Core {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    pipe: String,
}

impl Core {
    fn start() -> Core {
        let pipe = pipe_name();
        let mut child = core_command(&pipe).spawn().unwrap();
        let stdin = child.stdin.take();
        let core = Core { child: Some(child), stdin, pipe };
        let end = Instant::now() + T;
        while tokio::net::windows::named_pipe::ClientOptions::new().open(&core.pipe).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            assert!(Instant::now() < end, "the core did not start listening");
            std::thread::sleep(Duration::from_millis(20));
        }
        core
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    async fn connect(&self) -> Client {
        let t = Arc::new(NamedPipeTransport::new(self.pipe.clone(), Some(self.pid())));
        Client::connect(t, format!("test-{}", std::process::id()), ClientOptions::default()).await.unwrap()
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.child.as_mut()?;
        let end = Instant::now() + timeout;
        loop {
            if let Some(s) = child.try_wait().unwrap() {
                self.child = None;
                return Some(s);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.stdin = None;
        if self.wait_exit(Duration::from_secs(15)).is_none() {
            if let Some(c) = self.child.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

/// The process exists and has not ended.
fn alive(pid: u32) -> bool {
    let out = Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
}

fn gone_within(pid: u32, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    while alive(pid) {
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

async fn read_until(sub: &mut Subscription, buf: &mut Vec<u8>, pred: impl Fn(&[u8]) -> bool) -> Result<(), String> {
    let end = tokio::time::Instant::now() + T;
    loop {
        if pred(buf) {
            return Ok(());
        }
        match tokio::time::timeout_at(end, sub.recv()).await {
            Err(_) => return Err(format!("timeout; tail: {:?}", String::from_utf8_lossy(&buf[buf.len().saturating_sub(400)..]))),
            Ok(None) => return Err("subscription ended".into()),
            Ok(Some(Output::Data(b))) | Ok(Some(Output::Repaint(b))) => buf.extend_from_slice(&b),
            Ok(Some(Output::Lagged)) => return Err("lagged".into()),
            Ok(Some(Output::Closed(r))) => return Err(format!("closed: {r:?}; tail: {:?}", String::from_utf8_lossy(&buf[buf.len().saturating_sub(400)..]))),
        }
    }
}

async fn screen_until(c: &Client, t: &str, what: &str) -> String {
    let end = Instant::now() + T;
    loop {
        let r = c.read(t, 0, HistoryPolicy::Refuse).await.unwrap();
        if r.text.contains(what) {
            return r.text;
        }
        assert!(Instant::now() < end, "{what:?} did not appear; screen:\n{}", r.text);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn finished(c: &Client, t: &str) -> partnerit_client::Terminal {
    let end = Instant::now() + T;
    loop {
        let r = c.get(t).await.unwrap();
        if !r.is_live() {
            return r;
        }
        assert!(Instant::now() < end, "{t} did not finish");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The default program is PowerShell; a command typed into it runs, its output comes back on the attach and on the
/// screen, a resize reaches it, and `terminal.kill` ends it.
#[tokio::test(flavor = "multi_thread")]
async fn powershell_session_write_read_resize_close() {
    let core = Core::start();
    let c = core.connect().await;
    let mut spec = RunSpec::default();
    spec.size = Some((100, 30));
    let t = c.run(spec).await.unwrap();
    let shell = t.argv[0].to_ascii_lowercase();
    assert!(shell.ends_with("pwsh.exe") || shell.ends_with("powershell.exe"), "default program: {:?}", t.argv);
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(100, 30)).await.unwrap();
    let mut buf = Vec::new();
    // The answer is computed, so the echo of the command line cannot satisfy the wait.
    att.send_input(b"Write-Output ('pc-echo-' + (6*7))\r").unwrap();
    read_until(&mut sub, &mut buf, |b| contains(b, b"pc-echo-42")).await.unwrap();
    screen_until(&c, &t.address, "pc-echo-42").await;

    att.resize(120, 40).unwrap();
    att.send_input(b"Write-Output ('pc-size-' + $Host.UI.RawUI.WindowSize.Width + 'x' + $Host.UI.RawUI.WindowSize.Height)\r").unwrap();
    read_until(&mut sub, &mut buf, |b| contains(b, b"pc-size-120x40")).await.unwrap();
    assert_eq!(c.get(&t.address).await.unwrap().cols, 120);

    // The foreground process is the newest process of the terminal's job: the shell itself here.
    let fg = c.get(&t.address).await.unwrap().foreground.expect("a foreground process");
    assert!(fg.name.eq_ignore_ascii_case("pwsh") || fg.name.eq_ignore_ascii_case("powershell"), "foreground: {fg:?}");

    let pid = t.pid.unwrap();
    let r = c.kill(&t.address).await.unwrap();
    assert!(!r.is_live());
    assert!(gone_within(pid, Duration::from_secs(10)), "the shell survived terminal.kill");
    drop((att, sub));
}

/// `cmd.exe` is chosen by `argv`; the exit code and the output written just before the exit arrive.
#[tokio::test(flavor = "multi_thread")]
async fn cmd_is_selectable_and_the_last_output_and_exit_code_arrive() {
    let core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["cmd.exe", "/d"])).await.unwrap();
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(80, 25)).await.unwrap();
    let mut buf = Vec::new();
    att.send_input(b"set /a 6*7+1000\r").unwrap();
    read_until(&mut sub, &mut buf, |b| contains(b, b"1042")).await.unwrap();
    att.send_input(b"echo pc-last-line& exit 3\r").unwrap();
    let r = finished(&c, &t.address).await;
    assert_eq!(r.exit_code, Some(3), "{r:?}");
    let text = c.read(&t.address, 0, HistoryPolicy::Refuse).await.unwrap().text;
    assert!(text.contains("pc-last-line"), "the last output is missing:\n{text}");
    drop((att, sub));
}

/// A program that prints and exits at once: its output is on the screen after it finished (the console host is closed
/// and drained after the exit).
#[tokio::test(flavor = "multi_thread")]
async fn output_of_a_short_program_is_kept() {
    let core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["cmd.exe", "/d", "/c", "echo pc-short-1 & echo pc-short-2 & exit /b 5"])).await.unwrap();
    let r = finished(&c, &t.address).await;
    assert_eq!(r.exit_code, Some(5));
    let text = c.read(&t.address, 0, HistoryPolicy::Refuse).await.unwrap().text;
    assert!(text.contains("pc-short-1") && text.contains("pc-short-2"), "screen:\n{text}");
}

/// The pipe refuses a second core under the same name, and a client refuses a pipe served by another process.
#[tokio::test(flavor = "multi_thread")]
async fn the_pipe_belongs_to_one_core() {
    let core = Core::start();
    let mut second = core_command(&core.pipe).spawn().unwrap();
    let status = second.wait().unwrap();
    assert_eq!(status.code(), Some(2), "a second core on the same pipe must be refused");

    let wrong = Arc::new(NamedPipeTransport::new(core.pipe.clone(), Some(core.pid() + 1)));
    match Client::connect(wrong, "test", ClientOptions::default()).await {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}"),
        Err(e) => panic!("unexpected error {e}"),
        Ok(_) => panic!("a pipe served by another process was accepted"),
    }
    // A pipe name outside \\.\pipe\ is refused at start.
    let mut bad = core_command(r"C:\not-a-pipe").spawn().unwrap();
    assert_eq!(bad.wait().unwrap().code(), Some(2));
}

/// When the parent pipe closes, the core ends its programs and exits 0.
#[tokio::test(flavor = "multi_thread")]
async fn closing_the_parent_pipe_ends_the_core_and_its_programs() {
    let mut core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["cmd.exe", "/d"])).await.unwrap();
    let pid = t.pid.unwrap();
    assert!(alive(pid));
    drop(c);
    core.stdin = None;
    let s = core.wait_exit(T).expect("the core did not exit after its parent pipe closed");
    assert!(s.success(), "exit status {s:?}");
    assert!(gone_within(pid, Duration::from_secs(10)), "the program outlived the core");
}

/// A core that is killed takes its programs with it (each terminal's job ends with its last handle).
#[tokio::test(flavor = "multi_thread")]
async fn a_killed_core_takes_its_programs_with_it() {
    let mut core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["cmd.exe", "/d"])).await.unwrap();
    let pid = t.pid.unwrap();
    assert!(alive(pid));
    drop(c);
    core.child.as_mut().unwrap().kill().unwrap();
    core.wait_exit(T).expect("the killed core");
    assert!(gone_within(pid, Duration::from_secs(10)), "the program outlived the killed core");
}

/// `server.stop` ends the programs and the core.
#[tokio::test(flavor = "multi_thread")]
async fn server_stop_ends_everything() {
    let mut core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::default()).await.unwrap();
    let pid = t.pid.unwrap();
    screen_until(&c, &t.address, "PS ").await;
    c.server_stop().await.unwrap();
    let s = core.wait_exit(T).expect("the core did not exit after server.stop");
    assert!(s.success(), "exit status {s:?}");
    assert!(gone_within(pid, Duration::from_secs(10)), "the shell outlived server.stop");
}
