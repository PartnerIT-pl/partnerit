//! The core started on demand: `partnerit-core start` attaches to the running core or starts `serve` detached, one
//! core runs per lock, the core outlives its starter, `stop` ends it with every program, and a killed core leaves no
//! program behind. Each test uses its own state and data directories, so it never meets the account's core.
#![cfg(target_os = "linux")]

mod program;

use partnerit_link::WindowKeyPair;
use partnerit_services::rt;
use program::{call, link};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_partnerit-core")
}

/// The directories of one test's core, and the core it started (stopped, or killed, when the test ends).
struct Dirs {
    dir: tempfile::TempDir,
    pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Started {
    pid: u32,
    socket: PathBuf,
    started: bool,
}

impl Dirs {
    fn new() -> Dirs {
        // In /tmp: short enough for the socket's path.
        let dir = tempfile::Builder::new().prefix("pc-od-").tempdir_in("/tmp").unwrap();
        // The home of the test's account (`partnerit_link::fence`): a terminal starts there.
        std::fs::create_dir(dir.path().join("home")).unwrap();
        Dirs { dir, pid: None }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("s")
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("d")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, verb: &str) -> Command {
        let mut c = Command::new(exe());
        c.arg(verb).arg("--state-dir").arg(self.state());
        if verb != "stop" {
            c.arg("--data-dir").arg(self.data());
        }
        c.stdin(Stdio::null()).env(partnerit_link::fence::ROOT, self.dir.path());
        c
    }

    fn parse(out: &Output) -> Started {
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "start failed: {text} {}", String::from_utf8_lossy(&out.stderr));
        let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).unwrap_or_else(|| panic!("no {name} in {text}")).to_string();
        Started { pid: field("pid").parse().unwrap(), socket: PathBuf::from(field("socket")), started: text.lines().any(|l| l == "started") }
    }

    /// Runs `partnerit-core start` to its end.
    fn start(&mut self) -> Started {
        let s = Dirs::parse(&self.command("start").output().unwrap());
        self.pid = Some(s.pid);
        s
    }

    /// Lists a window key for the core (before it starts).
    fn list(&self, key: &WindowKeyPair) {
        partnerit_link::start::private_dir(&self.data()).unwrap();
        std::fs::write(self.data().join(partnerit_core::authorized::FILE), format!("{} test\n", key.public().to_text())).unwrap();
    }

    fn stop(&mut self) -> Output {
        let out = self.command("stop").output().unwrap();
        self.pid = None;
        out
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            let _ = self.command("stop").output();
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
    }
}

/// The process exists and is not a zombie.
fn alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat.rsplit_once(')').and_then(|(_, rest)| rest.trim_start().chars().next()) != Some('Z'),
        Err(_) => false,
    }
}

fn until(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    f()
}

fn read_pid(path: &Path) -> u32 {
    assert!(until(Duration::from_secs(10), || std::fs::read_to_string(path).map(|t| !t.trim().is_empty()).unwrap_or(false)), "{} was not written", path.display());
    std::fs::read_to_string(path).unwrap().trim().parse().unwrap()
}

/// The `serve` processes of this test's state directory.
fn serving(state: &Path) -> Vec<u32> {
    let want = state.as_os_str().as_encoded_bytes().to_vec();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let args: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
            args.contains(&b"serve".as_slice()) && args.contains(&want.as_slice()) && alive(*pid)
        })
        .collect()
}

#[test]
fn a_start_survives_its_starter_and_a_start_with_another_environment_attaches_to_it() {
    let mut d = Dirs::new();
    let first = d.start();
    assert!(first.started, "{first:?}");
    assert!(first.socket.starts_with(d.state()), "the socket is in the state directory: {first:?}");
    // The starter has ended; the core lives on, no longer its child.
    std::thread::sleep(Duration::from_millis(500));
    assert!(alive(first.pid), "the core outlived its starter");
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", first.pid)).unwrap();
    let ppid: u32 = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert_ne!(ppid, std::process::id());
    let lock = std::fs::read_to_string(d.state().join(partnerit_link::start::LOCK_FILE)).unwrap();
    assert_eq!(lock, format!("pid {}\nsocket {}\n", first.pid, first.socket.display()));

    // Another starter environment: no runtime directory variable, a setting of the core's, another display. The
    // lock decides, so it is the same core.
    let mut other = d.command("start");
    other.env_remove("XDG_RUNTIME_DIR").env("PARTNERIT_CORE_DATA", d.file("elsewhere")).env("DISPLAY", ":99").env("HOME", d.file("home"));
    let second = Dirs::parse(&other.output().unwrap());
    assert_eq!(second, Started { started: false, ..first.clone() }, "attached to the running core");
    assert!(!d.file("elsewhere").exists());

    // When the account's user manager is reachable, the core runs in a scope of its own and records it.
    let bus = Path::new(&format!("/run/user/{}/bus", unsafe { libc::geteuid() })).exists();
    if bus {
        let cg = std::fs::read_to_string(format!("/proc/{}/cgroup", first.pid)).unwrap();
        assert!(cg.contains("/partnerit-core-") && cg.contains(".scope"), "{cg}");
        assert!(d.state().join(partnerit_core::leftovers::SCOPE).exists());
    }

    let out = d.stop();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), format!("stopped {}", first.pid));
    assert!(!alive(first.pid));
    assert!(!first.socket.exists(), "the socket is removed");
    let out = d.stop();
    assert!(out.status.success() && String::from_utf8_lossy(&out.stderr).contains("No core runs"));
}

#[test]
fn simultaneous_starts_make_one_core() {
    let mut d = Dirs::new();
    let starters: Vec<_> = (0..4).map(|_| d.command("start").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()).collect();
    let results: Vec<Started> = starters.into_iter().map(|c| Dirs::parse(&c.wait_with_output().unwrap())).collect();
    d.pid = Some(results[0].pid);
    assert!(results.iter().all(|r| r.pid == results[0].pid && r.socket == results[0].socket), "{results:?}");
    assert!(results.iter().filter(|r| r.started).count() <= 1, "{results:?}");
    // A `serve` that lost the race ends at once.
    assert!(until(Duration::from_secs(5), || serving(&d.state()) == vec![results[0].pid]), "{:?}", serving(&d.state()));
    assert!(d.stop().status.success());
}

/// Opens a terminal whose program writes its pid to `leader`, starts a job that ignores the hangup in a process group
/// of its own and writes its pid to `job`, then waits.
fn open_terminal(socket: &Path, key: &WindowKeyPair, leader: &Path, job: &Path) {
    let script = format!("set -m; (trap '' HUP; exec sleep 1001) & echo $! > {}; echo $$ > {}; exec sleep 1000", job.display(), leader.display());
    rt::block_on(async {
        let (welcomed, window, _questions) = link(socket, key).await.expect("the listed key is welcomed");
        // Where nothing ends a login's processes at logout (read here, in the test's process), the core says it
        // outlives the logout. Under `KillUserProcesses=yes` the answer depends on the core's scope, not this process's.
        if partnerit_core::logind::outlives_logout() {
            assert!(welcomed.outlives_logout, "the welcome says the core outlives the logout");
        }
        call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", script], "cols": 80, "rows": 24}})).await;
    });
}

#[test]
fn stop_ends_every_program() {
    let mut d = Dirs::new();
    let key = WindowKeyPair::generate().unwrap();
    d.list(&key);
    let core = d.start();
    let (leader, job) = (d.file("leader"), d.file("job"));
    open_terminal(&core.socket, &key, &leader, &job);
    let (leader, job) = (read_pid(&leader), read_pid(&job));
    assert!(alive(leader) && alive(job));
    let out = d.stop();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!alive(core.pid));
    assert!(until(Duration::from_secs(2), || !alive(leader) && !alive(job)), "the programs ended before the core did");
    assert!(!d.state().join(partnerit_core::leftovers::SESSIONS).exists(), "nothing is left to sweep");
}

#[test]
fn a_killed_core_leaves_no_program() {
    let mut d = Dirs::new();
    let key = WindowKeyPair::generate().unwrap();
    d.list(&key);
    let core = d.start();
    let (leader_file, job_file) = (d.file("leader"), d.file("job"));
    open_terminal(&core.socket, &key, &leader_file, &job_file);
    let (leader, job) = (read_pid(&leader_file), read_pid(&job_file));
    // The session record names the job once the core has refreshed it.
    let record = d.state().join(partnerit_core::leftovers::SESSIONS);
    assert!(
        until(Duration::from_secs(10), || std::fs::read_to_string(&record).map(|r| r.contains(&format!(" {job}:"))).unwrap_or(false)),
        "the record names the job: {:?}",
        std::fs::read_to_string(&record)
    );

    unsafe {
        libc::kill(core.pid as i32, libc::SIGKILL);
    }
    assert!(until(Duration::from_secs(5), || !alive(core.pid)));
    // The leader ends with the core (PR_SET_PDEATHSIG and the hangup of its terminal).
    assert!(until(Duration::from_secs(5), || !alive(leader)), "the terminal's program ended with the core");

    // The job ignored the hangup and is in a process group of its own. The next start on these directories ends it
    // before anything else (the session record; the previous scope too, when there was one).
    assert!(alive(job), "the job outlived the hangup, as a job that ignores it does");
    // Its socket's file is still there (job-bzn): nobody takes it for a core, and the next start replaces it.
    assert!(core.socket.exists() && std::os::unix::net::UnixStream::connect(&core.socket).is_err());
    let again = d.start();
    assert!(again.started && again.pid != core.pid, "{again:?}");
    assert_eq!(again.socket, core.socket);
    assert!(std::os::unix::net::UnixStream::connect(&again.socket).is_ok(), "the same path leads to the new core");
    assert!(until(Duration::from_secs(5), || !alive(job)), "the next start swept what the killed core left");
    assert!(d.stop().status.success());
    assert!(!again.socket.exists(), "a core that is stopped takes its socket with it");
}

/// `start --server` passes the server mode to the `serve` it starts.
#[test]
fn start_passes_the_server_mode_to_the_core_it_starts() {
    let mut d = Dirs::new();
    let mut c = d.command("start");
    // A visibly fake server: the core logs in only when a window asks it to.
    c.args(["--server", "http://127.0.0.1:9", "--refresh-token", "window"]);
    let s = Dirs::parse(&c.output().unwrap());
    d.pid = Some(s.pid);
    let cmd = std::fs::read(format!("/proc/{}/cmdline", s.pid)).unwrap();
    let args: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
    let at = args.iter().position(|a| *a == b"--server").expect("--server reached serve");
    assert_eq!(args[at + 1], b"http://127.0.0.1:9");
    assert!(args.windows(2).any(|w| w[0] == b"--refresh-token" && w[1] == b"window"));
    assert!(d.stop().status.success());
}

/// The window's `ssh` of these tests is `partnerit-core stdio` run directly, as `sshd` runs it for the window's login:
/// the core's end of the SSH link without a jumphost.
fn ssh_command<'a>(d: &'a Dirs, extra: &'a [&'a str]) -> impl Fn(partnerit_link::process::Remote) -> tokio::process::Command + Send + Sync + 'a {
    move |remote| {
        let mut c = tokio::process::Command::new(exe());
        c.arg("stdio");
        if remote.x11 {
            c.arg("--x11");
        }
        if let Some(key) = &remote.pair_for {
            c.arg("--pair-for").arg(key.to_text());
        }
        c.arg("--state-dir").arg(d.state()).arg("--data-dir").arg(d.data()).args(extra);
        c
    }
}

/// The `stdio` processes of this test's state directory.
fn stdio_processes(state: &Path) -> Vec<u32> {
    let want = state.as_os_str().as_encoded_bytes().to_vec();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let args: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
            args.contains(&b"stdio".as_slice()) && args.contains(&want.as_slice()) && alive(*pid)
        })
        .collect()
}

/// The pid the core of `d` named in its lock, so a failed test still stops it.
fn note_core(d: &mut Dirs) {
    let lock = std::fs::read_to_string(d.state().join(partnerit_link::start::LOCK_FILE)).unwrap();
    d.pid = lock.lines().find_map(|l| l.strip_prefix("pid ")?.parse().ok());
}

/// `stdio` starts the account's core (here the test's), the window pairs in that same login (one `ssh` for the first
/// link), a second link attaches to the same core without pairing, a first link of a paired key gets no pairing code,
/// and the process of a link that ended is gone.
#[test]
fn stdio_starts_the_core_and_the_window_pairs_over_its_login() {
    use partnerit_link::{process, Options, Transport, WindowHello};
    let mut d = Dirs::new();
    let key = WindowKeyPair::generate().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    {
        let logins = std::sync::atomic::AtomicUsize::new(0);
        let login = ssh_command(&d, &[]);
        let spawn = |remote: partnerit_link::process::Remote| {
            logins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            login(remote)
        };
        rt.block_on(async {
            let hello = WindowHello { id: "window-test", key: &key, resume: None, desktop: None };
            let (first, window, _q) = process::link(&spawn, &hello, false, Options::default()).await.expect("the first link pairs in its login");
            assert!(first.paired, "the first link paired the key");
            assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 1, "the first pairing is one login");
            assert_eq!(first.transport, Transport::Ssh, "stdio states the transport");
            let status = call(&window, "tools_status", json!(null)).await;
            assert!(status.is_object(), "{status}");
            let instance = first.core.instance.clone();
            window.close();
            let (second, again, _q) = process::link_paired_only(&spawn, &hello, false, Options::default()).await.expect("the paired key links without pairing");
            assert!(!second.paired);
            assert_eq!(second.core.instance, instance, "stdio attached to the same core");
            again.close();
            let (third, first_again, _q) = process::link(&spawn, &hello, false, Options::default()).await.expect("a first link of a paired key");
            assert!(!third.paired, "a key the core accepts does not pair again");
            first_again.close();
            assert!(partnerit_link::CodeFile::in_dir(&d.state()).current().unwrap().is_none(), "no pairing code was issued for a key the core accepts");
            assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 3, "one login per link");
        });
    }
    note_core(&mut d);
    assert_eq!(serving(&d.state()).len(), 1, "one core served both links");
    assert!(until(Duration::from_secs(10), || stdio_processes(&d.state()).is_empty()), "the window's process ended with its link");
    let opened = program::records(&d.data(), "core_link_opened");
    assert!(opened.len() >= 2 && opened.iter().all(|r| r["data"]["window"]["transport"] == "ssh"), "{opened:?}");
    assert!(d.stop().status.success());
}

/// A core whose SSH switch is off refuses the link with the reason, and a window that never paired is refused by the
/// paired-only link (the reconnect after a break).
#[test]
fn stdio_is_refused_when_the_ssh_switch_is_off_and_an_unpaired_window_does_not_pair_on_a_reconnect() {
    use partnerit_link::{process, Options, WindowHello};
    let key = WindowKeyPair::generate().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

    let mut off = Dirs::new();
    off.list(&key);
    {
        let spawn = ssh_command(&off, &["--no-ssh"]);
        rt.block_on(async {
            let hello = WindowHello { id: "window-test", key: &key, resume: None, desktop: None };
            let e = process::link_paired_only(&spawn, &hello, false, Options::default()).await.unwrap_err();
            assert_eq!(e.code(), "transport_off", "{e}");
        });
    }
    note_core(&mut off);
    assert!(off.stop().status.success());

    let mut unpaired = Dirs::new();
    {
        let spawn = ssh_command(&unpaired, &[]);
        rt.block_on(async {
            let hello = WindowHello { id: "window-test", key: &key, resume: None, desktop: None };
            let e = process::link_paired_only(&spawn, &hello, false, Options::default()).await.unwrap_err();
            assert_eq!(e.code(), "window_key_not_accepted", "{e}");
        });
    }
    note_core(&mut unpaired);
    assert!(unpaired.stop().status.success());
}

/// `stdio --x11` hands the login's `DISPLAY` and the cookie file's path to the core, and only then: without the flag
/// the login's environment is ignored, and with it a login that has no `DISPLAY` (forwarding brought none) passes none.
/// The core that `stdio` started takes nothing of the login's environment (the display belongs to the link, not to the
/// core).
#[test]
fn stdio_passes_the_logins_display_only_with_x11_and_the_core_keeps_none_of_it() {
    use partnerit_link::{process, Options, WindowHello};
    let mut d = Dirs::new();
    let key = WindowKeyPair::generate().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    {
        let login = ssh_command(&d, &[]);
        let with_display = |remote: partnerit_link::process::Remote| {
            let mut c = login(remote);
            c.env("DISPLAY", "localhost:10.0").env("XAUTHORITY", "/home/op/.Xauthority");
            c
        };
        let without_display = |remote: partnerit_link::process::Remote| {
            let mut c = login(remote);
            c.env_remove("DISPLAY").env_remove("XAUTHORITY");
            c
        };
        rt.block_on(async {
            let hello = WindowHello { id: "window-test", key: &key, resume: None, desktop: None };
            let (first, window, _q) = process::link(&with_display, &hello, true, Options::default()).await.expect("the first link pairs");
            assert!(first.x11, "the login's display reached the core");
            let place = call(&window, "tools_status", json!(null)).await;
            assert!(place.is_object(), "{place}");
            window.close();
            let (second, window, _q) = process::link_paired_only(&with_display, &hello, false, Options::default()).await.expect("a link without X11");
            assert!(!second.x11, "without --x11 the login's environment is ignored");
            window.close();
            let (third, window, _q) = process::link_paired_only(&without_display, &hello, true, Options::default()).await.expect("a link whose forwarding brought no display");
            assert!(!third.x11, "forwarding asked for and no DISPLAY in the login");
            window.close();
        });
    }
    note_core(&mut d);
    let core_pid = serving(&d.state())[0];
    let env = std::fs::read(format!("/proc/{core_pid}/environ")).unwrap_or_default();
    assert!(!env.windows(8).any(|w| w == b"DISPLAY="), "the core started by stdio has no DISPLAY of the login");
    assert!(d.stop().status.success());
}
