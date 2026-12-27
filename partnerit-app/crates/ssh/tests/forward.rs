//! job-5d5.8: the tunnel paths of `manager/forward.rs` (`SshManager::open_forward`, [`partnerit_ssh::Forward`]) against a
//! real `sshd` container: a tunnel that carries traffic and closes once, one that ends on its own, the failures
//! (wrong password, a cancelled or an unanswered password window, a bad request), and the failure of a login on a
//! port where nothing listens (the path of `early_failure` when `ssh` ends before its terminal is attached).
//!
//! job-rrg.3: the local end is a Unix socket in the private directory (0700), and `ssh` opens no TCP listener for it.
//!
//! Every password is a visibly fake value of the container. Skipped with a printed reason when Docker or the bundled
//! core is missing.
// Unix-only test: Unix permissions, sockets or signals (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::{LocalEnd, Target};
use partnerit_tool_common::attempt::Attempt;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

/// `partnerit_term_proto::exit_code::NOT_READY`, the code of a failed connect.
const NOT_READY: i32 = 4;

fn target(port: u16) -> Target {
    Target::parse("tester@127.0.0.1", Some(i64::from(port))).unwrap()
}

/// The banner `sshd` sends to whoever connects to the tunnel's Unix socket on this machine.
async fn banner(path: &Path) -> String {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut c = std::os::unix::net::UnixStream::connect(&path).expect("connect to the tunnel's socket");
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).expect("the tunnel carries the banner");
        String::from_utf8_lossy(&b).into_owned()
    })
    .await
    .unwrap()
}

/// The inodes of every listening TCP socket on this machine (`/proc/net/tcp` and `/proc/net/tcp6`, state 0A).
fn tcp_listener_inodes() -> Vec<String> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .flat_map(|f| std::fs::read_to_string(f).unwrap_or_default().lines().skip(1).map(str::to_string).collect::<Vec<_>>())
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 9 && f[3] == "0A").then(|| f[9].to_string())
        })
        .collect()
}

/// The socket inodes held by the processes that were started with the argument `arg` (this user's processes).
fn sockets_of_processes_with_argument(arg: &str) -> (usize, Vec<String>) {
    let mut procs = 0;
    let mut inodes = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let dir = e.path();
        if !std::fs::read(dir.join("cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == arg.as_bytes())) {
            continue;
        }
        procs += 1;
        for fd in std::fs::read_dir(dir.join("fd")).into_iter().flatten().flatten() {
            if let Ok(t) = std::fs::read_link(fd.path()) {
                if let Some(i) = t.to_string_lossy().strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    inodes.push(i.to_string());
                }
            }
        }
    }
    (procs, inodes)
}

/// The tunnel sockets left in the private directory.
fn tunnel_sockets(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("tunnel-")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_carries_traffic_and_is_closed_once() {
    let Some(sshd) = Sshd::start("a_tunnel_carries_traffic_and_is_closed_once") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));

    // The remote end is the container's own sshd, as seen from the SSH host.
    let f = m.open_forward(&conv(1), target(sshd.port), "127.0.0.1", 22, "tunnel-a", &Attempt::default()).await.expect("the tunnel opens");
    assert_eq!(f.remote(), "127.0.0.1:22");
    assert!(f.ended().is_none());

    // job-rrg.3: the local end is a Unix socket of this user in the private directory (0700), made 0600 by ssh.
    let private = fx.dir.path().join("ap");
    let LocalEnd::Unix(sock) = f.local_end().clone() else { panic!("the local end is a Unix socket: {}", f.local_address()) };
    assert_eq!(sock.parent(), Some(private.as_path()), "{}", sock.display());
    assert_eq!(f.local_address(), sock.display().to_string());
    let dir_meta = std::fs::metadata(&private).unwrap();
    let sock_meta = std::fs::symlink_metadata(&sock).unwrap();
    // SAFETY: `geteuid` has no preconditions.
    let me = unsafe { libc::geteuid() };
    assert_eq!((dir_meta.permissions().mode() & 0o777, dir_meta.uid()), (0o700, me));
    assert!(sock_meta.file_type().is_socket());
    assert_eq!((sock_meta.permissions().mode() & 0o777, sock_meta.uid()), (0o600, me));
    assert_eq!(banner(&sock).await, "SSH-", "the socket reaches the remote service");

    // ...and ssh opens no TCP listener for it.
    let control = sock.with_extension("ctl");
    let (procs, held) = sockets_of_processes_with_argument(&format!("ControlPath={}", control.display()));
    assert_eq!(procs, 1, "the ssh process of the tunnel is found by its control socket");
    assert!(!control.exists(), "nothing else can use the login of the tunnel");
    let listening = tcp_listener_inodes();
    assert!(!held.is_empty() && held.iter().all(|i| !listening.contains(i)), "no TCP listener of ssh: {held:?}");

    let listed = m.forwards();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!((listed[0].name.as_str(), listed[0].remote.as_str(), listed[0].local.as_str()), ("tunnel-a", "127.0.0.1:22", f.local_address().as_str()));
    assert!(m.list().is_empty(), "a tunnel is not a session");
    let opened = fx.audit_records("ssh_forward_opened");
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert!(opened[0].to_string().contains(&format!("\"local\":\"{}\"", f.local_address())), "{}", opened[0]);

    f.close("test closes it").await;
    f.close("a second close is ignored").await;
    assert_eq!(f.ended().as_deref(), Some("test closes it"), "the first reason is kept");
    assert_eq!(f.wait_ended().await, "test closes it");
    assert!(m.forwards().is_empty());
    assert!(!sock.exists(), "the socket is removed");
    let closed = fx.audit_records("ssh_forward_closed");
    assert_eq!(closed.len(), 1, "closed once: {closed:?}");
    assert!(closed[0].to_string().contains("test closes it"), "{}", closed[0]);
    assert_eq!(fx.terminals().await, 0, "the tunnel's terminal is removed");
    fx.finish().await;
}

/// job-rrg.3: the login is the one of the user's configuration, its forwards are not opened. One of them is on a port that is
/// taken, which ended the whole tunnel when the forwards of the configuration opened with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forwards_of_the_users_configuration_do_not_open_with_a_tunnel() {
    let Some(sshd) = Sshd::start("the_forwards_of_the_users_configuration_do_not_open_with_a_tunnel") else { return };
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    // `Port` and the host name are read from the configuration; `ControlPersist` would send ssh to the background.
    let text = format!(
        "Host tunnel-alias\n  HostName 127.0.0.1\nHost *\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile /dev/null\n  IdentityAgent none\n  PubkeyAuthentication no\n  ControlMaster auto\n  ControlPath {}/user-%C\n  ControlPersist yes\n  LocalForward {} 127.0.0.1:22\n  DynamicForward 127.0.0.1:{free}\n  RemoteForward 47813 127.0.0.1:22\n",
        dir.path().join("known_hosts").display(),
        dir.path().display(),
        taken.local_addr().unwrap().port(),
    );
    std::fs::write(&config, text).unwrap();
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| s.extra_args = vec!["-F".into(), config.display().to_string()]).await;
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let alias = Target::parse("tester@tunnel-alias", Some(i64::from(sshd.port))).unwrap();
    let f = fx.mgr().open_forward(&conv(1), alias, "127.0.0.1", 22, "tunnel-config", &Attempt::default()).await.expect("the tunnel opens with the user's configuration");
    let LocalEnd::Unix(sock) = f.local_end().clone() else { panic!("{}", f.local_address()) };
    assert_eq!(banner(&sock).await, "SSH-");
    assert!(std::net::TcpStream::connect(("127.0.0.1", free)).is_err(), "the dynamic forward is not open");
    // Port 47813 is BAC5: the remote forward would listen in the container.
    let remote = sshd.exec("cat /proc/net/tcp /proc/net/tcp6 | grep -ic ':BAC5 ' || true");
    assert_eq!(remote.trim(), "0", "the remote forward is not open");
    assert!(f.ended().is_none());
    f.close("done").await;
    assert_eq!(tunnel_sockets(&fx.dir.path().join("ap")), Vec::<String>::new());
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_whose_ssh_exits_ends_with_its_last_line() {
    let Some(sshd) = Sshd::start("a_tunnel_whose_ssh_exits_ends_with_its_last_line") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let f = m.open_forward(&conv(1), target(sshd.port), "127.0.0.1", 22, "tunnel-b", &Attempt::default()).await.expect("the tunnel opens");

    // The server ends the connection: every sshd process of the account's login goes.
    sshd.exec("pkill -f 'sshd.*tester' || true");
    let why = tokio::time::timeout(Duration::from_secs(30), f.wait_ended()).await.expect("the tunnel ends when ssh exits");
    assert!(why.starts_with("the SSH tunnel ended: ssh exited"), "{why}");
    assert!(m.forwards().is_empty());
    // `wait_ended` returns when the reason is set; the record follows at once.
    for _ in 0..50 {
        if !fx.audit_records("ssh_forward_closed").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fx.audit_records("ssh_forward_closed").len(), 1);
    f.close("late close").await;
    assert_eq!(fx.audit_records("ssh_forward_closed").len(), 1, "an ended tunnel is not closed twice");
    assert_eq!(fx.terminals().await, 0);
    assert!(tunnel_sockets(&fx.dir.path().join("ap")).is_empty(), "the socket of a tunnel that ended on its own is removed");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_failures_say_why_and_leave_nothing_running() {
    let Some(sshd) = Sshd::start("tunnel_failures_say_why_and_leave_nothing_running") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| s.connect_wait = Duration::from_secs(15)).await;
    let m = fx.mgr().clone();
    let c = conv(1);

    // Requests that are refused before anything starts.
    for (host, port, what) in [("bad host!", 22, "remote host"), ("a/b", 22, "remote host"), ("127.0.0.1", 0, "`port` is 0")] {
        let f = m.open_forward(&c, target(sshd.port), host, port, "tunnel-x", &Attempt::default()).await.err().expect("refused");
        assert_eq!(f.kind, "usage", "{}", f.message);
        assert!(f.message.contains(what), "{}", f.message);
    }
    assert_eq!(fx.terminals().await, 0);
    assert!(fx.audit_records("ssh_forward_start").is_empty(), "nothing was started");

    // A wrong password: the reason is the authentication, the last lines of ssh are quoted.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(WRONG_PASSWORD));
    let f = m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-w", &Attempt::default()).await.err().expect("authentication fails");
    assert_eq!((f.kind, f.code), ("forward_failed", NOT_READY), "{}", f.message);
    assert_eq!(f.data["reason"], "authentication_failed", "{}", f.message);
    assert!(f.message.contains("authentication failed") && f.message.contains("Nothing is left running") && f.message.contains("Last lines of ssh:"), "{}", f.message);
    assert_eq!(fx.terminals().await, 0);
    assert!(m.forwards().is_empty());

    // The password window cancelled.
    script.push(PromptKind::Password, Answer::Cancel);
    let f = m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-c", &Attempt::default()).await.err().expect("cancelled");
    assert_eq!(f.kind, "forward_failed", "{}", f.message);
    assert_eq!(f.data["reason"], "cancelled_by_user", "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    // The person disconnects the session the tunnel is for while its question is open: `ssh` ends at once and the question goes.
    script.push(PromptKind::Password, Answer::Hang);
    let (asked, gone) = (script.kinds().len(), script.dismissed.lock().unwrap().len());
    let attempt = Attempt::new(|_| {});
    let stop = async {
        let until = Instant::now() + Duration::from_secs(10);
        while script.kinds().len() == asked {
            assert!(Instant::now() < until, "the tunnel's question did not come");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        attempt.cancel();
        Instant::now()
    };
    let (r, at) = tokio::join!(m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-d", &attempt), stop);
    let f = r.err().expect("cancelled");
    assert_eq!((f.kind, &f.data["reason"]), ("forward_failed", &serde_json::json!("cancelled_by_user")), "{}", f.message);
    assert_eq!(script.dismissed.lock().unwrap().len(), gone + 1, "the question is off the screen");
    assert!(at.elapsed() < Duration::from_secs(8), "{:?}", at.elapsed());
    assert_eq!(fx.terminals().await, 0);

    // The password window never answered: the wait ends with a timeout of its own kind.
    script.push(PromptKind::Password, Answer::Hang);
    let f = m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-t", &Attempt::default()).await.err().expect("times out");
    assert_eq!(f.kind, "forward_timed_out", "{}", f.message);
    assert_eq!(f.data["reason"], "timed_out", "{}", f.message);
    assert!(f.message.contains("not ready within 15 s"), "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    let failed = fx.audit_records("ssh_forward_failed");
    assert_eq!(failed.len(), 4, "{failed:?}");
    assert!(fx.audit_records("ssh_forward_opened").is_empty());
    assert!(m.forwards().is_empty());
    assert!(tunnel_sockets(&fx.dir.path().join("ap")).is_empty(), "a failed tunnel leaves no socket");
    fx.finish().await;
}

/// A login on a port where nothing listens: `ssh` ends at once, often before its terminal is attached, which is the path
/// of `early_failure` (`launch_ssh`). Whichever path reports it, the reason and the last lines of `ssh` reach the agent
/// and the record, and the terminal is removed. Repeated, because which path wins is a race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_that_ends_before_the_terminal_is_attached_reports_ssh_last_lines() {
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    // A port that was free a moment ago: nothing listens on it.
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    for round in 0..6 {
        let f = m.connect(&conv(1), target(port), None, false, None).await.err().expect("connection refused");
        assert_eq!((f.kind, f.code), ("connect_failed", NOT_READY), "round {round}: {}", f.message);
        assert_eq!(f.data["reason"], "connection_refused", "round {round}: {}", f.message);
        assert!(f.message.contains("Last lines of ssh:") && f.message.contains("onnection refused"), "round {round}: {}", f.message);
        assert_eq!(fx.terminals().await, 0, "round {round}: the terminal is removed");
    }
    let failed = fx.audit_records("ssh_connect_failed");
    assert_eq!(failed.len(), 6, "{failed:?}");
    assert!(failed.iter().all(|r| r.to_string().contains("connection_refused") && r.to_string().contains("onnection refused")), "{failed:?}");
    fx.finish().await;
}
