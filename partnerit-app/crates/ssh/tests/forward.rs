//! job-5d5.8: the tunnel paths of `manager/forward.rs` (`SshManager::open_forward`, [`partnerit_ssh::Forward`]) against a
//! real `sshd` container: a tunnel that carries traffic and closes once, one that ends on its own, the failures
//! (wrong password, a cancelled or an unanswered password window, a bad request), and the failure of a login on a
//! port where nothing listens (the path of `early_failure` when `ssh` ends before its terminal is attached).
//!
//! Every password is a visibly fake value of the container. Skipped with a printed reason when Docker or the bundled
//! core is missing.

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use std::io::Read;
use std::time::Duration;

/// `partnerit_term_proto::exit_code::NOT_READY`, the code of a failed connect.
const NOT_READY: i32 = 4;

fn target(port: u16) -> Target {
    Target::parse("tester@127.0.0.1", Some(i64::from(port))).unwrap()
}

/// The banner `sshd` sends to whoever connects to `port` on this machine.
async fn banner(port: u16) -> String {
    tokio::task::spawn_blocking(move || {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect to the tunnel");
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).expect("the tunnel carries the banner");
        String::from_utf8_lossy(&b).into_owned()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_carries_traffic_and_is_closed_once() {
    let Some(sshd) = Sshd::start("a_tunnel_carries_traffic_and_is_closed_once") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("a_tunnel_carries_traffic_and_is_closed_once", script.clone(), |_| {}).await else { return };
    let m = fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));

    // The remote end is the container's own sshd, as seen from the SSH host.
    let f = m.open_forward(&conv(1), target(sshd.port), "127.0.0.1", 22, "tunnel-a").await.expect("the tunnel opens");
    assert_eq!(f.remote(), "127.0.0.1:22");
    assert!(f.local_address().starts_with("127.0.0.1:") && f.ended().is_none());
    assert_eq!(banner(f.local_port()).await, "SSH-", "the local port reaches the remote service");

    let listed = m.forwards();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!((listed[0].name.as_str(), listed[0].remote.as_str()), ("tunnel-a", "127.0.0.1:22"));
    assert!(m.list().is_empty(), "a tunnel is not a session");
    let opened = fx.audit_records("ssh_forward_opened");
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert!(opened[0].to_string().contains(&format!("127.0.0.1:{}", f.local_port())), "{}", opened[0]);

    f.close("test closes it").await;
    f.close("a second close is ignored").await;
    assert_eq!(f.ended().as_deref(), Some("test closes it"), "the first reason is kept");
    assert_eq!(f.wait_ended().await, "test closes it");
    assert!(m.forwards().is_empty());
    let closed = fx.audit_records("ssh_forward_closed");
    assert_eq!(closed.len(), 1, "closed once: {closed:?}");
    assert!(closed[0].to_string().contains("test closes it"), "{}", closed[0]);
    assert_eq!(fx.terminals().await, 0, "the tunnel's terminal is removed");
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_whose_ssh_exits_ends_with_its_last_line() {
    let Some(sshd) = Sshd::start("a_tunnel_whose_ssh_exits_ends_with_its_last_line") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("a_tunnel_whose_ssh_exits_ends_with_its_last_line", script.clone(), |_| {}).await else { return };
    let m = fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let f = m.open_forward(&conv(1), target(sshd.port), "127.0.0.1", 22, "tunnel-b").await.expect("the tunnel opens");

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
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_failures_say_why_and_leave_nothing_running() {
    let Some(sshd) = Sshd::start("tunnel_failures_say_why_and_leave_nothing_running") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("tunnel_failures_say_why_and_leave_nothing_running", script.clone(), |s| s.connect_wait = Duration::from_secs(15)).await else { return };
    let m = fx.mgr().clone();
    let c = conv(1);

    // Requests that are refused before anything starts.
    for (host, port, what) in [("bad host!", 22, "bad remote host"), ("a/b", 22, "bad remote host"), ("127.0.0.1", 0, "port out of range")] {
        let f = m.open_forward(&c, target(sshd.port), host, port, "tunnel-x").await.err().expect("refused");
        assert_eq!(f.kind, "usage", "{}", f.message);
        assert!(f.message.contains(what), "{}", f.message);
    }
    assert_eq!(fx.terminals().await, 0);
    assert!(fx.audit_records("ssh_forward_start").is_empty(), "nothing was started");

    // A wrong password: the reason is the authentication, the last lines of ssh are quoted.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(WRONG_PASSWORD));
    let f = m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-w").await.err().expect("authentication fails");
    assert_eq!((f.kind, f.code), ("forward_failed", NOT_READY), "{}", f.message);
    assert_eq!(f.data["reason"], "authentication_failed", "{}", f.message);
    assert!(f.message.contains("authentication failed") && f.message.contains("Nothing is left running") && f.message.contains("Last lines of ssh:"), "{}", f.message);
    assert_eq!(fx.terminals().await, 0);
    assert!(m.forwards().is_empty());

    // The password window cancelled.
    script.push(PromptKind::Password, Answer::Cancel);
    let f = m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-c").await.err().expect("cancelled");
    assert_eq!(f.kind, "forward_failed", "{}", f.message);
    assert_eq!(f.data["reason"], "cancelled_by_user", "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    // The password window never answered: the wait ends with a timeout of its own kind.
    script.push(PromptKind::Password, Answer::Hang);
    let f = m.open_forward(&c, target(sshd.port), "127.0.0.1", 22, "tunnel-t").await.err().expect("times out");
    assert_eq!(f.kind, "forward_timed_out", "{}", f.message);
    assert_eq!(f.data["reason"], "timed_out", "{}", f.message);
    assert!(f.message.contains("not ready within 15 s"), "{}", f.message);
    assert_eq!(fx.terminals().await, 0);

    let failed = fx.audit_records("ssh_forward_failed");
    assert_eq!(failed.len(), 3, "{failed:?}");
    assert!(fx.audit_records("ssh_forward_opened").is_empty());
    assert!(m.forwards().is_empty());
    fx.finish().await;
}

/// A login on a port where nothing listens: `ssh` ends at once, often before its terminal is attached, which is the path
/// of `early_failure` (`launch_ssh`). Whichever path reports it, the reason and the last lines of `ssh` reach the agent
/// and the record, and the terminal is removed. Repeated, because which path wins is a race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_that_ends_before_the_terminal_is_attached_reports_ssh_last_lines() {
    let script = Script::new();
    let Some(fx) = Fx::new("a_login_that_ends_before_the_terminal_is_attached_reports_ssh_last_lines", script.clone(), |_| {}).await else { return };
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
