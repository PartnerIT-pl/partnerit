//! A tunnel of `SshManager::open_forward` on Windows, where its local end is a port of 127.0.0.1: the check of the account that
//! listens there (`partnerit_local_owner`, job-ivvi) lets this account's own tunnel through, and the port is nobody's once the
//! tunnel is closed. `tests/forward.rs` has the Unix side.
//!
//! PARTNERIT_WIN_SSHD=<address:port of the test container partnerit-test-sshd> cargo test -p partnerit-ssh --test
//! forward_windows -- --ignored --nocapture
#![cfg(windows)]

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::{LocalEnd, Target};
use partnerit_tool_common::attempt::Attempt;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a test container with sshd: PARTNERIT_WIN_SSHD"]
async fn this_account_s_own_tunnel_carries_traffic_until_it_is_closed() {
    let sshd = std::env::var("PARTNERIT_WIN_SSHD").expect("PARTNERIT_WIN_SSHD");
    let (host, port) = sshd.rsplit_once(':').expect("address:port");
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = Target::parse(&format!("tester@{host}"), Some(port.parse().unwrap())).unwrap();
    let t = Instant::now();
    let f = m.open_forward(&conv(1), target, "127.0.0.1", 22, "tunnel-win", &Attempt::default()).await.unwrap_or_else(|e| panic!("the tunnel opens: {}", e.message));
    let LocalEnd::Tcp(local) = f.local_end().clone() else { panic!("a port: {}", f.local_address()) };
    println!("open after {:?} at {}", t.elapsed(), f.local_address());
    assert!(partnerit_local_owner::listens(local) && partnerit_local_owner::taken(local).is_none(), "ssh listens as this account");
    let mut s = partnerit_local_owner::connect(local).await.expect("this account's tunnel is not refused");
    let mut banner = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(20), s.read_exact(&mut banner)).await.expect("an answer").unwrap();
    assert_eq!(&banner, b"SSH-", "the port reaches the remote service");
    drop(s);
    f.close("test closes it").await;
    assert!(!partnerit_local_owner::listens(local), "nobody listens after the tunnel is closed");
    assert!(partnerit_local_owner::connect(local).await.is_err());
}
