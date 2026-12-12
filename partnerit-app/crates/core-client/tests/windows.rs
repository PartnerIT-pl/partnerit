//! The terminals on Windows: ConPTY through the pseudo-terminal library served in the test's own process, with
//! `EnvPolicy::private`. The other integration tests are Unix-only.
#![cfg(windows)]

use partnerit_core_client::{AttachOptions, Client, ClientOptions, EnvPolicy, InProcessTransport, Output, RunSpec, Subscription};
use partnerit_pty::server::Core as PtyCore;
use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

const T: Duration = Duration::from_secs(30);

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

async fn read_until(sub: &mut Subscription, buf: &mut Vec<u8>, what: &[u8]) {
    let end = tokio::time::Instant::now() + T;
    while !contains(buf, what) {
        match tokio::time::timeout_at(end, sub.recv()).await {
            Ok(Some(Output::Data(b))) | Ok(Some(Output::Repaint(b))) => buf.extend_from_slice(&b),
            other => panic!("waiting for {:?}: {other:?}; tail: {:?}", String::from_utf8_lossy(what), String::from_utf8_lossy(&buf[buf.len().saturating_sub(400)..])),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_powershell_session_works_in_the_private_environment() {
    let dir = tempfile::Builder::new().prefix("partnerit-t-").tempdir().unwrap();
    let env = EnvPolicy::private(dir.path()).unwrap();
    assert!(env.vars().contains_key("SystemRoot"), "Windows programs need SystemRoot: {:?}", env.vars().keys());
    let pty = PtyCore::with_environment(env.vars().iter().map(|(k, v)| (OsString::from(k), OsString::from(v))).collect(), dir.path().to_path_buf());
    let serving = pty.clone();
    let transport = InProcessTransport::new(move |d| {
        tokio::spawn(serving.clone().serve_connection(d.read, d.write));
    });
    let c = Client::connect(Arc::new(transport), format!("partnerit-test-owner-{}", std::process::id()), ClientOptions::default()).await.expect("connect");

    let t = c.run(RunSpec::default()).await.unwrap();
    let (att, mut sub) = c.attach(&t.address, AttachOptions::new(100, 30)).await.unwrap();
    let mut buf = Vec::new();
    // The private environment reached the program: its TEMP is under the test's directory.
    att.send_input(b"Write-Output ('pc-' + ($env:TEMP -like '*partnerit-t-*') + '-' + (6*7))\r").unwrap();
    read_until(&mut sub, &mut buf, b"pc-True-42").await;
    att.resize(90, 20).unwrap();
    att.send_input(b"Write-Output ('pc-w' + $Host.UI.RawUI.WindowSize.Width)\r").unwrap();
    read_until(&mut sub, &mut buf, b"pc-w90").await;

    let r = c.kill(&t.address).await.unwrap();
    assert!(!r.is_live());
    drop((att, sub, c));
    pty.shutdown().await;
}
