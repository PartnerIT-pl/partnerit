//! The window's way to the core on Windows: `Launcher` starts the bundled `partnerit-core-x86_64-pc-windows-msvc.exe`
//! (made by `partnerit-app/sidecars/build-core.sh`) on a random named pipe with `EnvPolicy::private`, and `CoreProcess`
//! connects to it. Skipped, loudly, when the bundled core is missing. The other integration tests are Unix-only.
#![cfg(windows)]

use partnerit_core_client::{bundled_file_name, AttachOptions, ClientOptions, EnvPolicy, Launcher, LauncherConfig, Output, RunSpec, Subscription};
use std::path::PathBuf;
use std::time::Duration;

const T: Duration = Duration::from_secs(30);

fn exe_or_skip(test: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin").join(bundled_file_name()?);
    if p.is_file() {
        Some(std::fs::canonicalize(p).unwrap())
    } else {
        eprintln!("SKIPPED {test}: the bundled partnerit-core is not at {p:?}; run partnerit-app/sidecars/build-core.sh");
        None
    }
}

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
async fn launcher_starts_the_core_on_a_pipe_and_a_powershell_session_works() {
    let Some(exe) = exe_or_skip("launcher_starts_the_core_on_a_pipe_and_a_powershell_session_works") else { return };
    let dir = tempfile::Builder::new().prefix("partnerit-t-").tempdir().unwrap();
    let launcher = Launcher::new(LauncherConfig {
        exe,
        socket: dir.path().join("run").join("core.sock"),
        owner: format!("partnerit-test-owner-{}", std::process::id()),
        env: EnvPolicy::private(dir.path()).unwrap(),
        client: ClientOptions::default(),
    })
    .unwrap();
    assert!(launcher.child_env().contains_key("SystemRoot"), "Windows programs need SystemRoot: {:?}", launcher.child_env().keys());
    let mut core = launcher.start().await.expect("start the core");
    assert!(core.endpoint().to_string_lossy().starts_with(r"\\.\pipe\partnerit-core-"), "{}", core.endpoint().display());
    let c = core.connect().await.expect("connect over the pipe");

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
    let report = core.stop(Duration::from_secs(10)).await.unwrap();
    assert!(!report.killed, "the core had to be killed: {report:?}");
    assert!(report.status.is_some_and(|s| s.success()), "{report:?}");
    assert!(!core.is_running());
}
