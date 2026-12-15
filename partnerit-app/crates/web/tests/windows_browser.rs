//! The browser on Windows (job-k9mu): the installed Chromium-family browser (Edge comes with the system) started on its
//! pipe, answering over it, and ending with every helper process when its pipe closes, when it is closed, and when its
//! owner is killed; the profile sweep tells a live owner from a dead one. Needs no container. Skips when no browser is
//! installed.
#![cfg(windows)]

use partnerit_web::*;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// The processes whose command line names `profile` (the browser and its helpers all carry `--user-data-dir`), with
/// their command lines; the PowerShell of the query names it too and is left out.
fn processes_of(profile: &Path) -> Vec<String> {
    let dir = profile.file_name().unwrap().to_string_lossy().into_owned();
    let script = format!("Get-CimInstance Win32_Process | Where-Object {{ $_.ProcessId -ne $PID -and $_.CommandLine -like '*{dir}*' }} | ForEach-Object {{ \"$($_.ProcessId) $($_.CommandLine)\" }}");
    let out = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]).stdin(Stdio::null()).output().expect("powershell runs");
    String::from_utf8_lossy(&out.stdout).lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

fn wait_gone(profile: &Path, within: Duration) -> Duration {
    let t0 = Instant::now();
    loop {
        let left = processes_of(profile);
        if left.is_empty() {
            return t0.elapsed();
        }
        assert!(t0.elapsed() < within, "{} processes of the browser still run after {within:?}: {left:?}", left.len());
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn browser() -> bool {
    match find_browser(None) {
        Ok(b) => {
            eprintln!("browser: {b:?}");
            true
        }
        Err(e) => {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            false
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_answers_on_its_pipe_and_ends_with_its_helpers() {
    if !browser() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (b, _events) = Browser::launch(&LaunchOptions::new(root.path())).await.expect("the browser starts on its pipe");
    assert!(b.version().contains('/'), "version {:?}", b.version());
    let profile = b.profile_dir().to_path_buf();
    let running = processes_of(&profile);
    eprintln!("{} processes of the browser, version {}", running.len(), b.version());
    let main = running.iter().find(|l| l.starts_with(&format!("{} ", b.pid()))).unwrap_or_else(|| panic!("the browser {} is not among {running:?}", b.pid()));
    assert!(main.contains("--remote-debugging-pipe") && main.contains("--remote-debugging-io-pipes=") && !main.contains("--remote-debugging-port"), "{main}");
    // A page opened and read over the pipe.
    let t = b.connection().call("Target.createTarget", serde_json::json!({"url": "about:blank"}), None).await.expect("a target");
    assert!(t["targetId"].is_string(), "{t}");
    let targets = b.connection().call("Target.getTargets", serde_json::json!({}), None).await.unwrap();
    assert!(targets["targetInfos"].as_array().is_some_and(|a| !a.is_empty()), "{targets}");
    // Its pipe closed: every process of it ends; the profile stays until `close` removes it.
    b.connection().close_pipe();
    eprintln!("browser gone {:?} after its pipe closed", wait_gone(&profile, Duration::from_secs(10)));
    assert!(b.has_exited());
    b.close().await.unwrap();
    assert!(!profile.exists(), "close removes the profile");

    // Closed by its owner.
    let (b, _events) = Browser::launch(&LaunchOptions::new(root.path())).await.unwrap();
    let profile = b.profile_dir().to_path_buf();
    b.close().await.unwrap();
    assert!(processes_of(&profile).is_empty() && !profile.exists(), "close ends the browser and removes its profile");
}

/// Run as a child process by `a_killed_owner_ends_its_browser`: starts a browser, says where, and waits to be killed.
#[test]
fn windows_owner_child() {
    let Ok(root) = std::env::var("PARTNERIT_WEB_OWNER_ROOT") else { return };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (b, _events) = Browser::launch(&LaunchOptions::new(root)).await.unwrap();
        println!("OWNER pid={} profile={}", b.pid(), b.profile_dir().display());
        tokio::time::sleep(Duration::from_secs(120)).await;
        drop(b);
    });
}

#[test]
fn a_killed_owner_ends_its_browser_and_the_sweep_removes_its_profile() {
    use std::io::BufRead;
    if !browser() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    // The sweep keeps the profile of a live owner (this test).
    let mine = root.path().join(format!("{}mine", browser::PROFILE_PREFIX));
    std::fs::create_dir_all(&mine).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "windows_owner_child", "--nocapture", "--test-threads=1"])
        .env("PARTNERIT_WEB_OWNER_ROOT", root.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let line = std::io::BufReader::new(out).lines().map_while(|l| l.ok()).find(|l| l.contains("OWNER ")).expect("the child started a browser");
    let line = line.split_once("OWNER ").unwrap().1.to_owned();
    let profile = PathBuf::from(line.split_once("profile=").unwrap().1.trim());
    // The child's own stamp, written as the browser module writes it, so the live-owner case uses a real stamp.
    std::fs::write(mine.join(browser::OWNER_FILE), std::fs::read_to_string(profile.join(browser::OWNER_FILE)).unwrap()).unwrap();
    assert!(!processes_of(&profile).is_empty() && profile.exists());
    let r = sweep(root.path());
    assert!(r.removed.is_empty(), "nothing of a live owner is removed: {r:?}");
    child.kill().unwrap();
    child.wait().unwrap();
    eprintln!("browser gone {:?} after its owner was killed", wait_gone(&profile, Duration::from_secs(10)));
    assert!(profile.exists(), "the profile stays until the sweep");
    let mut r = sweep(root.path());
    r.removed.sort();
    let mut want = vec![mine.clone(), profile.clone()];
    want.sort();
    assert_eq!(r.removed, want, "both profiles of the dead owner are removed: {r:?}");
    assert!(r.failed.is_empty(), "{r:?}");
}
