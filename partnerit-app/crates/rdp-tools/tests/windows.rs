//! The RDP tools against the Windows 11 test VM (job-yd4.3): the owner's libvirt machine `win11`, named in `CLAUDE.md`
//! ("Windows test host"). `#[ignore]`d, and SKIP unless `PARTNERIT_RDP_WIN_HOST` names the machine:
//!
//! ```sh
//! PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-rdp-tools --test windows -- --ignored --nocapture --test-threads=1
//! ```
//!
//! One at a time: the tests share one account, and Windows gives it one session.
//!
//! Environment as in `crates/rdp/tests/windows.rs`: `PARTNERIT_RDP_WIN_HOST`, `PARTNERIT_RDP_WIN_PORT`,
//! `PARTNERIT_RDP_WIN_USER`, `PARTNERIT_RDP_WIN_PASSWORD`, `PARTNERIT_RDP_WIN_OUT` (a directory for a screenshot).
//!
//! What it checks, through [`RdpManager`] as the tools use it (the window's questions answered by a script):
//! - connect: the drive accepted by Windows and the answer in the audit log (`rdp_drive`), the worker `agent.ps1`
//!   started by Win+R with the new generation format (`<epoch>-<8 hex digits>`);
//! - the heartbeat: the generation of `agent.gen`, a fresh time, and one line only after the worker was busy (its
//!   in-place rewrite leaves no tail of a longer line);
//! - exec: the result and the exit code (0, a failing cmdlet, a native exit code), non-ASCII output, state kept
//!   between jobs, the PowerShell log of the session;
//! - the drive's truncation fix (spike pitfall 20): `Set-Content` and `>` over a longer existing file leave no old
//!   bytes;
//! - read: a password in a file that `Out-File` wrote (UTF-16 LE) is redacted;
//! - stop and the end of the session.
//!
//! `windows_powershell_of_the_person` is about the person at the PowerShell (job-0mrf): its state, a command, a password, the hand-back, a start
//! past a hanging command, a closed window. `windows_powershell_is_not_entered_without_a_desktop` is about a start whose line cannot be entered
//! (job-72dx): the session is locked, or nothing answers Win+R.
#![cfg(target_os = "linux")]

use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_rdp::{Secret, TrustAnswer, TrustFuture};
use partnerit_rdp_tools::powershell::{EntryState, State};
use partnerit_rdp_tools::worker::{self, Heartbeat};
use partnerit_rdp_tools::{CertificateRequest, PasswordAnswer, PasswordFuture, PasswordRequest, RdpManager, RdpResponder, RdpSettings};
use serde_json::Value;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The VM's test password (owner's decision of 2026-12-11, see `crates/rdp/tests/windows.rs`).
const DEFAULT_PASSWORD: &str = "testtest";
const SESSION: &str = "ai-win11-test";

/// The commands the test sends. None of them may need the user's approval: without the approval gate a held command
/// is refused, and the Windows test would stop there (checked without the VM by `commands_pass_the_guard`).
const PS_VERSION: &str = "$PSVersionTable.PSVersion.ToString()";
const MISSING_ITEM: &str = r"Get-Item C:\partnerit-test-does-not-exist";
const NATIVE_EXIT: &str = "cmd /c exit 7";
const NON_ASCII: &str = "Write-Output 'zażółć gęślą jaźń ŁÓDŹ'";
const SET_STATE: &str = "$partneritTestValue = 41";
const READ_STATE: &str = "$partneritTestValue + 1";
const SET_CONTENT: &str = r"Set-Content -Path \\tsclient\ai\overwrite-set-content.txt -Value 'short' -Encoding ASCII";
const REDIRECT: &str = r"'tiny' > \\tsclient\ai\overwrite-redirect.txt";
/// Writes a line with a made-up password as `Out-File` does by default (UTF-16 LE). The command holds it in two pieces: a
/// command with a whole credential is refused.
const OUT_FILE: &str = r"$a = 'Vt4Lq9'; $b = 'Zr2Wm7Xc'; ('region=north', ('pass' + 'word=' + $a + $b), 'port=8443') | Out-File \\tsclient\ai\settings-utf16.txt";
/// Locks the session.
const LOCK: &str = "Start-Process rundll32.exe 'user32.dll,LockWorkStation'; Start-Sleep 3; 'locked: ' + [bool](Get-Process LogonUI -ErrorAction SilentlyContinue)";
/// Ends the shell, so that nothing answers Win+R; it is started again after two and a half minutes. By its process ids: the guard holds a
/// forced end by a program's name.
const NO_SHELL: &str = "$i = New-Object Diagnostics.ProcessStartInfo 'powershell.exe', '-NoProfile -Command \"Start-Sleep 150; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }\"'; $i.UseShellExecute = $false; $i.CreateNoWindow = $true; [void][Diagnostics.Process]::Start($i); foreach ($p in Get-Process explorer) { taskkill /f /pid $p.Id }; Start-Sleep 3; 'explorer runs: ' + [bool](Get-Process explorer -ErrorAction SilentlyContinue)";
const LONG_OLD: &str = "old content that is much longer than what the session writes over it, so a missing truncation shows as a tail\r\n";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
fn commands_pass_the_guard() {
    for c in [PS_VERSION, MISSING_ITEM, NATIVE_EXIT, NON_ASCII, SET_STATE, READ_STATE, SET_CONTENT, REDIRECT, OUT_FILE, LOCK, NO_SHELL] {
        assert!(partnerit_rdp_tools::guard::decide_powershell(c).is_none(), "the guard stops {c:?}");
    }
}

struct Answers {
    password: String,
    asked: Mutex<Vec<String>>,
}

impl RdpResponder for Answers {
    fn certificate(&self, req: CertificateRequest) -> TrustFuture {
        let q = &req.question;
        self.asked.lock().unwrap().push(format!("certificate known={:?} chain_valid={} subject={:?}", q.known.map(|k| k.hex()), q.chain_valid, q.subject));
        Box::pin(async { TrustAnswer::Accept })
    }

    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        self.asked.lock().unwrap().push(format!("password for {}", req.account));
        let p = Secret::new(self.password.clone());
        Box::pin(async move { PasswordAnswer::Password(p) })
    }
}

fn step(s: &str) {
    println!("---- {s}");
    let _ = std::io::stdout().flush();
}

async fn exec(mgr: &RdpManager, who: &ConversationId, command: &str) -> (i64, String) {
    let t = Instant::now();
    let v = mgr.exec(who, Some(SESSION), command, Some(Duration::from_secs(60)), None).await.unwrap_or_else(|f| panic!("exec {command:?}: {f:?}"));
    let rc = v["exit_code"].as_i64().expect("exit code");
    let out = v["output"].as_str().unwrap_or_default().to_string();
    println!("ok   exec {command:?}: rc={rc} in {} ms, output {:?}", t.elapsed().as_millis(), out.trim());
    (rc, out)
}

fn heartbeat(dir: &Path) -> (String, String) {
    let alive = std::fs::read_to_string(dir.join(worker::ALIVE_FILE)).unwrap_or_default();
    let gen = std::fs::read_to_string(dir.join(worker::GEN_FILE)).unwrap_or_default();
    (alive, worker::strip_bom(&gen).trim().to_string())
}

fn save_frame(s: &partnerit_rdp_tools::RdpSession, path: &Path) {
    let f = s.rdp().frame();
    let mut ppm = format!("P6 {} {} 255\n", f.width, f.height).into_bytes();
    ppm.extend(f.rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[0], p[1], p[2]]));
    std::fs::write(path, ppm).unwrap();
}

fn is_new_generation(g: &str) -> bool {
    let b = g.as_bytes();
    b.len() == 19 && b[..10].iter().all(u8::is_ascii_digit) && b[10] == b'-' && b[11..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn audit_records(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// The records whose text mentions `kind` (custom kinds are `Event::Unknown` records).
fn records_of<'a>(all: &'a [Value], kind: &str) -> Vec<&'a Value> {
    let quoted = format!("\"{kind}\"");
    all.iter().filter(|r| r.to_string().contains(&quoted)).collect()
}

async fn run(mgr: &RdpManager, who: &ConversationId, host: &str, port: u16, user: &str, audit: &Path, password: &str) {
    step("connect: drive, worker");
    let t = Instant::now();
    let v = mgr.connect(who, host, Some(i64::from(port)), user, None, Some(SESSION)).await.unwrap_or_else(|f| panic!("connect: {f:?}"));
    println!("ok   connected and ready in {} ms: {v}", t.elapsed().as_millis());
    assert_eq!(v["state"], "READY");
    assert_eq!(v["drive"], "Accepted", "the drive must be accepted by Windows: {v}");
    if v["worker"] != true {
        if let Some(out) = env("PARTNERIT_RDP_WIN_OUT") {
            let path = Path::new(&out).join("windows-worker-not-started.ppm");
            save_frame(&mgr.session(SESSION).expect("session"), &path);
            println!("     the worker did not start; screenshot saved to {}", path.display());
        }
        let share = mgr.session(SESSION).map(|s| s.drive_dir().to_path_buf());
        if let Some(d) = share {
            let names: Vec<String> = std::fs::read_dir(&d).map(|r| r.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            println!("     share files: {names:?}; heartbeat {:?}", heartbeat(&d));
        }
    }
    assert_eq!(v["worker"], true, "the worker must start: {v}");
    let s = mgr.session(SESSION).expect("session");
    let dir = s.drive_dir().to_path_buf();

    step("the audit log has the drive's answer and the worker's start");
    let all = audit_records(audit);
    let drive: Vec<String> = records_of(&all, "rdp_drive").iter().map(|r| r.to_string()).collect();
    assert!(drive.iter().any(|r| r.contains("Accepted")), "no rdp_drive record with Accepted: {drive:?}");
    let connected = records_of(&all, "rdp_connected");
    assert_eq!(connected.len(), 1, "one rdp_connected record");
    let starts: Vec<String> = records_of(&all, "rdp_worker").iter().map(|r| r.to_string()).collect();
    println!("ok   rdp_drive records: {}; rdp_connected: {}; rdp_worker: {}", drive.len(), connected[0], starts.join(" | "));

    step("the heartbeat");
    let (alive, gen) = heartbeat(&dir);
    assert!(is_new_generation(&gen), "agent.gen is not <epoch>-<8 hex digits>: {gen:?}");
    let beat = Heartbeat::parse(&alive).unwrap_or_else(|| panic!("heartbeat {alive:?}"));
    assert_eq!(beat.generation, gen, "the heartbeat's generation");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(now.abs_diff(beat.epoch) <= 10, "the heartbeat is not fresh: {} vs now {now} (the VM's clock?)", beat.epoch);
    println!("ok   generation {gen}, heartbeat {:?}", alive.trim_end());

    step("exec: results and exit codes");
    let (rc, out) = exec(mgr, who, PS_VERSION).await;
    assert_eq!(rc, 0);
    assert!(out.trim().starts_with(|c: char| c.is_ascii_digit()), "PowerShell version: {out:?}");
    let (rc, out) = exec(mgr, who, MISSING_ITEM).await;
    assert_eq!(rc, 1, "a failing cmdlet");
    assert!(out.contains("partnerit-test-does-not-exist"), "the error text: {out:?}");
    let (rc, _) = exec(mgr, who, NATIVE_EXIT).await;
    assert_eq!(rc, 7, "a native exit code");
    let (rc, out) = exec(mgr, who, NON_ASCII).await;
    assert_eq!((rc, out.trim()), (0, "zażółć gęślą jaźń ŁÓDŹ"));
    exec(mgr, who, SET_STATE).await;
    let (rc, out) = exec(mgr, who, READ_STATE).await;
    assert_eq!((rc, out.trim()), (0, "42"), "state kept between jobs");

    step("the heartbeat after busy states: one line, no tail");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let (alive, _) = heartbeat(&dir);
    let beat = Heartbeat::parse(&alive).unwrap_or_else(|| panic!("heartbeat {alive:?}"));
    assert_eq!(beat.state, worker::STATE_IDLE, "idle after the jobs: {alive:?}");
    assert_eq!(alive.lines().count(), 1, "one line: {alive:?}");
    assert_eq!(alive, format!("{} {} {} idle\n", beat.epoch, beat.generation, beat.pid), "no bytes of a longer busy line left");
    println!("ok   {:?}", alive.trim_end());

    step("drive: overwriting a longer file leaves no old bytes (FileAllocationInformation)");
    std::fs::write(dir.join("overwrite-set-content.txt"), LONG_OLD).unwrap();
    std::fs::write(dir.join("overwrite-redirect.txt"), LONG_OLD).unwrap();
    let (rc, _) = exec(mgr, who, SET_CONTENT).await;
    assert_eq!(rc, 0);
    let got = std::fs::read(dir.join("overwrite-set-content.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&got), "short\r\n", "Set-Content over a longer file");
    let (rc, _) = exec(mgr, who, REDIRECT).await;
    assert_eq!(rc, 0);
    let got = std::fs::read(dir.join("overwrite-redirect.txt")).unwrap();
    // Windows PowerShell 5.1 writes `>` as UTF-16 LE with a byte order mark.
    let want: Vec<u8> = [0xFF, 0xFE].into_iter().chain("tiny\r\n".encode_utf16().flat_map(u16::to_le_bytes)).collect();
    assert_eq!(got, want, "> over a longer file");
    println!("ok   Set-Content: {} bytes, >: {} bytes; nothing of the {}-byte old content left", 7, want.len(), LONG_OLD.len());

    step("read: a secret in a UTF-16 file of Out-File is redacted");
    let (rc, _) = exec(mgr, who, OUT_FILE).await;
    assert_eq!(rc, 0);
    let raw = std::fs::read(dir.join("settings-utf16.txt")).unwrap();
    assert!(raw.starts_with(&[0xFF, 0xFE]), "Out-File did not write UTF-16 LE: {:02x?}", &raw[..raw.len().min(8)]);
    let v = mgr.read(who, Some(SESSION), "settings-utf16.txt").await.unwrap_or_else(|f| panic!("read: {f:?}"));
    let content = v["content"].as_str().unwrap_or_default().replace('\0', "");
    assert!(content.contains("[REDACTED:password:"), "no marker: {content:?}");
    assert!(!content.contains("Vt4") && !content.contains("7Xc"), "a piece of the password is left");
    assert!(content.contains("region=north") && content.contains("port=8443"), "the other lines are kept: {content:?}");
    println!("ok   {content:?}");

    step("the PowerShell log");
    let v = mgr.log(who, Some(SESSION), 200).await.unwrap_or_else(|f| panic!("log: {f:?}"));
    let entries = v["entries"].as_str().unwrap_or_default();
    for c in [PS_VERSION, NATIVE_EXIT, SET_CONTENT] {
        assert!(entries.contains(&format!("PS> {c}")), "the log has no entry for {c:?}: {entries}");
    }
    assert!(entries.contains("rc=7"), "the log has the exit code");
    let file = dir.join(s.ps_log_name());
    println!("ok   PowerShell log {} ({} bytes), {} entries of this conversation", s.ps_log_name(), std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0), entries.matches("===== ").count());

    if let Some(out) = env("PARTNERIT_RDP_WIN_OUT") {
        // The raw frame: the agent's whole-desktop screenshot of this desktop was over the tool's size limit.
        let path = Path::new(&out).join("windows-tools.ppm");
        save_frame(&s, &path);
        println!("     screenshot saved to {}", path.display());
    }

    step("stop the worker, end the session");
    let v = mgr.worker(who, Some(SESSION), "stop").await.unwrap_or_else(|f| panic!("stop: {f:?}"));
    println!("ok   {v}");
    let start = Instant::now();
    loop {
        let (alive, _) = heartbeat(&dir);
        if alive.contains(" exit") {
            println!("ok   the worker ended after {} ms: {:?}", start.elapsed().as_millis(), alive.trim_end());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "the worker did not end: {alive:?}");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(mgr.end_all("ended", "test finished").await, 1);
    assert!(!dir.exists(), "the session's drive directory is removed at the end");
    let text = std::fs::read_to_string(audit).unwrap();
    assert!(!text.contains(password), "the password is in the audit log");
    println!("ok   ended; the drive directory is gone; the audit log ({} records) has no password", audit_records(audit).len());
}

/// What Windows PowerShell 5.1 has to prove for the person's side, which the containers cannot: the key and the decryption with .NET
/// Framework, the variables, and how its closed window shows.
async fn person(mgr: &Arc<RdpManager>, who: &ConversationId, host: &str, port: u16, user: &str, audit: &Path) {
    const BY: &str = "user-test-windows";
    /// Visibly fake; with characters of two and three bytes.
    const FAKE: &str = "test-only-fake-zażółć-€";
    let say = |f: partnerit_rdp_tools::Fail| format!("{}: {}", f.kind, f.message);
    let state = || mgr.powershell_view(SESSION, None, None).unwrap().0;
    let is = |want: State, secs: u64| async move {
        let t = Instant::now();
        while state().state != want {
            assert!(t.elapsed() < Duration::from_secs(secs), "{want:?}, not {:?}", state());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!("ok   {want:?} after {} ms ({:?})", t.elapsed().as_millis(), state().reason);
    };
    let entry = |job: &str| mgr.powershell_view(SESSION, None, Some(200)).unwrap().1.entries.into_iter().find(|e| e.job == job).unwrap();
    let mine = |command: String| async move {
        let t = Instant::now();
        let job = mgr.user_powershell_run(SESSION, BY, &command).await.map_err(say).unwrap();
        while matches!(entry(&job).state, EntryState::Waiting | EntryState::Running) {
            assert!(t.elapsed() < Duration::from_secs(60), "{:?}", entry(&job));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let e = entry(&job);
        println!("ok   the person's {command:?}: {:?} rc={:?} in {} ms, output {:?}", e.state, e.exit_code, t.elapsed().as_millis(), e.output);
        e.output.unwrap_or_default().trim().to_string()
    };

    step("connect; the person takes control");
    mgr.connect(who, host, Some(i64::from(port)), user, None, Some(SESSION)).await.map_err(say).unwrap();
    is(State::Idle, 30).await;
    exec(mgr, who, SET_STATE).await;
    assert!(mgr.pause_by_user(SESSION, BY).await);
    assert_eq!(mine("$partneritTestValue + 1; Set-StrictMode -Version Latest".into()).await, "42", "the agent's variables");

    step("an agent finds nothing of the person's failed commands in $Error");
    mine("Get-Item 'C:\\of-the-person-1'".into()).await;
    mine("Get-Item 'C:\\of-the-person-2' ))".into()).await;
    assert_eq!(mine("$Error.Count -ge 2".into()).await, "True", "the person keeps them");
    assert!(mgr.resume_by_user(SESSION));
    let seen = exec(mgr, who, "$Error | Format-List * -Force | Out-String; $Error | ForEach-Object { $_.InvocationInfo.Line }; 'end'").await.1;
    assert!(seen.trim() == "end", "{seen}");
    assert!(mgr.pause_by_user(SESSION, BY).await);

    step("a password as a SecureString and as a PSCredential");
    // The clear text is made in the session from its characters' codes: the script on the drive must not hold it.
    let codes: Vec<String> = FAKE.encode_utf16().map(|c| c.to_string()).collect();
    let expected = format!("(-join [char[]]({}))", codes.join(","));
    let secret = Secret::new(FAKE.to_string());
    let t = Instant::now();
    mgr.user_powershell_password(SESSION, BY, "db", None, &secret).await.map_err(say).unwrap();
    println!("ok   a password in {} ms", t.elapsed().as_millis());
    mgr.user_powershell_password(SESSION, BY, "cred", Some("CORP\\svc"), &secret).await.map_err(say).unwrap();
    assert_eq!(mine(format!("$db.GetType().Name; (New-Object Net.NetworkCredential('', $db)).Password -ceq {expected}")).await.split_whitespace().collect::<Vec<_>>(), ["SecureString", "True"]);
    assert_eq!(mine(format!("$cred.UserName; $cred.GetNetworkCredential().Password -ceq {expected}")).await.split_whitespace().collect::<Vec<_>>(), ["CORP\\svc", "True"]);

    step("hand back after a use: a new PowerShell without them");
    assert!(mgr.resume_by_user(SESSION));
    let v = mgr.exec(who, Some(SESSION), "@(Get-Variable db, cred, partneritTestValue -ErrorAction SilentlyContinue).Count", Some(Duration::from_secs(60)), None).await.map_err(say).unwrap();
    assert!(v["output"].as_str().unwrap().trim() == "0" && v["notes"].to_string().contains("this is a new PowerShell"), "{v}");

    step("hand back without a use: the same PowerShell, the variable removed");
    exec(mgr, who, SET_STATE).await;
    assert!(mgr.pause_by_user(SESSION, BY).await);
    mgr.user_powershell_password(SESSION, BY, "db", None, &secret).await.map_err(say).unwrap();
    assert!(mgr.resume_by_user(SESSION));
    assert_eq!(exec(mgr, who, "@(Get-Variable db -ErrorAction SilentlyContinue).Count; $partneritTestValue").await.1.split_whitespace().collect::<Vec<_>>(), ["0", "41"]);

    step("a start past a hanging command of the person");
    assert!(mgr.pause_by_user(SESSION, BY).await);
    mgr.user_powershell_run(SESSION, BY, "Start-Sleep 25").await.map_err(say).unwrap();
    is(State::Busy, 20).await;
    mgr.user_powershell_start(SESSION, BY).await.map_err(say).unwrap();
    assert_eq!(mine("'free'".into()).await, "free");

    step("its window is closed, then its process is ended");
    // WM_CLOSE to the window with the worker's title, as its close button does: the console's own window, or Windows Terminal's.
    let find = r#"Add-Type -Namespace T -Name W -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t); [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'; $w = [T.W]::FindWindow([NullString]::Value, $Host.UI.RawUI.WindowTitle); "window $w"; Get-Process | Where-Object MainWindowHandle -ne 0 | ForEach-Object { "$($_.ProcessName) $($_.Id) $($_.MainWindowHandle) $($_.MainWindowTitle)" }"#;
    assert!(!mine(find.into()).await.starts_with("window 0"));
    mgr.user_powershell_run(SESSION, BY, "[void][T.W]::PostMessage($w, 0x10, [IntPtr]::Zero, [IntPtr]::Zero); Start-Sleep 30").await.map_err(say).unwrap();
    let t = Instant::now();
    while !matches!(state().state, State::Ended | State::NotAnswering) {
        assert!(t.elapsed() < Duration::from_secs(25), "{:?}", state());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    println!("ok   a closed window: {:?} after {} ms", state(), t.elapsed().as_millis());
    mgr.user_powershell_start(SESSION, BY).await.map_err(say).unwrap();
    is(State::Idle, 20).await;
    mgr.user_powershell_run(SESSION, BY, "Stop-Process -Id $PID -Force").await.map_err(say).unwrap();
    is(State::NotAnswering, 30).await;

    mgr.end_all("ended", "test finished").await;
    assert!(!std::fs::read_to_string(audit).unwrap().contains(FAKE), "the password is in the audit log");
}

/// job-72dx: a start that types nothing says so (`worker_not_entered`, `not_entered`), and works again when the desktop is back.
async fn not_entered(mgr: &Arc<RdpManager>, who: &ConversationId, host: &str, port: u16, user: &str) {
    const BY: &str = "user-test-windows";
    let say = |f: partnerit_rdp_tools::Fail| format!("{}: {}", f.kind, f.message);
    let status = || mgr.powershell_view(SESSION, None, None).unwrap().0;
    let connect = || async {
        let t = Instant::now();
        let v = mgr.connect(who, host, Some(i64::from(port)), user, None, Some(SESSION)).await.map_err(say).unwrap();
        assert_eq!(v["worker"], true, "{v}");
        println!("ok   connected, PowerShell runs after {} ms", t.elapsed().as_millis());
    };
    // Stops the worker, so that a start is needed, and starts it as the agent and as the person do.
    let refused = |what: &'static str| async move {
        for person in [false, true] {
            let t = Instant::now();
            let f = if person {
                assert!(mgr.pause_by_user(SESSION, BY).await);
                let r = mgr.user_powershell_start(SESSION, BY).await;
                assert!(mgr.resume_by_user(SESSION));
                r.expect_err(what)
            } else {
                mgr.worker(who, Some(SESSION), "start").await.expect_err(what)
            };
            println!("ok   {what}, person={person}: {} after {} ms: {}", f.kind, t.elapsed().as_millis(), f.message);
            assert_eq!(f.kind, "worker_not_entered", "{}", f.message);
            let s = status();
            assert_eq!((s.state, s.reason), (State::NotStarted, Some("not_entered")));
        }
    };

    step("the session is locked");
    connect().await;
    // The lock comes while the job still answers; the worker of a locked session goes on.
    exec(mgr, who, LOCK).await;
    mgr.worker(who, Some(SESSION), "stop").await.map_err(say).unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    refused("a locked session").await;
    mgr.disconnect(who, Some(SESSION)).await.map_err(say).unwrap();

    step("a sign-in unlocks it, and PowerShell starts");
    connect().await;

    step("nothing answers Win+R");
    exec(mgr, who, NO_SHELL).await;
    mgr.worker(who, Some(SESSION), "stop").await.map_err(say).unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    refused("no shell").await;

    step("the shell is back, and the same session starts PowerShell");
    let t = Instant::now();
    while let Err(f) = mgr.worker(who, Some(SESSION), "start").await {
        println!("     {}: {}", f.kind, f.message);
        assert!(t.elapsed() < Duration::from_secs(240), "{}", f.message);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    assert_eq!(exec(mgr, who, PS_VERSION).await.0, 0);
    assert_eq!((status().state, status().reason), (State::Idle, None));
    mgr.end_all("ended_all", "test finished").await;
}

/// A manager as the tools use it, and what it asked.
fn with_manager<F: std::future::Future<Output = ()>>(f: impl FnOnce(Arc<RdpManager>, ConversationId, String, u16, String, std::path::PathBuf, String) -> F) {
    let Some(host) = env("PARTNERIT_RDP_WIN_HOST") else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST is not set");
        return;
    };
    let port: u16 = env("PARTNERIT_RDP_WIN_PORT").map(|p| p.parse().expect("PARTNERIT_RDP_WIN_PORT")).unwrap_or(3389);
    let user = env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into());
    let password = env("PARTNERIT_RDP_WIN_PASSWORD").unwrap_or_else(|| DEFAULT_PASSWORD.into());
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(
        Writer::open(&audit_path, WriterConfig { device_id: "device-test-windows".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap(),
    );
    let answers = Arc::new(Answers { password: password.clone(), asked: Mutex::new(Vec::new()) });
    let mut settings = RdpSettings::new(dir.path().join("drives"), dir.path().join("known_hosts"));
    settings.ready_wait = Duration::from_secs(90);
    settings.user_id = Some("user-test-windows".into());
    let who = ConversationId::external("conversation-test-windows").unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let started = Instant::now();
    rt.block_on(async {
        let mgr = RdpManager::new(audit.clone(), answers.clone(), settings);
        f(mgr, who, host, port, user, audit_path, password).await;
    });
    println!("questions: {:?}", answers.asked.lock().unwrap());
    println!("whole run {} s", started.elapsed().as_secs());
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_tools() {
    with_manager(|mgr, who, host, port, user, audit, password| async move { run(&mgr, &who, &host, port, &user, &audit, &password).await });
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_powershell_of_the_person() {
    with_manager(|mgr, who, host, port, user, audit, _| async move { person(&mgr, &who, &host, port, &user, &audit).await });
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_powershell_is_not_entered_without_a_desktop() {
    with_manager(|mgr, who, host, port, user, _, _| async move { not_entered(&mgr, &who, &host, port, &user).await });
}
