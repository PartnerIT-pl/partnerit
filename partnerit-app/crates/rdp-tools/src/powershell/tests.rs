//! The state, the list, the turns and the passwords against a worker played by the test in a directory, and against the
//! real `agent.ps1` in PowerShell for Linux (a local container without a network; without docker or its image that test
//! prints SKIP). Windows PowerShell 5.1 runs it on the Windows test host (`tests/windows*.rs`).

use super::*;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

/// Visibly fake.
const FAKE_PASSWORD: &str = "test-only-fake-pässword";
const OK: Check<'static> = &|| Ok(());

fn on(dir: &Path) -> PowerShell {
    PowerShell::new(Share::new(dir), true, Arc::new(watch::Sender::new(0)))
}

fn agent() -> By {
    By::Agent(ConversationId::external("conversation-powershell").unwrap())
}

fn job<'a>(id: &'a str, by: By, text: &'a str) -> Job<'a> {
    let side = if matches!(by, By::Person(_)) { Side::Person } else { Side::Agents };
    Job { id, by, side, label: None, kind: Kind::Command, shown: text, listed: true }
}

fn person() -> By {
    By::Person("user-test".into())
}

fn beat(p: &PowerShell, line: &str) {
    std::fs::write(p.share.path(worker::ALIVE_FILE), line).unwrap();
}

fn epoch() -> u64 {
    now_ms() / 1000
}

fn state(p: &PowerShell) -> (State, Option<&'static str>) {
    let s = p.status();
    (s.state, s.reason)
}

/// Every file of the directory that has `needle`, as UTF-8 or as UTF-16.
fn files_with(dir: &Path, needle: &str) -> Vec<String> {
    let wide: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let has = |b: &[u8]| b.windows(needle.len()).any(|w| w == needle.as_bytes()) || b.windows(wide.len()).any(|w| w == wide);
    let mut found = Vec::new();
    for d in [dir.to_path_buf(), dir.join(worker::QUEUE_DIR)] {
        for e in std::fs::read_dir(d).into_iter().flatten().filter_map(Result::ok) {
            if std::fs::read(e.path()).is_ok_and(|b| has(&b)) {
                found.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    found
}

/// Looks for `needle` in the directory the whole time it lives; `end` says where it was seen.
struct Looking(Arc<AtomicBool>, std::thread::JoinHandle<Vec<String>>);

impl Looking {
    fn start(dir: &Path, needle: &'static str) -> Looking {
        let (stop, dir) = (Arc::new(AtomicBool::new(false)), dir.to_path_buf());
        let s = stop.clone();
        Looking(stop, std::thread::spawn(move || {
            let mut seen = Vec::new();
            while !s.load(Ordering::SeqCst) {
                seen.extend(files_with(&dir, needle));
                std::thread::sleep(Duration::from_millis(5));
            }
            seen
        }))
    }

    fn end(self) -> Vec<String> {
        self.0.store(true, Ordering::SeqCst);
        self.1.join().unwrap()
    }
}

#[test]
fn the_state_follows_the_heartbeat_without_a_call() {
    let dir = tempfile::tempdir().unwrap();
    let off = PowerShell::new(Share::new(dir.path()), false, Arc::new(watch::Sender::new(0)));
    assert_eq!(state(&off), (State::Disabled, None));
    let p = on(dir.path());
    assert_eq!(state(&p), (State::NotStarted, None));
    let gen = p.begin_start("agent.ps1", b"x").unwrap();
    assert_eq!(state(&p), (State::Starting, None));
    p.start_ended("0000000000-00000000");
    assert_eq!(state(&p), (State::Starting, None), "another start's end");
    p.start_ended(&gen);
    assert_eq!(state(&p), (State::NotStarted, Some("no_heartbeat")));
    // Its line never got there; the next start is another one.
    p.not_entered("0000000000-00000000");
    assert_eq!(state(&p), (State::NotStarted, Some("no_heartbeat")), "another start's line");
    p.not_entered(&gen);
    assert_eq!(state(&p), (State::NotStarted, Some("not_entered")));
    let gen = p.begin_start("agent.ps1", b"x").unwrap();
    p.start_ended(&gen);
    assert_eq!(state(&p), (State::NotStarted, Some("no_heartbeat")));

    beat(&p, &format!("{} {gen} 77 idle\n", epoch()));
    let idle = p.status();
    assert_eq!((idle.state, idle.reason, idle.busy), (State::Idle, None, None));
    // The file is empty for a moment while the worker writes it: nothing changes.
    beat(&p, "");
    assert_eq!((p.status().state, p.status().since_ms), (State::Idle, idle.since_ms));

    p.submit(job("x1765000001", agent(), "Get-Date"), "c", "Get-Date", OK).unwrap();
    std::fs::rename(&p.share.waiting_jobs()[0].2, p.share.claimed_file("x1765000001")).unwrap();
    beat(&p, &format!("{} {gen} 77 busy:x1765000001\n", epoch()));
    let busy = p.status();
    let b = busy.busy.clone().unwrap();
    assert_eq!((busy.state, b.by, b.command.as_deref()), (State::Busy, Some(agent()), Some("Get-Date")));
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(p.status(), busy, "a heartbeat that says the same is no change");

    // The window was closed: the last heartbeat says so, and the command's end is not known.
    beat(&p, &format!("0000000000 {gen} 77 exit\n"));
    assert_eq!(state(&p), (State::Ended, Some("closed")));
    assert_eq!(p.page(None, None).entries[0].state, EntryState::Unknown);

    let gen = p.begin_start("agent.ps1", b"x").unwrap();
    assert_eq!(state(&p), (State::Starting, None), "the marker of the start is not a worker's goodbye");
    beat(&p, &format!("{} {gen} 78 idle\n", epoch()));
    assert_eq!(state(&p).0, State::Idle);
    // Killed: the file only grows old.
    let f = std::fs::File::options().write(true).open(p.share.path(worker::ALIVE_FILE)).unwrap();
    f.set_modified(std::time::SystemTime::now() - worker::WORKER_STALE - Duration::from_secs(1)).unwrap();
    assert_eq!(state(&p), (State::NotAnswering, None));
    assert!(p.stop().unwrap());
    assert_eq!(state(&p), (State::Ended, Some("stopped")));
}

#[test]
fn the_list_is_followed_by_its_changes_and_stays_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let p = on(dir.path());
    let mut changes = p.changes.subscribe();
    p.begin_start("agent.ps1", b"x").unwrap();
    let ids: Vec<String> = (0..3).map(|i| format!("x17{i}")).collect();
    p.submit(Job { label: Some(("kb_collect", "services")), ..job(&ids[0], agent(), "Get-Service") }, "c", "Get-Service", OK).unwrap();
    p.submit(Job::own(&ids[1], Side::Agents, "(own)"), "c", "x", OK).unwrap();
    p.submit(job(&ids[2], person(), "hostname"), PERSON_OWNER, "hostname", OK).unwrap();
    assert!(changes.has_changed().unwrap());
    let first = p.page(None, None);
    assert_eq!(first.entries.iter().map(|e| (e.number, e.job.as_str(), e.state)).collect::<Vec<_>>(), [(1, ids[0].as_str(), EntryState::Waiting), (2, &ids[2], EntryState::Waiting)], "the application's own job is not listed");
    assert_eq!(first.entries[0].label, Some(("kb_collect".into(), "services".into())));
    assert!(!first.earlier && !first.more);

    changes.borrow_and_update();
    p.finished(&ids[1], Some(0), None);
    assert!(!changes.has_changed().unwrap() && p.page(Some(first.next), None).entries.is_empty());
    std::fs::rename(p.share.waiting_file(&ids[0], p.lock().generation.as_deref().unwrap()), p.share.claimed_file(&ids[0])).unwrap();
    p.finished(&ids[0], Some(3), Some(("out", None)));
    let second = p.page(Some(first.next), None);
    let e = &second.entries[0];
    assert_eq!((second.entries.len(), e.number, e.state, e.ran, e.exit_code, e.output.as_deref()), (1, 1, EntryState::Done, true, Some(3), Some("out")));
    // The call that waited for it is over; that says nothing about an ended job.
    p.abandoned(&ids[0]);
    assert!(p.page(Some(second.next), None).entries.is_empty());

    let long = "x".repeat(MAX_ENTRY_OUTPUT + 1);
    for i in 0..MAX_ENTRIES + 20 {
        let id = format!("x18{i}");
        p.submit(job(&id, agent(), "a"), "c", "a", OK).unwrap();
        p.finished(&id, Some(0), Some((&long, None)));
    }
    {
        let g = p.lock();
        assert!(g.entries.len() <= MAX_ENTRIES && g.entries.iter().map(Entry::size).sum::<usize>() <= MAX_KEPT);
        assert!(g.entries.iter().any(|e| e.job == ids[2]), "a command that has not ended is kept");
    }
    let newest = p.page(None, Some(500));
    assert!(newest.earlier && newest.entries.iter().map(Entry::size).sum::<usize>() <= MAX_PAGE);
    let e = newest.entries.last().unwrap();
    assert_eq!((e.output.as_ref().unwrap().len(), e.output_cut_from), (MAX_ENTRY_OUTPUT, Some(long.len() as u64)));
    // From the start in pages: every change once, up to the last one.
    let (mut after, mut numbers) = (0, Vec::new());
    loop {
        let page = p.page(Some(after), Some(7));
        numbers.extend(page.entries.iter().map(|e| e.number));
        assert!(page.next > after);
        after = page.next;
        if !page.more {
            break;
        }
    }
    let mut unique = numbers.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!((unique.len(), after), (numbers.len(), p.revision()));
}

#[test]
fn a_waiting_job_does_not_outlive_its_sides_turn() {
    let dir = tempfile::tempdir().unwrap();
    let p = on(dir.path());
    let old = p.begin_start("agent.ps1", b"x").unwrap();
    let (a, b, c) = ("x1765000001", "x1765000002", "x1765000003");
    p.submit(job(a, agent(), "a"), "c", "a", OK).unwrap();
    std::fs::rename(p.share.waiting_file(a, &old), p.share.claimed_file(a)).unwrap();
    p.submit(job(b, agent(), "b"), "c", "b", OK).unwrap();
    p.submit(job(c, person(), "c"), PERSON_OWNER, "c", OK).unwrap();
    // The person takes control: the one that waits is gone, the one that runs goes on, the person's stays.
    p.sweep(Side::Agents, None);
    assert!(p.not_run(b) && !p.not_run(a) && !p.not_run(c));
    assert_eq!(p.share.waiting_jobs().into_iter().map(|j| j.0).collect::<Vec<_>>(), [c]);
    assert!(p.withdraw(b), "whoever waited for it learns that it never ran");
    // A job that comes after the change is refused before anything is written.
    let refuse: Check<'_> = &|| Err(Fail::new(code::BUSY, "paused", ""));
    assert_eq!(p.submit(job("x1765000004", agent(), "d"), "c", "d", refuse).unwrap_err().kind, "paused");
    assert_eq!(p.share.waiting_jobs().len(), 1);
    p.sweep(Side::Person, None);
    assert!(p.not_run(c) && p.share.waiting_jobs().is_empty());
    assert!(p.take_person_used() && !p.take_person_used());
    // A takeover keeps the new holder's own.
    p.submit(job("x1765000005", agent(), "e"), "c", "e", OK).unwrap();
    let By::Agent(who) = agent() else { unreachable!() };
    p.sweep(Side::Agents, Some(&who));
    assert!(!p.not_run("x1765000005"));
}

#[test]
fn a_new_start_loses_what_the_old_worker_took_and_keeps_none_of_the_persons_text() {
    let dir = tempfile::tempdir().unwrap();
    let p = on(dir.path());
    let (a, b, c) = ("x1765000001", "x1765000002", "x1765000003");
    let old = p.begin_start("agent.ps1", b"x").unwrap();
    beat(&p, &format!("{} {old} 77 idle\n", epoch()));
    for (id, by) in [(a, agent()), (b, person()), (c, person())] {
        p.submit(job(id, by, "text-of-a-command"), "c", "text-of-a-command", OK).unwrap();
    }
    // Taken, and nobody looked before the new start.
    for id in [a, b] {
        std::fs::rename(p.share.waiting_file(id, &old), p.share.claimed_file(id)).unwrap();
    }
    let gen = p.begin_start("agent.ps1", b"x").unwrap();
    assert_eq!((p.lost(a), p.lost(b), p.lost(c)), (Some(Lost::Replaced), Some(Lost::Replaced), None), "replaced, so it may still finish them");
    assert!(p.share.claimed_file(a).exists() && !p.share.claimed_file(b).exists());

    // The window is closed: noticed by the one who waits, without a window that asks for the state.
    beat(&p, &format!("{} {gen} 78 busy:{c}\n", epoch()));
    std::fs::rename(p.share.waiting_file(c, &gen), p.share.claimed_file(c)).unwrap();
    assert_eq!(p.lost(c), None);
    beat(&p, &format!("0000000000 {gen} 78 exit\n"));
    assert_eq!(p.lost(c), Some(Lost::Ended));
    assert_eq!(files_with(dir.path(), "text-of-a-command"), [format!("{a}.ps1")], "only the agent's own");
}

/// A worker played by the test: answers the application's own scripts as PowerShell does, with a real key.
struct FakeWorker {
    stop: Arc<AtomicBool>,
    /// What the variables hold.
    set: Arc<Mutex<Vec<(String, String)>>>,
    confirms: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FakeWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.take().map(|t| t.join());
    }
}

impl FakeWorker {
    fn start(dir: &Path) -> FakeWorker {
        use aws_lc_rs::encoding::AsDer as _;
        use aws_lc_rs::rsa::{KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey, OAEP_SHA1_MGF1SHA1};
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (stop, set, confirms) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicBool::new(true)));
        let (s, v, c, share) = (stop.clone(), set.clone(), confirms.clone(), Share::new(dir));
        let thread = std::thread::spawn(move || {
            let mut key: Option<PrivateDecryptingKey> = None;
            while !s.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
                let gen = std::fs::read_to_string(share.path(worker::GEN_FILE)).unwrap_or_default();
                for (id, _, file) in share.waiting_jobs().into_iter().filter(|j| j.1 == gen.trim()) {
                    let script = std::fs::read_to_string(&file).unwrap();
                    std::fs::rename(&file, share.claimed_file(&id)).unwrap();
                    let out = if script.contains("# partnerit:key") {
                        let k = PrivateDecryptingKey::generate(KeySize::Rsa3072).unwrap();
                        let n: aws_lc_rs::rsa::PublicEncryptingKey = k.public_key();
                        let der: aws_lc_rs::encoding::PublicKeyX509Der<'_> = n.as_der().unwrap();
                        // The modulus is the only INTEGER of 385 bytes of the key's DER.
                        let at = der.as_ref().windows(5).position(|w| w == [0x02, 0x82, 0x01, 0x81, 0x00]).unwrap() + 5;
                        let text = format!("PARTNERIT-KEY\r\nAQAB\r\n{}\r\nPARTNERIT-END\r\n", b64.encode(&der.as_ref()[at..at + KEY_BYTES]));
                        key = Some(k);
                        text
                    } else if script.contains("# partnerit:password") {
                        let sealed = b64.decode(script.split("FromBase64String('").nth(1).unwrap().split('\'').next().unwrap()).unwrap();
                        let name = script.split("# partnerit:password ").nth(1).unwrap().lines().next().unwrap().trim().to_string();
                        let k = OaepPrivateDecryptingKey::new(key.take().unwrap()).unwrap();
                        let mut plain = vec![0; k.min_output_size()];
                        let plain = k.decrypt(&OAEP_SHA1_MGF1SHA1, &sealed, &mut plain, None).unwrap();
                        v.lock().unwrap().push((name, String::from_utf8(plain.to_vec()).unwrap()));
                        "PARTNERIT-SET\r\n".into()
                    } else if script.contains("# partnerit:clean") && c.load(Ordering::SeqCst) {
                        v.lock().unwrap().clear();
                        let nonce = script.split("PARTNERIT-CLEAN ").nth(1).unwrap().split(' ').next().unwrap().to_string();
                        format!("PARTNERIT-CLEAN {nonce} 0\r\n")
                    } else {
                        "PARTNERIT-CLEAN 0000000000000000 0\r\n".into()
                    };
                    std::fs::write(share.result_file(&id, "out"), out).unwrap();
                    std::fs::write(share.result_file(&id, "done"), "\u{feff}0\r\n").unwrap();
                }
            }
        });
        FakeWorker { stop, set, confirms, thread: Some(thread) }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_is_never_in_a_file_and_never_meets_an_agents_command() {
    let dir = tempfile::tempdir().unwrap();
    let p = on(dir.path());
    p.begin_start("agent.ps1", b"x").unwrap();
    let w = FakeWorker::start(dir.path());
    let secret = Secret::new(FAKE_PASSWORD.to_string());

    let looking = Looking::start(dir.path(), FAKE_PASSWORD);
    p.set_password("user-test", "db", None, &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(looking.end(), Vec::<String>::new());
    assert_eq!(*w.set.lock().unwrap(), [("db".to_string(), FAKE_PASSWORD.to_string())]);
    let list = p.page(None, None).entries;
    assert_eq!((list.len(), list[0].kind, list[0].command.as_str(), list[0].state), (1, Kind::Password, "$db", EntryState::Done));
    assert!(p.share.waiting_jobs().is_empty() && std::fs::read_dir(p.share.queue()).unwrap().count() == 0, "nothing of it is left on the drive");
    assert!(p.take_person_used());

    // An agent's command is refused as long as the variable may be there; the person's is not.
    let f = p.submit(job("x1765000001", agent(), "$db"), "c", "$db", OK).unwrap_err();
    assert_eq!(f.kind, "person_password");
    assert!(p.has_passwords());
    assert!(p.forget_passwords(OK).await.unwrap());
    assert!(w.set.lock().unwrap().is_empty() && !p.has_passwords());
    p.submit(job("x1765000001", agent(), "$db"), "c", "$db", OK).unwrap();

    // Without the worker's word for it the variable counts as there; only a new worker is without it.
    p.set_password("user-test", "db", Some("CORP\\svc"), &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    w.confirms.store(false, Ordering::SeqCst);
    assert!(!p.forget_passwords(OK).await.unwrap() && p.has_passwords());
    p.begin_start("agent.ps1", b"x").unwrap();
    assert!(!p.has_passwords());

    // Once the person ran a command while a password was set, the worker's word is not enough either.
    w.confirms.store(true, Ordering::SeqCst);
    p.set_password("user-test", "db", None, &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert!(!p.passwords_used());
    p.submit(job("x1765000009", person(), "$c = [pscredential]::new('u', $db)"), PERSON_OWNER, "x", OK).unwrap();
    assert!(p.passwords_used() && !p.forget_passwords(OK).await.unwrap() && p.has_passwords());
    p.begin_start("agent.ps1", b"x").unwrap();
    assert!(!p.has_passwords() && !p.passwords_used());

    // A call that is dropped half way (the window's link is lost) leaves nothing on the drive.
    drop(w);
    let queued = || std::fs::read_dir(p.share.queue()).unwrap().count();
    let before = queued();
    let call = p.set_password("user-test", "db", None, &secret, OK);
    assert!(tokio::time::timeout(Duration::from_millis(400), call).await.is_err());
    assert_eq!((queued(), p.person_jobs()), (before, 0));

    for (name, account, value, kind) in [
        ("PID", None, "x", "bad_variable"),
        ("a;b", None, "x", "bad_variable"),
        ("db", Some(" "), "x", "bad_account"),
        ("db", None, "", "bad_password_length"),
        ("db", None, &*"x".repeat(MAX_PASSWORD_BYTES + 1), "bad_password_length"),
    ] {
        assert_eq!(p.set_password("user-test", name, account, &Secret::new(value.to_string()), OK).await.unwrap_err().kind, kind, "{name}");
    }
}

#[test]
fn names_and_keys_that_are_not_expected_are_refused() {
    for ok in ["db", "_x", "Cred2", "a_b"] {
        assert!(valid_variable(ok), "{ok}");
    }
    for bad in ["", "2x", "a b", "a-b", "$x", "x'", "ż", "TRUE", "pid", "Error", "__aiKept", "__AIx", "share", "env:x", &"x".repeat(65)] {
        assert!(!valid_variable(bad), "{bad}");
    }
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let secret = Secret::new(FAKE_PASSWORD.to_string());
    let printed = |e: &[u8], n: &[u8]| format!("PARTNERIT-KEY\n{}\n{}\nPARTNERIT-END\n", b64(e), b64(n));
    let mut n = vec![0xc5; KEY_BYTES];
    n[KEY_BYTES - 1] |= 1;
    assert!(seal(&printed(&[1, 0, 1], &n), &secret).is_some());
    for bad in [String::new(), "PARTNERIT-KEY\n".into(), printed(&[3], &n), printed(&[1, 0, 1], &n[..256]), printed(&[1, 0, 1], &[0; KEY_BYTES])] {
        assert!(seal(&bad, &secret).is_none(), "{bad:?}");
    }
}

// ---- the real script

const IMAGE: &str = "mcr.microsoft.com/powershell:lts-debian-12";

struct Pwsh(String);

impl Drop for Pwsh {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

impl Pwsh {
    /// A container with the directory as the share; `None` without docker or the image (it is not downloaded here).
    fn start(dir: &Path) -> Option<Pwsh> {
        let docker = |args: &[&str]| Command::new("docker").args(args).stdin(Stdio::null()).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        docker(&["image", "inspect", IMAGE])?;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!("partnerit-powershell-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let id = |a: &str| Command::new("id").arg(a).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap();
        let (user, share) = (format!("{}:{}", id("-u"), id("-g")), format!("{}:/share", dir.display()));
        docker(&["run", "-d", "--name", &name, "--network", "none", "--user", &user, "-e", "HOME=/tmp", "-e", "POWERSHELL_TELEMETRY_OPTOUT=1", "-v", &share, IMAGE, "sleep", "600"])?;
        Some(Pwsh(name))
    }

    /// Starts the worker as the window's Run line does, without its execution policy (Linux has none).
    fn worker(&self) {
        let ok = Command::new("docker").args(["exec", "-d", &self.0, "pwsh", "-NoProfile", "-File", "/share/agent.ps1", "-Share", "/share"]).status().unwrap();
        assert!(ok.success());
    }
}

async fn until(what: &str, max: u64, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(max), "not seen in {max} s: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn run(p: &PowerShell, by: By, command: &str) -> String {
    let id = worker::new_job_id();
    p.submit(job(&id, by, command), "c", command, OK).unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    until(command, 30, || matches!(p.share.done(&id), Ok(Some(t)) if !worker::strip_bom(&t).trim().is_empty())).await;
    let out = p.share.output(&id).unwrap().text;
    p.share.erase(&id);
    p.finished(&id, Some(0), None);
    out
}

/// A job's output and its exit code, as the worker wrote them.
async fn run_code(p: &PowerShell, command: &str) -> (i32, String) {
    let id = worker::new_job_id();
    p.submit(job(&id, agent(), command), "c", command, OK).unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    until(command, 30, || matches!(p.share.done(&id), Ok(Some(t)) if !worker::strip_bom(&t).trim().is_empty())).await;
    let code = worker::strip_bom(&p.share.done(&id).unwrap().unwrap()).trim().parse().unwrap();
    let out = p.share.output(&id).unwrap().text;
    p.share.erase(&id);
    p.finished(&id, Some(code), None);
    (code, out)
}

/// `Set-StrictMode` stays in the worker's scope, where `$LASTEXITCODE` does not exist until a program has run: the
/// job's last line must not turn a failing command's output into its own error (job-dnhf).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_command_keeps_its_output_and_code_under_strict_mode() {
    let dir = tempfile::tempdir().unwrap();
    let Some(c) = Pwsh::start(dir.path()) else {
        println!("SKIP: docker or the image {IMAGE} is not available");
        return;
    };
    let p = on(dir.path());
    let first = p.begin_start("agent.ps1", worker::AGENT_PS1.as_bytes()).unwrap();
    c.worker();
    until("the first heartbeat", 40, || state(&p).0 == State::Idle).await;
    p.start_ended(&first);

    run(&p, agent(), "Set-StrictMode -Version Latest").await;
    // No program has run in this PowerShell yet.
    let (code, out) = run_code(&p, "'before'; Get-Item /no/such/fake").await;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("before") && out.contains("/no/such/fake") && !out.contains("LASTEXITCODE"), "{out}");
    // A program's own code survives, and a success after it is 0 again.
    let (code, out) = run_code(&p, "sh -c 'echo from-sh; exit 3'").await;
    assert_eq!((code, out.trim()), (3, "from-sh"));
    assert_eq!(run_code(&p, "'fine'").await.0, 0);
    // A failing cmdlet after a program that ended well: 1, not the program's 0.
    run_code(&p, "sh -c 'exit 0'").await;
    let (code, out) = run_code(&p, "'again'; Get-Item /no/such/fake").await;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("again"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_real_worker_script_keeps_the_protocol_and_the_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let Some(c) = Pwsh::start(dir.path()) else {
        println!("SKIP: docker or the image {IMAGE} is not available");
        return;
    };
    let p = on(dir.path());
    let first = p.begin_start("agent.ps1", worker::AGENT_PS1.as_bytes()).unwrap();
    c.worker();
    until("the first heartbeat", 40, || state(&p).0 == State::Idle).await;
    p.start_ended(&first);

    // A command that uses the names of the script's own parameter does not break it.
    assert_eq!(run(&p, agent(), "$share = 'mine'; $x = 1; 'one'").await.trim(), "one");
    assert_eq!(run(&p, agent(), "\"$share $x\"").await.trim(), "mine 1", "one scope");

    // It stays in the worker's scope, where the application's own scripts run too.
    run(&p, agent(), "Set-StrictMode -Version Latest").await;
    let secret = Secret::new(FAKE_PASSWORD.to_string());
    let looking = Looking::start(dir.path(), FAKE_PASSWORD);
    let vars = "\"$(foreach ($n in 'db','cred','copy','made') { [bool](Get-Variable $n -ErrorAction SilentlyContinue) })\"";
    // No command ran with them: the worker takes them out and stays.
    p.set_password("user-test", "db", None, &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    p.set_password("user-test", "cred", Some("CORP\\svc"), &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(p.submit(job("x1765000001", agent(), vars), "c", vars, OK).unwrap_err().kind, "person_password");
    assert!(p.forget_passwords(OK).await.unwrap(), "the worker confirms the removal");
    assert_eq!(run(&p, agent(), vars).await.trim(), "False False False False");
    // The key pair was for one password: the same encrypted value sent again is worth nothing.
    assert_eq!(run(&p, agent(), "\"$($__aiRsa -eq $null)\"").await.trim(), "True");

    p.set_password("user-test", "db", None, &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    p.set_password("user-test", "cred", Some("CORP\\svc o'x"), &secret, OK).await.unwrap_or_else(|f| panic!("{}", f.message));
    assert_eq!(run(&p, person(), "\"$($db.GetType().Name) $($db.Length) $($cred.GetType().Name) $($cred.UserName)\"").await.trim(), format!("SecureString {} PSCredential CORP\\svc o'x", FAKE_PASSWORD.chars().count()));
    // The value arrived whole: compared inside, so that it is not printed.
    let codes: Vec<String> = FAKE_PASSWORD.encode_utf16().map(|c| c.to_string()).collect();
    let check = format!("$copy = @{{Credential = $cred}}; $made = [pscredential]::new('u', $db); [void]$made.GetNetworkCredential(); $cred.GetNetworkCredential().Password -ceq (-join ([char[]]@({})))", codes.join(","));
    assert_eq!(run(&p, person(), &check).await.trim(), "True");
    assert_eq!(looking.end(), Vec::<String>::new());

    // Such objects keep a copy that the removal does not reach, so it is not taken for one: a new worker is without them.
    assert!(!p.forget_passwords(OK).await.unwrap() && p.has_passwords());
    let kept = "\"$($copy.Credential.GetNetworkCredential().Password.Length) $($made.GetNetworkCredential().Password.Length)\"";
    let n = FAKE_PASSWORD.chars().count();
    assert_eq!(run(&p, person(), kept).await.trim(), format!("{n} {n}"), "why the worker's word is not enough");
    let next = p.begin_start("agent.ps1", worker::AGENT_PS1.as_bytes()).unwrap();
    c.worker();
    until("the worker without passwords", 40, || state(&p).0 == State::Idle).await;
    p.start_ended(&next);
    assert_eq!(run(&p, agent(), &format!("$x = 1; {vars}")).await.trim(), "False False False False");

    // A hanging command, then a new worker: the old one gives the heartbeat up at once and never takes a new job.
    let hang = worker::new_job_id();
    p.submit(job(&hang, agent(), "Start-Sleep 12; 'late'"), "c", "Start-Sleep 12; 'late'", OK).unwrap();
    until("busy", 10, || state(&p).0 == State::Busy).await;
    p.submit(job("x1765000002", agent(), "'waited'"), "c", "'waited' + $x", OK).unwrap();
    let second = p.begin_start("agent.ps1", worker::AGENT_PS1.as_bytes()).unwrap();
    c.worker();
    until("the second worker", 40, || state(&p).0 == State::Idle || state(&p).0 == State::Busy).await;
    p.start_ended(&second);
    until("the job that waited", 20, || p.share.done_exists("x1765000002")).await;
    assert_eq!(p.share.output("x1765000002").unwrap().text.trim(), "waited", "it ran in the new PowerShell");
    until("the old command's end", 20, || p.share.done_exists(&hang)).await;
    for _ in 0..30 {
        assert!(matches!(state(&p).0, State::Idle | State::Busy), "the old worker still writes the heartbeat: {:?}", p.status());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Asked to stop, it says goodbye; then one that is killed says nothing.
    p.stop().unwrap();
    until("the goodbye", 10, || state(&p) == (State::Ended, Some("stopped"))).await;
    p.begin_start("agent.ps1", worker::AGENT_PS1.as_bytes()).unwrap();
    c.worker();
    until("the third worker", 40, || state(&p).0 == State::Idle).await;
    let _ = Command::new("docker").args(["kill", &c.0]).output();
    until("no answer", 10, || state(&p) == (State::NotAnswering, None)).await;
}
