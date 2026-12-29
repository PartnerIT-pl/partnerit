//! The person at a session's PowerShell (job-0mrf), on a real RDP connection to the local xrdp container with the
//! stand-in worker (`tests/xrdp/standin-worker.sh`): what each side runs and sees, whose commands start under whose control, and that
//! an agent never gets a PowerShell with the person's password. Without docker the test prints SKIP and passes.

use super::gate_tests::{docker, poll, Answers, Container, USER};
use super::*;
use crate::powershell::{EntryState, State};
use partnerit_approvals::Config;
use partnerit_audit::{SystemClock, WriterConfig};

const NAME: &str = "ai-powershell";
const BY: &str = "user-test";
/// Visibly fake.
const FAKE_PASSWORD: &str = "test-only-fake-remote-password";

fn fake_token() -> String {
    // Of the form the secret rules know; assembled, so that no scanner takes this file for a leak.
    ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "PowerShellCase01"].concat()
}

/// Every file on the session's drive and in the audit log that has `needle`.
fn holding(s: &RdpSession, audit: &std::path::Path, needle: &str) -> Vec<String> {
    let mut files = vec![audit.to_path_buf()];
    for d in [s.share.dir.clone(), s.share.queue()] {
        files.extend(std::fs::read_dir(d).unwrap().filter_map(Result::ok).map(|e| e.path()));
    }
    files.retain(|p| std::fs::read(p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes())));
    files.into_iter().map(|p| p.display().to_string()).collect()
}

struct Fixture {
    m: Arc<RdpManager>,
    s: Arc<RdpSession>,
    who: ConversationId,
}

impl Fixture {
    fn state(&self) -> State {
        self.m.list()[0].powershell.state
    }

    async fn is(&self, want: State, secs: u64) {
        assert!(poll(Duration::from_secs(secs), || (self.state() == want).then_some(())).await.is_some(), "{want:?}, not {:?}", self.m.list()[0].powershell);
    }

    fn entry(&self, job: &str) -> powershell::Entry {
        self.s.ps.page(None, Some(200)).entries.into_iter().find(|e| e.job == job).unwrap_or_else(|| panic!("no entry {job}"))
    }

    async fn ended(&self, job: &str) -> powershell::Entry {
        poll(Duration::from_secs(40), || Some(self.entry(job)).filter(|e| !matches!(e.state, EntryState::Waiting | EntryState::Running))).await.unwrap_or_else(|| panic!("{:?} did not end", self.entry(job)))
    }

    /// The person's command, to its end.
    async fn person(&self, command: &str) -> powershell::Entry {
        let job = self.m.user_powershell_run(NAME, BY, command).await.unwrap_or_else(|f| panic!("{command}: {} {}", f.kind, f.message));
        self.ended(&job).await
    }

    async fn agent(&self, command: &str) -> Value {
        self.m.exec(&self.who, None, command, None, None).await.unwrap_or_else(|f| panic!("{command}: {} {}", f.kind, f.message))
    }

    fn agent_in_background(&self, command: &'static str, secs: u64) -> tokio::task::JoinHandle<Result<Value, Fail>> {
        let (m, w) = (self.m.clone(), self.who.clone());
        tokio::spawn(async move { m.exec(&w, None, command, Some(Duration::from_secs(secs)), None).await })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_person_and_the_agents_share_a_powershell_without_meeting_in_it() {
    if docker(&["info", "--format", "{{.ServerVersion}}"]).map(|o| !o.status.success()).unwrap_or(true) {
        println!("SKIP: docker is not available");
        return;
    }
    let c = Container::start("powershell").expect("container");
    assert!(poll(Duration::from_secs(30), || std::net::TcpStream::connect(("127.0.0.1", c.port)).ok()).await.is_some(), "xrdp did not listen");
    let dir = tempfile::tempdir().unwrap();
    let audit_file = dir.path().join("audit.jsonl");
    let audit = Arc::new(Writer::open(&audit_file, WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, _panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let mut settings = RdpSettings::new(dir.path().join("drives"), dir.path().join("known_hosts"));
    settings.worker = WorkerStart::Custom {
        script_name: "standin-worker.sh".into(),
        script: std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/xrdp/standin-worker.sh")).unwrap(),
        steps: vec![StartStep::Click(300, 200), StartStep::Keys("ctrl+u".into()), StartStep::Text("nohup sh ~/thinclient_drives/ai/standin-worker.sh >/dev/null 2>&1 &\n".into())],
    };
    settings.ready_wait = Duration::from_secs(60);
    let m = RdpManager::new(audit, Arc::new(Answers), settings);
    m.set_approvals(approvals);
    let who = ConversationId::external("conversation-powershell").unwrap();
    let start = Instant::now();
    let v = loop {
        match m.connect(&who, "127.0.0.1", Some(i64::from(c.port)), USER, None, Some(NAME)).await {
            Ok(v) => break v,
            Err(f) if f.kind == "connect_failed" && start.elapsed() < Duration::from_secs(30) => tokio::time::sleep(Duration::from_secs(1)).await,
            Err(f) => panic!("connect: {} {}", f.kind, f.message),
        }
    };
    assert_eq!(v["worker"], true, "{v}");
    let f = Fixture { s: m.resolve(&who, Some(NAME)).unwrap(), m: m.clone(), who: who.clone() };
    f.is(State::Idle, 15).await;

    // 1. The view: an agent's and a collector's commands, without the secret the command printed.
    let token = fake_token();
    f.agent(&format!("echo {} | sed 's/-//'", token.replacen("gh", "g-h", 1))).await;
    m.exec_labelled(&who, NAME, "echo services", Duration::from_secs(20), "kb_collect", "windows services").await.unwrap_or_else(|f| panic!("{}", f.message));
    let (_, page) = m.powershell_view(NAME, None, None).unwrap();
    let [a, b] = &page.entries[..] else { panic!("{page:?}") };
    assert_eq!((&a.by, a.state, a.exit_code), (&By::Agent(who.clone()), EntryState::Done, Some(0)));
    assert!(!format!("{page:?}").contains(&token) && a.output.as_ref().unwrap().contains(partnerit_secrets::MARKER_WORD), "{a:?}");
    assert_eq!((b.label.clone(), b.output.as_deref().map(str::trim)), (Some(("kb_collect".into(), "windows services".into())), Some("services")));

    // 2. Without control the person may only look.
    for f in [m.user_powershell_run(NAME, BY, "echo x").await.unwrap_err(), m.user_powershell_start(NAME, BY).await.unwrap_err(), m.user_powershell_password(NAME, BY, "db", None, &Secret::new("x".to_string())).await.unwrap_err()] {
        assert_eq!(f.kind, "not_paused");
    }

    // 3. Taking control: the agent's running command ends as it would, the one behind it does not start.
    let runs = f.agent_in_background("sleep 5; echo ended-well", 60);
    f.is(State::Busy, 15).await;
    let (m2, w, s2) = (m.clone(), who.clone(), f.s.clone());
    let waits = tokio::spawn(async move { m2.run_job(&s2, &w, "x999000001", "touch /tmp/must-not-exist", Duration::from_secs(60), false, None).await.map(|_| ()) });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(m.pause_by_user(NAME, BY).await);
    assert_eq!(waits.await.unwrap().unwrap_err().kind, "paused");
    assert_eq!((f.entry("x999000001").state, f.entry("x999000001").ran), (EntryState::NotRun, false));
    let mine = m.user_powershell_run(NAME, BY, "echo from-the-person; pwd").await.unwrap();
    assert_eq!(f.entry(&mine).state, EntryState::Waiting, "behind the agent's");
    assert!(runs.await.unwrap().unwrap()["output"].as_str().unwrap().contains("ended-well"));
    let e = f.ended(&mine).await;
    assert_eq!((&e.by, e.exit_code), (&By::Person(BY.into()), Some(0)));
    assert!(e.output.unwrap().contains("from-the-person"));
    assert_eq!(c.sh(false, "ls /tmp/must-not-exist 2>/dev/null"), "");
    assert_eq!(f.agent_in_background("echo x", 5).await.unwrap().unwrap_err().kind, "paused");
    assert_eq!(m.worker(&who, None, "stop").await.unwrap_err().kind, "paused", "an agent does not end the PowerShell the person is at");

    // 4. Handing back: the person's waiting command does not run in the agent's hands; the agent learns that the person was
    //    here, not what was done.
    let long = m.user_powershell_run(NAME, BY, "sleep 3; echo person-long").await.unwrap();
    f.is(State::Busy, 15).await;
    let left = m.user_powershell_run(NAME, BY, "touch /tmp/must-not-exist").await.unwrap();
    assert!(m.resume_by_user(NAME));
    let v = f.agent("echo agent-again").await;
    let notes = v["notes"].to_string();
    assert!(notes.contains("the person's command") && notes.contains("the person used this PowerShell") && !v.to_string().contains("person-long"), "{v}");
    assert_eq!((f.ended(&long).await.state, f.ended(&left).await.state), (EntryState::Done, EntryState::NotRun));
    assert!(!f.agent("echo once").await["notes"].to_string().contains("the person used"), "said once");
    assert_eq!(c.sh(false, "ls /tmp/must-not-exist 2>/dev/null"), "");
    let log = m.log(&who, None, 1000).await.unwrap()["entries"].to_string();
    assert!(log.contains("agent-again") && !log.contains("from-the-person") && !log.contains("person-long"), "{log}");
    assert_eq!(holding(&f.s, &audit_file, "from-the-person"), Vec::<String>::new(), "neither on the drive nor in the audit log");
    let records = std::fs::read_to_string(&audit_file).unwrap();
    let mine: Vec<Value> = records.lines().filter(|l| l.contains(&mine)).map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(mine.len(), 2, "sent and result: {mine:?}");
    assert!(mine.iter().all(|r| r["conversation"].is_null() && r["data"]["by"] == "user" && r["data"]["command"].is_null()), "{mine:?}");

    // 5. A password: only encrypted on the drive, in the variable, and gone before the agent's next command.
    assert!(m.pause_by_user(NAME, BY).await);
    let stop = Arc::new(AtomicBool::new(false));
    let looking = {
        let (stop, s, audit) = (stop.clone(), f.s.clone(), audit_file.clone());
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                seen.extend(holding(&s, &audit, FAKE_PASSWORD));
                std::thread::sleep(Duration::from_millis(10));
            }
            seen
        })
    };
    let secret = Secret::new(FAKE_PASSWORD.to_string());
    m.user_powershell_password(NAME, BY, "db", None, &secret).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    let e = f.person(&format!("test \"$(cat $PS_VARS/db)\" = \"$(echo {} | tr _ -)\" && echo same", FAKE_PASSWORD.replace('-', "_"))).await;
    assert_eq!(e.output.as_deref().map(str::trim), Some("same"));
    assert!(m.resume_by_user(NAME));
    let v = f.agent("ls $PS_VARS | wc -l").await;
    assert!(v["output"].as_str().unwrap().trim() == "0" && v["notes"].to_string().contains("this is a new PowerShell"), "the person's command may have copied it: {v}");
    stop.store(true, Ordering::SeqCst);
    assert_eq!(looking.join().unwrap(), Vec::<String>::new(), "the clear password was in a file");

    // 6. The window's link is lost and nobody hands anything back: another agent gets the session by a takeover. Here the
    //    worker also does not confirm the removal: the agent gets a new PowerShell, not this one.
    assert!(m.pause_by_user(NAME, BY).await);
    m.user_powershell_password(NAME, BY, "db", None, &secret).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    std::fs::write(f.s.share.path("standin-no-clean"), "").unwrap();
    // The first start of the new one is lost, as when the desktop was too slow for the typed line: there is a second.
    std::fs::write(f.s.share.path("standin-no-start"), "").unwrap();
    let before = std::fs::read_to_string(f.s.share.path(worker::GEN_FILE)).unwrap();
    assert!(m.resume_by_user(NAME));
    let other = ConversationId::external("conversation-other-powershell").unwrap();
    m.takeover(NAME, &other, Consent::Granted).unwrap();
    let v = m.exec(&other, None, "ls $PS_VARS | wc -l", None, None).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    m.takeover(NAME, &who, Consent::Granted).unwrap();
    assert!(v["output"].as_str().unwrap().trim() == "0" && v["notes"].to_string().contains("this is a new PowerShell"), "{v}");
    assert_ne!(std::fs::read_to_string(f.s.share.path(worker::GEN_FILE)).unwrap(), before);
    assert_ne!(c.sh(false, "ls /tmp/partnerit-rdp/lost-start 2>/dev/null"), "", "the lost start did happen");
    std::fs::remove_file(f.s.share.path("standin-no-start")).unwrap();
    std::fs::remove_file(f.s.share.path("standin-no-clean")).unwrap();

    // 7. The worker is killed: seen without a call. The person starts it, also past an agent's command that hangs.
    c.sh(false, "pkill -9 -f '[s]tandin-worker.sh'");
    f.is(State::NotAnswering, 15).await;
    assert!(m.pause_by_user(NAME, BY).await);
    assert_eq!(m.user_powershell_run(NAME, BY, "echo x").await.unwrap_err().kind, "no_worker");
    m.user_powershell_start(NAME, BY).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    f.is(State::Idle, 15).await;
    assert!(m.resume_by_user(NAME));
    assert!(f.agent("echo x").await["notes"].to_string().contains("the person used this PowerShell"));
    let hangs = f.agent_in_background("sleep 60", 50);
    f.is(State::Busy, 15).await;
    assert!(m.pause_by_user(NAME, BY).await);
    m.user_powershell_start(NAME, BY).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    assert_eq!(f.person("echo free").await.output.as_deref().map(str::trim), Some("free"));
    // The agent's call ended with its PowerShell, so the session is free for the next start.
    let lost = tokio::time::timeout(Duration::from_secs(5), hangs).await.expect("the call still waits").unwrap().unwrap_err();
    assert_eq!(lost.kind, "worker_ended", "{}", lost.message);
    m.user_powershell_start(NAME, BY).await.unwrap_or_else(|f| panic!("a second start: {}: {}", f.kind, f.message));

    // The same when its window was closed during the command, and that was seen before the start.
    assert!(m.resume_by_user(NAME));
    let hangs = f.agent_in_background("sleep 61", 50);
    f.is(State::Busy, 15).await;
    assert!(m.pause_by_user(NAME, BY).await);
    c.sh(false, "pkill -9 -f '[s]tandin-worker.sh'");
    let gen = std::fs::read_to_string(f.s.share.path(worker::GEN_FILE)).unwrap();
    std::fs::write(f.s.share.path(worker::ALIVE_FILE), format!("0000000000 {} 7 exit\n", gen.trim())).unwrap();
    f.is(State::Ended, 5).await;
    m.user_powershell_start(NAME, BY).await.unwrap_or_else(|f| panic!("after a closed window: {}: {}", f.kind, f.message));
    assert_eq!(hangs.await.unwrap().unwrap_err().kind, "worker_ended");

    // The person's own command: its text is off the drive with the new start. The replaced PowerShell finishes it later; a
    // killed one never does.
    let late = m.user_powershell_run(NAME, BY, "sleep 12; echo person-late").await.unwrap();
    f.is(State::Busy, 15).await;
    m.user_powershell_start(NAME, BY).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    assert_eq!((f.entry(&late).state, holding(&f.s, &audit_file, "person-late")), (EntryState::Unknown, vec![]));
    let done = poll(Duration::from_secs(30), || Some(f.entry(&late)).filter(|e| e.state == EntryState::Done)).await.expect("the late end");
    assert_eq!(done.output.as_deref().map(str::trim), Some("person-late"));
    f.is(State::Idle, 15).await;
    let killed = m.user_powershell_run(NAME, BY, "sleep 62; echo person-killed").await.unwrap();
    f.is(State::Busy, 15).await;
    c.sh(false, "pkill -9 -f '[s]tandin-worker.sh'");
    f.is(State::NotAnswering, 15).await;
    m.user_powershell_start(NAME, BY).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    assert_eq!((f.entry(&killed).state, holding(&f.s, &audit_file, "person-killed")), (EntryState::Unknown, vec![]));
    let left = |id: &str| [f.s.share.dir.clone(), f.s.share.queue()].iter().flat_map(|d| std::fs::read_dir(d).unwrap()).filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(id)).count();
    assert!(poll(Duration::from_secs(15), || (left(&late) + left(&killed) == 0).then_some(())).await.is_some(), "files of the person's commands stay");
    assert!(std::fs::read_to_string(&audit_file).unwrap().lines().any(|l| l.contains("rdp_exec_abandoned") && l.contains(&killed)), "its follower ended");
    let records = std::fs::read_to_string(&audit_file).unwrap();
    assert!(records.lines().any(|l| l.contains("rdp_worker") && l.contains("\"by\":\"user\"") && l.contains("running")));

    // 8. Closing its window (the stand-in: a stop asked in the session) is seen as well.
    c.sh(true, "echo stop > ~/thinclient_drives/ai/agent.gen");
    f.is(State::Ended, 15).await;
    assert_eq!(m.list()[0].powershell.reason, Some("closed"));
    m.end_all("ended", "test finished").await;

    // 9. The person's own desktop: the person starts PowerShell in it, and the custody decides whose commands it takes.
    let o = m
        .open_person(PersonOpen { host: "127.0.0.1".into(), port: Some(i64::from(c.port)), account: USER.into(), by: BY.into(), label: Some("mine".into()), ..Default::default() })
        .await
        .unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    let own = o.session.as_str();
    let state = || m.list()[0].powershell.state;
    assert_eq!(state(), State::NotStarted, "opening it starts nothing");
    m.user_powershell_start(own, BY).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    m.user_powershell_password(own, BY, "db", None, &secret).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    let long = m.user_powershell_run(own, BY, "sleep 2").await.unwrap();
    m.user_powershell_run(own, BY, "touch /tmp/must-not-exist").await.unwrap();
    assert!(poll(Duration::from_secs(15), || (state() == State::Busy).then_some(())).await.is_some());
    use partnerit_tool_common::person::PersonSessions;
    PersonSessions::request(&*m, own, &who).unwrap();
    let h = PersonSessions::hand_over(&*m, own, &who, 0).await.unwrap_or_else(|_| panic!("the hand-over"));
    assert!(h.notes[0].contains("worker is running"), "{:?}", h.notes);
    assert_eq!(m.user_powershell_run(own, BY, "echo x").await.unwrap_err().kind, "session_handed_over");
    let v = m.exec(&who, Some(own), "ls $PS_VARS | wc -l", None, None).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    assert!(v["output"].as_str().unwrap().trim() == "0" && v["notes"].to_string().contains("this is a new PowerShell"), "{v}");
    assert_eq!(c.sh(false, "ls /tmp/must-not-exist 2>/dev/null"), "");
    let s = m.session(own).unwrap();
    assert!(poll(Duration::from_secs(15), || s.ps.page(None, None).entries.iter().any(|e| e.job == long && e.state == EntryState::Done).then_some(())).await.is_some());
    PersonSessions::take_back(&*m, own, BY).unwrap();
    m.user_powershell_run(own, BY, "echo mine-again").await.unwrap();
    m.end_all("ended", "test finished").await;

    // 10. The session ends under a command, as `logoff` does it: the agent is not told that nothing was sent.
    m.connect(&who, "127.0.0.1", Some(i64::from(c.port)), USER, None, Some(NAME)).await.unwrap_or_else(|f| panic!("{}: {}", f.kind, f.message));
    let f = Fixture { s: m.resolve(&who, Some(NAME)).unwrap(), m: m.clone(), who: who.clone() };
    f.is(State::Idle, 15).await;
    let last = f.agent_in_background("sleep 64", 50);
    f.is(State::Busy, 15).await;
    c.sh(false, &format!("pkill -9 -u {USER}"));
    let e = last.await.unwrap().unwrap_err();
    assert_eq!(e.kind, "session_ended", "{}", e.message);
    assert!(e.message.contains("had been sent") && !e.message.contains("Nothing was sent"), "{}", e.message);
}
