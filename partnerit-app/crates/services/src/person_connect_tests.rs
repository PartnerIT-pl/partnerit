//! The person's connect to an address the registry does not know, against the test sshd container (owner's decision of
//! 2026-12-16, point 6): the host is recorded after the login and not before, and a cancelled attempt leaves no process, no
//! question, no session and no host.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use crate::attempts::{begin, end_ssh};
use crate::services::{Services, ServicesConfig};
use crate::ssh_person::PersonRecorder;
use common::*;
use partnerit_feed::partnerit_kb::Kb;
use partnerit_kb_tools::{register_tools_with, Options, Settings};
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::{PersonOpen, PersonOpened, Target};
use partnerit_systems::Registry;
use partnerit_tool_common::attempt::{Attempt, AttemptState};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BY: &str = "partnerit-test-user";
const CODE: &str = "user_ssh_open_failed";

struct Nobody;
impl partnerit_secrets::IncidentSink for Nobody {
    fn record(&self, _: partnerit_secrets::Incident) {}
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let started = Instant::now();
    while !f() {
        assert!(started.elapsed() < Duration::from_secs(30), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn ssh_processes(fx: &Fx) -> Vec<(u32, String)> {
    processes_naming(fx.dir.path())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_address_is_recorded_after_the_login_and_a_cancelled_attempt_leaves_nothing() {
    let Some(sshd) = Sshd::start("a_typed_address_is_recorded_after_the_login") else { return };
    let script = Script::new();
    let fx = Fx::new(script.clone(), |_| {}).await;
    let m = fx.mgr().clone();
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    let tools = partnerit_mcp::Host::new(partnerit_mcp::HostConfig { app_version: "test".into(), user_id: Some(BY.into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(tools.registry(), kb.clone(), &m, partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    let services = Services::new(ServicesConfig {
        kube: None,
        ui: Arc::new(crate::ui::NoUi),
        gate: crate::gate::Gate::new(true),
        manager: Arc::new(crate::pty_host::Manager::new(Vec::new(), "/".into())),
        data_dir: data.path().join("data"),
        runtime_dir: data.path().join("run"),
        resource_dir: None,
        program: data.path().join("bin/partnerit-core"),
        core: crate::services::test_core(),
        standalone: true,
        hooks: Default::default(),
    });
    m.set_person_hook(Arc::new(PersonRecorder {
        services: Arc::downgrade(&services),
        ssh: Arc::downgrade(&m),
        systems: Some(Arc::downgrade(&systems)),
        knowledge: Some(Arc::downgrade(&layer)),
        core: crate::services::core_ref(services.core()),
    }));
    let target = || Target::parse("tester@127.0.0.1", Some(sshd.port.into())).unwrap();
    let open = |attempt: Attempt| {
        let m = m.clone();
        async move { m.open_person(PersonOpen { target: target(), by: BY.into(), host_id: None, label: None, expect: vec![], cols: 100, rows: 30, attempt }).await.unwrap() as PersonOpened }
    };

    // 1. Cancelled while the question about the unknown key is open, which is asked for a typed address as for any other.
    script.push(PromptKind::HostKeyUnknown, Answer::Hang);
    let a = begin(&services, Some("a-1"), "ssh", CODE).unwrap();
    let attempt = a.attempt.clone();
    let o = open(attempt.clone()).await;
    a.keep(Some(o.id));
    assert_eq!(attempt.session().as_deref(), Some(o.session.as_str()));
    until("the question", || script.kinds() == [PromptKind::HostKeyUnknown]).await;
    assert!(!ssh_processes(&fx).is_empty(), "ssh runs");
    assert!(attempt.cancel());
    assert!(end_ssh(&m, &o.session, Some(o.id + 1), BY).await.is_none(), "another session of the same name is not ended");
    assert!(end_ssh(&m, &o.session, Some(o.id), BY).await.is_some());
    assert!(m.list().is_empty() && script.dismissed.lock().unwrap().len() == 1, "no session, and the question was taken away");
    until("the end of ssh", || ssh_processes(&fx).is_empty()).await;

    // 2. Cancelled while the password is asked, and the login finishes at the same moment: the login does not count.
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Late(Duration::from_secs(2), USER_PASSWORD));
    let a = begin(&services, Some("a-2"), "ssh", CODE).unwrap();
    let attempt = a.attempt.clone();
    let o = open(attempt.clone()).await;
    a.keep(Some(o.id));
    until("the password question", || script.kinds().last() == Some(&PromptKind::Password)).await;
    assert!(attempt.cancel());
    until("the login", || m.list().iter().any(|i| i.person.as_ref().is_some_and(|p| p.logged_in))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(end_ssh(&m, &o.session, Some(o.id), BY).await.is_some());
    assert!(systems.hosts().is_empty() && systems.systems().is_empty(), "a cancelled attempt records no host");

    // 3. A refused password: no host either.
    script.push(PromptKind::Password, Answer::Text(WRONG_PASSWORD));
    let o = open(Attempt::default()).await;
    until("the failure", || !m.list().iter().any(|i| i.id == o.id)).await;
    assert!(systems.hosts().is_empty());

    // 4. The login: the machine is recorded with its key, its address and the way in, in no system. The person types in
    //    the terminal while the key is still asked: that is no login, and the key read by then is none.
    std::fs::remove_file(fx.dir.path().join("home/known_hosts")).unwrap();
    script.push(PromptKind::HostKeyUnknown, Answer::LateYes(Duration::from_secs(3)));
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let a = begin(&services, Some("a-3"), "ssh", CODE).unwrap();
    let attempt = a.attempt.clone();
    let o = open(attempt.clone()).await;
    a.keep(Some(o.id));
    until("the key's question", || script.kinds().last() == Some(&PromptKind::HostKeyUnknown)).await;
    m.window_input(o.id, b"\r", 16 * 1024).unwrap();
    until("the typing", || m.list().iter().any(|i| i.person.as_ref().is_some_and(|p| p.logged_in))).await;
    assert!(systems.hosts().is_empty() && attempt.state() == AttemptState::Running, "typing is no login");
    let proved = || m.list().iter().any(|i| i.id == o.id && i.person.as_ref().is_some_and(|p| p.prompt_seen));
    assert!(!proved(), "the row says so too, so the window goes on following the attempt");
    until("the record", || !systems.hosts().is_empty()).await;
    until("the way in", || kb.access_entries(&systems.hosts()[0].id, &[], false).iter().any(|e| e.protocol == "ssh" && e.account.as_deref() == Some("tester"))).await;
    assert_eq!(attempt.state(), AttemptState::Succeeded);
    assert!(proved());
    assert!(!attempt.cancel(), "too late to cancel");
    let h = systems.hosts().remove(0);
    assert_eq!(h.addresses[0].address, format!("127.0.0.1:{}", sshd.port));
    assert!(!h.awaits_identity() && !h.not_connected_yet() && h.systems.is_empty());
    m.disconnect_by_user(&o.session, BY).await.unwrap();

    // 5. Once more: the same record.
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let o = open(Attempt::default()).await;
    until("the login", || m.list().iter().any(|i| i.id == o.id && i.person.as_ref().is_some_and(|p| p.logged_in))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!((systems.hosts().len(), systems.hosts()[0].id.as_str()), (1, h.id.as_str()));

    // 6. The tunnel of a VNC connection, cancelled while its password is asked.
    script.push(PromptKind::Password, Answer::Hang);
    let before = ssh_processes(&fx).len();
    let asked = script.kinds().len();
    let attempt = Attempt::new(|_| {});
    let stop = async {
        until("the tunnel's question", || script.kinds().len() > asked).await;
        attempt.cancel();
    };
    let (f, ()) = tokio::join!(m.open_forward_for_person(target(), "127.0.0.1", 5901, "user-vnc-test", &attempt), stop);
    assert!(f.is_err() && m.forwards().is_empty());
    until("the end of the tunnel's ssh", || ssh_processes(&fx).len() <= before).await;

    // 7. A login that ends in a menu of the server (job-x81d) is one too, with nobody typing: the window's attempt is over, and the
    //    machine and the way in are recorded.
    if let Some(menus) = Sshd::start_shells("person_connect_menu", "menus") {
        script.push(PromptKind::HostKeyUnknown, Answer::Yes);
        script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
        let a = begin(&services, Some("a-7"), "ssh", CODE).unwrap();
        let attempt = a.attempt.clone();
        let target = Target::parse("tmenu@127.0.0.1", Some(menus.port.into())).unwrap();
        let o = m.open_person(PersonOpen { target, by: BY.into(), host_id: None, label: None, expect: vec![], cols: 100, rows: 30, attempt: attempt.clone() }).await.unwrap();
        a.keep(Some(o.id));
        let way = || systems.hosts().iter().any(|h| kb.access_entries(&h.id, &[], false).iter().any(|e| e.protocol == "ssh" && e.account.as_deref() == Some("tmenu")));
        until("the way in", way).await;
        assert_eq!((attempt.state(), systems.hosts().len()), (AttemptState::Succeeded, 2));
        let row = m.list().into_iter().find(|i| i.id == o.id).unwrap();
        assert!(row.no_shell && row.no_shell_shows == Some("program") && row.person.is_some_and(|p| p.prompt_seen));
        m.disconnect_by_user(&o.session, BY).await.unwrap();
    }

    // The attempts name the address in the audit log, also the cancelled ones.
    let started = fx.audit_records("ssh_connect");
    assert!(started.len() >= 5 && started.iter().all(|r| ["tester@127.0.0.1", "tmenu@127.0.0.1"].iter().any(|t| r.to_string().contains(t))), "{started:?}");
    assert_eq!(fx.audit_records("ssh_session_disconnected_by_user").len(), 4);
    drop(layer);
    drop(m);
    fx.finish_checked(&[USER_PASSWORD, WRONG_PASSWORD]).await;
}
