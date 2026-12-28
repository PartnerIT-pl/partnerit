//! The window's links to its cores (plan, "Remote cores and the jumphost", "Several cores"): one [`CoreLink`] per core
//! of the list of cores (`cores.rs`), all open at once, each with its own state, reconnect, window session and
//! takeover (`core_link.rs`).
//!
//! - **Routing.** Every command of the page goes to the core that owns its object: the page names the core by its id
//!   (`coreId`); a command that names none goes to the active core, the one whose workspace the page shows (the
//!   views of one core at a time, a new terminal or agent launch). [`Links::route`] finds the link; a core that is
//!   not linked answers `core_not_linked`.
//! - **Events and questions** of a core reach the page as `{core, payload}` ([`CoreLink::emit`]); the page answers a
//!   question with its core's id ([`core_question_answer`]).
//! - **Opening and ending.** The window's state (`app_state.rs`) opens the links of the local core, of the active core
//!   and of every core set to connect at start, and links a core when the person makes it active; a core removed from
//!   the list, or paired again, has its link ended ([`Links::end`]); the core itself goes on.

use crate::core_link::{CoreLink, Endpoint, PageError, Shared};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

pub struct Links {
    shared: Arc<Shared>,
    by_core: Mutex<BTreeMap<String, Arc<CoreLink>>>,
    /// The core whose workspace the page shows: the target of a command that names no core.
    active: Mutex<Option<String>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Links {
    pub fn new(shared: Arc<Shared>) -> Arc<Links> {
        Arc::new(Links { shared, by_core: Mutex::default(), active: Mutex::default() })
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// The link of `core`, when the window holds one.
    pub fn get(&self, core: &str) -> Option<Arc<CoreLink>> {
        lock(&self.by_core).get(core).cloned()
    }

    /// Every link the window holds, by core id.
    pub fn all(&self) -> Vec<Arc<CoreLink>> {
        lock(&self.by_core).values().cloned().collect()
    }

    pub fn active_id(&self) -> Option<String> {
        lock(&self.active).clone()
    }

    pub fn set_active(&self, core: Option<String>) {
        *lock(&self.active) = core;
    }

    /// The link of the active core.
    pub fn active(&self) -> Option<Arc<CoreLink>> {
        self.active_id().and_then(|id| self.get(&id))
    }

    /// The core a command of the page goes to: the one it names, else the active core.
    pub fn core_or_active(&self, core: Option<&str>) -> Option<String> {
        core.map(str::to_string).or_else(|| self.active_id())
    }

    /// The link a command of the page goes to (see the module); `core_not_linked` when the window holds none for it.
    pub fn route(&self, core: Option<&str>) -> Result<Arc<CoreLink>, PageError> {
        self.core_or_active(core).and_then(|id| self.get(&id)).ok_or_else(|| PageError::new("core_not_linked"))
    }

    /// The link of `core` at `endpoint`: the one the window holds, or a new one (not linked yet) in its place. A held
    /// link to another endpoint of the same core (a new pairing) is ended first.
    pub fn ensure(&self, core: &str, endpoint: Endpoint) -> Arc<CoreLink> {
        let replaced = {
            let mut by = lock(&self.by_core);
            match by.get(core) {
                Some(link) if link.endpoint() == endpoint => return link.clone(),
                _ => by.insert(core.to_string(), CoreLink::new(core, endpoint, self.shared.clone())),
            }
        };
        if let Some(old) = replaced {
            old.end();
        }
        self.get(core).expect("just put")
    }

    /// Ends the link of `core` for good and forgets it; the core goes on.
    pub fn end(&self, core: &str) {
        let gone = lock(&self.by_core).remove(core);
        if let Some(link) = gone {
            link.end();
        }
    }

    /// The open questions the page is shown, of every link, each as the event `core-question` carries it.
    pub fn open_questions(&self) -> Vec<Value> {
        self.all().iter().flat_map(|l| l.open_questions().into_iter().map(|q| json!({ "core": l.core_id(), "payload": q }))).collect()
    }
}

/// Answers a question of a core the page was shown as `core-question` (`pairing`: `confirm` or `decline`; the window
/// answers `refresh_token` itself); `core_id` is the core of the event.
#[tauri::command]
pub fn core_question_answer(links: tauri::State<'_, Arc<Links>>, core_id: Option<String>, id: String, choice: String) -> Result<(), PageError> {
    links.route(core_id.as_deref())?.answer_question(&id, &choice)
}

/// The open questions of the linked cores that the page is shown (`core-question`, `{core, payload}` each), so a page
/// that subscribed late still sees them.
#[tauri::command]
pub fn core_questions_open(links: tauri::State<'_, Arc<Links>>) -> Vec<Value> {
    links.open_questions()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::core_link::{Change, LinkState, Wanted};
    use crate::cores::tests::with_a_core::TestCore;
    use crate::cores::{self, Dialer};
    use partnerit_link::wss::Target;
    use partnerit_link::WindowKeyPair;
    use partnerit_services::rt;
    use std::time::Duration;

    pub(crate) type Log = Arc<Mutex<Vec<(String, Value)>>>;

    /// One dialer for several in-process cores: each WSS target goes to the core of its host.
    pub(crate) fn dialer_of(cores: Vec<(&str, Dialer)>) -> Dialer {
        let by_host: BTreeMap<String, Dialer> = cores.into_iter().map(|(h, d)| (h.to_string(), d)).collect();
        Arc::new(move |t: Target| {
            let d = by_host.get(&t.host).cloned().expect("a core of this host");
            d(t)
        })
    }

    /// Waits (at most 30 s) until `ready` holds.
    pub(crate) async fn until(what: &str, ready: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !ready() {
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Pairs with the core of `host` and links it as the core of the list it is: its id.
    pub(crate) async fn pair_and_link(links: &Links, host: &str, core: &TestCore, wanted: &Wanted) -> String {
        let shared = links.shared();
        let target = Target::new(host, "operator");
        let paired = cores::pair_wss(shared.dialer(), &target, &core.code(), &shared.remote_hello()).await.expect("paired");
        let id = cores::wss_id(&target);
        links.ensure(&id, Endpoint::Wss { target, authority: paired.authority }).connect(wanted.clone()).await;
        id
    }

    /// A dialer that keeps a handle on every socket it opens, so a test can break the link from the window's side.
    fn breakable(dialer: Dialer) -> (Dialer, Arc<Mutex<Vec<std::net::TcpStream>>>) {
        let sockets: Arc<Mutex<Vec<std::net::TcpStream>>> = Arc::default();
        let kept = sockets.clone();
        let dial: Dialer = Arc::new(move |t: Target| {
            let (dialer, kept) = (dialer.clone(), kept.clone());
            Box::pin(async move {
                let socket = dialer(t).await?.into_std()?;
                lock(&kept).push(socket.try_clone()?);
                tokio::net::TcpStream::from_std(socket)
            })
        });
        (dial, sockets)
    }

    fn events_of(log: &Log, event: &str, core: &str) -> usize {
        lock(log).iter().filter(|(e, p)| e == event && p["core"] == core).count()
    }

    /// Events of a core that is not the active one reach the page with that core: `agent_ended` and `display_sessions`
    /// (the page keeps each core's lists and shows the end of an agent's tab of any linked core).
    #[test]
    fn the_events_of_a_core_that_is_not_active_reach_the_page_with_its_core() {
        let a = TestCore::start_with(None, None);
        let b = TestCore::start_with(None, None);
        let log: Log = Arc::default();
        let sink = log.clone();
        let dialer = dialer_of(vec![("a.test", a.dialer()), ("b.test", b.dialer())]);
        let shared = Shared::for_test(Arc::new(move |e, p| lock(&sink).push((e.to_string(), p))), WindowKeyPair::generate().unwrap(), dialer);
        let links = Links::new(shared);
        let standalone = Wanted { server: None, key_store: false };
        let (a_id, b_id) = rt::block_on(async {
            let a_id = pair_and_link(&links, "a.test", &a, &standalone).await;
            let b_id = pair_and_link(&links, "b.test", &b, &standalone).await;
            (a_id, b_id)
        });
        links.set_active(Some(a_id.clone()));
        let ended = json!({ "terminal": "t-1", "conversation": "c-1", "reason": "exited", "exit_code": 0, "signal": null });
        let displays = json!([{ "name": "display-1", "owner": "person" }]);
        let ui = b.services().ui().clone();
        partnerit_services::ui::emit(&*ui, "agent_ended", &ended);
        // Names of the window's own events, and one nobody knows: the page hears them from the window only.
        for own in ["core-question", "core-events-missed", "core-refused-steps", "app-update-status", "cores-changed", "app-state", "file-transfer", "ssh-link-prompt", "windows-session", "unknown"] {
            partnerit_services::ui::emit(&*ui, own, json!({ "id": "q1" }));
        }
        partnerit_services::ui::emit(&*ui, "display_sessions", &displays);
        rt::block_on(async {
            until("B's agent_ended and display_sessions", || events_of(&log, "agent_ended", &b_id) > 0 && events_of(&log, "display_sessions", &b_id) > 0).await;
            let find = |event: &str| lock(&log).iter().find(|(e, p)| e == event && p["core"] == b_id.as_str()).cloned().unwrap().1;
            assert_eq!(find("agent_ended"), json!({ "core": b_id, "payload": ended }), "the payload is passed unchanged inside the envelope");
            assert_eq!(find("display_sessions"), json!({ "core": b_id, "payload": displays }));
            // Events come in order: `display_sessions` was sent after the others.
            let passed: Vec<_> = lock(&log).iter().filter(|(_, p)| p["payload"]["id"] == "q1").map(|(e, _)| e.clone()).collect();
            assert!(passed.is_empty(), "a core's event under the window's own name reached the page: {passed:?}");
            assert_eq!(events_of(&log, "agent_ended", &a_id) + events_of(&log, "display_sessions", &a_id), 0, "the active core said nothing");
        });
        links.end(&a_id);
        links.end(&b_id);
    }

    /// GitHub issue 6: the window reads what waits for approval from the links, also of a core that is not active, is told
    /// about every change, and has nothing of a core whose link it ended.
    #[test]
    fn the_commands_that_wait_for_approval_are_read_from_the_links() {
        let a = TestCore::start_with(None, None);
        let shared = Shared::for_test(Arc::new(|_, _| {}), WindowKeyPair::generate().unwrap(), dialer_of(vec![("a.test", a.dialer())]));
        let told = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = told.clone();
        shared.on_waiting(Arc::new(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        let links = Links::new(shared);
        let id = rt::block_on(pair_and_link(&links, "a.test", &a, &Wanted { server: None, key_store: false }));
        let ui = a.services().ui().clone();
        let holds = |v: Value| ui.approvals(&serde_json::value::to_raw_value(&v).unwrap());
        let hold = |id: &str| json!({ "id": id, "command": "reboot", "origin": { "kind": "ssh", "session": "ai-web", "target": "root@web01:22" }, "remaining_ms": 60000, "answerWithinMs": 60000 });
        let link = links.get(&id).unwrap();
        let ids = || {
            let mut w: Vec<String> = link.waiting_approvals().into_iter().map(|w| w.key.id).collect();
            w.sort();
            w
        };
        let tells = || told.load(std::sync::atomic::Ordering::SeqCst);
        rt::block_on(async {
            let before = tells();
            holds(json!([hold("ap-1"), hold("ap-2")]));
            until("both commands", || ids() == ["ap-1", "ap-2"]).await;
            until("the word of them", || tells() >= before + 2).await;
            let one = link.waiting_approvals().remove(0);
            let LinkState::Linked { instance, .. } = link.state() else { unreachable!() };
            assert_eq!((one.key.core.as_str(), one.key.instance, one.target.as_deref()), (id.as_str(), instance, Some("web01")));
            let before = tells();
            holds(json!([hold("ap-2")]));
            until("the answered one to go", || ids() == ["ap-2"]).await;
            until("the word of it", || tells() > before).await;
        });
        let before = tells();
        links.end(&id);
        assert!(link.waiting_approvals().is_empty());
        assert!(tells() > before);
    }

    /// Two standalone cores linked at once and a third of the server mode, as the window links them: a command goes to
    /// the core it names, every event names its core, one link breaks while the other works on, the core of the other
    /// work mode is refused with the reason, and ending one link leaves the other.
    #[test]
    fn two_cores_are_linked_at_once_and_every_command_and_event_is_routed_by_the_core() {
        let a = TestCore::start_with(None, None);
        let b = TestCore::start_with(None, None);
        let c = TestCore::start_with(Some("https://server.example"), None);
        let log: Log = Arc::default();
        let sink = log.clone();
        let changed: Arc<Mutex<Vec<String>>> = Arc::default();
        let changes = changed.clone();
        let (a_dialer, a_sockets) = breakable(a.dialer());
        let dialer = dialer_of(vec![("a.test", a_dialer), ("b.test", b.dialer()), ("c.test", c.dialer())]);
        let shared = Shared::for_test(Arc::new(move |e, p| lock(&sink).push((e.to_string(), p))), WindowKeyPair::generate().unwrap(), dialer);
        shared.on_change(Arc::new(move |core, change| {
            if matches!(change, Change::Link) {
                lock(&changes).push(core.to_string());
            }
        }));
        let links = Links::new(shared);
        let standalone = Wanted { server: None, key_store: false };
        let (a_id, b_id, c_id) = rt::block_on(async {
            let a_id = pair_and_link(&links, "a.test", &a, &standalone).await;
            let b_id = pair_and_link(&links, "b.test", &b, &standalone).await;
            let c_id = pair_and_link(&links, "c.test", &c, &standalone).await;
            (a_id, b_id, c_id)
        });
        let (a_link, b_link) = (links.get(&a_id).unwrap(), links.get(&b_id).unwrap());
        assert!(a_link.is_linked() && b_link.is_linked(), "both links are up at once: {:?} {:?}", a_link.state(), b_link.state());
        let LinkState::Linked { instance: a_instance, .. } = a_link.state() else { unreachable!() };
        let LinkState::Linked { instance: b_instance, .. } = b_link.state() else { unreachable!() };
        assert_ne!(a_instance, b_instance, "two cores");
        // The core of the other work mode is not used, and its link says why.
        match links.get(&c_id).unwrap().state() {
            LinkState::Failed { code, detail, reconnect: None, .. } => {
                assert_eq!(code, "core_other_mode");
                assert!(detail.contains("https://server.example"), "{detail}");
            }
            other => panic!("the core of the server mode was used: {other:?}"),
        }
        for id in [&a_id, &b_id, &c_id] {
            assert!(lock(&changed).contains(id), "every link reports its changes with its core: {id}");
        }

        // Routing: a command that names no core goes to the active one; a core that is not linked is refused.
        links.set_active(Some(a_id.clone()));
        assert_eq!(links.route(None).unwrap().core_id(), a_id);
        assert_eq!(links.route(Some(&b_id)).unwrap().core_id(), b_id);
        assert_eq!(links.route(Some("wss:operator@nowhere.test:7443")).err().map(|e| e.code), Some("core_not_linked".to_string()));

        rt::block_on(async {
            // "End all" on B: the command reaches B only, and B's events (`agents`, `sessions`) name B.
            let before = events_of(&log, "agents", &a_id);
            links.route(Some(&b_id)).unwrap().call_json("core_end_all", Value::Null).await.expect("B ends all");
            until("B's agents event", || events_of(&log, "agents", &b_id) > 0).await;
            let ev = lock(&log).iter().find(|(e, p)| e == "agents" && p["core"] == b_id.as_str()).cloned().unwrap();
            assert_eq!(ev.1, json!({ "core": b_id, "payload": [] }), "the core's payload is passed unchanged inside the envelope");
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(events_of(&log, "agents", &a_id), before, "A ended nothing and said nothing");
            assert!(lock(&log).iter().all(|(_, p)| p.get("core").is_some()), "every event the page gets names its core: {:?}", lock(&log));
        });

        // One link breaks: A's link loses its connection (the window's socket is shut down). B's link goes on
        // untouched, and A's is linked again by itself (the first pause before another try is 1 s), resuming its
        // window session on the same core.
        let b_before = b_link.state();
        for socket in lock(&a_sockets).drain(..) {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        rt::block_on(async {
            until("A's link noticing the break", || a_link.state().reconnecting()).await;
            assert!(b_link.is_linked(), "B's link is not touched: {:?}", b_link.state());
            links.route(Some(&b_id)).unwrap().call_json("core_end_all", Value::Null).await.expect("B still answers");
            until("A's link being linked again", || a_link.is_linked()).await;
            match a_link.state() {
                LinkState::Linked { instance, resumed, .. } => {
                    assert_eq!(instance, a_instance, "the same core");
                    assert!(resumed, "A's window session was resumed");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(b_link.state(), b_before, "B's link is the same link");
            links.route(Some(&a_id)).unwrap().call_json("core_end_all", Value::Null).await.expect("A answers again");
        });

        // Ending B's link for good leaves the others; a command naming B is refused.
        links.end(&b_id);
        assert_eq!(b_link.state(), LinkState::None);
        assert_eq!(links.route(Some(&b_id)).err().map(|e| e.code), Some("core_not_linked".to_string()));
        assert!(links.get(&a_id).is_some() && links.get(&c_id).is_some());
        assert!(links.open_questions().is_empty());
        links.end(&a_id);
        links.end(&c_id);
    }

    /// job-0uie: a remote core that its package's upgrade restarts is linked again by the window; one that a person
    /// stopped stays stopped, also when the window asked for the stop and the upgrade's word comes with it.
    #[test]
    fn a_remote_core_that_an_upgrade_restarts_is_linked_again_and_a_stopped_one_is_not() {
        let mut old = ["a", "b", "c"].map(|_| TestCore::start_with(None, None));
        let new = TestCore::start_with(None, None);
        // After the upgrade the address answers with the new core.
        let upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (first, second, flag) = (old[0].dialer(), new.dialer(), upgraded.clone());
        let a_dialer: Dialer = Arc::new(move |t: Target| if flag.load(std::sync::atomic::Ordering::SeqCst) { second(t) } else { first(t) });
        let dialer = dialer_of(vec![("a.test", a_dialer), ("b.test", old[1].dialer()), ("c.test", old[2].dialer())]);
        let links = Links::new(Shared::for_test(Arc::new(|_, _| {}), WindowKeyPair::generate().unwrap(), dialer));
        let standalone = Wanted { server: None, key_store: false };
        let [a, b, c] = rt::block_on(async {
            let mut all = Vec::new();
            for (host, core) in ["a.test", "b.test", "c.test"].into_iter().zip(&old) {
                all.push(links.get(&pair_and_link(&links, host, core, &standalone).await).unwrap());
            }
            all[2].call_json(crate::core_link::END_ALL_AND_STOP, Value::Null).await.expect("the window stops C");
            <[_; 3]>::try_from(all).ok().unwrap()
        });
        upgraded.store(true, std::sync::atomic::Ordering::SeqCst);
        old[0].stop(true);
        old[1].stop(false);
        old[2].stop(true);
        rt::block_on(async {
            until("the links' ends", || [&a, &b, &c].iter().all(|l| !l.is_linked())).await;
            for l in [&b, &c] {
                assert!(matches!(l.state(), LinkState::Failed { ref code, reconnect: None, .. } if code == "core_link_stopped"), "{:?}", l.state());
            }
            // Only a try of the window's own comes to this state. The new core here is another one, so its certificate is refused.
            until("the window trying the core again", || matches!(a.state(), LinkState::Failed { reconnect: None, ref code, .. } if code == "untrusted_certificate")).await;
            assert!(!b.state().reconnecting() && !c.state().reconnecting());
        });
    }

    /// The RDP questions of one core from its two askers (job-4lj.117): the core's own RDP tool (an agent's
    /// `tmux_rdp_*` connection) asks a password, and the window's RDP logon under the same core's id asks one too. The
    /// page's list of that core shows both, whichever asked last; each answer reaches its own asker.
    #[test]
    fn a_core_s_rdp_question_and_the_window_s_of_that_core_are_both_shown_and_each_answer_reaches_its_asker() {
        use partnerit_rdp_tools::manager::{PasswordAnswer, PasswordRequest, RdpResponder as _};
        let core = TestCore::start_with(None, None);
        let log: Log = Arc::default();
        let sink = log.clone();
        let shared = Shared::for_test(Arc::new(move |e, p| lock(&sink).push((e.to_string(), p))), WindowKeyPair::generate().unwrap(), dialer_of(vec![("w.test", core.dialer())]));
        let links = Links::new(shared);
        let standalone = Wanted { server: None, key_store: false };
        rt::block_on(async {
            let id = pair_and_link(&links, "w.test", &core, &standalone).await;
            let link = links.get(&id).unwrap();
            let prompts = links.shared().rdp().prompts().clone();
            let shown = || -> Vec<(u64, String)> {
                lock(&log)
                    .iter()
                    .rev()
                    .find(|(e, p)| e == "rdp-prompts" && p["core"] == id.as_str())
                    .and_then(|(_, p)| p["payload"]["questions"].as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .map(|q| (q["id"].as_u64().unwrap(), q["purpose"].as_str().unwrap_or_default().to_string()))
                    .collect()
            };

            // The core's RDP tool asks first.
            let responder = core.services().running().unwrap().rdp.prompts.clone();
            let core_asks = tokio::spawn(responder.password(PasswordRequest {
                session: "rdp-1".into(),
                purpose: "tmux_rdp_connect tester@192.0.2.20:3389".into(),
                account: "tester".into(),
                domain: None,
                fingerprint: partnerit_rdp::Fingerprint::of_der(b"fake core certificate"),
                server_name: None,
            }));
            until("the core's question on the page", || shown().len() == 1).await;
            let core_q = shown()[0].0;

            // The window's logon asks under the same core: the page's list holds both.
            let window_asks = crate::rdp_link::tests::ask_password(&prompts, &id);
            let both = shown();
            assert_eq!(both.len(), 2, "the window's question did not replace the core's: {both:?}");
            let window_q = both[1].0;
            assert!(both[0].1.starts_with("tmux_rdp_connect") && both[1].1.starts_with("PartnerIT link "), "{both:?}");
            assert_ne!(core_q, window_q);
            let mark = prompts.asking(&id);
            let pending = prompts.pending(&id, mark, link.call_json("rdp_prompts_pending", json!({})).await).unwrap();
            assert_eq!(pending["questions"].as_array().unwrap().len(), 2, "the page's pending list has both: {pending}");

            // The core's question is answered through the link: its tool gets the password, the window's stays.
            assert!(crate::rdp_link::window_command(&prompts, Some(&id), "rdp_prompt_answer", &mut json!({ "id": core_q, "choice": "text", "value": "x" })).is_none(), "the core's id goes to the core");
            assert!(link.answer_queue("rdp", &json!(core_q), "text", Some(partnerit_link::Secret::new("fake-rdp-password-core"))).await.unwrap(), "the link has the core's question");
            match core_asks.await.unwrap() {
                PasswordAnswer::Password(p) => assert_eq!(p.expose(), "fake-rdp-password-core"),
                PasswordAnswer::Cancel => panic!("the core's tool got a cancel"),
            }
            until("the core's list without its question", || shown().len() == 1).await;
            assert_eq!(shown()[0].0, window_q, "the core's new list did not replace the window's question");

            // The window's question is answered in the window: its logon gets the password.
            let mut args = json!({ "id": window_q, "choice": "text", "value": "fake-rdp-password-window" });
            crate::rdp_link::window_command(&prompts, Some(&id), "rdp_prompt_answer", &mut args).unwrap().unwrap();
            match window_asks.await {
                partnerit_rdp::CredentialAnswer::Provided(c) => assert_eq!(c.password.expose(), "fake-rdp-password-window"),
                partnerit_rdp::CredentialAnswer::Cancel => panic!("the window's logon got a cancel"),
            }
            assert!(shown().is_empty());
            assert!(lock(&log).iter().all(|(_, p)| !p.to_string().contains("fake-rdp-password")), "no password in any event");
            links.end(&id);
        });
    }
}
