//! What the window shows about the commands held by the approval gate: the ones that wait, with the agent that asks
//! (job-7qhx.15, F08), and the ones that no longer wait, with how they ended (F13).
//!
//! # Contract with the page
//!
//! - Event `approvals` and command `approvals_pending()`: [`HoldView`]s, oldest first. `conversation` is the asking
//!   conversation's full identifier and `asker` who it is (`{kind, id, cli, terminal}`, [`HolderView`], as the holder of
//!   a session row and the asker of a hand-over question); both are null when the conversation is not known.
//! - Event `approvals-ended` and command `approvals_ended()`: [`EndedHoldView`]s, the latest first: the whole list, after
//!   every change of it. When a hold stops waiting, `approvals-ended` is sent before the `approvals` that no longer has
//!   it, so the page knows the reason when it sees the hold leave.
//! - `state`: `approved`, `cancelled`, `timed_out` or `withdrawn`. `reason` is a word of the audit records: `panel` (the
//!   person's decision in a window), `no_answer` (nobody decided in time), `agent_ended`, `end_all` (the person ended
//!   everything on the core), `end_of_login`, `no_operator_window` (the window detached), `replaced`
//!   (the same call was held again and only the new hold waits), `session_changed` (approved,
//!   then withdrawn because the session changed before the call was repeated).
//! - `incident` (absent in most holds): the command has a secret on it, `command` shows a marker in its place, and the
//!   person sees the value with `incident_evidence({id: incident})`, as long as that incident is open.
//! - A decision on a hold that no longer waits fails with `approval_ended` and `{state, reason, ended_ms}`; one the core
//!   does not know (any more) with `approval_not_found`. A decision sent as the answer of the link's question has no
//!   answer of its own: the state in `approvals-ended` is the result.
//!
//! The list is kept by the approvals service in the core's memory (`partnerit_approvals`, "Holds that no longer wait"):
//! at most 20, at most an hour, until the services stop; a window that links later reads it.
//!
//! The names outlive what they name: a launch leaves the agent list, and a session the session list, when it ends, so
//! what was known while the hold waited is kept with it ([`HoldViews`]).

use crate::handover::Asker;
use crate::services::{hold_view, HoldView, OriginView};
use crate::sessions::HolderView;
use crate::ui::{self, UiPort};
use partnerit_approvals::{EndedHold, Panel, State, Status};
use partnerit_audit::HeldMenu;
use partnerit_identity::ConversationId;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

/// The event that carries the holds that no longer wait to the page.
pub const ENDED_EVENT: &str = "approvals-ended";

/// One hold that no longer waits. The command is the redacted text the panel showed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EndedHoldView {
    pub id: String,
    pub command: String,
    pub origin: OriginView,
    pub conversation: Option<String>,
    pub asker: Option<HolderView>,
    pub state: State,
    pub reason: &'static str,
    /// Milliseconds since the epoch.
    pub ended_ms: u64,
    /// As [`HoldView::menu`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub menu: Option<HeldMenu>,
}

/// The sessions now, for the names of the holds' origins.
#[derive(Default)]
pub struct SessionLists {
    pub ssh: Vec<partnerit_ssh::SessionInfo>,
    pub rdp: Vec<partnerit_rdp_tools::SessionInfo>,
    pub vnc: Vec<partnerit_vnc_tools::SessionInfo>,
    pub web: Vec<partnerit_web_tools::SessionInfo>,
    pub console: Vec<partnerit_console::SessionInfo>,
}

/// What is remembered about a hold's names.
#[derive(Debug, Clone, Default)]
struct Names {
    asker: Option<HolderView>,
    origin: Option<OriginView>,
}

/// The holds as the page sees them. One per approvals service.
pub struct HoldViews {
    panel: Arc<Panel>,
    lists: Box<dyn Fn() -> SessionLists + Send + Sync>,
    asker: Asker,
    /// The names by hold, only for the holds still shown.
    names: Mutex<HashMap<String, Names>>,
    /// The last `approvals-ended` sent. Held while the events are sent, so they reach the page in their order.
    sent: Mutex<Option<Vec<EndedHoldView>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The session of the origin is still in its list (or the origin is no session).
fn located(o: &OriginView) -> bool {
    match o {
        OriginView::Ssh { target, .. } | OriginView::Rdp { target, .. } | OriginView::Vnc { target, .. } | OriginView::Console { target, .. } => target.is_some(),
        OriginView::Web { origin, .. } => origin.is_some(),
        OriginView::Local { .. } | OriginView::Other { .. } => true,
    }
}

impl HoldViews {
    pub fn new(panel: Arc<Panel>, lists: Box<dyn Fn() -> SessionLists + Send + Sync>, asker: Asker) -> HoldViews {
        HoldViews { panel, lists, asker, names: Mutex::default(), sent: Mutex::new(None) }
    }

    fn view(&self, s: &Status, lists: &SessionLists) -> HoldView {
        let mut v = hold_view(s, self.panel.origin(&s.id), &lists.ssh, &lists.rdp, &lists.vnc, &lists.web, &lists.console);
        let who = ConversationId::native(&s.conversation).ok();
        let now = who.as_ref().and_then(|c| (self.asker)(c));
        let mut names = lock(&self.names);
        let kept = names.entry(v.id.clone()).or_default();
        // A launch that ended reads as `other`: what was known while it ran says more.
        if now.as_ref().is_some_and(|a| a.kind != "other") || kept.asker.is_none() {
            kept.asker = now;
        }
        if located(&v.origin) || kept.origin.is_none() {
            kept.origin = Some(v.origin);
        }
        v.conversation = who.map(|c| c.as_str().to_string());
        v.asker = kept.asker.clone();
        v.origin = kept.origin.clone().expect("set above");
        v
    }

    /// The holds that wait and the ones that no longer do.
    fn read(&self) -> (Vec<HoldView>, Vec<EndedHoldView>) {
        let lists = (self.lists)();
        // The pending first: a hold that ends in between is in both lists (until the next event) and never in neither.
        let pending: Vec<HoldView> = self.panel.pending().iter().map(|s| self.view(s, &lists)).collect();
        let ended: Vec<EndedHoldView> = self
            .panel
            .ended()
            .into_iter()
            .map(|EndedHold { status, reason, ended_ms }| {
                let v = self.view(&status, &lists);
                EndedHoldView { id: v.id, command: v.command, origin: v.origin, conversation: v.conversation, asker: v.asker, state: status.state, reason, ended_ms, menu: v.menu }
            })
            .collect();
        (pending, ended)
    }

    pub fn pending(&self) -> Vec<HoldView> {
        self.read().0
    }

    pub fn ended(&self) -> Vec<EndedHoldView> {
        self.read().1
    }

    /// Sends the lists to the page: the ended holds when they changed, then the pending ones.
    pub fn emit(&self, ui: &dyn UiPort) {
        let mut sent = lock(&self.sent);
        let (pending, ended) = self.read();
        {
            let shown: HashSet<&str> = pending.iter().map(|h| h.id.as_str()).chain(ended.iter().map(|h| h.id.as_str())).collect();
            let waiting: HashSet<String> = self.panel.pending().iter().map(|s| s.id.as_str().to_string()).collect();
            lock(&self.names).retain(|id, _| shown.contains(id.as_str()) || waiting.contains(id));
        }
        if sent.as_ref() != Some(&ended) {
            ui::emit(ui, ENDED_EVENT, &ended);
            *sent = Some(ended);
        }
        ui::approvals(ui, pending);
    }

    /// The launch of `conversation` ended: nobody can use a decision on its holds any more, so they are cancelled.
    /// `asker` is the launch as the page knew it (it has left the agent list by now).
    pub fn agent_ended(&self, conversation: &ConversationId, asker: HolderView) {
        for s in self.panel.pending().iter().filter(|s| s.conversation == conversation.as_str()) {
            lock(&self.names).entry(s.id.as_str().to_string()).or_default().asker = Some(asker.clone());
        }
        let n = self.panel.cancel_pending_of(conversation.as_str());
        if n > 0 {
            eprintln!("[PartnerIT] {n} held command(s) cancelled: their agent ended");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_approvals::{Approvals, Config, HoldSpec, PanelDecision};
    use partnerit_audit::{SystemClock, Writer, WriterConfig};
    use partnerit_gate::report::Report;
    use serde_json::{json, Value};
    use serde_json::value::RawValue;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[derive(Default)]
    struct Page(Mutex<Vec<(String, Value)>>);

    impl UiPort for Page {
        fn emit(&self, event: &str, payload: &RawValue) {
            lock(&self.0).push((event.into(), serde_json::from_str(payload.get()).unwrap()));
        }
    }

    struct Fx {
        _dir: tempfile::TempDir,
        svc: Arc<Approvals>,
        panel: Arc<Panel>,
        views: HoldViews,
        /// The agent's launch and the sessions are still listed.
        alive: Arc<AtomicBool>,
    }

    /// The launch `conv-claude-1` (Claude Code in the terminal `term-7`) and one session of each kind.
    fn fx(limit: Duration) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let audit = Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap();
        let mut cfg = Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into()));
        cfg.hold_limit = limit;
        let (svc, panel) = Approvals::new(Arc::new(audit), cfg);
        let panel = Arc::new(panel);
        let alive = Arc::new(AtomicBool::new(true));
        let (a, l) = (alive.clone(), alive.clone());
        let asker: Asker = Arc::new(move |c| {
            Some(if c.as_str() == "conv-claude-1" && a.load(Ordering::SeqCst) {
                claude()
            } else {
                HolderView { kind: "other", id: c.short().to_string(), cli: None, terminal: None, workspace: None }
            })
        });
        let lists = Box::new(move || if l.load(Ordering::SeqCst) { sessions() } else { SessionLists::default() });
        let views = HoldViews::new(panel.clone(), lists, asker);
        Fx { _dir: dir, svc, panel, views, alive }
    }

    fn claude() -> HolderView {
        HolderView { kind: "agent", id: "conv-cla".into(), cli: Some("claude"), terminal: Some("term-7".into()), workspace: None }
    }

    fn sessions() -> SessionLists {
        SessionLists {
            ssh: vec![partnerit_ssh::SessionInfo {
                name: "ai-host".into(),
                id: 1,
                key: "ssh-1".into(),
                target: "tester@127.0.0.1:2222".into(),
                phase: partnerit_ssh::Phase::Ready,
                state: "READY",
                no_shell: false,
                no_shell_shows: None,
                holder: None,
                idle_secs: 0,
                identity: None,
                terminal: "t".into(),
                created_ms: 0,
                paused: None,
                last_command: None,
                person: None,
            }],
            vnc: vec![partnerit_vnc_tools::SessionInfo {
                name: "ai-host-vnc-5901".into(),
                id: 3,
                key: "vnc-3".into(),
                target: "127.0.0.1:5901".into(),
                route: "direct (loopback)".into(),
                state: "READY",
                holder: None,
                idle_secs: 0,
                server_name: String::new(),
                security: "VNC authentication",
                created_ms: 0,
                paused_by: None,
                paused_since_ms: None,
                desktop: (1024, 768),
                via: None,
                person: None,
            }],
            web: vec![partnerit_web_tools::SessionInfo {
                name: "ai-web-panel".into(),
                id: 4,
                key: "web-4".into(),
                purpose: "test".into(),
                origin: "https://panel.example.test".into(),
                url: "https://panel.example.test/".into(),
                title: "Panel".into(),
                tabs: 1,
                state: "READY",
                holder: None,
                idle_secs: 0,
                created_ms: 0,
                paused_by: None,
                paused_since_ms: None,
                view: (1280, 800),
                placement: "core",
                person: None,
                tunnel: None,
            }],
            console: vec![partnerit_console::SessionInfo {
                name: "ai-sw01-telnet".into(),
                id: 6,
                key: "console-6".into(),
                interface: "telnet",
                target: "sw01.example.test:23".into(),
                device: None,
                line: None,
                address: "t6".into(),
                state: "READY",
                encrypted: false,
                holder: None,
                idle_secs: 0,
                created_ms: 0,
                paused_by: None,
                paused_since_ms: None,
                account: None,
                person: None,
            }],
            ..SessionLists::default()
        }
    }

    fn hold(fx: &Fx, cmd: &str, conversation: &str, session: Option<&str>, origin: &str) -> String {
        let spec = HoldSpec {
            display: cmd.into(),
            exact: cmd.into(),
            conversation: conversation.into(),
            session: session.map(str::to_string),
            origin: origin.into(),
            forced: false,
            rule: None,
            risks: vec!["remove".into()],
            incident: None,
            menu: None,
        };
        let st = match session {
            Some(_) => fx.svc.hold(&spec, Report::default()),
            None => fx.svc.hold_local(&spec, cmd, Vec::new(), Some(std::env::temp_dir())),
        };
        st.unwrap().id.as_str().to_string()
    }

    /// F08: every way a command is held names its agent, as a session row names its holder, and the name stays when the
    /// agent and the session are gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_kind_of_hold_names_its_agent_also_after_it_ended() {
        let fx = fx(Duration::from_secs(600));
        let ways = [
            ("local shell", None, json!({"kind": "local", "directory": std::env::temp_dir()})),
            ("ssh run", Some("ssh-1"), json!({"kind": "ssh", "session": "ai-host", "target": "tester@127.0.0.1:2222"})),
            ("rdp exec", Some("rdp-2"), json!({"kind": "rdp", "session": "rdp-2", "target": null})),
            ("vnc click", Some("vnc-3"), json!({"kind": "vnc", "session": "ai-host-vnc-5901", "target": "127.0.0.1:5901"})),
            ("web click", Some("web-4"), json!({"kind": "web", "session": "ai-web-panel", "origin": "https://panel.example.test"})),
            ("console line", Some("console-6"), json!({"kind": "console", "session": "ai-sw01-telnet", "target": "sw01.example.test:23"})),
            ("display click", Some("display-5"), json!({"kind": "other", "origin": "display session"})),
        ];
        for (origin, session, _) in &ways {
            hold(&fx, &format!("rm -rf {}", origin.replace(' ', "-")), "conv-claude-1", *session, origin);
        }
        let asker = json!({"kind": "agent", "id": "conv-cla", "cli": "claude", "terminal": "term-7", "workspace": null});
        let pending = serde_json::to_value(fx.views.pending()).unwrap();
        assert_eq!(pending.as_array().unwrap().len(), ways.len());
        for (v, (way, _, origin)) in pending.as_array().unwrap().iter().zip(&ways) {
            assert_eq!((&v["asker"], &v["conversation"], &v["origin"]), (&asker, &json!("conv-claude-1"), origin), "{way}");
        }

        // The agent ends: its launch and its sessions leave their lists, its holds are cancelled.
        fx.alive.store(false, Ordering::SeqCst);
        fx.views.agent_ended(&ConversationId::native("conv-claude-1").unwrap(), claude());
        assert!(fx.views.pending().is_empty());
        let ended = serde_json::to_value(fx.views.ended()).unwrap();
        assert_eq!(ended.as_array().unwrap().len(), ways.len());
        for v in ended.as_array().unwrap() {
            let way = v["command"].as_str().unwrap().strip_prefix("rm -rf ").unwrap().replace('-', " ");
            let (_, _, origin) = ways.iter().find(|(w, _, _)| *w == way).unwrap();
            assert_eq!((&v["asker"], &v["conversation"], &v["origin"]), (&asker, &json!("conv-claude-1"), origin), "{way}");
            assert_eq!((&v["state"], &v["reason"]), (&json!("cancelled"), &json!("agent_ended")), "{way}");
        }
    }

    /// The page's `HeldMenu` (`ui/src/held-menu.ts`), while the hold waits and after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hold_of_a_menu_entry_and_its_end_name_the_entry() {
        use partnerit_audit::{MenuChoice, MenuUnread};
        let fx = fx(Duration::from_secs(600));
        let of = |how, says: &str| HeldMenu { how, key: None, words: None, question: None, unread: None, row: None, says: says.into() };
        let some = |t: &str| Some(t.to_string());
        let menus = [
            (HeldMenu { key: some("5"), words: some("Reboot system"), ..of(MenuChoice::Typed, "a") }, json!({"how": "typed", "key": "5", "words": "Reboot system", "question": null, "unread": null, "row": null, "says": "a"})),
            (HeldMenu { words: some("Yes"), question: some("Erase the disk?"), ..of(MenuChoice::Highlighted, "b") }, json!({"how": "highlighted", "key": null, "words": "Yes", "question": "Erase the disk?", "unread": null, "row": null, "says": "b"})),
            (HeldMenu { words: some("Halt"), ..of(MenuChoice::Several, "c") }, json!({"how": "several", "key": null, "words": "Halt", "question": null, "unread": null, "row": null, "says": "c"})),
            (HeldMenu { key: some("42"), unread: Some(MenuUnread::NotOnScreen), ..of(MenuChoice::Typed, "d") }, json!({"how": "typed", "key": "42", "words": null, "question": null, "unread": "not_on_screen", "row": null, "says": "d"})),
            (HeldMenu { unread: Some(MenuUnread::Hidden), row: Some(7), ..of(MenuChoice::Highlighted, "e") }, json!({"how": "highlighted", "key": null, "words": null, "question": null, "unread": "hidden", "row": 7, "says": "e"})),
        ];
        for (menu, json) in menus {
            let spec = HoldSpec {
                display: "Enter".into(),
                exact: menu.says.clone(),
                conversation: "conv-claude-1".into(),
                session: Some("console-6".into()),
                origin: "console keys".into(),
                forced: false,
                rule: None,
                risks: vec![menu.says.clone()],
                incident: None,
                menu: Some(menu),
            };
            let id = fx.svc.hold(&spec, Report::default()).unwrap().id;
            assert_eq!(serde_json::to_value(fx.views.pending()).unwrap()[0]["menu"], json);
            fx.panel.decide(&id, PanelDecision::Approve).unwrap();
            assert_eq!(serde_json::to_value(fx.views.ended()).unwrap()[0]["menu"], json);
        }
        hold(&fx, "rm -rf a", "conv-claude-1", Some("ssh-1"), "ssh run");
        assert!(serde_json::to_value(fx.views.pending()).unwrap()[0].get("menu").is_none());
    }

    /// An agent that ended before any event named it is still named, a conversation the window did not start is `other`,
    /// and without a conversation the data says null.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unknown_conversation_is_said_to_be_unknown() {
        let fx = fx(Duration::from_secs(600));
        hold(&fx, "rm -rf a", "conv-claude-1", Some("ssh-1"), "ssh run");
        hold(&fx, "rm -rf b", "conv-elsewhere", Some("ssh-1"), "ssh run");
        hold(&fx, "rm -rf c", "", Some("ssh-1"), "ssh run");
        fx.alive.store(false, Ordering::SeqCst);
        fx.views.agent_ended(&ConversationId::native("conv-claude-1").unwrap(), claude());
        assert_eq!(fx.views.ended()[0].asker, Some(claude()));
        let v = serde_json::to_value(fx.views.pending()).unwrap();
        assert_eq!(v[0]["asker"], json!({"kind": "other", "id": "conv-els", "cli": null, "terminal": null, "workspace": null}));
        assert_eq!(v[0]["conversation"], "conv-elsewhere");
        assert_eq!((&v[1]["asker"], &v[1]["conversation"]), (&Value::Null, &Value::Null));
    }

    /// F13: the page gets the state, the reason and the time of an expired hold before the hold leaves the list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_page_learns_how_a_hold_ended_before_it_leaves_the_list() {
        let fx = fx(Duration::from_millis(400));
        let page = Page::default();
        let expires = hold(&fx, "rm -rf a", "conv-claude-1", Some("ssh-1"), "ssh run");
        fx.views.emit(&page);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let decided = hold(&fx, "rm -rf b", "conv-claude-1", Some("ssh-1"), "ssh run");
        fx.panel.decide(&partnerit_approvals::ApprovalId::from(decided.as_str()), PanelDecision::Approve).unwrap();
        fx.views.emit(&page);
        fx.views.emit(&page);
        let got = std::mem::take(&mut *lock(&page.0));
        let events: Vec<&str> = got.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(events, ["approvals-ended", "approvals", "approvals-ended", "approvals", "approvals"], "the ended list only when it changed");
        assert_eq!((&got[0].1, got[1].1[0]["id"].as_str()), (&json!([]), Some(expires.as_str())));
        let ended = &got[2].1;
        assert_eq!((ended[0]["id"].as_str(), &ended[0]["state"], &ended[0]["reason"]), (Some(decided.as_str()), &json!("approved"), &json!("panel")));
        assert_eq!((ended[1]["id"].as_str(), &ended[1]["state"], &ended[1]["reason"]), (Some(expires.as_str()), &json!("timed_out"), &json!("no_answer")));
        assert!(ended[1]["ended_ms"].as_u64().unwrap() > 1_700_000_000_000);
        assert_eq!(got[3].1, json!([]));
    }
}
