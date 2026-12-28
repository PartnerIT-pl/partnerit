//! The services' UI port on the link to the window.
//!
//! - Every event goes to the window's subscriptions (`CoreEnd::emit`), the question queues and the held approvals
//!   included: their event keeps the window's lists current (an approval's measurement grows, its time runs down).
//! - Each open question of a queue, each notice of the SSH queue and each held approval is also asked once as a
//!   question of the link (`question`), and the window's answer goes straight to the services, the typed value as a
//!   `Secret` that is never formatted or logged. A question that leaves its queue (answered in another way, timed out,
//!   its session ended) is withdrawn.
//! - One window is attached at a time: a newer link replaces the previous one, and everything still open is asked
//!   again on it. Closing the replaced link, and telling its window why, is the window sessions' part
//!   ([`crate::window_session`]).
//! - Events emitted while no link is attached still take a number of the window session ([`EventSeq::skip`]), so the
//!   window that subscribes again learns that it missed some.
//! - Without a link nothing waits for a person: the port reports no window ([`UiPort::attached`]), so the services
//!   refuse every step that needs one at once (`partnerit_services::operator`) and the events are dropped. When the
//!   attached link ends and no newer one replaced it, what was still open is refused then
//!   ([`Services::operator_detached`]).
//!
//! The window's own question `web_browser` (`{session, token}`, answered `opened` or an error code) asks it to start
//! the browser of a local web session ([`WebWindow`]; `partnerit-web-tools`' `local.rs`).
//!
//! The kinds of the link's questions: `host_key`, `su_password`, `ssh_password`, `ssh_notice` (choice `dismiss`),
//! `rdp_certificate`, `rdp_password`, `rdp_entra`, `vnc_password`, `console_password`, `web_<kind of the web question>`, `session_handover` (an
//! agent's `session_request` for the person's own session, choices `grant` and `refuse`; a grant that shares earlier
//! terminal lines comes as the command `sessions_prompt_answer` instead, `partnerit_services::handover`),
//! `workspace_connect` (an agent connects to a host outside its workspace, choices `allow` and `refuse`,
//! `partnerit_services::workspace_gate`; in the queue of the hand-overs), `approval`
//! (choices `approve` and `cancel`), and `pairing` (choices `confirm` and `decline`; asked by [`LinkUi::confirm_pairing`] when another
//! window pairs while this one is attached). The choices of the others are those of the queue's answer command (`prompt_answer`,
//! `rdp_prompt_answer`, `vnc_prompt_answer`, `console_prompt_answer`, `web_prompt_answer`). The payload is the item of the queue as the event
//! shows it.

use partnerit_link::{Answer, CoreEnd, EventSeq};
use partnerit_services::services::{self as svc, Decision, Services};
use partnerit_services::ui::{QuestionQueue, UiPort, APPROVALS_EVENT};
use partnerit_services::{console, console_prompts, handover, rdp, rdp_prompts, rt, vnc, vnc_prompts, web, web_prompts, workspace_gate};
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// The field of a timed question that tells the window how long it has to answer (`partnerit_services::answer::FIELD`).
const ANSWER_WITHIN: &str = partnerit_services::answer::FIELD;

/// The kind of the question that asks the attached window to confirm a new pairing.
pub const PAIRING_QUESTION: &str = "pairing";

/// The attached window's answer to a new pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// No window is attached: the pairing needs no confirmation.
    NoWindow,
    Confirmed,
    Declined,
}

/// Where a link question comes from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    Ssh(u64),
    SshNotice(u64),
    Rdp(u64),
    Vnc(u64),
    Console(u64),
    Web(u64),
    Session(u64),
    Approval(String),
}

/// One open item of a queue: what the link asks.
struct Item {
    source: Source,
    kind: String,
    session: Option<String>,
    payload: Box<RawValue>,
    /// When the payload was made: a question asked on a link that attached later is told the time left now.
    built: Instant,
}

impl Item {
    /// The payload as it is asked at `now`.
    fn payload_at(&self, now: Instant) -> Box<RawValue> {
        aged(&self.payload, now.saturating_duration_since(self.built))
    }
}

/// The payload of a question made `age` ago: its `answerWithinMs` (milliseconds left when it was made; a hold's
/// `remaining_ms` too) is lowered by the time that passed since, so a window that attaches later counts from the right time. Another payload is as it was.
fn aged(payload: &RawValue, age: Duration) -> Box<RawValue> {
    if age.is_zero() {
        return payload.to_owned();
    }
    let Ok(mut v) = serde_json::from_str::<Value>(payload.get()) else { return payload.to_owned() };
    if v.get(ANSWER_WITHIN).and_then(Value::as_u64).is_none() {
        return payload.to_owned();
    }
    partnerit_services::answer::age(&mut v, age);
    serde_json::value::to_raw_value(&v).unwrap_or_else(|_| payload.to_owned())
}

#[derive(Default)]
struct State {
    link: Option<(u64, CoreEnd)>,
    generation: u64,
    /// The event numbers of the window session of the last link.
    events: Option<EventSeq>,
    /// The last view of each queue (and of the holds), to ask again on a new link.
    views: BTreeMap<&'static str, Vec<Item>>,
    /// The questions asked on the current link, by source.
    asked: BTreeMap<Source, JoinHandle<()>>,
}

/// The port. Made before the services (they take it), told about them with [`LinkUi::set_services`].
pub struct LinkUi {
    instance: String,
    services: OnceLock<Weak<Services>>,
    state: Mutex<State>,
    me: Weak<LinkUi>,
}

impl LinkUi {
    pub fn new(instance: &str) -> Arc<LinkUi> {
        Arc::new_cyclic(|me| LinkUi { instance: instance.to_string(), services: OnceLock::new(), state: Mutex::default(), me: me.clone() })
    }

    pub fn set_services(&self, services: &Arc<Services>) {
        let _ = self.services.set(Arc::downgrade(services));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Attaches a window's link of the window session numbered by `events`: it replaces the previous one (which the
    /// caller closes), and every open question is asked on it. When the link ends, its questions end with it.
    pub fn attach(&self, end: CoreEnd, events: EventSeq) {
        let generation = {
            let mut st = self.lock();
            st.generation += 1;
            let g = st.generation;
            st.link = Some((g, end.clone()));
            st.events = Some(events);
            for (_, task) in std::mem::take(&mut st.asked) {
                task.abort();
            }
            let views: Vec<&'static str> = st.views.keys().copied().collect();
            for v in views {
                self.ask_new(&mut st, v);
            }
            g
        };
        // What the link carries (round trip, frames and bytes of the desktop views a second), for the window to show:
        // the event `link_quality` every two seconds while the link lasts (`partnerit-link`, `pace.rs`).
        let measured = end.clone();
        rt::spawn(async move {
            let mut tick = tokio::time::interval(partnerit_link::PING_EVERY);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = measured.closed() => return,
                    _ = tick.tick() => {}
                }
                if let Ok(q) = serde_json::value::to_raw_value(&measured.quality()) {
                    measured.emit(partnerit_link::LINK_QUALITY_EVENT, &q);
                }
            }
        });
        // The local web sessions this link does not bring back in time end (`partnerit-web-tools`' `local.rs`).
        if let Some(r) = self.services.get().and_then(Weak::upgrade).and_then(|s| s.running()) {
            r.web.mgr.local_browsers().link_attached();
        }
        let me = self.me.clone();
        rt::spawn(async move {
            end.closed().await;
            let Some(me) = me.upgrade() else { return };
            let detached = {
                let mut st = me.lock();
                let current = st.link.as_ref().is_some_and(|(g, _)| *g == generation);
                if current {
                    st.link = None;
                    for (_, task) in std::mem::take(&mut st.asked) {
                        task.abort();
                    }
                }
                current
            };
            // Without the lock: refusing the open questions changes their queues, which this port is told about.
            // (The local web sessions detach by themselves: their DevTools streams end with the link.)
            if detached {
                if let Some(services) = me.services.get().and_then(Weak::upgrade) {
                    services.operator_detached();
                }
            }
        });
    }

    /// Whether a window is attached.
    pub fn attached(&self) -> bool {
        self.lock().link.as_ref().is_some_and(|(_, l)| !l.is_closed())
    }

    /// Asks the attached window to confirm a new pairing (question kind `pairing`, choices `confirm` and `decline`,
    /// the payload `{key, window, transport}`). Only the answer `confirm` within `limit` confirms it; no answer in
    /// time, another choice, or the link ending or being replaced while the question is open declines it. Without an
    /// attached window there is nobody to ask.
    pub async fn confirm_pairing(&self, payload: &RawValue, limit: Duration) -> Confirmation {
        let Some((_, end)) = self.lock().link.clone().filter(|(_, e)| !e.is_closed()) else { return Confirmation::NoWindow };
        let Ok(mut asked) = end.ask(PAIRING_QUESTION, Some(&self.instance), None, payload) else { return Confirmation::Declined };
        match tokio::time::timeout(limit, asked.answer()).await {
            Ok(Ok(answer)) if answer.choice == "confirm" => Confirmation::Confirmed,
            _ => Confirmation::Declined,
        }
    }

    /// Asks the attached window one question of the core itself (no session), and waits for its answer: `None` when no
    /// window is attached, or when the link ends or is replaced before an answer. The answer's value is a `Secret`.
    pub async fn ask_window(&self, kind: &str, payload: &RawValue) -> Option<Answer> {
        let (_, end) = self.lock().link.clone().filter(|(_, e)| !e.is_closed())?;
        let mut asked = end.ask(kind, Some(&self.instance), None, payload).ok()?;
        asked.answer().await.ok()
    }

    /// Takes a queue's new view: withdraws what left it, asks what is new.
    fn update(&self, queue: &'static str, items: Vec<Item>) {
        let mut st = self.lock();
        let open: Vec<Source> = items.iter().map(|i| i.source.clone()).collect();
        st.views.insert(queue, items);
        let gone: Vec<Source> = st.asked.keys().filter(|s| queue_of(s) == queue && !open.contains(s)).cloned().collect();
        for s in gone {
            if let Some(task) = st.asked.remove(&s) {
                // Dropping the question withdraws it on the link.
                task.abort();
            }
        }
        self.ask_new(&mut st, queue);
    }

    fn ask_new(&self, st: &mut State, queue: &'static str) {
        let Some((generation, end)) = st.link.clone() else { return };
        let Some(items) = st.views.get(queue) else { return };
        let mut asks = Vec::new();
        for item in items {
            if st.asked.contains_key(&item.source) {
                continue;
            }
            let Ok(mut asked) = end.ask(&item.kind, Some(&self.instance), item.session.as_deref(), &item.payload_at(Instant::now())) else { break };
            let source = item.source.clone();
            let me = self.me.clone();
            let services = self.services.get().cloned();
            let task = rt::spawn(async move {
                let Ok(answer) = asked.answer().await else { return };
                if let Some(me) = me.upgrade() {
                    let mut st = me.lock();
                    if st.link.as_ref().is_some_and(|(g, _)| *g == generation) {
                        st.asked.remove(&source);
                    }
                }
                // Applied without the lock: the services answer by emitting the queue's new view.
                if let Some(services) = services.and_then(|w| w.upgrade()) {
                    apply(&services, &source, answer);
                }
            });
            asks.push((item.source.clone(), task));
        }
        st.asked.extend(asks);
    }
}

fn queue_of(s: &Source) -> &'static str {
    match s {
        Source::Ssh(_) | Source::SshNotice(_) => "ssh",
        Source::Rdp(_) => "rdp",
        Source::Vnc(_) => "vnc",
        Source::Console(_) => "console",
        Source::Web(_) => "web",
        Source::Session(_) => "sessions",
        Source::Approval(_) => "approvals",
    }
}

/// The choice as the answer command's enum.
fn choice<T: serde::de::DeserializeOwned>(c: &str) -> Option<T> {
    serde_json::from_value(Value::String(c.to_string())).ok()
}

/// Gives the window's answer to the services. A wrong choice leaves the question in its queue (asked again on the next
/// link); the services log what they refuse.
fn apply(services: &Arc<Services>, source: &Source, answer: Answer) {
    let Answer { choice: c, value } = answer;
    let refused = match source {
        Source::Ssh(id) => match choice(&c) {
            Some(ch) => svc::prompt_answer(services, *id, ch, value.map(partnerit_services::prompts::Typed::from_secret)).err(),
            None => None,
        },
        Source::SshNotice(id) => {
            svc::prompt_notice_dismiss(services, *id);
            None
        }
        Source::Rdp(id) => match choice(&c) {
            Some(ch) => rdp::rdp_prompt_answer(services, *id, ch, value.map(rdp_prompts::Password::from_secret)).err(),
            None => None,
        },
        Source::Vnc(id) => match choice(&c) {
            Some(ch) => vnc::vnc_prompt_answer(services, *id, ch, value.map(vnc_prompts::Password::from_secret)).err(),
            None => None,
        },
        Source::Console(id) => match choice(&c) {
            Some(ch) => console::console_prompt_answer(services, *id, ch, value.map(console_prompts::Password::from_secret)).err(),
            None => None,
        },
        // The link's answer has no field for the account a web sign-in question may also take; the window sends it
        // with `web_prompt_answer` over `ui.call` when the person changes it.
        Source::Web(id) => match choice(&c) {
            Some(ch) => web::web_prompt_answer(services, *id, ch, value.map(web_prompts::Password::from_secret), None).err(),
            None => None,
        },
        // The link's answer carries no number: a grant here shares no earlier lines (owner's decision 7: none by
        // default); the window sends a grant with `shareLines` as the command `sessions_prompt_answer`.
        Source::Session(id) => match choice(&c) {
            Some(ch) => handover::sessions_prompt_answer(services, *id, ch, None).err(),
            None => None,
        },
        Source::Approval(id) => {
            let d = match c.as_str() {
                "approve" => Some(Decision::Approve),
                "cancel" => Some(Decision::Cancel),
                _ => None,
            };
            d.and_then(|d| svc::approval_decide(services, id.clone(), d).err())
        }
    };
    if let Some(e) = refused {
        eprintln!("[PartnerIT] the answer to a {} question was refused: {}", queue_of(source), e.code);
    }
}

fn items_of(queue: QuestionQueue, view: &RawValue) -> Vec<Item> {
    let Ok(v) = serde_json::from_str::<Value>(view.get()) else { return Vec::new() };
    let mut out = Vec::new();
    let list = |key: &str| v.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
    for q in list("questions") {
        let Some(id) = q.get("id").and_then(Value::as_u64) else { continue };
        let kind = q.get("kind").and_then(Value::as_str).unwrap_or("");
        let (source, kind) = match queue {
            QuestionQueue::Ssh => {
                let k = if q.get("host_key").and_then(Value::as_bool) == Some(true) {
                    "host_key"
                } else if kind.starts_with("su") {
                    "su_password"
                } else {
                    "ssh_password"
                };
                (Source::Ssh(id), k.to_string())
            }
            QuestionQueue::Rdp => {
                let k = match kind {
                    // A Microsoft sign-in: the window answers it itself, never its page.
                    "entra" => "rdp_entra",
                    k if k.contains("certificate") => "rdp_certificate",
                    _ => "rdp_password",
                };
                (Source::Rdp(id), k.to_string())
            }
            QuestionQueue::Vnc => (Source::Vnc(id), "vnc_password".to_string()),
            QuestionQueue::Console => (Source::Console(id), "console_password".to_string()),
            QuestionQueue::Web => (Source::Web(id), format!("web_{kind}")),
            QuestionQueue::Sessions => (Source::Session(id), if kind == workspace_gate::KIND { workspace_gate::KIND } else { handover::KIND }.to_string()),
        };
        out.push(item(source, kind, &q));
    }
    if queue == QuestionQueue::Ssh {
        for n in list("notices") {
            let Some(id) = n.get("id").and_then(Value::as_u64) else { continue };
            out.push(item(Source::SshNotice(id), "ssh_notice".into(), &n));
        }
    }
    out
}

/// The pending holds as link questions.
fn hold_items(holds: &RawValue) -> Vec<Item> {
    serde_json::from_str::<Vec<Value>>(holds.get())
        .unwrap_or_default()
        .iter()
        .filter_map(|h| h.get("id").and_then(Value::as_str).map(|id| item(Source::Approval(id.to_string()), "approval".into(), h)))
        .collect()
}

fn item(source: Source, kind: String, v: &Value) -> Item {
    let session = v.get("session").and_then(Value::as_str).map(str::to_string);
    Item { source, kind, session, payload: serde_json::value::to_raw_value(v).expect("serialises"), built: Instant::now() }
}

fn queue_name(queue: QuestionQueue) -> &'static str {
    match queue {
        QuestionQueue::Ssh => "ssh",
        QuestionQueue::Rdp => "rdp",
        QuestionQueue::Vnc => "vnc",
        QuestionQueue::Console => "console",
        QuestionQueue::Web => "web",
        QuestionQueue::Sessions => "sessions",
    }
}

/// The core's way to the attached window for the browsers of local web sessions.
pub struct WebWindow(Weak<LinkUi>);

impl WebWindow {
    pub fn new(ui: &Arc<LinkUi>) -> Arc<WebWindow> {
        Arc::new(WebWindow(Arc::downgrade(ui)))
    }
}

impl partnerit_services::web_relay::WindowLink for WebWindow {
    fn attached(&self) -> bool {
        self.0.upgrade().is_some_and(|u| u.attached())
    }

    fn ask_browser(&self, payload: serde_json::Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>> {
        let ui = self.0.clone();
        Box::pin(async move {
            let ui = ui.upgrade()?;
            let payload = serde_json::value::to_raw_value(&payload).ok()?;
            ui.ask_window(partnerit_services::web_relay::BROWSER_QUESTION, &payload).await.map(|a| a.choice)
        })
    }
}

impl UiPort for LinkUi {
    fn attached(&self) -> bool {
        LinkUi::attached(self)
    }

    fn emit(&self, event: &str, payload: &RawValue) {
        let (link, events) = {
            let st = self.lock();
            (st.link.clone(), st.events.clone())
        };
        match (link, events) {
            (Some((_, end)), _) => end.emit(event, payload),
            // No window: the event is not carried, but it is counted in the window session.
            (None, Some(events)) => {
                events.skip();
            }
            (None, None) => {}
        }
    }

    fn questions(&self, queue: QuestionQueue, view: &RawValue) {
        self.emit(queue.event(), view);
        self.update(queue_name(queue), items_of(queue, view));
    }

    fn approvals(&self, holds: &RawValue) {
        self.emit(APPROVALS_EVENT, holds);
        self.update("approvals", hold_items(holds));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_asked_later_is_told_the_time_left_by_then() {
        let p = RawValue::from_string(r#"{"id":1,"answerWithinMs":120000,"kind":"password"}"#.into()).unwrap();
        let v: Value = serde_json::from_str(aged(&p, Duration::from_secs(30)).get()).unwrap();
        assert_eq!(v["answerWithinMs"], 90_000);
        assert_eq!(v["id"], 1);
        let v: Value = serde_json::from_str(aged(&p, Duration::from_secs(500)).get()).unwrap();
        assert_eq!(v["answerWithinMs"], 0, "never below zero");
        let none = RawValue::from_string(r#"{"id":2,"answerWithinMs":null}"#.into()).unwrap();
        assert_eq!(aged(&none, Duration::from_secs(5)).get(), none.get(), "no limit stays none");
        let plain = RawValue::from_string(r#"{"id":3}"#.into()).unwrap();
        assert_eq!(aged(&plain, Duration::from_secs(5)).get(), plain.get());
    }

    /// job-v5dy: a hold says the time left twice, and both are lowered when it is asked on a later link.
    #[test]
    fn a_stored_hold_asked_on_a_later_link_says_the_time_left_by_then() {
        let holds = RawValue::from_string(r#"[{"id":"h1","command":"reboot","remaining_ms":120000,"answerWithinMs":120000}]"#.into()).unwrap();
        let held = hold_items(&holds).remove(0);
        for (after, left) in [(0, 120_000), (45, 75_000), (500, 0)] {
            let v: Value = serde_json::from_str(held.payload_at(held.built + Duration::from_secs(after)).get()).unwrap();
            assert_eq!((v["remaining_ms"].as_u64(), v["answerWithinMs"].as_u64()), (Some(left), Some(left)), "{after} s later");
        }
    }

    #[test]
    fn queue_items_become_link_questions_of_their_kind() {
        let ssh = RawValue::from_string(
            r#"{"questions":[{"id":1,"kind":"password","session":"s","host_key":false},{"id":2,"kind":"su_password","session":"s"},{"id":3,"kind":"host_key","host_key":true}],"notices":[{"id":4,"text":"t","session":"s"}]}"#.into(),
        )
        .unwrap();
        let kinds: Vec<(Source, String, Option<String>)> = items_of(QuestionQueue::Ssh, &ssh).into_iter().map(|i| (i.source, i.kind, i.session)).collect();
        assert_eq!(
            kinds,
            vec![
                (Source::Ssh(1), "ssh_password".into(), Some("s".into())),
                (Source::Ssh(2), "su_password".into(), Some("s".into())),
                (Source::Ssh(3), "host_key".into(), None),
                (Source::SshNotice(4), "ssh_notice".into(), Some("s".into())),
            ]
        );
        let rdp = RawValue::from_string(r#"{"questions":[{"id":7,"kind":"certificate_unknown"},{"id":8,"kind":"password"},{"id":9,"kind":"entra"}]}"#.into()).unwrap();
        let kinds: Vec<String> = items_of(QuestionQueue::Rdp, &rdp).into_iter().map(|i| i.kind).collect();
        assert_eq!(kinds, ["rdp_certificate", "rdp_password", "rdp_entra"]);
        let web = RawValue::from_string(r#"{"questions":[{"id":9,"kind":"sign_in"}]}"#.into()).unwrap();
        assert_eq!(items_of(QuestionQueue::Web, &web)[0].kind, "web_sign_in");
        let sessions = RawValue::from_string(r#"{"questions":[{"id":11,"kind":"session_handover","session":"user-web01"},{"id":12,"kind":"workspace_connect","address":"web02.example.test:22"}]}"#.into()).unwrap();
        let asked: Vec<(Source, String, Option<String>)> = items_of(QuestionQueue::Sessions, &sessions).into_iter().map(|i| (i.source, i.kind, i.session)).collect();
        assert_eq!(asked, vec![(Source::Session(11), "session_handover".into(), Some("user-web01".into())), (Source::Session(12), "workspace_connect".into(), None)]);
        assert_eq!(choice::<handover::HandoverChoice>("allow"), Some(handover::HandoverChoice::Allow));
        assert_eq!(choice::<handover::HandoverChoice>("grant"), Some(handover::HandoverChoice::Grant));
        assert_eq!(choice::<handover::HandoverChoice>("refuse"), Some(handover::HandoverChoice::Refuse));
        assert_eq!(choice::<partnerit_services::prompts::Choice>("text"), Some(partnerit_services::prompts::Choice::Text));
        assert!(choice::<partnerit_services::prompts::Choice>("nonsense").is_none());
    }
}
