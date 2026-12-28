//! A blocked prompt from the hook to the answer in the window and back, with the services of this process.

use crate::audit_view::FacetCache;
use crate::dispatch::Commands;
use crate::gate::Gate;
use crate::secret_prompts::{EVENT, MAX_OPEN};
use crate::services::{test_core, Ending, Running, Services, ServicesConfig};
use crate::ui::UiPort;
use partnerit_feed::QueueSink;
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, Decision};
use partnerit_sync::{Queue, Stream};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Page(Mutex<Vec<(String, String)>>);

impl UiPort for Page {
    fn emit(&self, event: &str, payload: &RawValue) {
        self.0.lock().unwrap().push((event.into(), payload.get().into()));
    }
}

/// A visibly fake token, assembled at run time.
fn token(seed: &str) -> String {
    ["gh", "p_", &seed.repeat(4)[..36]].concat()
}

struct Fx {
    dir: tempfile::TempDir,
    page: Arc<Page>,
    services: Arc<Services>,
    commands: Commands,
    queue: Arc<Queue>,
}

fn fx() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let page = Arc::new(Page::default());
    let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), std::path::PathBuf::from("/")));
    crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
    let gate = Gate::new(true);
    let services = Services::new(ServicesConfig {
        ui: page.clone(),
        gate: gate.clone(),
        manager: manager.clone(),
        data_dir: dir.path().join("data"),
        runtime_dir: dir.path().join("run"),
        resource_dir: None,
        program: dir.path().join("bin/partnerit-core"),
        core: test_core(),
        standalone: true,
        hooks: Default::default(),
        kube: None,
    });
    services.want();
    crate::rt::handle().block_on(services.start());
    let commands = Commands { services: services.clone(), manager, gate, facets: Arc::new(FacetCache::default()) };
    // The sinks of a login with a server.
    let queue = Arc::new(Queue::open(&dir.path().join("queue")).unwrap());
    let r = services.running().expect("the services run");
    let sink = Arc::new(QueueSink::new(queue.clone(), r.incident_store().clone()));
    r.host.set_incident_sink(sink.clone());
    r.secret_prompts.set_sink(sink);
    Fx { dir, page, services, commands, queue }
}

impl Fx {
    fn running(&self) -> Arc<Running> {
        self.services.running().unwrap()
    }

    fn call(&self, command: &str, args: Value) -> Result<Value, String> {
        let args = serde_json::value::to_raw_value(&args).unwrap();
        crate::rt::handle().block_on(self.commands.call_from(Some(1), command, &args)).map(|v| serde_json::from_str(v.get()).unwrap()).map_err(|e| e.code.to_string())
    }

    /// Starts an agent and returns what sends its prompts: `true` when one passed.
    fn agent(&self, name: &str) -> (ConversationId, impl Fn(&str) -> bool) {
        let c = ConversationId::native(name).unwrap();
        let r = self.running();
        let launch = r.host.register_launch(&c, CliKind::Claude).unwrap();
        (c, move |text: &str| {
            let p = json!({"hook_event_name": "UserPromptSubmit", "prompt": text}).to_string();
            match r.host.handle_hook(launch.hook_key(), CliKind::Claude, "UserPromptSubmit", p.as_bytes()) {
                Decision::Allow => true,
                Decision::Block { .. } => false,
                d => panic!("{d:?}"),
            }
        })
    }

    fn questions(&self) -> Vec<Value> {
        let view = self.call("secret_prompts_pending", json!({})).unwrap();
        let told = self.page.0.lock().unwrap().iter().rev().find(|(e, _)| e == EVENT).unwrap().1.clone();
        assert_eq!(serde_json::from_str::<Value>(&told).unwrap(), view, "the page was told the last change");
        view["questions"].as_array().unwrap().clone()
    }

    fn records(&self, kind: &str) -> Vec<Value> {
        let text = std::fs::read_to_string(self.running().audit().path()).unwrap();
        text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|r| r["kind"] == kind).collect()
    }

    /// Everything on the disk and everything the page was told.
    fn assert_nowhere(&self, secret: &str) {
        fn walk(dir: &std::path::Path, needle: &str) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let kind = e.file_type().unwrap();
                if kind.is_dir() {
                    walk(&e.path(), needle);
                } else if kind.is_file() {
                    assert!(!std::fs::read(e.path()).unwrap().windows(needle.len()).any(|w| w == needle.as_bytes()), "{}", e.path().display());
                }
            }
        }
        walk(self.dir.path(), secret);
        assert!(!self.page.0.lock().unwrap().iter().any(|(_, p)| p.contains(secret)));
    }
}

#[test]
fn a_blocked_prompt_is_allowed_in_the_window_and_passes_when_sent_again() {
    let f = fx();
    let t = token("FaKe0ExAmPlE1q7W9z2X");
    let (c, send) = f.agent("conv-ask-1");
    let (_, elsewhere) = f.agent("conv-ask-2");
    assert!(f.questions().is_empty());
    assert!(!send(&format!("one\nuse {t} please\n")) && !send(&format!("use {t}")));
    let q = f.questions();
    assert_eq!(q.len(), 1, "the same value again is the same question: {q:?}");
    assert_eq!((&q[0]["conversation"], &q[0]["cli"], &q[0]["secrets"][0]["rule"]), (&json!("conv-ask-1"), &json!("claude"), &json!("text.secret.github.token")));
    let incident = q[0]["secrets"][0]["incident_id"].clone();
    let e = f.call("incident_evidence", json!({ "id": incident })).unwrap();
    assert_eq!((&e["state"], &e["excerpt"]), (&json!("available"), &json!(format!("use {t}"))));

    assert_eq!(f.call("secret_prompt_answer", json!({"id": q[0]["id"], "choice": "yes"})).unwrap_err(), "invalid_arguments");
    f.call("secret_prompt_answer", json!({"id": q[0]["id"], "choice": "allow"})).unwrap();
    assert_eq!(f.call("secret_prompt_answer", json!({"id": q[0]["id"], "choice": "allow"})).unwrap_err(), "prompt_not_found");
    assert!(f.questions().is_empty());
    assert_eq!(f.running().incident_store().get(incident.as_str().unwrap()).unwrap().sent_with_consent, None, "nothing was sent yet");
    assert!(send(&format!("changed: {t}")) && !elsewhere(&t));

    let i = f.call("incidents_list", json!({})).unwrap()["incidents"].as_array().unwrap().iter().find(|i| i["id"] == incident).unwrap().clone();
    assert_eq!((&i["reached"]["model"], &i["state"]["state"], i["sent_with_consent"]["by"].is_string()), (&json!("yes"), &json!("open"), true), "{i}");
    let queued: Vec<Value> = f.queue.items_after(Stream::Incidents, 0, 20).unwrap().iter().map(|i| serde_json::from_str(&i.payload).unwrap()).collect();
    assert!(queued.iter().any(|q| q["incident_id"] == incident && q["reached"]["model"] == "yes" && q["sent_with_consent"].is_object()), "{queued:?}");

    let allowed = f.records("prompt_secret_allowed");
    assert_eq!((allowed.len(), &allowed[0]["conversation"], &allowed[0]["data"]["via"]), (1, &json!(c), &json!("question")), "{allowed:?}");
    assert_eq!(allowed[0]["data"]["secrets"], json!([{"incident_id": incident, "rule": "text.secret.github.token"}]));
    let last = f.records("agent_hook").into_iter().rev().find(|r| r["data"]["decision"] == "allow").unwrap();
    assert_eq!((&last["data"]["allowed_secret_incidents"], &last["data"]["allowed_secret_rules"]), (&json!([incident]), &json!(["text.secret.github.token"])));

    // The end of the conversation takes its questions and what was allowed in it.
    assert!(!send(&token("ExAmPlE1q7W9z2XFaKe0")));
    assert_eq!(f.questions().len(), 2);
    f.running().host.end_launch(&c);
    assert_eq!(f.questions().iter().map(|q| q["conversation"].clone()).collect::<Vec<_>>(), ["conv-ask-2"]);
    let (_, again) = f.agent("conv-ask-1");
    assert!(!again(&t));
    f.assert_nowhere(&t[4..]);
    let secret_prompts = f.running().secret_prompts.clone();
    f.services.stop_blocking(Ending::CoreStopped);
    assert!(secret_prompts.view().questions.is_empty());
    assert_eq!(f.page.0.lock().unwrap().iter().rev().find(|(e, _)| e == EVENT).unwrap().1, r#"{"questions":[]}"#);
}

#[test]
fn not_a_leak_allows_and_a_real_secret_or_a_kept_block_does_not() {
    let f = fx();
    let (a, b) = (token("FaKe0ExAmPlE1q7W9z2X"), token("ExAmPlE1q7W9z2XFaKe0"));
    let (_, send) = f.agent("conv-decide");
    assert!(!send(&format!("{a}\n{b}\n")));
    let q = f.questions();
    let ids: Vec<&Value> = q[0]["secrets"].as_array().unwrap().iter().map(|s| &s["incident_id"]).collect();
    assert_eq!(ids.len(), 2);

    f.call("incident_confirm", json!({ "id": ids[1] })).unwrap();
    assert_eq!(f.questions(), q, "it answers nothing");
    assert!(!send(&b));
    f.call("incident_dismiss", json!({ "id": ids[0] })).unwrap();
    assert_eq!(f.records("prompt_secret_allowed")[0]["data"]["via"], "incident");
    assert!(send(&a) && !send(&b));

    // The question about the value that is left.
    let q = f.questions();
    assert_eq!((q.len(), q[0]["secrets"].as_array().unwrap().len()), (1, 1));
    f.call("secret_prompt_answer", json!({"id": q[0]["id"], "choice": "keep_blocked"})).unwrap();
    assert!(f.questions().is_empty() && !send(&b));
    let kept = f.records("prompt_secret_not_allowed");
    assert_eq!((kept.len(), &kept[0]["conversation"], &kept[0]["data"]["secrets"][0]["incident_id"]), (1, &json!("conv-decide"), &q[0]["secrets"][0]["incident_id"]));

    // Taken back.
    let at = f.running().incident_store().get(ids[0].as_str().unwrap()).unwrap().state.decided_at().unwrap().to_string();
    f.call("incident_reopen", json!({"id": ids[0], "decidedAt": at})).unwrap();
    assert_eq!(f.records("incident_reopened")[0]["data"]["prompt_allowance_ended"], true);
    assert!(!send(&a));
    // "Not a leak" alone answers the question.
    let id = f.questions().last().unwrap()["secrets"][0]["incident_id"].clone();
    let before = f.questions().len();
    f.call("incident_dismiss", json!({ "id": id })).unwrap();
    assert_eq!(f.questions().len(), before - 1);
    f.assert_nowhere(&a[4..]);
    f.assert_nowhere(&b[4..]);
    f.services.stop_blocking(Ending::CoreStopped);
}

#[test]
fn the_open_questions_are_bounded() {
    let f = fx();
    let (_, send) = f.agent("conv-many");
    for i in 0..MAX_OPEN + 5 {
        assert!(!send(&format!("password=Fk9Q-EXAMPLE-ST{i}")));
    }
    let q = f.questions();
    assert_eq!((q.len(), q[0]["id"].as_u64()), (MAX_OPEN, Some(6)), "the oldest went");
    f.services.stop_blocking(Ending::CoreStopped);
}
