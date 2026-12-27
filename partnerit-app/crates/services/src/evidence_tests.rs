//! The original text of an incident from its detection to the window (`inbox::incident_evidence`), in this process: it must
//! be in the answer of that command and nowhere else, while its redacted form is stored and queued.

use crate::audit_view::FacetCache;
use crate::dispatch::{Commands, COMMANDS};
use crate::gate::Gate;
use crate::services::{test_core, Services, ServicesConfig};
use crate::ui::UiPort;
use partnerit_feed::QueueSink;
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, Decision};
use partnerit_sync::{Queue, Stream};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Everything the services sent to the page on their own.
#[derive(Default)]
struct Events(Mutex<String>);

impl UiPort for Events {
    fn emit(&self, event: &str, payload: &RawValue) {
        self.0.lock().unwrap().push_str(&format!("{event} {}\n", payload.get()));
    }
}

/// A visibly fake token, assembled at run time.
fn token(seed: &str) -> String {
    ["gh", "p_", &seed.repeat(4)[..36]].concat()
}

/// The files under `dir` that contain `needle`.
fn holding(dir: &Path, needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let (p, kind) = (e.path(), e.file_type().unwrap());
        if kind.is_dir() {
            out.extend(holding(&p, needle));
        } else if kind.is_file() && std::fs::read(&p).unwrap().windows(needle.len()).any(|w| w == needle.as_bytes()) {
            out.push(p.display().to_string());
        }
    }
    out
}

#[test]
fn the_original_reaches_the_window_alone_and_the_redacted_excerpt_is_stored_and_queued() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Events::default());
    let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), std::path::PathBuf::from("/")));
    crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
    let gate = Gate::new(true);
    let services = Services::new(ServicesConfig {
        ui: events.clone(),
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
    let r = services.running().expect("the services run");
    // The sink chain of a login with a server: the queue first, then the store.
    let queue = Arc::new(Queue::open(&dir.path().join("queue")).unwrap());
    r.host.set_incident_sink(Arc::new(QueueSink::new(queue.clone(), r.incident_store().clone())));
    let commands = Commands { services: services.clone(), manager, gate, facets: Arc::new(FacetCache::default()) };
    let call = |link: Option<u64>, command: &str, args: Value| -> Result<Value, String> {
        let args = serde_json::value::to_raw_value(&args).unwrap();
        crate::rt::handle().block_on(commands.call_from(link, command, &args)).map(|v| serde_json::from_str(v.get()).unwrap()).map_err(|e| e.code.to_string())
    };

    // Two different secrets on neighbouring lines, read by an agent's own tool.
    let (a, b) = (token("FaKe0ExAmPlE1q7W9z2X"), token("ExAmPlE1q7W9z2XFaKe0"));
    let launch = r.host.register_launch(&ConversationId::native("conv-evidence").unwrap(), CliKind::Claude).unwrap();
    let content = format!("# notes\nFIRST={a}\nSECOND={b}\nend\n");
    let payload = json!({"tool_name": "Read", "tool_use_id": "t1", "tool_input": {"file_path": "/w/notes.txt"}, "tool_response": {"type": "text", "file": {"filePath": "/w/notes.txt", "content": content}}});
    let decision = r.host.handle_hook(launch.hook_key(), CliKind::Claude, "PostToolUse", payload.to_string().as_bytes());
    let Decision::Replace { output } = decision else { panic!("not replaced") };
    assert!(!output.to_string().contains(&a[4..]) && !output.to_string().contains(&b[4..]), "what the agent gets");

    // The list has the redacted form with its context.
    let list = call(Some(1), "incidents_list", json!({})).unwrap();
    let rows = list["incidents"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let row = rows.iter().find(|i| i["marker"] == "[REDACTED:github-token:1]").unwrap();
    let redacted = "# notes\nFIRST=ghp_[REDACTED:github-token:1]\nSECOND=ghp_[REDACTED:github-token:2]\nend\n";
    assert_eq!(row["excerpt"], json!({"text": redacted, "marker": {"start": 18, "end": 43}, "first_line": 1, "cut_start": false, "cut_end": false}));
    assert_eq!((&row["agent_tool"], &row["subject"]), (&json!("Read"), &json!({"kind": "file", "text": "/w/notes.txt"})));
    let id = row["id"].as_str().unwrap();

    // An agent has no link, and no tool of this name or of any other command of the window.
    assert_eq!(call(None, "incident_evidence", json!({ "id": id })).unwrap_err(), "window_only");
    // Nor does it answer for the person what becomes of an agent's programs (`display/programs.rs`).
    assert_eq!(call(None, "display_programs_decide", json!({ "name": "display-x", "decision": "keep" })).unwrap_err(), "window_only");
    assert_eq!(call(None, "terminal_close", json!({ "id": "t", "programs": "end" })).unwrap_err(), "window_only");
    // Nor ends an agent as the person does from the Sessions panel (job-48yx): that end is audited as the person's.
    assert_eq!(call(None, "terminal_close", json!({ "id": "t", "tab": false })).unwrap_err(), "window_only");
    let tools: Vec<String> = r.host.registry().specs().into_iter().map(|s| s.name).collect();
    assert!(!tools.is_empty() && tools.iter().all(|t| !COMMANDS.contains(&t.as_str()) && !t.contains("incident") && !t.contains("evidence")), "{tools:?}");

    // The window gets the original, twice, and the audit log says so once.
    for _ in 0..2 {
        let v = call(Some(1), "incident_evidence", json!({ "id": id })).unwrap();
        assert_eq!(v["state"], "available");
        assert_eq!(v["excerpt"], json!(content));
        let (s, e) = (v["value"]["start"].as_u64().unwrap() as usize, v["value"]["end"].as_u64().unwrap() as usize);
        assert!(a.ends_with(&content[s..e]) && e - s == 36, "{s}..{e}");
        assert_eq!((&v["value_cut"], &v["cut_start"], &v["cut_end"], &v["first_line"]), (&json!(false), &json!(false), &json!(false), &json!(1)));
    }
    assert_eq!(call(Some(1), "incident_evidence", json!({ "id": "inc-none" })).unwrap_err(), "incident_not_found");
    let audit = std::fs::read_to_string(r.audit().path()).unwrap();
    assert_eq!(audit.matches("\"incident_evidence_shown\"").count(), 1);
    assert!(!audit.contains("SECOND="), "no excerpt in the audit log");

    // Decided, and taken back: the original does not come back.
    let decided = call(Some(1), "incident_dismiss", json!({ "id": id })).unwrap();
    let gone = json!({"state": "unavailable", "reason": "decided"});
    assert_eq!(call(Some(1), "incident_evidence", json!({ "id": id })).unwrap(), gone);
    call(Some(1), "incident_reopen", json!({ "id": id, "decidedAt": decided["state"]["at"] })).unwrap();
    assert_eq!(call(Some(1), "incident_evidence", json!({ "id": id })).unwrap(), gone);

    // Stored and queued redacted.
    let store = std::fs::read_dir(dir.path().join("data/incidents")).unwrap().flatten().map(|e| std::fs::read_to_string(e.path()).unwrap()).collect::<String>();
    assert!(store.contains("FIRST=ghp_[REDACTED:github-token:1]"), "{store}");
    let queued: Vec<Value> = queue.items_after(Stream::Incidents, 0, 10).unwrap().iter().map(|i| serde_json::from_str(&i.payload).unwrap()).collect();
    assert_eq!((&queued[0]["kind"], &queued[0]["excerpt"], &queued[0]["subject"], &queued[0]["agent_tool"]), (&json!("incident"), &row["excerpt"], &row["subject"], &json!("Read")));
    assert!(!holding(dir.path(), "FIRST=ghp_[REDACTED").is_empty());

    // The end of the login drops what is left.
    let other = rows.iter().find(|i| i["id"] != row["id"]).unwrap()["id"].as_str().unwrap();
    assert!(r.incident_store().evidence(other).is_ok());
    let incidents = r.incident_store().clone();
    drop(r);
    services.stop_blocking(crate::services::Ending::CoreStopped);
    assert!(incidents.evidence(other).is_err());

    for secret in [&a[4..], &b[4..]] {
        assert_eq!(holding(dir.path(), secret), Vec::<String>::new(), "on the disk");
        assert!(!events.0.lock().unwrap().contains(secret), "in an event");
    }
}
