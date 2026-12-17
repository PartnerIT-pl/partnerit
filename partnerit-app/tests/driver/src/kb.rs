//! The knowledge layer in the driver (work package 4.2): `partnerit-kb-tools` registered next to the SSH tools and the `bd`
//! tool, with the knowledge base and the registry of hosts and systems in `<data>/kb` and `<data>/registry` (kept, so
//! the agent runs that follow can open a copy), and the Beads data root in a temporary directory outside the
//! repository (never the project's `.beads`). Test code only.
//!
//! - `kb-cases --state DIR --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: the free cases without an
//!   agent CLI, through the host's tool calls, with two conversations A and B (see [`cmd_kb_cases`]). Writes
//!   `<state>/kb-cases.json` and keeps the data in `<state>/kb-data`.
//! - `run ... --kb-data DIR` (with `--ssh-script`): the tools are registered for an agent run on the data in
//!   DIR (the script passes a copy of the free cases' data).

use super::beads::{BeadsLayer, TEST_PREFIX};
use super::ssh::Ssh;
use super::{new_conversation, start_app, usage, write_summary, App, Opts, R};
use partnerit_identity::ConversationId;
use partnerit_kb::{Kb, Target};
use partnerit_kb_tools::KnowledgeLayer;
use partnerit_mcp::CliKind;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The second and the third test system of the host-in-two-systems cases (the first is [`TEST_PREFIX`]).
const SECOND_PREFIX: &str = "bill2";
const THIRD_PREFIX: &str = "bill3";

pub(crate) struct KbLayer {
    kb: Arc<Kb>,
    /// The registry, for the system of each host in [`KbLayer::finish`] (the knowledge base keeps no placements).
    systems: Arc<partnerit_systems::Registry>,
    _layer: Arc<KnowledgeLayer>,
    data: PathBuf,
}

impl KbLayer {
    /// Registers the tools; `beads` must have been started with the registry in `<data>/registry`.
    pub(crate) fn start(app: &App, ssh: &Ssh, beads: &BeadsLayer, data: &Path) -> R<KbLayer> {
        let kb = Arc::new(Kb::open(&data.join("kb"))?);
        let layer = partnerit_kb_tools::register_tools(
            app.host.registry(),
            kb.clone(),
            &ssh.mgr,
            partnerit_systems::AgentRegistry::new(beads.systems.clone()),
            Some(beads.beads.clone()),
            app.audit.clone(),
            app.incidents.clone(),
        )
        .map_err(|e| format!("register the kb tools: {e:?}"))?;
        Ok(KbLayer { kb, systems: beads.systems.clone(), _layer: layer, data: data.to_path_buf() })
    }

    /// The hosts the knowledge base holds and where their documents are.
    pub(crate) fn finish(self) -> Value {
        let hosts: Vec<Value> = self
            .kb
            .hosts()
            .into_iter()
            .map(|h| {
                let systems = self.systems.host(&h).map(|x| x.systems).unwrap_or_default();
                let doc = Target::host(&h).ok().and_then(|t| self.kb.document_path(&t).ok());
                json!({"host": h, "systems": systems, "document": doc, "facts": self.kb.facts(&h).len()})
            })
            .collect();
        json!({"data": self.data, "hosts": hosts})
    }
}

fn conversation(n: &str) -> ConversationId {
    let base = new_conversation(CliKind::Claude);
    ConversationId::native(&format!("{}-{n}", base.as_str())).expect("valid id")
}

struct Cases<'a> {
    app: &'a App,
    steps: Vec<Value>,
}

impl Cases<'_> {
    async fn call(&mut self, step: &str, conv: &ConversationId, tool: &str, args: Value) -> Value {
        let (text, is_error) = self.app.host.call_tool_direct(conv, CliKind::Claude, tool, args.as_object().cloned()).await;
        let result: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        self.steps.push(json!({"step": step, "conversation": conv.as_str(), "tool": tool, "arguments": args, "is_error": is_error, "result": result}));
        result
    }

    fn note(&mut self, step: &str, result: Value) {
        self.steps.push(json!({"step": step, "is_error": false, "result": result}));
    }
}

/// The free cases. A connects (nothing known: told to collect), the user assigns the host to the test system, A
/// collects, the document exists, A creates an issue with the `bd` tool, A reconnects (the digest, the issue, no
/// instruction); B, without connecting, reads the system and searches for the port and the version; A writes a note
/// and B finds it; a note with a fake secret is refused; a second collection runs nothing; no collector variable is
/// left in the session.
pub(crate) async fn cmd_kb_cases(o: Opts) -> R<()> {
    let script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let port = o.ssh_port.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let data = o.state.join("kb-data");
    std::fs::create_dir_all(&data)?;
    let ssh = Ssh::start(&o, &script, &app).await?;
    let beads = BeadsLayer::start_at(&app, Some(data.join("registry")))?;
    let kb = KbLayer::start(&app, &ssh, &beads, &data)?;
    let (a, b) = (conversation("a"), conversation("b"));
    let mut cases = Cases { app: &app, steps: Vec::new() };

    cases.call("connect-unknown", &a, "tmux_ssh_connect", json!({"target": target, "port": port})).await;
    // The user assigns the new host to the test system in the window (here: the driver, through the registry).
    let address = format!("{}:{port}", target.split_once('@').map(|(_, h)| h).unwrap_or(&target));
    let host = beads.systems.hosts().into_iter().find(|h| h.addresses.iter().any(|x| x.address == address));
    match &host {
        Some(h) => {
            beads.systems.assign(&h.id, &beads.system_id)?;
            cases.note("assigned", json!({"host": h.id, "short_id": h.short_id(), "system": beads.system_id, "prefix": TEST_PREFIX}));
        }
        None => cases.note("assigned", json!({"error": format!("no host with the address {address} in the registry")})),
    }
    cases.call("collect", &a, "kb_collect", json!({})).await;
    if let Some(h) = &host {
        let host_doc = kb.kb.document_path(&Target::host(&h.id)?)?;
        let system_doc = kb.kb.document_path(&Target::system(&beads.system_id)?)?;
        cases.note("documents", json!({"host": host_doc, "system": system_doc, "host_exists": host_doc.is_file(), "system_exists": system_doc.is_file()}));
    }
    let issue = cases.call("issue-create", &a, "bd", json!({"system": TEST_PREFIX, "args": ["create", "--title=Check the free space on the root file system", "--type=task", "--priority=2"]})).await;
    cases.note("issue", json!({"id": issue["id"]}));
    cases.call("disconnect-first", &a, "tmux_ssh_disconnect", json!({})).await;
    cases.call("connect-described", &a, "tmux_ssh_connect", json!({"target": target, "port": port})).await;
    // B never connects.
    cases.call("system-b", &b, "kb_system", json!({"system": TEST_PREFIX})).await;
    cases.call("search-port-b", &b, "kb_search", json!({"query": "tcp/22"})).await;
    cases.call("search-version-b", &b, "kb_search", json!({"query": "os.release.version_id"})).await;
    for family in ["ssh", "rdp", "vnc", "web"] {
        cases.call(&format!("search-access-{family}-b"), &b, "kb_search", json!({"query": format!("access.{family}")})).await;
    }
    cases
        .call(
            "note-a",
            &a,
            "kb_note",
            json!({"system": TEST_PREFIX, "kind": "observation", "text": "The test host answers SSH on port 22; nothing else listens on TCP.", "basis": "kb_system listed the listening ports after kb_collect"}),
        )
        .await;
    cases.call("search-note-b", &b, "kb_search", json!({"query": "answers SSH"})).await;
    // A host in two systems (epic job-1tm): the user places it in a second one; a note then names its system.
    if let Some(h) = &host {
        let second = beads.systems.create_system("Second test system", SECOND_PREFIX, None, "user-test-driver")?;
        beads.systems.create_system("Third test system", THIRD_PREFIX, None, "user-test-driver")?;
        beads.systems.assign(&h.id, &second.id)?;
        cases.note("second-system", json!({"host": h.id, "systems": [beads.system_id, second.id], "prefixes": [TEST_PREFIX, SECOND_PREFIX]}));
        let note = |system: Option<&str>, text: &str| {
            let mut v = json!({"host": h.short_id(), "kind": "observation", "text": text, "basis": "kb_system listed the listening ports after kb_collect"});
            if let Some(s) = system {
                v["system"] = json!(s);
            }
            v
        };
        cases.call("note-needs-system", &a, "kb_note", note(None, "This note names no system.")).await;
        cases.call("note-not-in-system", &a, "kb_note", note(Some(THIRD_PREFIX), "This note names a system the host is not in.")).await;
        cases.call("note-second-system", &a, "kb_note", note(Some(SECOND_PREFIX), "The second system uses this machine for its queue worker.")).await;
        cases.call("system-second-b", &b, "kb_system", json!({"system": SECOND_PREFIX})).await;
        cases.call("system-first-b", &b, "kb_system", json!({"system": TEST_PREFIX})).await;
        // A third connect needs no new login: the session of A is still there.
        cases.call("connect-two-systems", &a, "tmux_ssh_connect", json!({"target": target, "port": port})).await;
    }
    // Built at run time from parts: the repository holds no secret-shaped literal. Visibly fake.
    let secret = ["gh", "p_", "FaKe0KbDriver9z2XqW", "FaKe0KbDriver7Qab"].concat();
    cases.call("note-secret-a", &a, "kb_note", json!({"system": TEST_PREFIX, "kind": "observation", "text": format!("the deploy token is {secret}"), "basis": "read it"})).await;
    if let Some(step) = cases.steps.last_mut() {
        step["arguments"]["text"] = json!("[the fake secret, built at run time]");
    }
    cases.call("collect-fresh", &a, "kb_collect", json!({})).await;
    cases.call("shell-variables", &a, "tmux_ssh_run", json!({"command": "echo \"${re-unset}|${t-unset}|${m-unset}\""})).await;
    cases.call("status-after", &a, "tmux_ssh_status", json!({})).await;
    cases.call("disconnect", &a, "tmux_ssh_disconnect", json!({})).await;

    std::fs::write(o.state.join("kb-cases.json"), serde_json::to_vec_pretty(&cases.steps)?)?;
    let kb = kb.finish();
    let ssh = ssh.finish().await;
    let beads = beads.finish();
    app.finish_approvals();
    write_summary(&o.state, &json!({"conversations": {"a": a.as_str(), "b": b.as_str()}, "ssh": ssh, "beads": beads, "kb": kb}))
}
