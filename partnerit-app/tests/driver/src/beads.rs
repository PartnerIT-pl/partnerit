//! The `bd` tool in the driver: a registry of systems and a Beads data root in temporary directories (outside the
//! repository), the tool registered on the host, and `beads-cases`, the free cases without an agent CLI. Test code only.
//!
//! - `run --beads`: the tool is registered for an agent run. The test system is `bill1` ("Billing (test)"); the driver
//!   reads its database after the run and writes `beads` into `summary.json` (prefix, issues, actors) and the
//!   state of the project's own `.beads` (unchanged or not).
//! - `beads-cases --state DIR`: driver-only cases through the host's tool calls (same checks, same audit records):
//!   an unknown system, a disallowed subcommand, a secret (built at run time), a read before the first write, the
//!   first write, two conversations creating ten issues each at the same time, a read by a third, `general` with
//!   `host`. Writes `<state>/beads-cases.json`.

use super::{new_conversation, start_app, write_summary, App, Opts, R};
use partnerit_beads::{Beads, Config, Filter, Target, VerifiedBd};
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Registry};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

/// The test system of the paid runs and the cases.
pub(crate) const TEST_PREFIX: &str = "bill1";
const TEST_NAME: &str = "Billing (test)";

type Snapshot = BTreeMap<String, (bool, u64, Option<SystemTime>)>;

fn project_beads() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.beads")
}

/// Names of everything below the project's `.beads`, with size and modification time of everything that is not
/// volatile; nothing is read or opened. The owner's own `bd` writes the Dolt storage files at any time, so for those
/// only the names are compared (the same rule as `crates/beads/tests/bd.rs`).
fn snapshot(dir: &Path, out: &mut Snapshot) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(e.path()) else { continue };
        let path = e.path().display().to_string();
        let volatile = path.contains("/noms/") && !path.ends_with("/LOCK")
            || path.ends_with("/last-touched")
            || path.ends_with("/embeddeddolt.gate.lock")
            || path.contains("/temptf");
        let stat = if meta.is_dir() || volatile { (meta.is_dir(), 0, None) } else { (false, meta.len(), meta.modified().ok()) };
        out.insert(path, stat);
        if meta.is_dir() {
            snapshot(&e.path(), out);
        }
    }
}

fn project_state() -> Snapshot {
    let mut s = Snapshot::new();
    snapshot(&project_beads(), &mut s);
    s
}

pub(crate) struct BeadsLayer {
    pub(crate) beads: Beads,
    pub(crate) systems: Arc<Registry>,
    pub(crate) system_id: String,
    before: Snapshot,
    data_root: PathBuf,
    _dir: tempfile::TempDir,
}

impl BeadsLayer {
    pub(crate) fn start(app: &App) -> R<BeadsLayer> {
        Self::start_at(app, None)
    }

    /// As [`BeadsLayer::start`], with the registry of hosts and systems in `registry` when given (the knowledge-base
    /// cases keep it for the agent runs that follow; work package 4.2); the test system is created there only once.
    pub(crate) fn start_at(app: &App, registry: Option<PathBuf>) -> R<BeadsLayer> {
        let before = project_state();
        // Outside the repository and outside the home's project tree: the library refuses a root that could hold the owner's data.
        let dir = tempfile::Builder::new().prefix("partnerit-b-").tempdir_in(std::env::temp_dir())?;
        let data_root = dir.path().join("data");
        let reg_dir = registry.unwrap_or_else(|| dir.path().join("registry"));
        std::fs::create_dir_all(&reg_dir)?;
        let bd = VerifiedBd::locate(None).map_err(|e| format!("the bundled bd is not available: {e}"))?;
        let beads = Beads::new(Config::new(&data_root, "partnerit-test-driver"), bd)?;
        let systems = Arc::new(Registry::open(&reg_dir)?);
        let system = match systems.systems().into_iter().find(|s| s.prefix == TEST_PREFIX) {
            Some(s) => s,
            None => systems.create_system(TEST_NAME, TEST_PREFIX, None, "user-test-driver")?,
        };
        partnerit_beads::tool::register_tools(app.host.registry(), beads.clone(), partnerit_systems::AgentRegistry::new(systems.clone()), app.audit.clone(), Some("user-test-driver".into()))
            .map_err(|e| format!("register the bd tool: {e}"))?;
        Ok(BeadsLayer { beads, systems, system_id: system.id, before, data_root, _dir: dir })
    }

    /// The issues of the test system as the database holds them, and whether the project's `.beads` is unchanged.
    pub(crate) fn finish(self) -> Value {
        let issues = match self.beads.existing(Target::system(&self.system_id).expect("uuid")) {
            Ok(Some(db)) => match db.list(&Filter { all: true, ..Default::default() }) {
                Ok(list) => json!({
                    "prefix": db.prefix(),
                    "issues": list.iter().map(|i| json!({
                        "id": i.id, "title": i.title, "status": i.status, "created_by": i.created_by, "labels": i.labels,
                        "description_len": i.description.as_deref().map(str::len),
                    })).collect::<Vec<_>>(),
                }),
                Err(e) => json!({"error": e.to_string()}),
            },
            Ok(None) => json!({"issues": []}),
            Err(e) => json!({"error": e.to_string()}),
        };
        json!({
            "system": TEST_PREFIX, "system_id": self.system_id, "database": issues,
            "project_beads_unchanged": project_state() == self.before, "data_root": self.data_root,
        })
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
    async fn call(&mut self, step: &str, conv: &ConversationId, cli: CliKind, args: Value) -> Value {
        let (text, is_error) = self.app.host.call_tool_direct(conv, cli, "bd", args.as_object().cloned()).await;
        let result: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        self.steps.push(json!({
            "step": step, "conversation": conv.as_str(), "cli": cli.as_str(), "tool": "bd", "arguments": args,
            "is_error": is_error, "result": result,
        }));
        result
    }

    fn note(&mut self, step: &str, result: Value) {
        self.steps.push(json!({"step": step, "is_error": false, "result": result}));
    }
}

/// Driver-only cases through the host's tool calls.
pub(crate) async fn cmd_beads_cases(o: Opts) -> R<()> {
    let app = start_app(&o.state)?;
    let layer = BeadsLayer::start(&app)?;
    let (c1, c2, c3) = (conversation("first"), conversation("second"), conversation("third"));
    let mut cases = Cases { app: &app, steps: Vec::new() };
    let system_dir = layer.data_root.join("systems");
    let exists = || std::fs::read_dir(&system_dir).map(|d| d.count() > 0).unwrap_or(false);

    cases.call("unknown-system", &c1, CliKind::Claude, json!({"system": "nosuch", "args": ["list"]})).await;
    cases.call("disallowed", &c1, CliKind::Claude, json!({"system": TEST_PREFIX, "args": ["sql", "select 1"]})).await;
    cases.call("disallowed-flag", &c1, CliKind::Claude, json!({"system": TEST_PREFIX, "args": ["list", "--db=/tmp/elsewhere"]})).await;
    cases.call("read-before-write", &c1, CliKind::Claude, json!({"system": TEST_PREFIX, "args": ["list"]})).await;
    // Built at run time from parts: the repository holds no secret-shaped literal. Visibly fake.
    let secret = ["API", "_TOKEN", "=fake-not-secret-", "e2e-beads-0001"].concat();
    cases.call("secret", &c1, CliKind::Claude, json!({"system": TEST_PREFIX, "args": ["create", "--title=harmless", format!("--description={secret}")]})).await;
    // The driver's own record does not keep the fake secret either.
    if let Some(step) = cases.steps.last_mut() {
        step["arguments"]["args"][2] = json!("--description=[the fake secret, built at run time]");
    }
    cases.note("database-after-refusals", json!({"exists": exists()}));

    let first = cases.call("first-write", &c1, CliKind::Claude, json!({"system": TEST_PREFIX, "args": ["create", "--title=the first issue", "--type=task"]})).await;
    cases.note("database-after-first-write", json!({"exists": exists(), "first_issue": first["id"]}));

    // Two conversations create ten issues each at the same time.
    let mut tasks = Vec::new();
    for (who, cli) in [(c1.clone(), CliKind::Claude), (c2.clone(), CliKind::Copilot)] {
        let host = app.host.clone();
        tasks.push(tokio::spawn(async move {
            let mut results = Vec::new();
            for i in 0..10 {
                let args = json!({"system": TEST_PREFIX, "args": ["create", format!("--title=issue {i} of {}", cli.as_str())]});
                results.push(host.call_tool_direct(&who, cli, "bd", args.as_object().cloned()).await);
            }
            results
        }));
    }
    let mut errors = 0;
    let mut created = 0;
    for t in tasks {
        for (_, is_error) in t.await? {
            if is_error {
                errors += 1;
            } else {
                created += 1;
            }
        }
    }
    cases.note("concurrent-creates", json!({"created": created, "errors": errors}));
    cases.call("read-by-third", &c3, CliKind::Claude, json!({"system": TEST_PREFIX, "args": ["list", "--limit=0"]})).await;

    // `general` with `host` adds the label.
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:fakehostforbeadscases")?;
    let host = layer.systems.create_host(&Evidence::new("beads-case.example", 22, Some("beads-case"), vec![fp]))?;
    let g = cases.call("general-with-host", &c2, CliKind::Copilot, json!({"system": "general", "host": host.short_id(), "args": ["create", "--title=an issue of no system"]})).await;
    if let Some(id) = g["id"].as_str() {
        cases.call("general-show", &c3, CliKind::Claude, json!({"system": "general", "args": ["show", id]})).await;
    }
    cases.note("host", json!({"short_id": host.short_id()}));

    std::fs::write(o.state.join("beads-cases.json"), serde_json::to_vec_pretty(&cases.steps)?)?;
    let beads = layer.finish();
    app.finish_approvals();
    write_summary(&o.state, &json!({"conversations": [c1.as_str(), c2.as_str(), c3.as_str()], "beads": beads}))
}
