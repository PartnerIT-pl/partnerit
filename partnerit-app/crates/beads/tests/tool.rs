//! The MCP tool `bd` with the real bundled `bd` 1.3.4, called through the host as the test driver does (same checks,
//! same audit records). Every test works in a temporary directory outside the repository; the project's own `.beads` is
//! compared before and after. All values are visibly fake.
//!
//! When the executable has not been fetched, the tests fail with a message that says so; set
//! `PARTNERIT_BEADS_SKIP_WITHOUT_BD=1` to skip them instead.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::SystemTime,
};

use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_beads::{
    tool::{register_tools, register_tools_with, Options},
    Beads, Config, VerifiedBd,
};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, Host, HostConfig, PassThroughRedactor};
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Registry};
use serde_json::{json, Value};

/// One `bd` at a time: each run of the embedded database needs a few hundred MiB.
static GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Snapshot = BTreeMap<String, (bool, u64, Option<SystemTime>)>;
static BASELINE: OnceLock<Snapshot> = OnceLock::new();

fn project_beads() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.beads")
}

/// Names of everything below the project's `.beads`, with size and modification time of everything that is not
/// volatile (the owner's own `bd` writes the Dolt storage files at any time; for those only the names are compared).
fn snapshot(dir: &Path, out: &mut Snapshot) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(e.path()) else { continue };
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

struct Fixture {
    _root: tempfile::TempDir,
    audit_path: PathBuf,
    host: Arc<Host>,
    systems: Arc<Registry>,
    beads: Beads,
    data: PathBuf,
}

fn fixture(options: Option<Options>) -> Option<Fixture> {
    let bd = match VerifiedBd::locate(None) {
        Ok(bd) => bd,
        Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
            eprintln!("SKIPPED: the bundled bd is not available ({e}); run partnerit-app/sidecars/fetch.sh");
            return None;
        }
        Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh (or set PARTNERIT_BEADS_SKIP_WITHOUT_BD=1 to skip)"),
    };
    BASELINE.get_or_init(project_state);
    let root = tempfile::tempdir().unwrap();
    assert!(!root.path().starts_with(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")), "the root must be outside the repository");
    let audit_path = root.path().join("audit.jsonl");
    let audit = Arc::new(
        Writer::open(&audit_path, WriterConfig { device_id: "device-test-bd-tool".into() }, Arc::new(PassThroughRedactor), Arc::new(SystemClock)).unwrap(),
    );
    let host = Host::new(HostConfig { app_version: "0".into(), user_id: Some("user-test".into()) }, audit.clone());
    let data = root.path().join("data");
    let beads = Beads::new(Config::new(&data, "app-test"), bd).unwrap();
    let reg_dir = root.path().join("registry");
    fs::create_dir_all(&reg_dir).unwrap();
    let systems = Arc::new(Registry::open(&reg_dir).unwrap());
    match options {
        None => register_tools(host.registry(), beads.clone(), partnerit_systems::AgentRegistry::new(systems.clone()), audit, Some("user-test".into())),
        Some(o) => register_tools_with(host.registry(), beads.clone(), partnerit_systems::AgentRegistry::new(systems.clone()), audit, Some("user-test".into()), o),
    }
    .unwrap();
    Some(Fixture { _root: root, audit_path, host, systems, beads, data })
}

impl Fixture {
    async fn call(&self, conv: &ConversationId, cli: CliKind, args: Value) -> (String, bool) {
        self.host.call_tool_direct(conv, cli, "bd", args.as_object().cloned()).await
    }

    fn audit(&self) -> Vec<Value> {
        fs::read_to_string(&self.audit_path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn audit_text(&self) -> String {
        fs::read_to_string(&self.audit_path).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert_eq!(&project_state(), BASELINE.get().unwrap(), "the project's .beads changed during the tests");
        }
    }
}

fn conv(n: &str) -> ConversationId {
    ConversationId::native(&format!("conv-bd-tool-{n}")).unwrap()
}

fn fake_host(reg: &Registry, name: &str) -> partnerit_systems::Host {
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{name}")).unwrap();
    reg.create_host(&Evidence::new(&format!("{name}.example"), 22, Some(name), vec![fp])).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tool_serialises_writes_records_the_actor_and_refuses_what_it_must() {
    let _gate = GATE.lock().await;
    let Some(fx) = fixture(None) else { return };
    let system = fx.systems.create_system("Web shop", "web1", &[], "user-test").unwrap();
    let (a, b, c) = (conv("a"), conv("b"), conv("c"));

    // An unknown system lists the known ones; a disallowed subcommand lists the allowed ones.
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "nope", "args": ["list"]})).await;
    assert!(err && text.contains("web1 (Web shop)") && text.contains("`general`"), "{text}");
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["sql", "select 1"]})).await;
    assert!(err && text.contains("not allowed") && text.contains("Allowed subcommands: show"), "{text}");
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["list", "--db=/tmp/x"]})).await;
    assert!(err && text.contains("--db"), "{text}");
    // A wrong parameter name is answered with the expected one (the registry's check).
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"System": "web1", "args": ["list"]})).await;
    assert!(err && text.contains("Did you mean `system`?"), "{text}");
    // A read before the first write: an empty result in the shape of a real one, and none is created by it.
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["list"]})).await;
    assert!(!err && text.starts_with("[]") && text.contains("no issue database yet") && text.contains("first create"), "{text}");
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["count"]})).await;
    assert!(!err && text.contains("\"count\": 0") && text.contains("no issue database yet"), "{text}");
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["count", "--by-status"]})).await;
    assert!(!err && text.contains("\"total\": 0") && text.contains("\"groups\": []"), "{text}");
    for read in [vec!["search", "x"], vec!["ready"], vec!["show", "web1-abc"], vec!["blocked"], vec!["status"]] {
        let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": read})).await;
        assert!(!err && text.contains("no issue database yet"), "{read:?}: {text}");
    }
    assert!(!fx.data.join("systems").join(&system.id).exists(), "a read must not create the database");

    // A secret is refused before anything runs: the rule and the place are named, the text is not.
    let secret = ["API", "_TOKEN", "=fake-not-secret-", "bd-tool-0001"].concat();
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["create", "--title=ok", format!("--description={secret}")]})).await;
    assert!(err && text.contains("secret") && text.contains("rule text.secret.") && text.contains("`args` item 2 (option --description)"), "{text}");
    assert!(!text.contains("fake-not-secret"), "{text}");
    assert!(!fx.data.join("systems").join(&system.id).exists(), "a refused call must not create the database");
    let log = fx.audit_text();
    assert!(!log.contains("fake-not-secret"), "the secret text is in the audit log");
    let secrets: Vec<Value> = fx.audit().into_iter().filter(|r| r["kind"] == "secret_detected").collect();
    assert_eq!(secrets.len(), 1, "{secrets:?}");
    assert!(secrets[0]["data"]["rule"].as_str().unwrap().starts_with("text.secret."));
    assert_eq!(secrets[0]["data"]["route"], "command");
    assert_eq!(secrets[0]["data"]["field"], "args[2]");
    assert_eq!(secrets[0]["conversation"], a.as_str());

    // The first write creates the database with the system's prefix.
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": ["create", "--title=first issue", "--type=task"]})).await;
    assert!(!err, "{text}");
    let first: Value = serde_json::from_str(&text).unwrap();
    assert!(first["id"].as_str().unwrap().starts_with("web1-"), "{text}");
    let meta: Value = serde_json::from_slice(&fs::read(fx.data.join("systems").join(&system.id).join("partnerit-beads.json")).unwrap()).unwrap();
    assert_eq!(meta["prefix"], "web1");

    // Two conversations (two CLIs) create ten issues each at the same time: no error, twenty more issues.
    let mut tasks = Vec::new();
    for (who, cli) in [(a.clone(), CliKind::Claude), (b.clone(), CliKind::Copilot)] {
        let host = fx.host.clone();
        tasks.push(tokio::spawn(async move {
            let mut results = Vec::new();
            for i in 0..10 {
                let args = json!({"system": system_prefix(), "args": ["create", format!("--title={} issue {i}", who.as_str())]});
                results.push(host.call_tool_direct(&who, cli, "bd", args.as_object().cloned()).await);
            }
            results
        }));
    }
    for t in tasks {
        for (text, err) in t.await.unwrap() {
            assert!(!err, "no writer may fail: {text}");
        }
    }
    // A third conversation reads them.
    let (text, err) = fx.call(&c, CliKind::Claude, json!({"system": "web1", "args": ["list", "--limit=0"]})).await;
    assert!(!err, "{text}");
    let issues: Vec<Value> = serde_json::from_str(&text).unwrap();
    assert_eq!(issues.len(), 21, "{text}");
    let actor_a = format!("claude:{}", a.as_str());
    let actor_b = format!("copilot:{}", b.as_str());
    let by = |actor: &str| issues.iter().filter(|i| i["created_by"] == actor).count();
    assert_eq!(by(&actor_a), 11, "ten of conversation a and the first issue");
    assert_eq!(by(&actor_b), 10);

    // `general` with `host` labels the issue; the database is created with the derived prefix.
    let h = fake_host(&fx.systems, "web1host");
    let (text, err) = fx.call(&b, CliKind::Copilot, json!({"system": "general", "host": h.short_id(), "args": ["create", "--title=unassigned", "--labels=network"]})).await;
    assert!(!err, "{text}");
    let g: Value = serde_json::from_str(&text).unwrap();
    assert!(g["id"].as_str().unwrap().starts_with("general-"), "{text}");
    let (text, _) = fx.call(&c, CliKind::Claude, json!({"system": "general", "args": ["show", g["id"].as_str().unwrap()]})).await;
    let shown: Value = serde_json::from_str(&text).unwrap();
    let labels = shown[0]["labels"].to_string();
    assert!(labels.contains(&format!("host:{}", h.short_id())) && labels.contains("network"), "{labels}");
    // `host` is refused for a subcommand that neither labels nor filters, and when unknown (more in the next test).
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "general", "host": h.short_id(), "args": ["close", "x-1"]})).await;
    assert!(err && text.contains("`host` cannot be used with `bd close`: it applies to create and update"), "{text}");
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "general", "host": "00000000", "args": ["create", "--title=x"]})).await;
    assert!(err && text.contains("Known hosts"), "{text}");
    // An area database.
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "area:prod", "args": ["create", "--title=shared by the systems of an area"]})).await;
    assert!(!err && text.contains("areaprod-"), "{text}");

    // The audit: one started and one finished record per call, summaries without text, the secret record by rule only.
    let log = fx.audit();
    let started: Vec<&Value> = log.iter().filter(|r| r["kind"] == "tool_call_started" && r["data"]["tool"] == "bd").collect();
    assert!(started.len() >= 30, "{}", started.len());
    let summaries: String = started.iter().map(|r| r["data"]["arguments_summary"].as_str().unwrap()).collect::<Vec<_>>().join("\n");
    assert!(summaries.contains("\"command\":\"create\"") && summaries.contains("\"text_lengths\""), "{summaries}");
    assert!(!summaries.contains("first issue") && !summaries.contains("fake-not-secret") && !summaries.contains("issue 3"), "{summaries}");
    let finished = |code: &str| log.iter().filter(|r| r["kind"] == "tool_call_finished" && r["data"]["outcome"]["code"] == code).count();
    assert_eq!((finished("unknown_system"), finished("not_allowed"), finished("secret_refused"), finished("no_database")), (1, 2, 1, 0));
    let ok = log.iter().filter(|r| r["kind"] == "tool_call_finished" && r["data"]["outcome"]["status"] == "ok").count();
    assert!(ok >= 30, "{ok}");
    assert!(!fx.audit_text().contains("fake-not-secret"));
    let _ = &fx.beads;
}

fn system_prefix() -> &'static str {
    "web1"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_that_waits_too_long_is_busy_and_changes_nothing() {
    let _gate = GATE.lock().await;
    let options = Options { write_wait: std::time::Duration::from_millis(1), max_output: 64 * 1024 };
    let Some(fx) = fixture(Some(options)) else { return };
    fx.systems.create_system("Busy system", "busy1", &[], "user-test").unwrap();
    let mut tasks = Vec::new();
    for i in 0..4 {
        let host = fx.host.clone();
        tasks.push(tokio::spawn(async move {
            let who = conv(&format!("busy{i}"));
            let args = json!({"system": "busy1", "args": ["create", format!("--title=issue {i}")]});
            host.call_tool_direct(&who, CliKind::Claude, "bd", args.as_object().cloned()).await
        }));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut ok = 0;
    let mut busy = 0;
    for t in tasks {
        let (text, err) = t.await.unwrap();
        if err {
            assert!(text.contains("Try again") && text.contains("nothing was changed"), "{text}");
            busy += 1;
        } else {
            ok += 1;
        }
    }
    assert!(ok >= 1 && busy >= 1, "ok {ok}, busy {busy}");
    // What was reported as done is in the database, nothing else.
    let who = conv("reader");
    let (text, err) = fx.call(&who, CliKind::Claude, json!({"system": "busy1", "args": ["list", "--limit=0", "--json"]})).await;
    // `--json` is not an allowed flag: the library adds it itself.
    assert!(err && text.contains("not allowed"), "{text}");
    let (text, err) = fx.call(&who, CliKind::Claude, json!({"system": "busy1", "args": ["list", "--limit=0"]})).await;
    assert!(!err, "{text}");
    let listed: Vec<Value> = serde_json::from_str(&text).unwrap_or_else(|_| panic!("the list is cut or not JSON: {text}"));
    assert_eq!(listed.len(), ok);
    let finished_busy = fx.audit().iter().filter(|r| r["data"]["outcome"]["code"] == "busy").count();
    assert_eq!(finished_busy, busy);
}

/// An issue of a system is tied to one of its hosts (`host`), an existing one too, and lists are filtered by the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_issue_is_tied_to_a_host_of_its_system_and_lists_are_filtered_by_it() {
    let _gate = GATE.lock().await;
    let Some(fx) = fixture(None) else { return };
    let who = conv("host");
    let shop = fx.systems.create_system("Web shop", "shop", &["retail".to_string()], "user-test").unwrap();
    let other = fx.systems.create_system("Billing", "bill", &[], "user-test").unwrap();
    let (web, db, out) = (fake_host(&fx.systems, "web01"), fake_host(&fx.systems, "db01"), fake_host(&fx.systems, "mail01"));
    for h in [&web, &db] {
        fx.systems.assign(&h.id, &shop.id).unwrap();
    }
    fx.systems.assign(&out.id, &other.id).unwrap();
    let call = |system: &str, host: Option<&str>, args: &[&str]| {
        let mut v = json!({"system": system, "args": args});
        if let Some(h) = host {
            v["host"] = json!(h);
        }
        let (fx, who) = (&fx, &who);
        async move { fx.call(who, CliKind::Claude, v).await }
    };
    let id_of = |text: &str| text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).find(|w| w.starts_with("shop-")).unwrap().to_string();

    // Create: by the short id and by the full one, with labels of its own; and one issue without a host.
    let (text, err) = call("shop", Some(&web.short_id()), &["create", "--title=Renew the certificate", "--labels=tls"]).await;
    assert!(!err, "{text}");
    let first = id_of(&text);
    let (text, err) = call(&shop.id, Some(&db.id), &["create", "--title=Check the backup"]).await;
    assert!(!err, "{text}");
    let second = id_of(&text);
    let (text, err) = call("shop", None, &["create", "--title=Describe the shop"]).await;
    assert!(!err, "{text}");
    let third = id_of(&text);
    let (labels, _) = call("shop", None, &["label", "list", &first]).await;
    assert!(labels.contains(&format!("host:{}", web.short_id())) && labels.contains("tls"), "{labels}");

    // The reads by host, each with the flag bd itself knows.
    for args in [&["list"][..], &["ready"], &["search", "the"]] {
        let (text, err) = call("shop", Some(&web.short_id()), args).await;
        assert!(!err && text.contains(&first) && !text.contains(&second) && !text.contains(&third), "{args:?}: {text}");
    }
    // By its name, in any letter case.
    let (text, err) = call("shop", Some("WEB01"), &["list"]).await;
    assert!(!err && text.contains(&first) && !text.contains(&second), "{text}");
    let (text, err) = call("shop", Some(&web.short_id()), &["count"]).await;
    assert!(!err && text.contains('1'), "{text}");

    // An existing issue gets the host with `update`, together with what else the update changes.
    let (text, err) = call("shop", Some(&web.short_id()), &["update", &third, "--priority=1"]).await;
    assert!(!err, "{text}");
    let (text, _) = call("shop", Some(&web.short_id()), &["list"]).await;
    assert!(text.contains(&first) && text.contains(&third) && !text.contains(&second), "{text}");

    // A host outside the system: refused on both writes with the system's hosts and the way to place it; nothing changes.
    for args in [&["create", "--title=Not here"][..], &["update", &second]] {
        let (text, err) = call("shop", Some(&out.short_id()), args).await;
        assert!(err && text.contains("so no issue there can be tied to it"), "{text}");
        for part in ["web01", "db01", "kb_add_host", &format!("\"host\": \"{}\"", out.short_id()), "\"system\": \"shop\""] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }
    let (text, _) = call("shop", None, &["list"]).await;
    assert!(!text.contains("Not here"), "{text}");
    let (text, err) = call("shop", Some("00000000"), &["update", &first]).await;
    assert!(err && text.contains("There is no host") && text.contains("kb_add_host"), "{text}");

    // An area takes the hosts of its systems; `general` takes every host, as before.
    let (text, err) = call("area:retail", Some(&web.short_id()), &["create", "--title=Shared"]).await;
    assert!(!err, "{text}");
    let (text, err) = call("area:retail", Some(&out.short_id()), &["create", "--title=Shared"]).await;
    assert!(err && text.contains("so no issue there can be tied to it"), "{text}");
    let (text, err) = call("general", Some(&out.short_id()), &["create", "--title=Anywhere"]).await;
    assert!(!err, "{text}");

    // The host leaves the system: its issues are still found by it, and no new one can be tied to it.
    fx.systems.unassign(&web.id, &shop.id).unwrap();
    let (text, err) = call("shop", Some(&web.short_id()), &["list"]).await;
    assert!(!err && text.contains(&first), "{text}");
    let (_, err) = call("shop", Some(&web.short_id()), &["create", "--title=Too late"]).await;
    assert!(err);
}

/// An agent in a workspace: its systems, its groups and its hosts; everything else is answered like something that does not
/// exist, and `general` is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_in_a_workspace_reaches_only_the_databases_of_it() {
    let _gate = GATE.lock().await;
    let Some(fx) = fixture(None) else { return };
    let (me, free) = (conv("inside"), conv("free"));
    let ws = fx.systems.create_workspace("Alpha", None, "user-test").unwrap();
    let shop = fx.systems.create_system("Alpha shop", "shop", &["mixed".to_string()], "user-test").unwrap();
    let mail = fx.systems.create_system("Alpha mail", "mail", &["own".to_string()], "user-test").unwrap();
    let other = fx.systems.create_system("Bravomk bank", "bravomk", &["mixed".to_string()], "user-test").unwrap();
    for s in [&shop, &mail] {
        fx.systems.set_system_workspace(&s.id, Some(&ws.id)).unwrap();
    }
    let (web, db) = (fake_host(&fx.systems, "web01"), fake_host(&fx.systems, "bravomk-db"));
    fx.systems.assign(&web.id, &shop.id).unwrap();
    fx.systems.assign(&db.id, &other.id).unwrap();
    fx.host.register_launch_in(&me, CliKind::Claude, Some(ws.id.clone())).unwrap();
    let call = |who, system: &str, host: Option<String>, args: &[&str]| {
        let mut v = json!({"system": system, "args": args});
        if let Some(h) = host {
            v["host"] = json!(h);
        }
        let fx = &fx;
        async move { fx.call(who, CliKind::Claude, v).await }
    };
    for (system, title) in [("bravomk", "Close the ledger"), ("general", "Ask somebody"), ("area:mixed", "Share the contract")] {
        let (text, err) = call(&free, system, None, &["create", &format!("--title={title}")]).await;
        assert!(!err, "{text}");
    }
    let (text, err) = call(&me, "shop", Some(web.short_id()), &["create", "--title=Renew the certificate"]).await;
    assert!(!err, "{text}");
    let (text, err) = call(&me, "area:own", None, &["create", "--title=Choose an owner"]).await;
    assert!(!err, "{text}");

    for (system, says) in [("general", "`general` is closed"), ("GENERAL", "`general` is closed"), ("area:mixed", "There is no area \"mixed\""), ("area:nothing", "There is no area \"nothing\""), ("bravomk", "There is no system"), (other.id.as_str(), "There is no system"), ("nothing", "There is no system")] {
        for args in [&["list"][..], &["create", "--title=x"]] {
            let (text, err) = call(&me, system, None, args).await;
            assert!(err && text.starts_with(says), "{system}: {text}");
            assert!(!text.contains("Bravomk") && !text.contains("area:"), "{text}");
        }
    }
    let (text, err) = call(&me, "shop", Some(db.short_id()), &["list"]).await;
    assert!(err && text.starts_with("There is no host") && !text.contains("bravomk") && text.contains("web01"), "{text}");
    // Permitted for the conversation: it may be used, and it still has no place in a system of the workspace.
    assert!(fx.host.launches().grant(&me, std::slice::from_ref(&db.id)));
    let (text, err) = call(&me, "shop", Some(db.short_id()), &["create", "--title=x"]).await;
    assert!(err && text.contains("The person places it") && !text.contains("Bravomk bank"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prefix_used_by_two_systems_is_refused_with_both_and_the_id_names_one() {
    let _gate = GATE.lock().await;
    let Some(fx) = fixture(None) else { return };
    // Two systems with one name and prefix in two workspaces, each with its own issue database.
    let (w1, w2) = (fx.systems.create_workspace("Client X", None, "user-test").unwrap(), fx.systems.create_workspace("Client Y", None, "user-test").unwrap());
    let one = fx.systems.create_system("Alder", "alder", &[], "user-test").unwrap();
    fx.systems.set_system_workspace(&one.id, Some(&w1.id)).unwrap();
    let two = fx.systems.create_system("Alder", "alder", &[], "user-test").unwrap();
    fx.systems.set_system_workspace(&two.id, Some(&w2.id)).unwrap();
    let a = conv("amb");
    // An agent without a workspace that names the prefix is refused with both, and nothing is created.
    let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "alder", "args": ["create", "--title=x"]})).await;
    assert!(err && text.contains("2 systems") && text.contains(&one.id) && text.contains(&two.id) && text.contains("Client X") && text.contains("Client Y"), "{text}");
    assert!(!fx.data.join("systems").join(&one.id).exists() && !fx.data.join("systems").join(&two.id).exists());
    // The id names one; both work and do not mix.
    for (id, title) in [(&one.id, "issue of x"), (&two.id, "issue of y")] {
        let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": id, "args": ["create", format!("--title={title}")]})).await;
        assert!(!err, "{text}");
        assert!(serde_json::from_str::<Value>(&text).unwrap()["id"].as_str().unwrap().starts_with("alder-"));
    }
    for (id, title, other) in [(&one.id, "issue of x", "issue of y"), (&two.id, "issue of y", "issue of x")] {
        let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": id, "args": ["list", "--limit=0"]})).await;
        assert!(!err && text.contains(title) && !text.contains(other), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_identifier_leads_to_the_issue_after_a_rename_or_a_move_and_leaks_nothing() {
    use partnerit_beads::{MovePlan, MoveSteps, Target};
    struct Nothing;
    impl MoveSteps for Nothing {
        fn switched(&self, _: &Value) -> bool {
            false
        }
        fn switch(&self, _: &Value) -> Result<(), String> {
            Ok(())
        }
        fn carry_over(&self, _: &Value) -> Result<(), String> {
            Ok(())
        }
    }
    let _gate = GATE.lock().await;
    let Some(fx) = fixture(None) else { return };
    let (w1, w2) = (fx.systems.create_workspace("Client X", None, "user-test").unwrap(), fx.systems.create_workspace("Client Y", None, "user-test").unwrap());
    let one = fx.systems.create_system("Alder", "alder", &[], "user-test").unwrap();
    fx.systems.set_system_workspace(&one.id, Some(&w1.id)).unwrap();
    let two = fx.systems.create_system("Birch", "birch", &[], "user-test").unwrap();
    fx.systems.set_system_workspace(&two.id, Some(&w2.id)).unwrap();
    let (inside, free) = (conv("former-inside"), conv("former-free"));
    fx.host.register_launch_in(&inside, CliKind::Claude, Some(w1.id.clone())).unwrap();
    let (text, err) = fx.call(&free, CliKind::Claude, json!({"system": one.id, "args": ["create", "--title=to find again"]})).await;
    assert!(!err, "{text}");
    let old_id = serde_json::from_str::<Value>(&text).unwrap()["id"].as_str().unwrap().to_string();
    let hash = old_id.strip_prefix("alder-").unwrap().to_string();

    // A rename: the registry and the database change together; the old id and the old prefix still work.
    fx.systems.edit_system(&one.id, &partnerit_systems::SystemEdit { prefix: Some("elder".into()), ..Default::default() }).unwrap();
    fx.beads.existing(Target::system(&one.id).unwrap()).unwrap().unwrap().rename_prefix("elder").unwrap();
    for system in ["elder", "alder"] {
        let (text, err) = fx.call(&inside, CliKind::Claude, json!({"system": system, "args": ["show", &old_id]})).await;
        assert!(!err && text.contains("to find again") && text.contains(&format!("the issue {old_id} is now elder-{hash}")), "{system}: {text}");
    }
    let (text, err) = fx.call(&inside, CliKind::Claude, json!({"system": "elder", "args": ["note", &old_id, "written with the old id"]})).await;
    assert!(!err, "{text}");
    let (text, _) = fx.call(&inside, CliKind::Claude, json!({"system": "elder", "args": ["show", &format!("elder-{hash}")]})).await;
    assert!(text.contains("written with the old id") && !text.contains("is now"), "{text}");

    // A move into a system of another workspace: the one who cannot see it is only told that the issue left.
    let new_id = format!("elder-{hash}");
    let plan = MovePlan { from: Target::system(&one.id).unwrap(), to: Target::system(&two.id).unwrap(), to_prefix: "birch".into(), ids: vec![new_id.clone()], payload: json!({}), stop_after: None };
    fx.beads.move_issues(&plan, &Nothing).unwrap();
    let (text, err) = fx.call(&inside, CliKind::Claude, json!({"system": "elder", "args": ["show", &old_id]})).await;
    assert!(err && text.contains("moved out of this workspace") && !text.contains("birch") && !text.contains("Birch") && !text.contains("Client Y"), "{text}");
    // One that sees both reads and writes with the old id, and is told the new one.
    let (text, err) = fx.call(&free, CliKind::Claude, json!({"system": "elder", "args": ["show", &old_id]})).await;
    assert!(!err && text.contains("to find again") && text.contains(&format!("is now birch-{hash}")), "{text}");
    let (text, err) = fx.call(&free, CliKind::Claude, json!({"system": two.id, "args": ["close", &format!("birch-{hash}"), "--reason=done"]})).await;
    assert!(!err, "direct: {text}");
    let (text, err) = fx.call(&free, CliKind::Claude, json!({"system": "elder", "args": ["reopen", &old_id]})).await;
    assert!(!err && text.contains(&format!("is now birch-{hash}")), "{text}");
}

/// `unclaim` (also written `update <id> --unclaim`), `--force`, and the failed close: reproduced on a temporary database with
/// the real `bd`. A `bd` refusal of a close (open children, a blocker, a claim of another actor) says what to do, and
/// `--force` is accepted where `bd` has it. Long reasons with newlines, quotes and Polish letters close without trouble.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unclaim_force_and_a_refused_close_work_and_say_what_to_do() {
    let _gate = GATE.lock().await;
    let Some(fx) = fixture(None) else { return };
    fx.systems.create_system("Web shop", "web1", &[], "user-test").unwrap();
    let (a, b) = (conv("force-a"), conv("force-b"));
    let create = |args: Vec<String>| {
        let fx = &fx;
        let a = a.clone();
        async move {
            let mut argv = vec!["create".to_string()];
            argv.extend(args);
            let (text, err) = fx.call(&a, CliKind::Claude, json!({"system": "web1", "args": argv})).await;
            assert!(!err, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()["id"].as_str().unwrap().to_string()
        }
    };
    let run = |who: &ConversationId, args: Value| {
        let (fx, who) = (&fx, who.clone());
        async move { fx.call(&who, CliKind::Claude, json!({"system": "web1", "args": args})).await }
    };

    // A long reason with newlines, quotes, a backtick, a dollar sign and Polish letters closes the issue.
    let plain = create(vec!["--title=plain".into()]).await;
    let long = format!("{}\n`code` $HOME \"quoted\" 'single' = - leading dash inside", "Zażółć gęślą jaźń. ".repeat(60));
    assert!(long.len() > 869);
    let (text, err) = run(&a, json!(["close", plain, format!("--reason={long}")])).await;
    assert!(!err && text.contains("\"status\": \"closed\""), "{text}");
    // An issue that is closed already closes again without an error.
    let (text, err) = run(&a, json!(["close", plain, "--reason=again"])).await;
    assert!(!err, "{text}");

    // Open children: bd refuses; the message says what to do; --force closes.
    let parent = create(vec!["--title=parent".into(), "--type=epic".into()]).await;
    let _child = create(vec!["--title=child".into(), format!("--parent={parent}")]).await;
    let (text, err) = run(&a, json!(["close", parent, "--reason=done"])).await;
    assert!(err, "{text}");
    assert!(text.contains("open child") && text.contains("close them first") && text.contains("--force") && text.contains("Nothing was changed"), "{text}");
    let (text, err) = run(&a, json!(["close", parent, "--force", "--reason=done anyway"])).await;
    assert!(!err && text.contains("\"status\": \"closed\""), "{text}");

    // A blocker: close the blocked issue is refused, with the hint.
    let blocker = create(vec!["--title=blocker".into()]).await;
    let blocked = create(vec!["--title=blocked".into()]).await;
    let (text, err) = run(&a, json!(["dep", "add", blocked, blocker])).await;
    assert!(!err, "{text}");
    let (text, err) = run(&a, json!(["close", blocked, "-r", "done"])).await;
    assert!(err && text.contains("blocked by") && text.contains("--force"), "{text}");
    let (text, err) = run(&a, json!(["close", blocked, "-f", "-r", "done"])).await;
    assert!(!err, "{text}");

    // A claim of another conversation: close and unclaim are refused with the hint; --force passes.
    let mine = create(vec!["--title=claimed".into()]).await;
    let (text, err) = run(&b, json!(["update", mine, "--claim"])).await;
    assert!(!err, "{text}");
    let (text, err) = run(&a, json!(["close", mine, "--reason=x"])).await;
    assert!(err && text.contains("claimed by") || text.contains("assignee is"), "{text}");
    assert!(text.contains("Another actor holds the claim") && text.contains("--force"), "{text}");
    let (text, err) = run(&a, json!(["unclaim", mine])).await;
    assert!(err && text.contains("Another actor holds the claim"), "{text}");
    // The holder gives it back, in both spellings.
    let (text, err) = run(&b, json!(["unclaim", mine])).await;
    assert!(!err, "{text}");
    let (text, err) = run(&b, json!(["update", mine, "--claim"])).await;
    assert!(!err, "{text}");
    let (text, err) = run(&b, json!(["update", mine, "--unclaim"])).await;
    assert!(!err, "{text}");
    let (text, _) = run(&b, json!(["show", mine])).await;
    assert!(text.contains("\"status\": \"open\""), "{text}");
    // Another actor's claim is released with --force.
    let (_, err) = run(&b, json!(["update", mine, "--claim"])).await;
    assert!(!err);
    let (text, err) = run(&a, json!(["unclaim", mine, "--force"])).await;
    assert!(!err, "{text}");

    // --force stays refused where bd does not have it or it would override the prefix check.
    let (text, err) = run(&a, json!(["create", "--title=x", "--force"])).await;
    assert!(err && text.contains("not_allowed") || text.contains("not allowed"), "{text}");

    // The audit records `unclaim` as such, also when it was written as an update, and no text.
    let log = fx.audit();
    // The reason of each refusal of `bd` is its code there (job-s18g).
    let finished = |code: &str| log.iter().filter(|r| r["kind"] == "tool_call_finished" && r["data"]["outcome"]["code"] == code).count();
    assert_eq!((finished("open_children"), finished("issue_blocked"), finished("issue_claimed"), finished("bd_failed")), (1, 1, 2, 0));
    let summaries: Vec<String> = log
        .iter()
        .filter(|r| r["kind"] == "tool_call_started" && r["data"]["tool"] == "bd")
        .map(|r| r["data"]["arguments_summary"].as_str().unwrap().to_string())
        .collect();
    assert!(summaries.iter().filter(|s| s.contains("\"command\":\"unclaim\"")).count() >= 4, "{summaries:?}");
    assert!(summaries.iter().any(|s| s.contains("\"command\":\"close\"") && s.contains("\"force\"")), "{summaries:?}");
    assert!(!fx.audit_text().contains("Zażółć"));
}
