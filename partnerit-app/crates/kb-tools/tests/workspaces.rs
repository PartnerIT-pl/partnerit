//! What an agent started in a workspace learns (design `workspaces`, section 5): nothing of the systems, hosts, notes,
//! issues, clusters and accounts outside it, from any tool that answers from the registry or the knowledge base.
//!
//! The registry of these tests holds the workspace `Alpha` (the agent's), the workspace `Bravomk` and records without a
//! workspace. Everything outside `Alpha` has one of the words of [`MARKS`] in its names, notes, facts and issues, so a leak is
//! a word in an answer. The programs `kubectl` and `aws` are fake, and all names and addresses are fake.
#![cfg(unix)]

#[path = "../../ssh/tests/common/mod.rs"]
mod common;
mod kube_world;

use std::sync::{Arc, Mutex};

use common::*;
use kube_world::*;
use partnerit_beads::VerifiedBd;
use partnerit_classify::Dialect;
use partnerit_identity::ConversationId;
use partnerit_kb::{NoteInput, NoteKind, Target};
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{Asker, AwsSetup, ClusterGuide, ClusterRequest, ProfileLink};
use partnerit_mcp::{CliKind, ClusterKnowledge, LaunchScope, Reach};
use partnerit_ssh::askpass::PromptKind;
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Host, PlacementScope, System, Workspace};
use partnerit_tool_common::workspace::{Address, GateFuture, GateOutcome, GateRefusal, WorkspaceGate};
use serde_json::{json, Value};

/// The words of everything outside the workspace.
const MARKS: &[&str] = &["bravomk", "nomark", "198.51.100.", "444455556666"];
const HOW: &str = "Listed in the inventory of the test.";
const AWS: &str = r#"#!/bin/sh
F=@DIR@
echo "aws $*" >> "$F/log"
a="$1 $2"; p=; r=
while [ $# -gt 0 ]; do case "$1" in --profile) p=$2;; --region) r=$2;; esac; shift; done
case $p in bravomk*|other*) n=444455556666; alias=bravomk-account ;; *) n=111122223333; alias=alpha-account ;; esac
case "$a" in
  "sts get-caller-identity") printf '{"UserId":"AROAFAKEFAKE:alice@example.test","Account":"%s","Arn":"arn:aws:sts::%s:assumed-role/ReadOnly/alice@example.test"}' "$n" "$n" ;;
  "iam list-account-aliases") printf '{"AccountAliases":["%s"]}' "$alias" ;;
  "eks list-clusters") printf '{"names":[],"next":null}' ;;
  "resourcegroupstaggingapi get-resources") printf '{"arns":["arn:aws:rds:%s:%s:db:%s-main"],"next":null}' "$r" "$n" "$p" ;;
  *) exit 252 ;;
esac
"#;
const PROFILES: &str = "[profile alpha-prof]\nregion = eu-central-1\ncredential_process = /opt/helper\n\n[profile bravomk-prof]\nregion = eu-north-1\ncredential_process = /opt/helper\n\n[profile other-prof]\nregion = eu-north-1\ncredential_process = /opt/helper\n";

/// The person at the gate: says yes or no, and keeps what was asked.
struct Person {
    host: Arc<partnerit_mcp::Host>,
    yes: Mutex<bool>,
    asked: Mutex<Vec<(String, Vec<String>)>>,
}

impl Person {
    fn says(&self, yes: bool) {
        *self.yes.lock().unwrap() = yes;
    }

    fn asked(&self) -> Vec<(String, Vec<String>)> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

impl WorkspaceGate for Person {
    fn before_connect(&self, _: &ConversationId, _: &[Address], _: &str) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    fn identified(&self, _: &ConversationId, _: &str, _: &str) -> GateFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    fn usable(&self, _: &ConversationId, _: &str, session: &str) -> bool {
        !session.contains("bravomk")
    }

    fn records(&self, who: &ConversationId, protocol: &str, records: &[String]) -> GateFuture<'_> {
        self.asked.lock().unwrap().push((protocol.into(), records.to_vec()));
        let yes = *self.yes.lock().unwrap();
        if yes {
            self.host.launches().grant(who, records);
        }
        Box::pin(async move { if yes { Ok(()) } else { Err(GateRefusal { outcome: GateOutcome::Refused, message: "The person said no. Do not try another way.".into() }) } })
    }
}

struct Two {
    w: World,
    person: Arc<Person>,
    alpha: System,
    bravo: System,
    nowhere: System,
    /// The agent's workspace.
    a: Workspace,
    web: Host,
    /// Only in the other workspace, and only in none.
    db: Host,
    /// In a system of each workspace.
    shared: Host,
    /// What only records outside have: their identifiers.
    ids: Vec<String>,
}

/// The agent in the workspace `Alpha`, and one without a workspace.
fn inside() -> ConversationId {
    conv(91)
}
fn free() -> ConversationId {
    conv(92)
}

fn machine(w: &World, name: &str, address: &str) -> Host {
    let key = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{name}")).unwrap();
    w.systems.create_host(&Evidence::new(address, 22, Some(name), vec![key])).unwrap()
}

fn bundled_bd() -> Option<VerifiedBd> {
    match VerifiedBd::locate(None) {
        Ok(bd) => Some(bd),
        Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
            eprintln!("SKIPPED: the bundled bd is not available ({e})");
            None
        }
        Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh"),
    }
}

impl Two {
    async fn new(bd: Option<VerifiedBd>) -> Two {
        let with_bd = bd.is_some();
        let w = world_with(bd).await;
        w.config(FILE, &[("alpha-ctx", A), ("bravomk-ctx", B), ("free-ctx", "https://free.example.test:6443"), ("other-ctx", B)]);
        std::fs::write(w.path("clusters/a.example.test/shop"), "web").unwrap();
        std::fs::write(w.path("clusters/a.example.test/mail"), "bravomk-api").unwrap();
        w.start();
        let program = w.path("aws");
        common::executable::write_executable(&program, &AWS.replace("@DIR@", &w.dir.path().display().to_string()));
        std::fs::create_dir_all(w.path("home/.aws")).unwrap();
        std::fs::write(w.path("home/.aws/config"), PROFILES).unwrap();
        let env = partnerit_kb::aws::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
        w.layer.set_aws(AwsSetup { program: LocalProgram { program: program.into(), env, directory: Some(w.path("home")) }, config_file: Some(w.path("home/.aws/config")), credentials_file: None, home: Some(w.path("home")) });

        let user = "partnerit-test-user";
        let a = w.systems.create_workspace("Alpha", None, user).unwrap();
        let b = w.systems.create_workspace("Bravomk", None, user).unwrap();
        // `mixed` is a group with a system of each workspace, `own` one of the agent's workspace alone.
        let alpha = w.systems.create_system("Alpha shop", "alpha", &["mixed".to_string()], user).unwrap();
        let own = w.systems.create_system("Alpha mail", "alpham", &["own".to_string()], user).unwrap();
        let bravo = w.systems.create_system("Bravomk bank", "bravomk", &["mixed".to_string()], user).unwrap();
        let nowhere = w.systems.create_system("Nomark depot", "nomark", &[], user).unwrap();
        for (s, ws) in [(&alpha, &a), (&own, &a), (&bravo, &b)] {
            w.systems.set_system_workspace(&s.id, Some(&ws.id)).unwrap();
        }
        let web = machine(&w, "alpha-web", "192.0.2.10");
        let db = machine(&w, "bravomk-db", "198.51.100.77");
        let depot = machine(&w, "nomark-box", "198.51.100.88");
        let shared = machine(&w, "gateway", "192.0.2.20");
        for (h, s) in [(&web, &alpha), (&db, &bravo), (&depot, &nowhere), (&shared, &bravo), (&shared, &alpha)] {
            w.systems.assign(&h.id, &s.id).unwrap();
        }
        let person = Arc::new(Person { host: w.host.clone(), yes: Mutex::new(false), asked: Mutex::default() });
        assert!(w.layer.set_workspace_gate(person.clone()));
        let launches = w.host.clone();
        assert!(w.layer.set_launch_scopes(Arc::new(move |who| launches.launches().scope(who))));
        w.host.register_launch_in(&inside(), CliKind::Claude, Some(a.id.clone())).unwrap();

        // The clusters: `a` belongs to a system of each workspace, `b` only to the other one. The accounts likewise apart.
        let ca = w.link("alpha-ctx").await.unwrap().record;
        let cb = w.link("bravomk-ctx").await.unwrap().record;
        w.systems.place(&ca.id, &alpha.id, &PlacementScope::namespaces(["shop"])).unwrap();
        w.systems.place(&ca.id, &bravo.id, &PlacementScope::namespaces(["mail"])).unwrap();
        w.systems.place(&cb.id, &bravo.id, &PlacementScope::default()).unwrap();
        w.layer.collect_cluster(Asker::Person, &ca.id, &ClusterRequest::default()).await.unwrap();
        let mut accounts = Vec::new();
        for (p, s) in [("alpha-prof", &alpha), ("bravomk-prof", &bravo)] {
            let r = w.layer.link_profile(Asker::Person, &ProfileLink { profile: p, ..ProfileLink::default() }).await.unwrap().record;
            w.systems.place(&r.id, &s.id, &PlacementScope { regions: vec!["eu-central-1".into()], ..PlacementScope::default() }).unwrap();
            accounts.push(r);
        }

        let t = Two { ids: vec![bravo.id.clone(), nowhere.id.clone(), b.id.clone(), db.id.clone(), db.short_id(), depot.id.clone(), depot.short_id(), cb.id.clone(), cb.short_id(), accounts[1].id.clone()], w, person, alpha, bravo, nowhere, a, web, db, shared };
        // Notes, facts and issues, written by an agent without a workspace and by nobody asked.
        let note = |text: &str| json!({"kind": "observation", "text": text, "basis": HOW});
        let at = |mut v: Value, k: &str, x: &str| {
            v[k] = json!(x);
            v
        };
        for (k, x, text) in [
            ("system", "alpha", "The alpha front end is restarted on Mondays."),
            ("system", "bravomk", "The bravomk ledger closes on Fridays."),
            ("system", "nomark", "The nomark depot is empty."),
            ("host", t.db.id.as_str(), "The bravomk disk is slow."),
        ] {
            t.ok(&free(), "kb_note", at(note(text), k, x)).await;
        }
        for (group, text) in [("mixed", "The bravomk and the shop share a contract."), ("own", "The alpha mail group has one owner.")] {
            t.w.kb.add_note(&Target::area(group).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: text.into(), basis: HOW.into(), author: user.into(), refs: Vec::new() }).unwrap();
        }
        t.ok(&free(), "kb_note", at(at(note("The gateway forwards bravomk traffic on port 8443."), "host", &t.shared.id), "system", "bravomk")).await;
        t.ok(&free(), "kb_note", at(at(note("The gateway serves the alpha shop too."), "host", &t.shared.id), "system", "alpha")).await;
        for (host, system, value) in [(&t.db, None, "bravomk database"), (&t.web, None, "alpha front end"), (&t.shared, None, "gateway"), (&t.shared, Some("bravomk"), "bravomk tunnel"), (&t.shared, Some("alpha"), "alpha tunnel")] {
            let subject = if system.is_some() { "network" } else { "role" };
            let mut v = json!({"host": host.id, "subject": subject, "value": value, "basis": HOW, "protocol": "other"});
            if let Some(s) = system {
                v["system"] = json!(s);
            }
            t.ok(&free(), "kb_fact", v).await;
        }
        if with_bd {
            for (system, host, title) in [("alpha", Some(&t.web), "Renew the alpha certificate"), ("alpha", Some(&t.shared), "Patch the alpha gateway"), ("bravomk", Some(&t.shared), "Patch the bravomk gateway"), ("bravomk", None, "Close the bravomk ledger"), ("general", Some(&t.web), "Ask about the nomark rack"), ("area:mixed", None, "Share the bravomk contract")] {
                let mut v = json!({"system": system, "args": ["create", format!("--title={title}"), "--type=task"]});
                if let Some(h) = host {
                    v["host"] = json!(h.short_id());
                }
                let (text, e) = t.call(&free(), "bd", v).await;
                assert!(!e, "{text}");
            }
        }
        assert!(t.person.asked().is_empty(), "nobody is asked for an agent without a workspace");
        t.w.commands();
        t
    }

    async fn call(&self, who: &ConversationId, tool: &str, args: Value) -> (String, bool) {
        self.w.host.call_tool_direct(who, CliKind::Claude, tool, args.as_object().cloned()).await
    }

    async fn ok(&self, who: &ConversationId, tool: &str, args: Value) -> Value {
        let (text, e) = self.call(who, tool, args.clone()).await;
        assert!(!e, "{tool} {args}: {text}");
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    }

    async fn refused(&self, who: &ConversationId, tool: &str, args: Value, code: &str) -> String {
        let (text, e) = self.call(who, tool, args.clone()).await;
        // The text of `bd` has no code; the audit log has it.
        assert!(e && (tool == "bd" || text.starts_with(&format!("{code}: "))), "{tool} {args}: expected {code}, got {text}");
        text
    }

    /// Fails when the text has something from outside the workspace.
    fn clean(&self, what: &str, text: &str) {
        let t = text.to_lowercase();
        for m in MARKS.iter().copied().chain(self.ids.iter().map(String::as_str)) {
            assert!(!t.contains(m), "{what} names {m:?}: {text}");
        }
    }

    fn scope(&self) -> LaunchScope {
        self.w.host.launches().scope(&inside())
    }
}

/// Every tool with the reach `Registry`, called from the workspace `Alpha` in every form that answers or refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_registry_tool_tells_what_is_outside_the_workspace() {
    let Some(bd) = bundled_bd() else { return };
    let t = Two::new(Some(bd)).await;
    let me = inside();
    let mut called: Vec<&str> = Vec::new();

    // What is in the workspace is answered, without the rest. `true`: the call succeeds.
    let calls: Vec<(&str, Value, bool)> = vec![
        ("kb_system", json!({"system": "alpha"}), true),
        ("kb_system", json!({"system": t.alpha.id}), true),
        ("kb_system", json!({"host": t.web.id}), true),
        ("kb_system", json!({"host": t.shared.id}), true),
        ("kb_system", json!({"host": "alpha-ctx"}), true),
        ("kb_system", json!({}), false),
        ("kb_search", json!({"query": "gateway"}), true),
        ("kb_search", json!({"query": "bravo*"}), true),
        ("kb_search", json!({"query": "depot ledger contract disk"}), true),
        ("kb_search", json!({"query": "ledger", "system": "alpha"}), true),
        ("kb_search", json!({"query": "traffic", "host": t.shared.id}), true),
        ("kb_note", json!({"system": "alpha", "kind": "observation", "text": "The shop sells tea.", "basis": HOW}), true),
        ("kb_note", json!({"host": t.shared.id, "kind": "observation", "text": "It has two disks.", "basis": HOW, "system": "alpha"}), true),
        ("kb_note", json!({"host": t.shared.id, "kind": "observation", "text": "It has two fans.", "basis": HOW}), true),
        ("kb_search", json!({"query": "owner"}), true),
        ("kb_system", json!({"system": "alpham"}), true),
        ("kb_fact", json!({"host": t.shared.id, "subject": "hardware", "value": "R7", "basis": HOW, "protocol": "other"}), true),
        ("kb_fact", json!({"host": t.web.id, "subject": "hardware", "value": "R8", "basis": HOW, "protocol": "other"}), true),
        ("kb_retract", json!({"host": t.shared.id, "key": "nothing", "why": HOW}), false),
        ("kb_retract", json!({"host": t.shared.id, "entry": "access.web[https-443]", "why": HOW}), false),
        ("kb_retract", json!({"host": t.shared.id, "note": "nothing", "why": HOW}), false),
        ("kb_retract", json!({"system": "alpha", "note": "nothing", "why": HOW}), false),
        ("kb_retract", json!({"host": t.web.id, "key": "nothing", "why": HOW}), false),
        ("kb_targets", json!({}), true),
        ("kb_targets", json!({"verify": "alpha-ctx"}), true),
        ("kb_targets", json!({"verify": "alpha-prof"}), true),
        ("kb_targets", json!({"verify": "free-ctx"}), false),
        ("kb_targets", json!({"verify": "nothing-like-it"}), false),
        ("kb_set_scope", json!({"system": "alpha", "cluster": "alpha-ctx", "namespaces": ["shop-jobs"], "how": HOW}), true),
        // Another system has this namespace, and others the rest of the cluster.
        ("kb_set_scope", json!({"system": "alpha", "cluster": "alpha-ctx", "namespaces": ["mail"], "how": HOW}), true),
        ("kb_set_scope", json!({"system": "alpham", "cluster": "alpha-ctx", "whole_cluster": true, "how": HOW}), false),
        ("kb_set_scope", json!({"system": "alpha", "cluster": "nothing", "namespaces": ["x"], "how": HOW}), false),
        ("kb_set_scope", json!({"system": "alpha", "account": "nothing", "regions": ["eu-central-1"], "how": HOW}), false),
        ("kb_set_scope", json!({"system": "nothing", "cluster": "alpha-ctx", "namespaces": ["x"], "how": HOW}), false),
        ("kb_add_system", json!({"name": "Alpha lab", "prefix": "alphal", "why": HOW}), true),
        ("kb_add_system", json!({"name": "Alpha shop", "prefix": "alpha2", "why": HOW}), false),
        ("kb_add_system", json!({"name": "Alpha other", "prefix": "alpha", "why": HOW}), false),
        ("kb_add_host", json!({"address": "192.0.2.30", "port": 22, "machine_name": "alpha-new", "system": "alpha", "how": HOW}), true),
        ("kb_add_host", json!({"host": t.shared.id, "system": "alphal", "how": HOW}), true),
        ("kb_add_host", json!({"address": "192.0.2.20", "port": 22, "how": HOW}), true),
        ("kb_merge_hosts", json!({"keep": t.shared.id, "absorb": t.web.id, "how": HOW}), false),
        ("kb_merge_hosts", json!({"keep": t.shared.id, "absorb": "alpha-new", "how": HOW}), false),
        ("kb_merge_hosts", json!({"keep": t.shared.id, "absorb": "nothing", "how": HOW}), false),
        ("bd", json!({"system": "alpha", "args": ["list"]}), true),
        ("bd", json!({"system": "alpha", "args": ["list"], "host": t.shared.short_id()}), true),
        ("bd", json!({"system": "area:own", "args": ["create", "--title=Choose an owner", "--type=task"]}), true),
        ("bd", json!({"system": "general", "args": ["list"]}), false),
        ("bd", json!({"system": "nothing", "args": ["list"]}), false),
        ("bd", json!({"system": "alpha", "args": ["list"], "host": "nothing"}), false),
        ("bd", json!({"system": "alphal", "args": ["create", "--title=x", "--type=task"], "host": t.web.short_id()}), false),
    ];
    for (tool, args, succeeds) in calls {
        called.push(tool);
        let (text, e) = t.call(&me, tool, args.clone()).await;
        assert_eq!(!e, succeeds, "{tool} {args}: {text}");
        // Only what the agent wrote itself may come back.
        let text = text.replace("bravo*", "");
        t.clean(&format!("{tool} {args}"), &text);
    }

    // The name of something outside is answered exactly as a name that nothing has.
    let absent = "qqqqqqq";
    let absent_id = "00000000-0000-4000-8000-00000000dead";
    let shared = Target::host(&t.shared.id).unwrap();
    let note_outside = t.w.kb.notes_in(&shared, Some(&t.bravo.id)).remove(0).id;
    let unplaced = NoteInput { kind: NoteKind::Observation, text: "The bravomk rack is full.".into(), basis: HOW.into(), author: "claude:conv-example".into(), refs: Vec::new() };
    let note_unplaced = t.w.kb.add_note(&shared, None, &unplaced).unwrap().id;
    // A record outside that was merged into another one outside: not even that it was merged is said.
    let merged = machine(&t.w, "bravomk-old", "198.51.100.44").id;
    t.w.systems.merge_hosts(&t.db.id, &merged).unwrap();
    let named: Vec<(&str, Value, &str, String)> = vec![
        ("kb_system", json!({"system": "X"}), absent, "bravomk".into()),
        ("kb_system", json!({"system": "X"}), absent_id, t.bravo.id.clone()),
        ("kb_system", json!({"host": "X"}), absent_id, t.db.id.clone()),
        ("kb_system", json!({"host": "X"}), absent, "bravomk-ctx".into()),
        ("kb_search", json!({"query": "ledger", "system": "X"}), absent, "bravomk".into()),
        ("kb_search", json!({"query": "disk", "host": "X"}), absent_id, t.db.id.clone()),
        ("kb_note", json!({"system": "X", "kind": "observation", "text": "t", "basis": HOW}), absent, "nomark".into()),
        ("kb_note", json!({"host": "X", "kind": "observation", "text": "t", "basis": HOW}), absent_id, t.db.id.clone()),
        ("kb_note", json!({"host": t.shared.id, "system": "X", "kind": "observation", "text": "t", "basis": HOW}), absent, "bravomk".into()),
        ("kb_fact", json!({"host": "X", "subject": "role", "value": "v", "basis": HOW, "protocol": "other"}), absent_id, t.db.id.clone()),
        ("kb_fact", json!({"host": t.shared.id, "system": "X", "subject": "role", "value": "v", "basis": HOW, "protocol": "other"}), absent, "bravomk".into()),
        ("kb_retract", json!({"host": "X", "key": "role", "why": HOW}), absent_id, t.db.id.clone()),
        ("kb_retract", json!({"host": t.shared.id, "system": "X", "key": "role", "why": HOW}), absent, "bravomk".into()),
        ("kb_retract", json!({"system": "X", "note": absent_id, "why": HOW}), absent, "bravomk".into()),
        // A note of the other side of a shared host, and an unplaced one, are answered as one that does not exist.
        ("kb_retract", json!({"host": t.shared.id, "note": "X", "why": HOW}), absent_id, note_outside),
        ("kb_retract", json!({"host": t.shared.id, "note": "X", "why": HOW}), absent_id, note_unplaced),
        ("kb_set_scope", json!({"system": "X", "cluster": "alpha-ctx", "namespaces": ["x"], "how": HOW}), absent, "bravomk".into()),
        ("kb_set_scope", json!({"system": "alpha", "cluster": "X", "namespaces": ["x"], "how": HOW}), absent, "bravomk-ctx".into()),
        ("kb_set_scope", json!({"system": "alpha", "account": "X", "regions": ["eu-central-1"], "how": HOW}), absent, "bravomk-account".into()),
        ("kb_add_host", json!({"address": "192.0.2.40", "port": 22, "system": "X", "how": HOW}), absent, "bravomk".into()),
        ("kb_add_host", json!({"host": "X", "system": "alpha", "how": HOW}), absent_id, t.db.id.clone()),
        ("kb_merge_hosts", json!({"keep": t.shared.id, "absorb": "X", "how": HOW}), absent_id, t.db.id.clone()),
        ("kb_merge_hosts", json!({"keep": "X", "absorb": t.shared.id, "how": HOW}), absent_id, t.db.id.clone()),
        ("kb_merge_hosts", json!({"keep": t.shared.id, "absorb": "X", "how": HOW}), absent_id, merged.clone()),
        ("kb_system", json!({"host": "X"}), absent_id, merged.clone()),
        ("kb_add_system", json!({"name": "Alpha third", "prefix": "alphat", "areas": ["X"], "why": HOW}), absent, "mixed".into()),
        ("bd", json!({"system": "X", "args": ["list"]}), absent, "bravomk".into()),
        ("bd", json!({"system": "area:X", "args": ["list"]}), absent, "mixed".into()),
        ("bd", json!({"system": "alpha", "args": ["list"], "host": "X"}), "0000dead", t.db.short_id()),
    ];
    for (tool, args, absent, outside) in named {
        let with = |name: &str| serde_json::from_str::<Value>(&args.to_string().replace("\"X\"", &format!("\"{name}\"")).replace("area:X", &format!("area:{name}"))).unwrap();
        let (unknown, e1) = t.call(&me, tool, with(absent)).await;
        let (text, e2) = t.call(&me, tool, with(&outside)).await;
        assert!(e1 && e2, "{tool} {args}: {unknown} / {text}");
        assert_eq!(text.replace(&outside, absent), unknown, "{tool} {args}");
        t.clean(&format!("{tool} {args}"), &text.replace(&outside, ""));
    }

    // Both ways of adding what is outside already: a prefix is unique within a workspace, so the one a system outside uses is free
    // here (and nothing says that it exists); the address is a new record.
    let v = t.ok(&me, "kb_add_system", json!({"name": "Alpha fourth", "prefix": "bravomk", "why": HOW})).await;
    assert_eq!(v["created"], json!(true), "{v}");
    let v = t.ok(&me, "kb_add_host", json!({"address": "198.51.100.77", "port": 22, "how": HOW})).await;
    assert_eq!(v["added"], json!(true), "{v}");
    assert_ne!(v["host"], json!(t.db.id), "{v}");
    assert!(!v.to_string().contains("bravomk"), "{v}");
    assert!(t.person.asked().is_empty(), "none of this asks the person");

    // Two records of the workspace, one of them also of another: joined, and nothing of the other side comes back.
    let second = t.ok(&me, "kb_add_host", json!({"address": "192.0.2.31", "port": 22, "system": "alpha", "how": HOW})).await["host"].as_str().unwrap().to_string();
    let v = t.ok(&me, "kb_merge_hosts", json!({"keep": second, "absorb": t.shared.id, "how": HOW})).await;
    assert_eq!((&v["host"], &v["absorbed"]["host"]), (&json!(t.shared.id), &json!(second)), "{v}");
    t.clean("a merge with a shared host", &v.to_string());

    let offered: Vec<String> = t.w.host.registry().specs().into_iter().filter(|s| s.reach == Reach::Registry).map(|s| s.name).collect();
    let missing: Vec<&String> = offered.iter().filter(|n| !called.contains(&n.as_str())).collect();
    assert!(missing.is_empty() && offered.len() == 11, "Registry tools without a call in this test: {missing:?} (offered {offered:?})");
}

/// The same questions from an agent without a workspace are answered with everything, and nobody is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_without_a_workspace_sees_everything() {
    let t = Two::new(None).await;
    let me = free();
    assert!(t.ok(&me, "kb_system", json!({"host": t.shared.id})).await.to_string().contains("bravomk traffic"));
    assert!(t.ok(&me, "kb_search", json!({"query": "ledger"})).await.to_string().contains("bravomk ledger"));
    let v = t.ok(&me, "kb_targets", json!({"verify": "bravomk-ctx"})).await;
    assert_eq!((&v["clusters_total"], &v["accounts_total"], &v["not_linked_total"]), (&json!(2), &json!(2), &json!(2)), "{v}");
    assert!(t.w.layer.start_text(&LaunchScope::default()).unwrap().contains("bravomk-ctx"));
    assert!(t.refused(&me, "kb_system", json!({"system": "nothing"}), "unknown_system").await.contains("nomark"));
    assert!(t.person.asked().is_empty());
}

/// A host of two workspaces: its own facts are shown, and only the notes, the facts and the systems of this side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_record_shows_only_this_side_of_it() {
    let t = Two::new(None).await;
    let v = t.ok(&inside(), "kb_system", json!({"host": t.shared.id})).await.to_string();
    for seen in ["gateway", "alpha tunnel", "serves the alpha shop"] {
        assert!(v.contains(seen), "{seen}: {v}");
    }
    t.clean("the shared host", &v);
    // The cluster of two systems: the collection reads this side, and says nothing of the other.
    let v = t.ok(&inside(), "kb_collect", json!({"cluster": "alpha-ctx", "refresh": true})).await.to_string();
    t.clean("the collection of a shared cluster", &v);
    assert!(v.contains("shop") && !v.contains("mail"), "{v}");
    let ran = t.w.commands().join("\n");
    // (The check who the cluster is reads its root certificate in any namespace of the whole record; nobody sees that.)
    assert!(ran.contains("get deployments.apps") && !ran.lines().any(|l| l.contains("-n mail") && !l.contains("kube-root-ca.crt")), "{ran}");
    // The facts of the other side are kept.
    let facts = t.w.kb.facts(&t.w.context("alpha-ctx").unwrap().record);
    assert!(facts.iter().any(|f| f.key.starts_with("ns[mail].workload")), "{facts:?}");
    // The documents on disk are the person's and have both sides.
    t.ok(&inside(), "kb_fact", json!({"host": t.shared.id, "subject": "hardware", "value": "R7", "basis": HOW, "protocol": "other"})).await;
    let everything = |dir: std::path::PathBuf| {
        let mut out = String::new();
        let mut open = vec![dir];
        while let Some(d) = open.pop() {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                if e.path().is_dir() {
                    open.push(e.path());
                } else if e.path().extension().is_some_and(|x| x == "md") && std::fs::read_to_string(e.path()).is_ok_and(|t| t.contains("R7")) {
                    out.push_str(&std::fs::read_to_string(e.path()).unwrap());
                }
            }
        }
        out
    };
    let docs = everything(t.w.kb.root().to_path_buf());
    assert!(docs.contains("Bravomk bank") && docs.contains("bravomk traffic"), "the documents of the person lost a side: {docs}");
    // A key of the other side of a cluster is refused.
    let cluster = t.w.context("alpha-ctx").unwrap().record;
    let text = t.refused(&inside(), "kb_fact", json!({"host": cluster, "subject": "other", "key": "ns[mail].purpose", "value": "v", "basis": HOW, "protocol": "other"}), "not_in_scope").await;
    t.clean("a fact of the other side", &text);
}

/// An agent takes back what it can see, and nothing of the other side of a shared record: not a fact of the same key recorded for
/// the other system, not a key of the other system's part of a cluster. An agent without a workspace takes back either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retraction_reaches_only_this_side_of_a_shared_record() {
    let t = Two::new(None).await;
    let placed = |system: &System| t.w.kb.agent_facts(&t.shared.id, std::slice::from_ref(&system.id)).into_iter().find(|f| f.system_id.as_ref() == Some(&system.id));
    let key = placed(&t.bravo).unwrap().key;
    assert_eq!(placed(&t.alpha).unwrap().key, key);
    let mut args = json!({"host": t.shared.id, "key": key, "why": HOW});
    // Without the system: only this side's place is named, though the other side holds the key too.
    let text = t.refused(&inside(), "kb_retract", args.clone(), "other_place").await;
    assert!(text.contains("for system alpha"), "{text}");
    t.clean("a retraction in the wrong place", &text);
    args["system"] = json!("alpha");
    let v = t.ok(&inside(), "kb_retract", args.clone()).await.to_string();
    t.clean("a retraction", &v);
    assert!(placed(&t.alpha).is_none() && placed(&t.bravo).is_some());
    let text = t.refused(&inside(), "kb_retract", args.clone(), "nothing_to_retract").await;
    t.clean("nothing left to retract", &text);
    args["system"] = json!("bravomk");
    t.ok(&free(), "kb_retract", args).await;
    assert!(placed(&t.bravo).is_none());

    // A key of the other side of a cluster: refused before anything about it is looked up.
    let cluster = t.w.context("alpha-ctx").unwrap().record;
    let fact = json!({"host": cluster, "subject": "other", "key": "ns[mail].purpose", "value": "v", "basis": HOW, "protocol": "other"});
    t.ok(&free(), "kb_fact", fact).await;
    let args = json!({"host": cluster, "key": "ns[mail].purpose", "why": HOW});
    let text = t.refused(&inside(), "kb_retract", args.clone(), "not_in_scope").await;
    t.clean("a fact of the other side", &text);
    let absent = json!({"host": cluster, "key": "ns[mail].nothing", "why": HOW});
    assert_eq!(t.refused(&inside(), "kb_retract", absent, "not_in_scope").await.replace("nothing", "purpose"), text, "the same whether it exists or not");
    assert!(t.w.kb.agent_facts(&cluster, &[]).iter().any(|f| f.key == "ns[mail].purpose"));
    t.ok(&free(), "kb_retract", args).await;
    // The documents of the person keep the other side.
    assert!(std::fs::read_to_string(t.w.kb.document_path(&Target::host(&t.shared.id).unwrap()).unwrap()).unwrap().contains("bravomk traffic"));
}

/// What the person allowed: technical facts yes, notes, issues and systems no, with one sentence; and no writing about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permitted_host_shows_its_facts_and_nothing_else() {
    let Some(bd) = bundled_bd() else { return };
    let t = Two::new(Some(bd)).await;
    assert!(t.w.host.launches().grant(&inside(), std::slice::from_ref(&t.db.id)));
    let v = t.ok(&inside(), "kb_system", json!({"host": t.db.id})).await;
    assert!(v["not_in_your_workspace"].as_str().unwrap().contains("notes and issues are not shown"), "{v}");
    let text = v.to_string();
    assert!(text.contains("bravomk-db"), "{text}");
    for hidden in ["Bravomk bank", "disk is slow", "ledger", &t.bravo.id] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    let id = t.db.id.as_str();
    t.ok(&inside(), "kb_fact", json!({"host": id, "subject": "hardware", "value": "R9", "basis": HOW, "protocol": "other"})).await;
    // A technical fact it recorded is its to take back; the notes stay hidden.
    let hardware = t.w.kb.agent_facts(id, &[]).into_iter().find(|f| f.value.display() == "R9").unwrap().key;
    let v = t.ok(&inside(), "kb_retract", json!({"host": id, "key": hardware, "why": HOW})).await.to_string();
    assert!(v.contains("R9") && !v.contains("Bravomk bank"), "{v}");
    let db_note = t.w.kb.notes_in(&Target::host(id).unwrap(), Some(&t.bravo.id)).remove(0).id;
    for (tool, args) in [
        ("kb_retract", json!({"host": id, "note": db_note, "why": HOW})),
        ("kb_retract", json!({"host": id, "system": "alpha", "key": "role", "why": HOW})),
        ("kb_note", json!({"host": id, "kind": "observation", "text": "t", "basis": HOW})),
        ("kb_fact", json!({"host": id, "system": "alpha", "subject": "role", "value": "v", "basis": HOW, "protocol": "other"})),
        ("kb_add_host", json!({"host": id, "system": "alpha", "how": HOW})),
        ("kb_add_host", json!({"address": "198.51.100.77", "port": 22, "system": "alpha", "how": HOW})),
        ("kb_merge_hosts", json!({"keep": t.web.id, "absorb": id, "how": HOW})),
        ("kb_merge_hosts", json!({"keep": id, "absorb": t.web.id, "how": HOW})),
        ("bd", json!({"system": "alpha", "host": t.db.short_id(), "args": ["create", "--title=x", "--type=task"]})),
    ] {
        let text = t.refused(&inside(), tool, args, "outside_workspace").await;
        assert!(text.contains("person") && !text.contains("Bravomk bank"), "{text}");
    }
    // Its notes stay hidden from a search, and the lists of the others do not name its system.
    let v = t.ok(&inside(), "kb_search", json!({"query": "disk"})).await.to_string();
    assert!(!v.contains("disk is slow"), "{v}");
    assert_eq!(t.w.systems.host(id).unwrap().systems, [t.bravo.id.clone()], "nothing placed it");
}

/// A target of another workspace: the person is asked first; after no nothing was contacted, after yes it works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_outside_is_used_only_after_the_person_allowed_it() {
    let t = Two::new(None).await;
    let me = inside();
    let cluster = t.w.context("bravomk-ctx").unwrap().record;
    let account = t.w.layer.linked_profiles().into_iter().find(|l| l.profile == "bravomk-prof").unwrap().record;
    for (tool, args, protocol, record, contacts) in [
        ("kb_targets", json!({"verify": "bravomk-ctx"}), "kubernetes", &cluster, false),
        ("kb_targets", json!({"verify": "bravomk-prof"}), "cloud", &account, false),
        ("kb_add_cluster", json!({"context": "bravomk-ctx", "how": HOW}), "kubernetes", &cluster, false),
        ("kb_add_cloud_account", json!({"profile": "bravomk-prof", "how": HOW}), "cloud", &account, false),
        // Not linked yet: what it reaches is known only after it was asked who it is.
        ("kb_add_cluster", json!({"context": "other-ctx", "how": HOW}), "kubernetes", &cluster, true),
        ("kb_add_cloud_account", json!({"profile": "other-prof", "how": HOW}), "cloud", &account, true),
    ] {
        let text = t.refused(&me, tool, args.clone(), "outside_workspace").await;
        assert!(text.contains("The person said no"), "{text}");
        t.clean(&format!("{tool} {args}"), &text);
        assert_eq!(t.person.asked(), [(protocol.to_string(), vec![record.clone()])], "{tool} {args}");
        let ran: Vec<String> = t.w.commands().into_iter().filter(|c| !c.starts_with("config")).collect();
        assert_eq!(!ran.is_empty(), contacts, "{tool} {args}: {ran:?}");
    }
    assert!(t.w.context("other-ctx").is_none(), "a refusal links nothing");

    t.person.says(true);
    let v = t.ok(&me, "kb_targets", json!({"verify": "bravomk-ctx"})).await;
    assert_eq!(v["checked"][0]["state"], json!("ok"), "{v}");
    assert_eq!(v["clusters_total"], json!(2), "{v}");
    let seen = v["clusters"].as_array().unwrap().iter().find(|c| c["cluster"] == json!(cluster)).unwrap().clone();
    assert!(seen["systems"] == json!([]) && seen["not_in_your_workspace"].is_string(), "{seen}");
    assert_eq!(t.person.asked().len(), 1);
    // Allowed once: no second question, and the cluster still cannot be placed.
    t.ok(&me, "kb_targets", json!({"verify": "bravomk-ctx"})).await;
    assert!(t.person.asked().is_empty());
    t.refused(&me, "kb_set_scope", json!({"system": "alpha", "cluster": "bravomk-ctx", "namespaces": ["x"], "how": HOW}), "outside_workspace").await;
    let v = t.ok(&me, "kb_collect", json!({"cluster": "bravomk-ctx"})).await.to_string();
    assert!(!v.contains("Bravomk bank") && !v.contains(&t.bravo.id), "{v}");
    let v = t.ok(&me, "kb_add_cloud_account", json!({"profile": "other-prof", "how": HOW})).await;
    assert_eq!((&v["account"], &v["created"], &v["systems"]), (&json!(account), &json!(false), &json!([])), "{v}");
    assert_eq!(t.person.asked().len(), 1);
}

/// The start of an agent, the correction of a command and the text of a held command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_start_the_corrections_and_the_held_texts_stay_inside() {
    let t = Two::new(None).await;
    let scope = t.scope();
    let text = t.w.layer.start_text(&scope).unwrap();
    t.clean("the start text", &text);
    assert!(text.contains("alpha-ctx") && text.contains("alpha (ns shop)") && text.contains("alpha-prof"), "{text}");
    assert!(text.contains("2 contexts are not linked"), "{text}");

    let guide = ClusterGuide(t.w.layer.clone());
    let correct = |line: &str| guide.correct(line, Dialect::Posix, None, &scope).map(|c| (c.reason, c.message));
    for line in ["kubectl --context bravomk-ctx -n x get pods", "helm --kube-context bravomk-ctx list", "cd /tmp && aws --profile bravomk-prof s3 ls", "aws s3 ls --profile=bravomk-prof", "AWS_PROFILE=bravomk-prof aws s3 ls"] {
        let (reason, message) = correct(line).unwrap_or_else(|| panic!("{line} would run"));
        assert_eq!(reason, "outside_workspace", "{line}");
        assert!(message.starts_with("Nothing ran.") && message.contains("kb_targets with `verify`"), "{message}");
        t.clean(line, &message.replace("bravomk-ctx", "").replace("bravomk-prof", ""));
    }
    for line in ["kubectl --context alpha-ctx -n shop get pods", "aws --profile alpha-prof s3 ls", "aws s3 ls", "echo aws --profile bravomk-prof"] {
        assert_eq!(correct(line), None, "{line}");
    }
    let (reason, message) = correct("kubectl get pods").unwrap();
    assert_eq!(reason, "no_context");
    t.clean("a command without a context", &message);
    assert!(message.contains("alpha-ctx") && !message.contains("this core has 4"), "{message}");
    // An agent without a workspace is told what it was told before.
    let (_, message) = guide.correct("kubectl get pods", Dialect::Posix, None, &LaunchScope::default()).map(|c| (c.reason, c.message)).unwrap();
    assert!(message.contains("this core has 4") && message.contains("bravomk-ctx"), "{message}");
    assert!(guide.correct("kubectl --context bravomk-ctx get pods", Dialect::Posix, None, &LaunchScope::default()).is_none());

    // The question to the person names both systems of the shared cluster; the agent reads its own.
    let line = "kubectl --context alpha-ctx delete pv data";
    let names = guide.clusters(line, Dialect::Posix, None);
    assert!(names[0].1.systems.contains(&"Bravomk bank".to_string()) && names[0].1.systems.contains(&"Alpha shop".to_string()), "{names:?}");
    for (held, told) in [
        ("deletes pv data on alpha-ctx (system Bravomk bank, Alpha shop). Cluster: alpha-ctx (system Alpha shop, Bravomk bank).", "deletes pv data on alpha-ctx (system another system, Alpha shop). Cluster: alpha-ctx (system Alpha shop, another system)."),
        ("rm /srv/Bravomk bank on alpha-ctx (system Bravomk bank, Nomark depot)", "rm /srv/Bravomk bank on alpha-ctx (system another system)"),
        ("deletes pv data on bravomk-ctx (system Bravomk bank). Cluster: bravomk-ctx (system Bravomk bank).", "deletes pv data on another one (system another system). Cluster: another one (system another system)."),
        ("deletes pv data on alpha-ctx (system Alpha shop, Bravo...", "deletes pv data on alpha-ctx (system Alpha shop, another system..."),
        ("(system that nobody has) stays", "(system that nobody has) stays"),
    ] {
        assert_eq!(guide.for_agent(held.into(), &scope), told);
        assert_eq!(guide.for_agent(held.into(), &LaunchScope::default()), held);
    }
}

/// After a connect: the digest comes from the workspace; a machine of another one gives none until the person allowed it, and
/// then its facts with one sentence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_digest_after_a_connect_stays_inside() {
    let Some(sshd) = Sshd::start("the_digest_after_a_connect_stays_inside") else { return };
    let t = Two::new(None).await;
    let script = t.w.fx.script.clone();
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = || partnerit_ssh::Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    let m = t.w.fx.mgr().clone();
    // New to the registry: the host starts in the workspace of the agent that connected.
    let v = m.connect(&inside(), target(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    let id = k["host"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    t.clean("the digest of a new host", &k.to_string());
    assert!(k["assignment"].as_str().unwrap().contains("kb_add_host") && !k.to_string().contains("general"), "{k}");
    assert_eq!(t.w.systems.host(&id).unwrap().workspace.as_deref(), Some(t.a.id.as_str()));

    // In a system of each workspace.
    t.w.systems.assign(&id, &t.bravo.id).unwrap();
    t.w.systems.assign(&id, &t.alpha.id).unwrap();
    t.ok(&free(), "kb_note", json!({"host": id, "system": "bravomk", "kind": "observation", "text": "The bravomk backup runs here.", "basis": HOW})).await;
    let v = m.connect(&inside(), target(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    t.clean("the digest of a shared host", &k.to_string());
    assert_eq!(k["systems"].as_array().unwrap().len(), 1, "{k}");

    // Only in the other workspace.
    t.w.systems.unassign(&id, &t.alpha.id).unwrap();
    let v = m.connect(&inside(), target(), None, false, None).await.unwrap();
    assert_eq!(v["knowledge"]["status"], json!("outside_workspace"), "{v}");
    t.clean("the digest of a host outside", &v["knowledge"].to_string());
    assert!(!v["knowledge"].to_string().contains(&id), "{v}");
    t.w.host.launches().grant(&inside(), std::slice::from_ref(&id));
    let v = m.connect(&inside(), target(), None, false, None).await.unwrap();
    let k = &v["knowledge"];
    assert!(k["not_in_your_workspace"].is_string() && k["host"] == json!(id), "{k}");
    t.clean("the digest of a permitted host", &k.to_string());
    let _ = (&t.nowhere, &t.w.kb);
}

/// `kb_add_system` takes a list of groups (not one string); every one must be wholly in the workspace, and the
/// old `area` is refused rather than ignored (by the tool layer, which names `areas`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_system_is_added_in_several_groups_each_wholly_in_the_workspace() {
    let t = Two::new(None).await;
    let me = inside();
    let before = t.w.systems.systems().len();
    t.refused(&me, "kb_add_system", json!({"name": "Alpha five", "prefix": "alphaf", "areas": ["own", "mixed"], "why": HOW}), "unknown_area").await;
    let (text, e) = t.call(&me, "kb_add_system", json!({"name": "Alpha five", "prefix": "alphaf", "area": "own", "why": HOW})).await;
    assert!(e && text.contains("`areas`"), "the old parameter is refused and the new one named: {text}");
    t.refused(&me, "kb_add_system", json!({"name": "Alpha five", "prefix": "alphaf", "areas": [5], "why": HOW}), "usage").await;
    assert_eq!(t.w.systems.systems().len(), before, "a refusal creates nothing");
    let (text, e) = t.call(&me, "kb_add_system", json!({"name": "Alpha five", "prefix": "alphaf", "areas": "own", "why": HOW})).await;
    assert!(e && text.contains("array"), "one string is refused as not a list: {text}");
    let v = t.ok(&me, "kb_add_system", json!({"name": "Alpha five", "prefix": "alphaf", "areas": ["own"], "why": HOW})).await;
    assert_eq!(v["areas"], json!(["own"]), "{v}");
    // Without a workspace every group may be named, and a system may be in several.
    let v = t.ok(&free(), "kb_add_system", json!({"name": "Shared six", "prefix": "shareds", "areas": ["own", "mixed", "own"], "why": HOW})).await;
    assert_eq!(v["areas"], json!(["own", "mixed"]), "{v}");
    // `own` now has a system outside the workspace: the group is no longer wholly inside.
    t.refused(&me, "kb_add_system", json!({"name": "Alpha seven", "prefix": "alphas", "areas": ["own"], "why": HOW}), "unknown_area").await;
}
