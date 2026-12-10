//! Driver of tests/e2e-registry.sh: two stations share a system through the server. Not part of the product. Each
//! station lives in its own directory (`--dir`): `systems/` (the registry), `kb/`, `feed/` (the cursor file), `queue/`.
//!
//!   station-a --dir D --server URL --token-file F --kb-fixtures F   records the host web01.example.test (made-up
//!                                                                    fingerprint), names the system "Billing", reads
//!                                                                    facts from fixture output, adds a note, pumps and
//!                                                                    uploads the registry and the knowledge base
//!   station-b --dir D --server URL --token-file F --kb-fixtures F   records the same machine (same fingerprint) under
//!                                                                    its own host id and puts it in a system of its own
//!                                                                    ("Operations"), asks the server, attaches the host
//!                                                                    to A's system as a second placement, twice, adds a
//!                                                                    fact of its own and a note for the placement in A's
//!                                                                    system, then pumps and uploads its registry and
//!                                                                    knowledge base
//!
//! Output lines are `key=value` for the test to check. Tokens are read from a file and never printed.

use std::{collections::HashMap, fs, process::exit, sync::Arc, time::Duration};

use partnerit_feed::partnerit_kb::{CollectorRun, Kb, NoteInput, NoteKind, Platform, Target};
use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation, Registry};
use partnerit_feed::{Feeder, Lookup, Sources};
use partnerit_sync::{Config, HttpTransport, Queue, RegistryClient, RunEnd, TokenSource, Uploader};

/// A made-up ED25519 host-key fingerprint (not of any real key).
const FINGERPRINT: &str = "SHA256:dHdvLXN0YXRpb25zLWZha2UtZmluZ2VycHJpbnQtMDE";
const NOTE: &str = "Invoices are printed at night";
const PLACEMENT_NOTE: &str = "Station B sees the night job on this host";

fn arg(args: &HashMap<String, String>, name: &str) -> String {
    args.get(name).cloned().unwrap_or_else(|| {
        eprintln!("missing --{name}");
        exit(2)
    })
}

struct FileToken(String);

impl TokenSource for FileToken {
    fn access_token(&self, _fresh: bool) -> Result<String, String> {
        fs::read_to_string(&self.0).map(|t| t.trim().to_string()).map_err(|e| format!("token file: {e}"))
    }
}

fn observe(registry: &Registry) -> partnerit_feed::partnerit_systems::Host {
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", FINGERPRINT).expect("fingerprint");
    match registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).expect("observe") {
        Observation::New { host } | Observation::Known { host, .. } => host,
        other => {
            eprintln!("unexpected observation {other:?}");
            exit(1)
        }
    }
}

/// Pumps the registry and the knowledge base until nothing is left, then uploads until the queue is drained.
fn pump_and_upload(dir: &str, registry: Arc<Registry>, kb: Arc<Kb>, server: &str, token: &str) {
    let queue = Arc::new(Queue::open(format!("{dir}/queue")).expect("queue"));
    let feeder = Feeder::open(format!("{dir}/feed"), queue.clone(), Sources { registry: Some(registry), kb: Some(kb), ..Sources::default() }).expect("feeder");
    let mut total = 0;
    loop {
        let report = feeder.pump_all();
        for w in report.warnings() {
            println!("warning={w}");
        }
        for (source, e) in report.errors() {
            println!("error={source:?}: {e}");
        }
        total += report.enqueued();
        if !report.more() || !report.errors().is_empty() {
            break;
        }
    }
    println!("enqueued={total}");
    let transport = HttpTransport::new(server, Duration::from_secs(10)).expect("transport");
    let config = Config { stop_when_drained: true, poll_interval: Duration::from_millis(100), ..Config::default() };
    let end = Uploader::new(queue, Arc::new(transport), Arc::new(FileToken(token.to_string())), config, |_| {}).run();
    println!("upload={}", if matches!(end, RunEnd::Halted(_)) { "halted" } else { "drained" });
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let command = argv.next().unwrap_or_default();
    let rest: Vec<String> = argv.collect();
    let args: HashMap<String, String> = rest.chunks(2).filter(|c| c.len() == 2).map(|c| (c[0].trim_start_matches("--").to_string(), c[1].clone())).collect();
    let dir = arg(&args, "dir");
    let (server, token) = (arg(&args, "server"), arg(&args, "token-file"));
    let registry = Arc::new(Registry::open(std::path::Path::new(&format!("{dir}/systems"))).expect("registry"));
    let kb = Arc::new(Kb::open(std::path::Path::new(&format!("{dir}/kb"))).expect("kb"));
    match command.as_str() {
        "station-a" => {
            let host = observe(&registry);
            let system = registry.create_system("Billing", "bil", Some("finance"), "user-a").expect("system");
            registry.assign(&host.id, &system.id).expect("assign");
            let fixtures = std::path::PathBuf::from(arg(&args, "kb-fixtures"));
            for c in partnerit_feed::partnerit_kb::collectors().iter().filter(|c| c.platform == Platform::Linux) {
                if let Ok(output) = fs::read_to_string(fixtures.join(format!("{}.out", c.id))) {
                    kb.record_run(&host.id, &CollectorRun { collector: c.id.to_string(), output, exit_code: Some(0) }, None).expect("record");
                }
            }
            kb.add_note(&Target::system(&system.id).unwrap(), None, &NoteInput { kind: NoteKind::Observation, text: NOTE.into(), basis: "crontab".into(), author: "user-a".into(), refs: vec![] })
                .expect("note");
            let doc = kb.write_document(&Target::system(&system.id).unwrap(), &partnerit_feed::catalog_of(&registry)).expect("document");
            println!("system={}", system.id);
            println!("host={}", host.id);
            println!("facts={}", kb.facts(&host.id).len());
            println!("document={}", doc.path.display());
            pump_and_upload(&dir, registry, kb, &server, &token);
        }
        "station-b" => {
            let host = observe(&registry);
            println!("host={}", host.id);
            // B's host is in a system of its own before it asks the server (the new rule: attaching adds a placement).
            let own = registry.create_system("Operations", "ops", None, "user-b").expect("own system");
            registry.assign(&host.id, &own.id).expect("assign to the own system");
            println!("own_system={}", own.id);
            let client = RegistryClient::new(&server, partnerit_feed::REMOTE_TIMEOUT).expect("client");
            let tokens = FileToken(token.clone());
            let systems = match partnerit_feed::lookup_host(&client, &tokens, &registry, &host) {
                Lookup::Known { systems } => systems,
                other => {
                    println!("lookup={}", serde_json::to_string(&other).unwrap());
                    exit(1)
                }
            };
            println!("lookup=known");
            println!("candidates={}", systems.len());
            let s = &systems[0];
            println!("candidate={} name={} prefix={} area={}", s.system_id, s.name.clone().unwrap_or_default(), s.prefix.clone().unwrap_or_default(), s.area.clone().unwrap_or_default());
            println!("candidate_placed={} candidate_collision={}", s.placed, s.collision);
            let report = partnerit_feed::attach_host(&client, &tokens, &registry, &kb, &host.id, &s.system_id, "user-b").expect("attach");
            println!("created={} facts_added={} notes_added={} secrets={}", report.created, report.import.facts_added, report.import.notes_added, report.import.secrets.len());
            println!("facts={}", kb.facts(&host.id).len());
            println!("document={}", report.system_document.path.display());
            println!("host_document={}", report.host_document.path.display());
            println!("systems={}", registry.host(&host.id).map(|h| h.systems.join(",")).unwrap_or_default());
            let (registry_seq, kb_seq) = (registry.last_change(), kb.last_change());
            let again = partnerit_feed::attach_host(&client, &tokens, &registry, &kb, &host.id, &s.system_id, "user-b").expect("attach again");
            let unchanged = !again.created && again.import.is_empty() && !again.system_document.changed && registry.last_change() == registry_seq && kb.last_change() == kb_seq;
            println!("second_attach_unchanged={unchanged}");

            // B's own knowledge about the machine: a fact (it belongs to the host, so both systems show it) and a note for
            // the placement in A's system (it belongs to that system only).
            let identity = fs::read_to_string(std::path::PathBuf::from(arg(&args, "kb-fixtures")).join("linux.identity.out")).expect("fixture").replace("web-example-1", "web-station-b");
            let run = kb.record_run(&host.id, &CollectorRun { collector: "linux.identity".to_string(), output: identity, exit_code: Some(0) }, None).expect("record");
            println!("own_fact_changes={}", run.added + run.superseded + run.gone);
            let note = NoteInput { kind: NoteKind::Observation, text: PLACEMENT_NOTE.into(), basis: "crontab".into(), author: "user-b".into(), refs: vec![] };
            kb.add_note(&Target::host(&host.id).unwrap(), Some(&s.system_id), &note).expect("placement note");
            let catalog = partnerit_feed::catalog_of(&registry);
            let a_doc = kb.write_document(&Target::system(&s.system_id).unwrap(), &catalog).expect("document of A's system");
            let own_doc = kb.write_document(&Target::system(&own.id).unwrap(), &catalog).expect("document of the own system");
            let holds = |p: &std::path::Path| fs::read_to_string(p).is_ok_and(|t| t.contains(PLACEMENT_NOTE));
            println!("note_in_a_system_document={} note_in_own_system_document={}", holds(&a_doc.path), holds(&own_doc.path));
            println!("note_counts a={} own={}", kb.notes_in(&Target::host(&host.id).unwrap(), Some(&s.system_id)).len(), kb.notes_in(&Target::host(&host.id).unwrap(), Some(&own.id)).len());
            pump_and_upload(&dir, registry, kb, &server, &token);
        }
        other => {
            eprintln!("unknown command {other}");
            exit(2)
        }
    }
}
