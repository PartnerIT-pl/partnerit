//! Driver of tests/e2e-feed.sh: one command per run, so that the test can kill the process between an enqueue and the
//! cursor write. Not part of the product. Everything lives in one directory (`--dir`):
//! `audit/<device>.jsonl`, `beads/` (the data root of the pinned `bd`), `kb/`, `feed/` (the cursor file), `queue/`.
//!
//!   fake-secret                                                print the fake secret of this test (assembled at run time)
//!   prepare   --dir D --device ID --kb-fixtures F              audit log (with one secret_detected record), a kb with a
//!                                                               recorded run, one Beads database with three changes
//!   append    --dir D --device ID                              one more audit record, kb note and Beads issue
//!   incidents --dir D                                          two incidents through the QueueSink, one dismissed
//!   pump      --dir D --device ID [--crash-at audit|beads|kb]  pump every source until nothing is left; the crash option
//!                                                               ends the process (abort) after that source enqueued and
//!                                                               before its cursor is written
//!   upload    --dir D --server URL --token-file F              run the uploader until the queue is drained
//!   status    --dir D                                          one line per stream
//!
//! Tokens are read from a file and never printed.

use std::{collections::HashMap, fs, process::exit, sync::Arc, time::Duration};

use partnerit_audit::{ConversationId, Context, Event, Reach, Reached, SystemClock, Writer, WriterConfig};
use partnerit_beads::{Beads, Config as BeadsConfig, NewIssue, Target, VerifiedBd};
use partnerit_feed::{AuditSource, Feeder, QueueSink, Source, Sources};
use partnerit_kb::{CollectorRun, Kb, NoteInput, NoteKind, Platform};
use partnerit_secrets::{AuditRedactor, AuditSink, Incident, IncidentSink, Location, Origin, Route, SecretFormat, State, Where, Who};
use partnerit_sync::{Config, Event as UploadEvent, HttpTransport, Queue, RunEnd, Stream, TokenSource, Uploader};

const SYSTEM: &str = "0a1b2c3d-0000-4000-8000-000000000001";
const HOST: &str = "11111111-1111-4111-8111-111111111111";

fn arg(args: &HashMap<String, String>, name: &str) -> String {
    args.get(name).cloned().unwrap_or_else(|| {
        eprintln!("missing --{name}");
        exit(2)
    })
}

/// A token-shaped value that the secret detector reports, assembled at run time so that the repository holds no
/// secret-shaped literal.
fn fake_secret() -> String {
    let mut s = String::from("gh");
    s.push_str("p_");
    for i in 0..36u8 {
        s.push(char::from(if i % 3 == 0 { b'A' + i % 26 } else if i % 3 == 1 { b'a' + (i * 7) % 26 } else { b'0' + i % 10 }));
    }
    s
}

struct FileToken(String);

impl TokenSource for FileToken {
    fn access_token(&self, _fresh: bool) -> Result<String, String> {
        fs::read_to_string(&self.0).map(|t| t.trim().to_string()).map_err(|e| format!("token file: {e}"))
    }
}

fn audit_path(dir: &str, device: &str) -> std::path::PathBuf {
    std::path::Path::new(dir).join("audit").join(format!("{device}.jsonl"))
}

fn writer(dir: &str, device: &str) -> Writer {
    let path = audit_path(dir, device);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    Writer::open(path, WriterConfig { device_id: device.to_string() }, Arc::new(AuditRedactor), Arc::new(SystemClock)).expect("audit writer")
}

fn beads(dir: &str) -> Beads {
    let bd = VerifiedBd::locate(None).expect("the pinned bd (run partnerit-app/sidecars/fetch.sh)");
    Beads::new(BeadsConfig::new(format!("{dir}/beads"), "e2e"), bd).expect("beads")
}

fn incident(id: &str) -> Incident {
    Incident {
        id: id.to_string(),
        who: Who { user: Some("user-fake".into()), conversation: Some(ConversationId::native("conv-fake").unwrap()) },
        where_: Where { system: Some("system-fake".into()), host: Some("host-fake".into()), session: Some("sess-fake".into()) },
        detected_at: "2026-12-08T10:00:00.000Z".into(),
        route: Route::ToolResult,
        rule: "text.secret.github.token".into(),
        secret_type: "github-token".into(),
        marker: Some("[REDACTED:github-token:1]".into()),
        location: Location { origin: Origin::ToolCall { tool: "tmux_ssh_run".into(), call_id: "call-1".into() }, field: Some("output".into()), line: Some(3), offset: Some(10) },
        reached: Reached { model: Reach::No, host: Reach::Unknown, disk: Reach::No },
        state: State::Open,
        correlation: None,
        occurrences: 1,
        format: SecretFormat::Invalid,
        agent_tool: None,
        subject: None,
        excerpt: None,
        excerpt_missing: None,
        command: None,
        sent_with_consent: None,
    }
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let command = argv.next().unwrap_or_default();
    let rest: Vec<String> = argv.collect();
    let args: HashMap<String, String> = rest.chunks(2).filter(|c| c.len() == 2).map(|c| (c[0].trim_start_matches("--").to_string(), c[1].clone())).collect();
    match command.as_str() {
        "fake-secret" => println!("{}", fake_secret()),
        "prepare" => {
            let (dir, device) = (arg(&args, "dir"), arg(&args, "device"));
            let w = writer(&dir, &device);
            for n in 1..=5 {
                w.append(&Context::default(), Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: format!("call-{n}"), arguments_summary: format!("uptime {n}") }).unwrap();
            }
            // The writer redacts this and adds a `secret_detected` record of its own.
            w.append(&Context::default(), Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: "call-6".into(), arguments_summary: format!("deploy with {}", fake_secret()) }).unwrap();
            let kb = Kb::open(std::path::Path::new(&format!("{dir}/kb"))).expect("kb");
            let fixtures = std::path::PathBuf::from(arg(&args, "kb-fixtures"));
            for c in partnerit_kb::collectors().iter().filter(|c| c.platform == Platform::Linux) {
                if let Ok(output) = fs::read_to_string(fixtures.join(format!("{}.out", c.id))) {
                    kb.record_run(HOST, &CollectorRun { collector: c.id.to_string(), output, exit_code: Some(0) }, None).unwrap();
                }
            }
            let db = beads(&dir).database(Target::system(SYSTEM).unwrap(), "e2e").expect("database");
            let issue = db.create(&NewIssue { title: "first issue".into(), description: Some(format!("the token is {} for now", fake_secret())), ..Default::default() }).unwrap();
            db.claim(&issue.id).unwrap();
            db.close(&issue.id, "done").unwrap();
            println!("prepared");
        }
        "append" => {
            let (dir, device) = (arg(&args, "dir"), arg(&args, "device"));
            let w = writer(&dir, &device);
            w.append(&Context::default(), Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: "call-7".into(), arguments_summary: "uptime 7".into() }).unwrap();
            let kb = Kb::open(std::path::Path::new(&format!("{dir}/kb"))).expect("kb");
            kb.add_note(&partnerit_kb::Target::host(HOST).unwrap(), Some(SYSTEM), &NoteInput { kind: NoteKind::Observation, text: "Seen later.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
            beads(&dir).database(Target::system(SYSTEM).unwrap(), "e2e").unwrap().create(&NewIssue { title: "second issue".into(), ..Default::default() }).unwrap();
            println!("appended");
        }
        "incidents" => {
            let dir = arg(&args, "dir");
            let queue = Arc::new(Queue::open(format!("{dir}/queue")).expect("queue"));
            // The inner sink is the audit one of work package 6.2, writing to a log of its own device.
            let w = Arc::new(writer(&dir, "incident-writer-device"));
            let sink = QueueSink::new(queue, Arc::new(AuditSink::new(w)));
            sink.record(incident("inc-e2e-1"));
            sink.record(incident("inc-e2e-2"));
            let mut dismissed = incident("inc-e2e-2");
            dismissed.dismiss("user-fake", time::OffsetDateTime::from_unix_timestamp(1_796_724_000).unwrap()).unwrap();
            sink.record_state("inc-e2e-2", &dismissed.state).expect("state item");
            assert_eq!(sink.failure_count(), 0);
            println!("incidents recorded");
        }
        "pump" => {
            let (dir, device) = (arg(&args, "dir"), arg(&args, "device"));
            let queue = Arc::new(Queue::open(format!("{dir}/queue")).expect("queue"));
            let kb = Arc::new(Kb::open(std::path::Path::new(&format!("{dir}/kb"))).expect("kb"));
            let sources = Sources { audit: Some(AuditSource { path: audit_path(&dir, &device), device_id: device }), beads: Some(beads(&dir)), kb: Some(kb), registry: None };
            let feeder = Feeder::open(format!("{dir}/feed"), queue, sources).expect("feeder");
            if let Some(at) = args.get("crash-at") {
                let at = match at.as_str() {
                    "audit" => Source::Audit,
                    "beads" => Source::Beads,
                    _ => Source::Kb,
                };
                feeder.set_crash_hook(move |source| {
                    if source == at {
                        println!("CRASH after the enqueue of {source:?}, before the cursor write");
                        // The crash is deliberate: mark the process as not dumpable first, so that the system's
                        // crash handler (systemd-coredump) neither stores a core nor reports a crash to the user.
                        #[cfg(target_os = "linux")]
                        // SAFETY: prctl(PR_SET_DUMPABLE, 0) only changes a flag of this process.
                        unsafe {
                            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                        }
                        std::process::abort();
                    }
                    false
                });
            }
            let mut total = 0;
            loop {
                let report = feeder.pump_all();
                for w in report.warnings() {
                    println!("WARNING {w}");
                }
                for (source, e) in report.errors() {
                    println!("ERROR {source:?}: {e}");
                }
                total += report.enqueued();
                if !report.more() || !report.errors().is_empty() {
                    break;
                }
            }
            println!("enqueued={total}");
        }
        "upload" => {
            let queue = Arc::new(Queue::open(format!("{}/queue", arg(&args, "dir"))).expect("queue"));
            let transport = HttpTransport::new(&arg(&args, "server"), Duration::from_secs(10)).expect("transport");
            let config = Config { stop_when_drained: true, poll_interval: Duration::from_millis(100), ..Config::default() };
            let uploader = Uploader::new(queue, Arc::new(transport), Arc::new(FileToken(arg(&args, "token-file"))), config, |e: UploadEvent| println!("EVENT {e:?}"));
            let end = uploader.run();
            println!("END {end:?}");
            exit(if matches!(end, RunEnd::Halted(_)) { 3 } else { 0 });
        }
        "status" => {
            let queue = Queue::open(format!("{}/queue", arg(&args, "dir"))).expect("queue");
            for stream in Stream::ALL {
                let c = queue.counts_of(stream).unwrap();
                println!("{} queued={} acked={} pending={}", c.stream, c.queued, c.acked, c.pending);
            }
        }
        other => {
            eprintln!("unknown command {other}");
            exit(2)
        }
    }
}
