//! Driver of tests/e2e-sync.sh: one command per run, so that the test can kill a process in the middle of an upload,
//! start a second one on the same queue, and so on. Not part of the product.
//!
//!   produce      --dir D --device ID --audit N --beads N --incidents N   enqueue deterministic items
//!   upload       --dir D --server URL --token-file F [--throttle-ms N] [--batch N] [--backoff-max-ms N]
//!                run the uploader until the queue is drained or the run halts (exit 0 / 3); events go to stdout
//!   double-send  --dir D --server URL --token-file F --stream S --count N   post the same batch twice, do not ack
//!   status       --dir D                                                    one line per stream
//!   lock-test    --dir D                                                    exit 4 when the queue is in use
//!   hold         --dir D --seconds N                                        keep the queue open
//!
//! Tokens are read from a file and never printed.

use std::{collections::HashMap, fs, path::Path, process::exit, sync::Arc, thread, time::Duration};

use partnerit_audit::{Context, Event as AuditEvent, Redacted, Redactor, SystemClock, Writer, WriterConfig};

use partnerit_sync::{Answer, Config, Error, Event, HttpTransport, Queue, QueuedItem, RunEnd, ServerState, Stream, TokenSource, Transport, TransportError, Uploader};
use serde_json::json;

fn arg(args: &HashMap<String, String>, name: &str) -> String {
    args.get(name).cloned().unwrap_or_else(|| {
        eprintln!("missing --{name}");
        exit(2)
    })
}

fn num(args: &HashMap<String, String>, name: &str, default: u64) -> u64 {
    args.get(name).map(|v| v.parse().expect("a number")).unwrap_or(default)
}

/// The producer's records hold no secrets, so nothing is redacted.
struct NoRedaction;

impl Redactor for NoRedaction {
    fn redact(&self, text: &str) -> Redacted {
        Redacted { text: text.to_string(), hits: Vec::new() }
    }
}

struct FileToken(String);

impl TokenSource for FileToken {
    fn access_token(&self, _fresh: bool) -> Result<String, String> {
        fs::read_to_string(&self.0).map(|t| t.trim().to_string()).map_err(|e| format!("token file: {e}"))
    }
}

/// Slows every request down so that a test can interrupt the upload.
struct Throttled {
    inner: HttpTransport,
    delay: Duration,
}

impl Transport for Throttled {
    fn post_batch(&self, token: &str, stream: Stream, items: &[QueuedItem]) -> Result<Answer, TransportError> {
        thread::sleep(self.delay);
        self.inner.post_batch(token, stream, items)
    }
    fn state(&self, token: &str) -> Result<ServerState, TransportError> {
        self.inner.state(token)
    }
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let command = argv.next().unwrap_or_default();
    let rest: Vec<String> = argv.collect();
    let args: HashMap<String, String> = rest.chunks(2).filter(|c| c.len() == 2).map(|c| (c[0].trim_start_matches("--").to_string(), c[1].clone())).collect();
    match command.as_str() {
        "produce" => {
            let queue = Queue::open(arg(&args, "dir")).expect("open the queue");
            let device = arg(&args, "device");
            for (stream, count) in [(Stream::Audit, num(&args, "audit", 0)), (Stream::Beads, num(&args, "beads", 0)), (Stream::Incidents, num(&args, "incidents", 0))] {
                for _ in 0..count {
                    let i = queue.counts_of(stream).unwrap().queued + 1;
                    let payload = match stream {
                        // A record of the real audit writer, read back from its file and parsed, as the feeder does
                        // (`crates/feed/src/audit.rs`): the server recomputes the hash of exactly such a record.
                        Stream::Audit => {
                            let path = Path::new(&arg(&args, "dir")).join("producer-audit.jsonl");
                            let writer = Writer::open(&path, WriterConfig { device_id: device.clone() }, Arc::new(NoRedaction), Arc::new(SystemClock)).expect("open the audit writer");
                            let appended = writer.append(&Context::default(), AuditEvent::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: format!("call-{i}"), arguments_summary: format!("uptime {i}") }).expect("append");
                            assert_eq!(appended.seq, i, "the audit file and the queue go in step");
                            let line = fs::read_to_string(&path).expect("read the audit file").lines().last().expect("a line").to_string();
                            serde_json::from_str::<serde_json::Value>(&line).expect("a record")
                        }
                        Stream::Beads => json!({ "database_id": "db-e2e", "kind": if i == 100 { "snapshot" } else { "event" }, "seq": i, "i": i }),
                        _ => json!({ "incident_id": format!("inc-{i}"), "i": i }),
                    };
                    let number = queue.enqueue(stream, &payload).expect("enqueue");
                    assert_eq!(number, i);
                }
            }
            println!("produced");
        }
        "upload" => {
            let queue = Arc::new(Queue::open(arg(&args, "dir")).expect("open the queue"));
            let http = HttpTransport::new(&arg(&args, "server"), Duration::from_secs(10)).expect("transport");
            let transport = Throttled { inner: http, delay: Duration::from_millis(num(&args, "throttle-ms", 0)) };
            let config = Config {
                batch_items: num(&args, "batch", 20) as usize,
                poll_interval: Duration::from_millis(100),
                backoff_initial: Duration::from_millis(200),
                backoff_max: Duration::from_millis(num(&args, "backoff-max-ms", 2000)),
                stop_when_drained: true,
                ..Config::default()
            };
            let uploader = Uploader::new(queue, Arc::new(transport), Arc::new(FileToken(arg(&args, "token-file"))), config, |e: Event| println!("EVENT {e:?}"));
            let end = uploader.run();
            println!("END {end:?}");
            exit(match end {
                RunEnd::Halted(_) => 3,
                _ => 0,
            });
        }
        "double-send" => {
            let queue = Queue::open(arg(&args, "dir")).expect("open the queue");
            let stream = Stream::parse(&arg(&args, "stream")).expect("a stream");
            let items = queue.pending(stream, num(&args, "count", 20) as usize, 1 << 20).unwrap();
            let transport = HttpTransport::new(&arg(&args, "server"), Duration::from_secs(10)).expect("transport");
            let token = FileToken(arg(&args, "token-file")).access_token(false).unwrap();
            let summary = |a: &Answer| {
                let n = |s: &str| a.results.iter().filter(|r| r.status == s).count();
                format!("acked={} stored={} duplicate={}", a.acked, n("stored"), n("duplicate"))
            };
            let first = transport.post_batch(&token, stream, &items).expect("first post");
            let second = transport.post_batch(&token, stream, &items).expect("second post");
            println!("first {}", summary(&first));
            println!("second {}", summary(&second));
        }
        "status" => {
            let queue = Queue::open(arg(&args, "dir")).expect("open the queue");
            for c in queue.counts().unwrap() {
                println!("{} queued={} acked={} pending={} retained={}", c.stream, c.queued, c.acked, c.pending, c.retained);
            }
        }
        "lock-test" => match Queue::open(arg(&args, "dir")) {
            Err(e @ Error::Locked(_)) => {
                println!("locked: {e}");
                exit(4)
            }
            Err(e) => {
                println!("error: {e}");
                exit(1)
            }
            Ok(_) => println!("opened"),
        },
        "hold" => {
            let _queue = Queue::open(arg(&args, "dir")).expect("open the queue");
            println!("holding");
            thread::sleep(Duration::from_secs(num(&args, "seconds", 60)));
        }
        other => {
            eprintln!("unknown command {other}");
            exit(2)
        }
    }
}
