//! Integration tests of partnerit-audit. All data is visibly fake.

use partnerit_audit::chain;
use partnerit_audit::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;
use time::OffsetDateTime;

const FAKE_TOKEN: &str = "FAKE-SECRET-abc123XYZ";

/// Replaces every `FAKE-SECRET-<alphanumerics>` with `[REDACTED:fake-secret:<n>]`.
struct FakeRedactor;

impl Redactor for FakeRedactor {
    fn redact(&self, text: &str) -> Redacted {
        let mut out = String::new();
        let mut hits = Vec::new();
        let mut rest = text;
        let mut base = 0usize;
        while let Some(i) = rest.find("FAKE-SECRET-") {
            let tail = &rest[i + "FAKE-SECRET-".len()..];
            let n = tail.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(tail.len());
            let len = "FAKE-SECRET-".len() + n;
            out.push_str(&rest[..i]);
            out.push_str(&format!("[REDACTED:fake-secret:{}]", hits.len() + 1));
            hits.push(Hit { rule: "fake-secret".into(), position: base + i, length: len, format: None });
            rest = &rest[i + len..];
            base += i + len;
        }
        out.push_str(rest);
        Redacted { text: out, hits }
    }
}

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(FixedClock(OffsetDateTime::from_unix_timestamp(1_796_000_000).unwrap()))
}

fn cfg() -> WriterConfig {
    WriterConfig { device_id: "device-fake-1".into() }
}

/// Retries for a short time on `Locked`: the node test forks a child, and between `fork` and `exec` the child holds a
/// copy of every open descriptor of the test process, including the one that carries the lock of a writer that was
/// just dropped. The refusal tests still see `Locked` after the retries run out.
fn open(path: &Path) -> Result<Writer, AuditError> {
    let mut tries = 0;
    loop {
        match Writer::open(path, cfg(), Arc::new(FakeRedactor), clock()) {
            Err(AuditError::Locked(_)) if tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

fn ctx(conv: &str, session: &str) -> Context {
    Context {
        user_id: Some("user-fake".into()),
        conversation: Some(ConversationId::native(conv).unwrap()),
        system_id: Some("system-fake".into()),
        host_id: Some("host-fake".into()),
        session_key: Some(session.into()),
    }
}

fn started(n: usize) -> Event {
    Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: format!("call-{n}"), arguments_summary: format!("uptime #{n}") }
}

fn write_log(dir: &Path, name: &str, n: usize) -> PathBuf {
    let path = dir.join(name);
    let w = open(&path).unwrap();
    for i in 0..n {
        w.append(&ctx("conv-a", "sess-1"), started(i)).unwrap();
    }
    path
}

fn lines(path: &Path) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap();
    bytes.split_inclusive(|b| *b == b'\n').map(<[u8]>::to_vec).collect()
}

fn write_lines(path: &Path, lines: &[Vec<u8>]) {
    std::fs::write(path, lines.concat()).unwrap();
}

fn problem(path: &Path) -> Problem {
    match verify(path) {
        Err(VerifyError::Problem(p)) => p,
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[test]
fn chain_verifies_after_1000_appends() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    for i in 0..1000 {
        let a = w.append(&ctx("conv-a", "sess-1"), started(i)).unwrap();
        assert_eq!(a.seq, i as u64 + 1);
    }
    let head = verify(&path).unwrap();
    assert_eq!(head.count, 1000);
    assert_eq!(head.last_seq, 1000);
    assert_eq!(head, w.head());
    // the first record chains from the genesis value of the device
    let first: Record = serde_json::from_slice(lines(&path)[0].strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(first.prev, chain::genesis_hash("device-fake-1"));
    assert_eq!(first.ts, "2026-11-30T00:53:20.000Z");
}

#[test]
fn reopening_continues_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 5);
    let w = open(&path).unwrap();
    assert_eq!(w.head().last_seq, 5);
    w.append(&ctx("conv-a", "sess-1"), started(5)).unwrap();
    assert_eq!(verify(&path).unwrap().count, 6);
    drop(w);
    let other = Writer::open(&path, WriterConfig { device_id: "other".into() }, Arc::new(FakeRedactor), clock());
    assert!(matches!(other, Err(AuditError::DeviceMismatch { .. })));
}

#[test]
fn tamper_one_byte_is_a_broken_hash() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 10);
    let mut l = lines(&path);
    let pos = l[3].windows(5).position(|w| w == b"uptim").unwrap();
    l[3][pos] = b'U';
    write_lines(&path, &l);
    let p = problem(&path);
    assert_eq!((p.kind, p.line), (ProblemKind::BrokenHash, 4));
}

#[test]
fn tamper_forged_link_is_a_broken_link() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 6);
    let mut l = lines(&path);
    // rewrite record 3 with a wrong prev and a correct hash
    let text = String::from_utf8(l[2].clone()).unwrap();
    let rec: Record = serde_json::from_str(text.trim_end()).unwrap();
    let body_end = text.len() - 1 - chain::SUFFIX_LEN;
    let body = text[..body_end].replace(&rec.prev, &"0".repeat(64));
    l[2] = format!("{}\n", chain::seal(&body).0).into_bytes();
    write_lines(&path, &l);
    let p = problem(&path);
    assert_eq!((p.kind, p.line), (ProblemKind::BrokenLink, 3));
}

#[test]
fn tamper_deleted_line_is_a_sequence_gap() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 10);
    let mut l = lines(&path);
    l.remove(4);
    write_lines(&path, &l);
    let p = problem(&path);
    assert_eq!((p.kind, p.line), (ProblemKind::SequenceGap, 5));
}

#[test]
fn tamper_swapped_lines_are_reordered() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 10);
    let mut l = lines(&path);
    l.swap(4, 5);
    write_lines(&path, &l);
    let p = problem(&path);
    assert_eq!((p.kind, p.line), (ProblemKind::Reordered, 5));
    // a repeated line is reported as reordered too
    let mut l = lines(&path);
    l.swap(4, 5);
    let dup = l[2].clone();
    l.insert(3, dup);
    write_lines(&path, &l);
    assert_eq!(problem(&path).kind, ProblemKind::Reordered);
}

#[test]
fn tamper_appended_garbage() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 4);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"garbage line\n");
    std::fs::write(&path, &bytes).unwrap();
    let p = problem(&path);
    assert_eq!((p.kind, p.line), (ProblemKind::Unparseable, 5));
    // garbage in the middle
    let mut l = lines(&path);
    l.truncate(4);
    l.insert(2, b"{not json}\n".to_vec());
    write_lines(&path, &l);
    assert_eq!(problem(&path).kind, ProblemKind::Unparseable);
    // garbage without a newline looks like a torn tail
    let path2 = write_log(dir.path(), "b.log", 4);
    let mut bytes2 = std::fs::read(&path2).unwrap();
    bytes2.extend_from_slice(b"garbage");
    std::fs::write(&path2, &bytes2).unwrap();
    assert_eq!(problem(&path2).kind, ProblemKind::TornTail);
}

#[test]
fn removing_the_last_line_needs_the_expected_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 10);
    let before = verify(&path).unwrap();
    let mut l = lines(&path);
    l.pop();
    write_lines(&path, &l);
    // undetectable from the file alone
    assert_eq!(verify(&path).unwrap().count, 9);
    // detected against the head the server holds
    match verify_against(&path, Some(&before)) {
        Err(VerifyError::Problem(p)) => assert_eq!(p.kind, ProblemKind::Truncated),
        other => panic!("{other:?}"),
    }
    // a different record at the expected position is detected too
    let other = write_log(dir.path(), "b.log", 9);
    let w = open(&other).unwrap();
    w.append(&ctx("conv-b", "sess-2"), started(99)).unwrap();
    match verify_against(&other, Some(&before)) {
        Err(VerifyError::Problem(p)) => assert_eq!(p.kind, ProblemKind::HeadMismatch),
        other => panic!("{other:?}"),
    }
    // a log that is longer than the expected head, with the same history, passes
    let c = write_log(dir.path(), "c.log", 12);
    assert!(verify_against(&c, Some(&before)).is_ok());
}

#[test]
fn torn_tail_sweep_at_every_byte_of_the_last_record() {
    let dir = tempfile::tempdir().unwrap();
    // a last record that is long enough and contains multi-byte text
    let path = dir.path().join("full.log");
    {
        let w = open(&path).unwrap();
        for i in 0..4 {
            w.append(&ctx("conv-a", "sess-1"), started(i)).unwrap();
        }
        w.append(
            &ctx("conv-a", "sess-1"),
            Event::ApprovalRequested {
                approval_id: "appr-1".into(),
                command: "rm -rf /srv/fake-żółć".into(),
                impact_summary: "3 files".into(),
            },
        )
        .unwrap();
    }
    let full = std::fs::read(&path).unwrap();
    let all = lines(&path);
    let last_len = all.last().unwrap().len();
    let prefix_len = full.len() - last_len;
    for k in 1..last_len {
        let torn = &full[..prefix_len + k];
        // one scratch file, reused: the sweep keeps no copies of the truncated logs
        let p = dir.path().join("torn.log");
        std::fs::write(&p, torn).unwrap();

        // without recovery the tail is reported, and verification does not claim success
        let found = problem(&p);
        assert_eq!(found.kind, ProblemKind::TornTail, "k={k}");
        assert_eq!(found.line, 5, "k={k}");

        // opening keeps every earlier byte and the fragment, adds a recovery record, and the chain verifies
        let w = open(&p).unwrap_or_else(|e| panic!("k={k}: {e}"));
        let after = std::fs::read(&p).unwrap();
        assert_eq!(&after[..torn.len()], torn, "k={k}: earlier bytes changed");
        let head = verify(&p).unwrap_or_else(|e| panic!("k={k}: {e}"));
        assert_eq!(head.count, 5, "k={k}");
        w.append(&ctx("conv-a", "sess-1"), started(100)).unwrap();
        assert_eq!(verify(&p).unwrap().count, 6, "k={k}");
        let rec = RecordReader::collect_records(&p, Filter::default()).unwrap();
        match &rec[4].event {
            Event::LogRecovered { offset, length, sha256 } => {
                assert_eq!(*offset, prefix_len as u64);
                let region = &after[prefix_len..prefix_len + *length as usize];
                assert_eq!(&region[..k], &full[prefix_len..prefix_len + k]);
                assert_eq!(*sha256, chain::sha256_hex(region));
            }
            e => panic!("k={k}: {e:?}"),
        }
        // a second open of the repaired file changes nothing
        drop(w);
        let before = std::fs::read(&p).unwrap();
        drop(open(&p).unwrap());
        assert_eq!(std::fs::read(&p).unwrap(), before, "k={k}");
        std::fs::remove_file(&p).unwrap();
    }
    // a log torn inside its very first record
    let first_len = all[0].len();
    for k in [1, first_len / 2, first_len - 1] {
        let p = dir.path().join(format!("first-{k}.log"));
        std::fs::write(&p, &full[..k]).unwrap();
        drop(open(&p).unwrap());
        assert_eq!(verify(&p).unwrap().count, 1);
    }
}

#[test]
fn a_crash_during_recovery_is_recovered_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 3);
    let mut bytes = std::fs::read(&path).unwrap();
    let keep = bytes.len();
    bytes.extend_from_slice(b"{\"v\":1,\"seq\":4,\"pre");
    std::fs::write(&path, &bytes).unwrap();
    drop(open(&path).unwrap());
    // second crash: the recovery record itself is torn off after the first newline
    let repaired = std::fs::read(&path).unwrap();
    let cut = repaired[keep..].iter().position(|b| *b == b'\n').unwrap() + keep + 1 + 10;
    std::fs::write(&path, &repaired[..cut]).unwrap();
    drop(open(&path).unwrap());
    let head = verify(&path).unwrap();
    assert_eq!(head.count, 4);
    assert_eq!(&std::fs::read(&path).unwrap()[..cut], &repaired[..cut]);
}

#[test]
fn damage_in_the_middle_refuses_to_open_and_leaves_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 6);
    let mut l = lines(&path);
    l.remove(2);
    write_lines(&path, &l);
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(open(&path), Err(AuditError::Corrupt(p)) if p.kind == ProblemKind::SequenceGap));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn no_secret_bytes_reach_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    let c = ctx("conv-a", "sess-1");
    w.append(&c, Event::ToolCallStarted {
        tool: "tmux_ssh_run".into(),
        call_id: "c1".into(),
        arguments_summary: format!("curl -H 'token: {FAKE_TOKEN}' https://example.invalid"),
    })
    .unwrap();
    w.append(&c, Event::ApprovalRequested {
        approval_id: "a1".into(),
        command: format!("export X={FAKE_TOKEN}"),
        impact_summary: format!("writes {FAKE_TOKEN} to a file"),
    })
    .unwrap();
    w.append(&c, Event::ToolCallFinished {
        tool: "tmux_ssh_run".into(),
        call_id: "c1".into(),
        outcome: Outcome::Refused { reason: format!("secret {FAKE_TOKEN} in command") },
        duration_ms: 3,
        output_bytes: 0,
    })
    .unwrap();
    drop(w);
    let bytes = std::fs::read(&path).unwrap();
    let hay = String::from_utf8_lossy(&bytes);
    assert!(!hay.contains(FAKE_TOKEN));
    assert!(!hay.contains("abc123XYZ"));
    assert!(hay.contains("[REDACTED:fake-secret:1]"));
    assert_eq!(verify(&path).unwrap().count, 3 + 4); // 3 events + one secret record per hit (1 + 2 + 1)
    let recs = RecordReader::collect_records(&path, Filter::default()).unwrap();
    let secrets: Vec<_> = recs.iter().filter(|r| matches!(r.event, Event::SecretDetected { .. })).collect();
    assert_eq!(secrets.len(), 4);
    match &secrets[0].event {
        Event::SecretDetected { rule, route, field, position, length, reached, format } => {
            assert_eq!(rule, "fake-secret");
            assert_eq!(*route, SecretRoute::AuditField);
            assert_eq!(field.as_deref(), Some("arguments_summary"));
            assert_eq!(*length as usize, FAKE_TOKEN.len());
            assert_eq!(*position, "curl -H 'token: ".len() as u64);
            assert_eq!(reached.disk, Reach::No);
            assert_eq!(*format, None);
        }
        e => panic!("{e:?}"),
    }
    // the secret record carries the same context as the event that triggered it
    assert_eq!(secrets[0].conversation, Some(ConversationId::native("conv-a").unwrap()));
}

/// The name of a field is the key of a tool's result, which can be the secret itself.
#[test]
fn the_field_of_a_secret_record_is_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let w = open(&path).unwrap();
    let c = ctx("conv-a", "sess-1");
    let found = |field: &str| Event::SecretDetected {
        rule: "r".into(),
        route: SecretRoute::ToolResult,
        field: Some(field.into()),
        position: 0,
        length: 1,
        reached: Reached { model: Reach::No, host: Reach::Yes, disk: Reach::No },
        format: None,
    };
    w.append(&c, found(&format!("result.{FAKE_TOKEN}"))).unwrap();
    w.append(&c, found("result.output")).unwrap();
    drop(w);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(FAKE_TOKEN) && text.contains("result.[REDACTED:") && text.contains("result.output"), "{text}");
}

#[test]
fn a_second_writer_on_the_same_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let first = open(&path).unwrap();
    assert!(matches!(open(&path), Err(AuditError::Locked(_))));
    first.append(&ctx("c", "s"), started(0)).unwrap();
    assert_eq!(verify(&path).unwrap().count, 1);
    drop(first);
    assert!(open(&path).is_ok());
}

#[test]
fn concurrent_appends_produce_a_valid_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = Arc::new(open(&path).unwrap());
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let w = Arc::clone(&w);
            std::thread::spawn(move || {
                for i in 0..100 {
                    w.append(&ctx(&format!("conv-{t}"), "sess-1"), started(i)).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let head = verify(&path).unwrap();
    assert_eq!(head.count, 800);
    for t in 0..8 {
        let f = Filter { conversation: Some(ConversationId::native(&format!("conv-{t}")).unwrap()), session: None };
        assert_eq!(RecordReader::collect_records(&path, f).unwrap().len(), 100);
    }
}

#[test]
fn unknown_kinds_still_verify_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 2);
    let head = verify(&path).unwrap();
    let body = format!(
        "{{\"v\":1,\"seq\":3,\"prev\":\"{}\",\"ts\":\"2026-12-06T10:00:00.000Z\",\"device\":\"device-fake-1\",\"user\":null,\
         \"conversation\":null,\"system\":null,\"host\":null,\"session\":null,\"kind\":\"future_kind\",\"data\":{{\"x\":1}}",
        head.last_hash
    );
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(format!("{}\n", chain::seal(&body).0).as_bytes());
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(verify(&path).unwrap().count, 3);
    let recs = RecordReader::collect_records(&path, Filter::default()).unwrap();
    assert!(matches!(&recs[2].event, Event::Unknown { kind, .. } if kind == "future_kind"));
    // and a writer can continue after it
    drop(open(&path).unwrap().append(&Context::default(), Event::Login { method: None }).unwrap());
    assert_eq!(verify(&path).unwrap().count, 4);
}

#[test]
fn every_event_kind_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    let c = ctx("conv-a", "sess-1");
    let events = vec![
        started(1),
        Event::ToolCallFinished { tool: "t".into(), call_id: "c".into(), outcome: Outcome::Ok, duration_ms: 5, output_bytes: 42 },
        Event::ToolCallFinished { tool: "t".into(), call_id: "c".into(), outcome: Outcome::Error { code: "E_X".into() }, duration_ms: 5, output_bytes: 0 },
        Event::ApprovalRequested { approval_id: "a".into(), command: "ls".into(), impact_summary: "none".into() },
        Event::ApprovalApproved { approval_id: "a".into(), impact_summary: "none".into() },
        Event::ApprovalCancelled { approval_id: "a".into(), impact_summary: "none".into() },
        Event::ApprovalTimedOut { approval_id: "a".into(), impact_summary: "none".into() },
        Event::LeaseAcquired {},
        Event::LeaseReleased {},
        Event::LeaseTakenOver { from: Some(ConversationId::native("conv-old").unwrap()) },
        Event::SessionOpened { transport: "ssh".into() },
        Event::SessionClosed { reason: "done".into() },
        Event::AgentLaunched { cli: "claude".into(), guarded: true },
        Event::AgentStopped { cli: "claude".into(), guarded: true, ended_by: None, reason: None, exit_code: None, signal: None },
        Event::Login { method: None },
        Event::Logout { reason: None },
        Event::TicketRenewalFailed { reason: "offline".into() },
        Event::SecretDetected {
            rule: "r".into(),
            route: SecretRoute::ToolResult,
            field: None,
            position: 1,
            length: 2,
            reached: Reached { model: Reach::No, host: Reach::Unknown, disk: Reach::Yes },
            format: Some(SecretFormat::Invalid),
        },
    ];
    for e in &events {
        w.append(&c, e.clone()).unwrap();
    }
    let recs = RecordReader::collect_records(&path, Filter::default()).unwrap();
    assert_eq!(recs.len(), events.len());
    for (r, e) in recs.iter().zip(&events) {
        assert_eq!(&r.event, e);
    }
}

#[test]
fn reader_filters_and_tolerates_a_growing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    w.append(&ctx("conv-a", "sess-1"), started(0)).unwrap();
    w.append(&ctx("conv-b", "sess-2"), started(1)).unwrap();
    w.append(&ctx("conv-a", "sess-2"), started(2)).unwrap();

    let by_conv = Filter { conversation: Some(ConversationId::native("conv-a").unwrap()), session: None };
    assert_eq!(RecordReader::collect_records(&path, by_conv).unwrap().len(), 2);
    let by_session = Filter { conversation: None, session: Some("sess-2".into()) };
    assert_eq!(RecordReader::collect_records(&path, by_session).unwrap().len(), 2);
    let both = Filter { conversation: Some(ConversationId::native("conv-a").unwrap()), session: Some("sess-2".into()) };
    assert_eq!(RecordReader::collect_records(&path, both).unwrap().len(), 1);

    // a reader that is open while the writer keeps appending, and a half-written last line
    let mut reader = RecordReader::open(&path).unwrap();
    assert_eq!(reader.by_ref().count(), 3);
    assert!(reader.next().is_none());
    w.append(&ctx("conv-a", "sess-1"), started(3)).unwrap();
    let next = reader.next().unwrap().unwrap();
    assert_eq!(next.seq, 4);
    let full = std::fs::read(&path).unwrap();
    // The writer goes first: on Windows its handle lets nobody else write (the crate's "Durability and locking").
    drop(w);
    let mut raw = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    use std::io::Write;
    raw.write_all(b"{\"v\":1,\"seq\":5").unwrap();
    assert!(reader.next().is_none());
    drop(raw);
    let _ = full;
}

#[cfg(unix)]
#[test]
fn the_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    drop(open(&path).unwrap());
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn cost_of_a_synced_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    let n = 300;
    let t = Instant::now();
    for i in 0..n {
        w.append(&ctx("conv-a", "sess-1"), started(i)).unwrap();
    }
    let per = t.elapsed() / n as u32;
    eprintln!("synced append (fdatasync) in {}: {per:?} per record over {n} records", dir.path().display());
}

fn node_available() -> bool {
    Command::new("node").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

#[test]
fn node_verifier_agrees_with_the_rust_verifier() {
    if !node_available() {
        eprintln!("SKIPPED: node is not installed");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/verify_chain.mjs");
    let run = |path: &Path, head: Option<&Path>| {
        let mut cmd = Command::new("node");
        cmd.arg(&script).arg(path);
        if let Some(h) = head {
            cmd.arg(h);
        }
        let out = cmd.output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).trim().to_string())
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    for i in 0..300 {
        let summary = if i % 50 == 0 { format!("echo {FAKE_TOKEN} żółć \"quoted\" \\ back") } else { format!("uptime #{i}") };
        w.append(&ctx("conv-a", "sess-1"), Event::ToolCallStarted {
            tool: "tmux_ssh_run".into(),
            call_id: format!("c{i}"),
            arguments_summary: summary,
        })
        .unwrap();
    }
    drop(w);
    let head = verify(&path).unwrap();
    let (ok, out) = run(&path, None);
    println!("node: {out}");
    assert!(ok, "{out}");
    assert_eq!(out, format!("OK count={} last_seq={} last_hash={}", head.count, head.last_seq, head.last_hash));

    // the same with a recovered torn tail inside
    let bytes = std::fs::read(&path).unwrap();
    let torn = dir.path().join("torn.log");
    std::fs::write(&torn, &bytes[..bytes.len() - 50]).unwrap();
    drop(open(&torn).unwrap().append(&Context::default(), Event::Logout { reason: None }).unwrap());
    let head = verify(&torn).unwrap();
    let (ok, out) = run(&torn, None);
    println!("node (recovered): {out}");
    assert!(ok, "{out}");
    assert_eq!(out, format!("OK count={} last_seq={} last_hash={}", head.count, head.last_seq, head.last_hash));

    // tampering is found by the Node implementation too
    let mut l = lines(&path);
    l.swap(10, 11);
    let swapped = dir.path().join("swapped.log");
    write_lines(&swapped, &l);
    let (ok, out) = run(&swapped, None);
    assert!(!ok);
    assert_eq!(out, "FAIL line=11 kind=reordered");

    // and truncation against the expected head
    let mut l = lines(&path);
    l.pop();
    let cut = dir.path().join("cut.log");
    write_lines(&cut, &l);
    let expected = dir.path().join("head.json");
    std::fs::write(&expected, serde_json::to_string(&verify(&path).unwrap()).unwrap()).unwrap();
    let (ok, out) = run(&cut, Some(&expected));
    assert!(!ok);
    assert!(out.ends_with("kind=truncated"), "{out}");
}

#[test]
fn the_worked_example_of_the_crate_docs_is_correct() {
    const LINE: &str = r#"{"v":1,"seq":1,"prev":"8e34e6bcc32ee21dedb3b71f25a325d66c01bf083a7eebc7d89b1a34d8ddfa8c","ts":"2026-11-30T00:53:20.000Z","device":"device-fake-1","user":"user-fake","conversation":"conv-fake","system":"system-fake","host":"host-fake","session":"sess-fake","kind":"tool_call_started","data":{"arguments_summary":"uptime","call_id":"call-1","tool":"tmux_ssh_run"},"hash":"1530c8fb815fd4d0e6ac0c870fa77ab870ad69e18bfb5190f95df3fc267ee53d"}"#;
    let docs = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")).unwrap();
    assert!(docs.contains(LINE), "the example line in src/lib.rs differs from the tested one");
    assert_eq!(chain::check_line(LINE.as_bytes()).unwrap(), "1530c8fb815fd4d0e6ac0c870fa77ab870ad69e18bfb5190f95df3fc267ee53d");
    assert_eq!(chain::genesis_hash("device-fake-1"), "8e34e6bcc32ee21dedb3b71f25a325d66c01bf083a7eebc7d89b1a34d8ddfa8c");

    // and the writer produces exactly this line
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    let c = Context {
        user_id: Some("user-fake".into()),
        conversation: Some(ConversationId::native("conv-fake").unwrap()),
        system_id: Some("system-fake".into()),
        host_id: Some("host-fake".into()),
        session_key: Some("sess-fake".into()),
    };
    w.append(&c, Event::ToolCallStarted { tool: "tmux_ssh_run".into(), call_id: "call-1".into(), arguments_summary: "uptime".into() })
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{LINE}\n"));
}

/// Appends `n` bytes without a newline, in small chunks.
fn append_without_newline(path: &Path, n: usize) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    let chunk = vec![b'x'; 64 * 1024];
    let mut left = n;
    while left > 0 {
        let k = left.min(chunk.len());
        f.write_all(&chunk[..k]).unwrap();
        left -= k;
    }
}

#[test]
fn an_over_long_line_is_reported_and_refuses_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 5);
    let valid_len = std::fs::metadata(&path).unwrap().len();
    append_without_newline(&path, MAX_LINE_LEN + 10);
    let before_len = std::fs::metadata(&path).unwrap().len();

    let p = problem(&path);
    assert_eq!((p.kind, p.line, p.offset), (ProblemKind::LineTooLong, 6, valid_len));

    assert!(matches!(open(&path), Err(AuditError::Corrupt(p)) if p.kind == ProblemKind::LineTooLong));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), before_len, "the file must be left alone");

    // the reader returns the valid records, then one error, then stops
    let mut r = RecordReader::open(&path).unwrap();
    for _ in 0..5 {
        assert!(r.next().unwrap().is_ok());
    }
    let e = r.next().unwrap().unwrap_err();
    assert_eq!((e.kind, e.line, e.offset), (ReadErrorKind::LineTooLong, 6, valid_len));
    assert!(r.next().is_none());

    // a very long run of short garbage lines is bounded too
    let path = write_log(dir.path(), "b.log", 2);
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        let junk = vec![b'\n'; 64 * 1024];
        for _ in 0..(2 * MAX_LINE_LEN / junk.len() + 2) {
            f.write_all(&junk).unwrap();
        }
    }
    assert_eq!(problem(&path).kind, ProblemKind::LineTooLong);
}

#[test]
fn a_record_that_would_exceed_the_line_limit_is_shortened() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_log(dir.path(), "a.log", 3);
    let w = open(&path).unwrap();
    let big = Event::ToolCallStarted {
        tool: "t".into(),
        call_id: "c".into(),
        arguments_summary: "a".repeat(MAX_LINE_LEN),
    };
    assert!(matches!(w.append(&ctx("c", "s"), big), Err(AuditError::RecordTooLong { .. })));
    // The log says that there was a record of this kind, how long it was, and which text it was.
    let stored: serde_json::Value = serde_json::from_slice(lines(&path).last().unwrap()).unwrap();
    assert_eq!((stored["kind"].as_str(), stored["session"].as_str(), stored["data"]["tool"].as_str()), (Some("tool_call_started"), Some("s"), Some("t")));
    assert!(stored["data"]["arguments_summary"].as_str().is_some_and(|t| t.starts_with("aaa") && t.len() < 3000));
    let whole = format!("{{\"arguments_summary\":\"{}\",\"call_id\":\"c\",\"tool\":\"t\"}}", "a".repeat(MAX_LINE_LEN));
    assert_eq!(stored["data"]["oversized"], serde_json::json!({"length": whole.len(), "sha256": partnerit_audit::chain::sha256_hex(whole.as_bytes())}));
    // the writer is still usable and the chain verifies
    w.append(&ctx("c", "s"), started(9)).unwrap();
    assert_eq!(verify(&path).unwrap().count, 5);
    // a record just under the limit is accepted
    let fits = Event::ToolCallStarted {
        tool: "t".into(),
        call_id: "c".into(),
        arguments_summary: "a".repeat(MAX_LINE_LEN - 1000),
    };
    w.append(&ctx("c", "s"), fits).unwrap();
    assert_eq!(verify(&path).unwrap().count, 6);
    // Very many small fields: only the length and the hash stay.
    let many = Event::Unknown { kind: "own".into(), data: serde_json::Value::Array((0..200_000).map(|n| format!("n{n}").into()).collect()) };
    assert!(matches!(w.append(&ctx("c", "s"), many), Err(AuditError::RecordTooLong { .. })));
    assert_eq!(verify(&path).unwrap().count, 7);
}

/// The application's own kinds have variants, and a variant is stored as the very bytes the same kind written through
/// `Event::Unknown` was (the server and old logs depend on them), and reads back typed.
#[test]
fn own_kinds_are_typed_and_stored_like_unknown() {
    use serde_json::{json, Map, Value};
    let hook: Map<String, Value> = json!({"event": "pre_tool", "decision": "deny", "programs": ["ssh"]}).as_object().unwrap().clone();
    let cases: Vec<(Event, &str, Value)> = vec![
        (Event::AgentHook { fields: hook.clone() }, "agent_hook", Value::Object(hook)),
        (
            Event::AgentLaunchNotGuarded { cli: "claude".into(), missing: vec!["a".into(), "b".into()] },
            "agent_launch_not_guarded",
            json!({"cli": "claude", "missing": ["a", "b"]}),
        ),
        (
            Event::AgentLaunchWarnings { cli: "copilot".into(), warnings: vec!["a".into(), "b".into()] },
            "agent_launch_warnings",
            json!({"cli": "copilot", "warnings": ["a", "b"]}),
        ),
        (Event::AppConnectionRefused { role: "mcp".into(), reason: "bad token".into() }, "app_connection_refused", json!({"role": "mcp", "reason": "bad token"})),
        // The four fields that say how a launch ended are left out when unknown (job-abp).
        (
            Event::AgentStopped { cli: "claude".into(), guarded: true, ended_by: Some("program_ended".into()), reason: None, exit_code: Some(3), signal: None },
            "agent_stopped",
            json!({"cli": "claude", "guarded": true, "ended_by": "program_ended", "exit_code": 3}),
        ),
        (
            Event::AgentStopped { cli: "copilot".into(), guarded: false, ended_by: Some("tab_closed".into()), reason: Some("killed".into()), exit_code: None, signal: Some(9) },
            "agent_stopped",
            json!({"cli": "copilot", "guarded": false, "ended_by": "tab_closed", "reason": "killed", "signal": 9}),
        ),
        (Event::AgentStopped { cli: "claude".into(), guarded: true, ended_by: None, reason: None, exit_code: None, signal: None }, "agent_stopped", json!({"cli": "claude", "guarded": true})),
        (
            Event::AgentDirectoryChanged { cli: "claude".into(), directory: "/a".into(), previous: "/b".into() },
            "agent_directory_changed",
            json!({"cli": "claude", "directory": "/a", "previous": "/b"}),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    for (n, (typed, kind, data)) in cases.into_iter().enumerate() {
        let line_of = |name: &str, event: Event| {
            let path = dir.path().join(name);
            let w = open(&path).unwrap();
            w.append(&Context::default(), event).unwrap();
            drop(w);
            let line = std::fs::read_to_string(&path).unwrap();
            (path, line.split("\"kind\":").nth(1).unwrap().split(",\"hash\"").next().unwrap().to_string())
        };
        let (path, typed_tail) = line_of(&format!("typed-{n}-{kind}.log"), typed.clone());
        let (_, unknown_tail) = line_of(&format!("unknown-{n}-{kind}.log"), Event::Unknown { kind: kind.into(), data });
        assert_eq!(typed_tail, unknown_tail, "{kind}");
        let recs = RecordReader::collect_records(&path, Filter::default()).unwrap();
        assert_eq!(recs[0].event, typed, "{kind} reads back typed");
    }
}

/// The unique part of a session key is 12 lowercase hex digits and differs from call to call (job-8vg.51).
#[test]
fn a_session_uid_is_twelve_hex_digits_and_does_not_repeat() {
    let uids: std::collections::BTreeSet<String> = (0..200).map(|_| new_session_uid()).collect();
    assert_eq!(uids.len(), 200);
    assert!(uids.iter().all(|u| u.len() == 12 && u.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))), "{uids:?}");
}

/// An `agent_stopped` record written before it carried how the launch ended (only `cli` and `guarded`) still reads typed,
/// and the old separate `agent_stop_reason` record reads as an unknown kind (job-abp).
#[test]
fn an_old_agent_stopped_record_reads_and_the_old_stop_reason_kind_is_unknown() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.log");
    let w = open(&path).unwrap();
    w.append(&Context::default(), Event::Unknown { kind: "agent_stopped".into(), data: json!({"cli": "claude", "guarded": true}) }).unwrap();
    let old = json!({"cli": "claude", "ended_by": "program_ended", "reason": null, "exit_code": 3, "signal": null});
    w.append(&Context::default(), Event::Unknown { kind: "agent_stop_reason".into(), data: old.clone() }).unwrap();
    drop(w);
    let recs = RecordReader::collect_records(&path, Filter::default()).unwrap();
    assert_eq!(recs[0].event, Event::AgentStopped { cli: "claude".into(), guarded: true, ended_by: None, reason: None, exit_code: None, signal: None });
    assert_eq!(recs[1].event, Event::Unknown { kind: "agent_stop_reason".into(), data: old });
}

/// A core's log carries `data.context.core` in every record, the recovery record of a torn tail included, with the keys
/// sorted; the record keeps its twelve fields, both verifiers accept the chain, and typed events still read typed.
#[test]
fn a_core_log_has_the_core_in_the_context_of_every_record() {
    let core = CoreContext { instance: "core-fake-1".into(), host: "jump-fake".into(), account: "operator-fake".into() };
    let open_core = |path: &Path| Writer::open_for_core(path, cfg(), core.clone(), Arc::new(FakeRedactor), clock()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.log");
    let w = open_core(&path);
    w.append(&ctx("conv-a", "sess-1"), started(1)).unwrap();
    w.append(&Context::default(), Event::Unknown { kind: "x_custom".into(), data: serde_json::json!({"zeta": 1, "context": {"window": "w-fake"}}) }).unwrap();
    drop(w);
    // A torn tail: the recovery record is written by the opening writer, before anything else.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,\"seq\":3,\"torn");
    std::fs::write(&path, &bytes).unwrap();
    let w = open_core(&path);
    w.append(&ctx("conv-a", "sess-1"), started(2)).unwrap();
    drop(w);

    let records: Vec<serde_json::Value> = std::fs::read(&path)
        .unwrap()
        .split(|b| *b == b'\n')
        .filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok())
        .collect();
    let kinds: Vec<&str> = records.iter().map(|r| r["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["tool_call_started", "x_custom", "log_recovered", "tool_call_started"]);
    for r in &records {
        assert_eq!(r.as_object().unwrap().len(), 13, "twelve fields and the hash: {r}");
        assert_eq!(r["data"]["context"]["core"], serde_json::json!({"account": "operator-fake", "host": "jump-fake", "instance": "core-fake-1"}), "{r}");
    }
    assert_eq!(records[1]["data"]["context"]["window"], "w-fake", "a context of the event's own keeps its keys");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(r#""context":{"core":{"account":"operator-fake","host":"jump-fake","instance":"core-fake-1"}}"#), "keys sorted");
    verify(&path).unwrap();
    let typed = RecordReader::collect_records(&path, Filter::default()).unwrap();
    assert_eq!(typed[0].event, started(1));
    if node_available() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/verify_chain.mjs");
        let out = Command::new("node").arg(&script).arg(&path).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    }
}

/// A record of a bound session carries `data.context.server` and, when the caller named no host, the registry's host id;
/// a record of another session, or of none, is what it was. The chain verifies, in Rust and in the Node verifier.
#[test]
fn a_record_of_a_bound_session_carries_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.log");
    let w = open(&path).unwrap();
    let key = "ssh-0123456789ab";
    server::bind_session(key, "web-01.example.test:2222");
    server::bind_host_id(key, "host-fake-1");
    let unnamed = |session: &str| Context { host_id: None, ..ctx("conv-a", session) };
    w.append(&unnamed(key), started(1)).unwrap();
    let named = Context { host_id: Some("host-fake-2".into()), ..ctx("conv-a", key) };
    w.append(&named, Event::Unknown { kind: "x_custom".into(), data: serde_json::json!({"zeta": 1, "context": {"window": "w-fake"}}) }).unwrap();
    w.append(&unnamed("ssh-ba9876543210"), started(2)).unwrap();
    w.append(&Context::default(), started(3)).unwrap();
    drop(w);

    let records: Vec<serde_json::Value> = std::fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(records[0]["data"]["context"]["server"], "web-01.example.test:2222");
    assert_eq!(records[0]["host"], "host-fake-1");
    assert_eq!(records[1]["data"]["context"]["server"], "web-01.example.test:2222");
    assert_eq!(records[1]["data"]["context"]["window"], "w-fake", "a context of the event's own keeps its keys");
    assert_eq!(records[1]["host"], "host-fake-2", "a host the caller named is kept");
    for r in &records[2..] {
        assert!(r["data"].get("context").is_none(), "{r}");
        assert!(r["host"].is_null(), "{r}");
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(r#""context":{"server":"web-01.example.test:2222","window":"w-fake"}"#), "keys sorted");
    verify(&path).unwrap();
    if node_available() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/verify_chain.mjs");
        let out = Command::new("node").arg(&script).arg(&path).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    }
}

/// A record without `format` is byte for byte what versions before the field wrote: both kinds share one chain.
/// The other side chooses the name a session is bound to, so the label is redacted like a free text.
#[test]
fn the_server_of_a_session_is_redacted_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.log");
    struct Label;
    impl Redactor for Label {
        fn redact(&self, text: &str) -> Redacted {
            Redacted { text: text.replace("fake-token-1", "[REDACTED:fake:1]"), hits: Vec::new() }
        }
    }
    let w = Writer::open(&path, cfg(), Arc::new(Label), clock()).unwrap();
    partnerit_audit::server::bind_session("web-label-test", "https://fake-token-1.example.test/");
    w.append(&ctx("c", "web-label-test"), started(1)).unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&lines(&path)[0]).unwrap();
    let label = stored["data"]["context"]["server"].as_str().unwrap();
    assert_eq!(label, "[REDACTED:fake:1].example.test");
}

#[test]
fn records_with_and_without_the_format_of_a_secret_verify_together() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let w = open(&path).unwrap();
    let c = ctx("conv-a", "sess-1");
    let formats = [None, Some(SecretFormat::Valid), Some(SecretFormat::Invalid), Some(SecretFormat::Expired), Some(SecretFormat::Unknown), None];
    for format in formats {
        let reached = Reached { model: Reach::No, host: Reach::No, disk: Reach::No };
        w.append(&c, Event::SecretDetected { rule: "r".into(), route: SecretRoute::ToolResult, field: None, position: 0, length: 0, reached, format }).unwrap();
    }
    assert_eq!(verify(&path).unwrap().count, formats.len() as u64);
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines[0].contains("\"format\""), "{}", lines[0]);
    assert!(lines[3].contains("\"format\":\"expired\""), "{}", lines[3]);
    let read: Vec<_> = RecordReader::collect_records(&path, Filter::default())
        .unwrap()
        .into_iter()
        .map(|r| match r.event {
            Event::SecretDetected { format, .. } => format,
            e => panic!("{e:?}"),
        })
        .collect();
    assert_eq!(read, formats);
}
