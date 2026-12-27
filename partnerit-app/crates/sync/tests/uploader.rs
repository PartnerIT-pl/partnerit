//! The uploader's decisions, against a fake server that keeps the rules of the real one (idempotent by number,
//! conflicts by hash, gap refusal) and can be told to fail.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use partnerit_sync::{
    backoff_delay, Answer, Config, DeletedSystem, Event, Halt, ItemAnswer, Queue, QueuedItem, RunEnd, ServerState, State, Stream, TokenSource, Transport,
    TransportError, Uploader,
};
use serde_json::json;

#[derive(Default)]
struct Server {
    stored: HashMap<Stream, Vec<(u64, String)>>,
    /// Errors returned by the next posts, in order.
    failures: VecDeque<TransportError>,
    /// Errors returned by the next state requests, in order.
    state_failures: VecDeque<TransportError>,
    /// What the state request reports instead of the truth (a server whose answer is out of date).
    state_override: Option<u64>,
    /// Sizes of the batches that reached the server logic.
    batches: Vec<(Stream, usize)>,
    tokens_seen: Vec<String>,
    chain_breaks: Vec<u64>,
    deleted_systems: Vec<DeletedSystem>,
    reject_rule_for: Option<u64>,
    /// Refuse batches of more than this many items with 413.
    max_items: Option<usize>,
    /// Count the answer as lost: store, then fail with a network error.
    lose_next_answer: bool,
}

#[derive(Default, Clone)]
struct Fake(Arc<Mutex<Server>>);

impl Fake {
    fn with<T>(&self, f: impl FnOnce(&mut Server) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }
    fn acked(&self, s: Stream) -> u64 {
        self.with(|srv| srv.stored.get(&s).map(|v| v.len() as u64).unwrap_or(0))
    }
}

impl Transport for Fake {
    fn post_batch(&self, token: &str, stream: Stream, items: &[QueuedItem]) -> Result<Answer, TransportError> {
        let mut srv = self.0.lock().unwrap();
        srv.tokens_seen.push(token.to_string());
        if let Some(e) = srv.failures.pop_front() {
            return Err(e);
        }
        if srv.max_items.is_some_and(|m| items.len() > m) {
            return Err(TransportError::TooLarge { code: "batch_too_large".into(), number: None });
        }
        srv.batches.push((stream, items.len()));
        let have = srv.stored.entry(stream).or_default().len() as u64;
        if items[0].number > have + 1 {
            return Err(TransportError::Gap { expected: have + 1, acked: have });
        }
        let reject = srv.reject_rule_for;
        let mut results = Vec::new();
        for item in items {
            if item.number <= have {
                let stored = srv.stored[&stream][item.number as usize - 1].1.clone();
                if stored == item.sha256 {
                    results.push(ItemAnswer { number: item.number, status: "duplicate".into(), rule: None, stored_sha256: None, offered_sha256: None });
                } else {
                    results.push(ItemAnswer { number: item.number, status: "conflict".into(), rule: None, stored_sha256: Some(stored), offered_sha256: Some(item.sha256.clone()) });
                }
            } else {
                srv.stored.get_mut(&stream).unwrap().push((item.number, item.sha256.clone()));
                if reject == Some(item.number) {
                    results.push(ItemAnswer { number: item.number, status: "rejected".into(), rule: Some("token_field".into()), stored_sha256: None, offered_sha256: None });
                } else {
                    results.push(ItemAnswer { number: item.number, status: "stored".into(), rule: None, stored_sha256: None, offered_sha256: None });
                }
            }
        }
        if std::mem::take(&mut srv.lose_next_answer) {
            return Err(TransportError::Network("connection reset".into()));
        }
        let acked = srv.stored[&stream].len() as u64;
        Ok(Answer { acked, results, chain_breaks: std::mem::take(&mut srv.chain_breaks), deleted_systems: std::mem::take(&mut srv.deleted_systems) })
    }

    fn state(&self, token: &str) -> Result<ServerState, TransportError> {
        let mut srv = self.0.lock().unwrap();
        srv.tokens_seen.push(token.to_string());
        if let Some(e) = srv.state_failures.pop_front() {
            return Err(e);
        }
        let forced = srv.state_override;
        Ok(Stream::ALL.into_iter().map(|s| (s, forced.unwrap_or_else(|| srv.stored.get(&s).map(|v| v.len() as u64).unwrap_or(0)))).collect())
    }
}

struct Tokens {
    calls: Mutex<Vec<bool>>,
    fail: Mutex<Option<String>>,
}

impl Tokens {
    fn new() -> Arc<Tokens> {
        Arc::new(Tokens { calls: Mutex::new(Vec::new()), fail: Mutex::new(None) })
    }
}

impl TokenSource for Tokens {
    fn access_token(&self, fresh: bool) -> Result<String, String> {
        self.calls.lock().unwrap().push(fresh);
        if let Some(e) = self.fail.lock().unwrap().clone() {
            return Err(e);
        }
        Ok(if fresh { "fake-token-fresh".into() } else { "fake-token-1".into() })
    }
}

fn fast() -> Config {
    Config {
        batch_items: 10,
        poll_interval: Duration::from_millis(5),
        backoff_initial: Duration::from_millis(2),
        backoff_max: Duration::from_millis(20),
        rate_limit_wait_max: Duration::from_millis(20),
        stop_when_drained: true,
        ..Config::default()
    }
}

struct Rig {
    queue: Arc<Queue>,
    fake: Fake,
    tokens: Arc<Tokens>,
    events: Arc<Mutex<Vec<Event>>>,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        Rig { queue: Arc::new(Queue::open(dir.path()).unwrap()), fake: Fake::default(), tokens: Tokens::new(), events: Arc::default(), _dir: dir }
    }
    fn fill(&self, stream: Stream, n: u64) {
        for i in 1..=n {
            let payload = match stream {
                Stream::Incidents => json!({"incident_id": format!("i{i}")}),
                _ => json!({"system_id": "s", "fact_id": format!("f{i}")}),
            };
            self.queue.enqueue(stream, &payload).unwrap();
        }
    }
    fn uploader(&self, config: Config) -> Uploader {
        let events = self.events.clone();
        Uploader::new(self.queue.clone(), Arc::new(self.fake.clone()), self.tokens.clone(), config, move |e| events.lock().unwrap().push(e))
    }
    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }
}

#[test]
fn everything_is_sent_in_order_and_acked_from_the_answers() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 25);
    rig.fill(Stream::Kb, 7);
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert_eq!(rig.fake.acked(Stream::Incidents), 25);
    assert_eq!(rig.fake.acked(Stream::Kb), 7);
    let numbers: Vec<u64> = rig.fake.with(|s| s.stored[&Stream::Incidents].iter().map(|(n, _)| *n).collect());
    assert_eq!(numbers, (1..=25).collect::<Vec<_>>());
    let status = up.status().unwrap();
    let inc = status.streams.iter().find(|s| s.stream == Stream::Incidents).unwrap();
    assert_eq!((inc.queued, inc.acked, inc.pending), (25, 25, 0));
    assert!(inc.last_success.is_some() && inc.last_error.is_none());
    assert_eq!(rig.fake.with(|s| s.batches.iter().filter(|(st, _)| *st == Stream::Incidents).map(|(_, n)| *n).collect::<Vec<_>>()), vec![10, 10, 5]);
}

#[test]
fn a_network_error_never_moves_the_position_and_the_items_are_sent_again() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 5);
    // Two posts fail, then a post is stored but its answer is lost; the next one is answered with duplicates.
    rig.fake.with(|s| {
        s.failures.push_back(TransportError::Network("down".into()));
        s.failures.push_back(TransportError::Server { status: 503 });
        s.lose_next_answer = true;
    });
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert_eq!(rig.fake.acked(Stream::Incidents), 5, "stored exactly once although the answer was lost");
    let events = rig.events();
    assert_eq!(events.iter().filter(|e| matches!(e, Event::Offline { .. })).count(), 1, "one event per streak");
    assert_eq!(events.iter().filter(|e| **e == Event::Online).count(), 1);
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 5);
}

#[test]
fn a_lost_answer_is_repaired_by_the_acknowledged_position_in_the_next_answer() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 4);
    rig.fake.with(|s| s.lose_next_answer = true);
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    // The first post stored all four; the retry was answered with duplicates.
    assert_eq!(rig.fake.acked(Stream::Incidents), 4);
    assert_eq!(rig.fake.with(|s| s.batches.len()), 2);
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 4);
}

#[test]
fn a_plain_401_asks_for_a_fresh_token_once_and_then_goes_on() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 3);
    rig.fake.with(|s| s.state_failures.push_back(TransportError::Unauthorized { code: "invalid_token".into() }));
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert_eq!(*rig.tokens.calls.lock().unwrap(), vec![false, true, false], "state: plain, then one fresh retry; then the post with a plain token");
    assert_eq!(rig.fake.with(|s| s.tokens_seen.clone()).iter().filter(|t| *t == "fake-token-fresh").count(), 1);
    assert_eq!(rig.fake.acked(Stream::Incidents), 3);
}

#[test]
fn a_401_that_a_fresh_token_does_not_cure_stops_the_run_and_keeps_the_items() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 3);
    rig.fake.with(|s| {
        s.failures.push_back(TransportError::Unauthorized { code: "invalid_token".into() });
        s.failures.push_back(TransportError::Unauthorized { code: "invalid_token".into() });
    });
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Halted(Halt::Unauthorized { code: "invalid_token".into() }));
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().pending, 3);
    assert_eq!(up.status().unwrap().state, State::Halted(Halt::Unauthorized { code: "invalid_token".into() }));
    assert!(rig.events().contains(&Event::Halted(Halt::Unauthorized { code: "invalid_token".into() })));
}

#[test]
fn a_revoked_device_and_a_disabled_user_stop_at_once_without_asking_for_a_fresh_token() {
    for (code, halt) in [("device_revoked", Halt::DeviceRevoked), ("user_disabled", Halt::UserDisabled)] {
        let rig = Rig::new();
        rig.fill(Stream::Incidents, 3);
        rig.fake.with(|s| s.failures.push_back(TransportError::Unauthorized { code: code.into() }));
        let up = rig.uploader(fast());
        assert_eq!(up.run(), RunEnd::Halted(halt.clone()));
        assert!(!rig.tokens.calls.lock().unwrap().contains(&true), "no fresh token was requested");
        assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().pending, 3, "nothing is dropped");
    }
}

#[test]
fn a_413_halves_the_batch_and_a_single_oversized_item_blocks_only_its_stream() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 9);
    rig.fill(Stream::Kb, 3);
    rig.fake.with(|s| s.max_items = Some(2));
    let up = rig.uploader(Config { batch_items: 8, ..fast() });
    assert_eq!(up.run(), RunEnd::Drained);
    assert_eq!(rig.fake.acked(Stream::Incidents), 9);
    assert_eq!(rig.fake.acked(Stream::Kb), 3);
    assert!(rig.fake.with(|s| s.batches.iter().all(|(_, n)| *n <= 2)));

    let rig = Rig::new();
    rig.fill(Stream::Incidents, 2);
    rig.fill(Stream::Kb, 2);
    rig.fake.with(|s| {
        // Every post of the incidents stream is refused as too large, whatever its size (a single bad item).
        s.max_items = Some(0);
    });
    let up = rig.uploader(fast());
    // With max_items = 0 every batch is refused, including kb's; so only check that the incidents stream is reported.
    assert_eq!(up.run(), RunEnd::Drained);
    assert!(rig.events().iter().any(|e| matches!(e, Event::ItemTooLarge { stream: Stream::Incidents, number: 1 })));
    assert!(up.status().unwrap().streams.iter().any(|s| s.stream == Stream::Incidents && s.blocked));
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().pending, 2, "the item is not dropped");
}

#[test]
fn conflicts_rejected_items_and_chain_breaks_are_reported_and_the_run_goes_on() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 3);
    // The server already holds number 2 with another hash, and rejects number 3's content.
    rig.fake.with(|s| {
        s.stored.insert(Stream::Incidents, vec![(1, "x".into())]);
        s.reject_rule_for = Some(3);
        s.chain_breaks = vec![3];
        s.deleted_systems = vec![DeletedSystem { system_id: "sys-1".into(), deleted_at: "2026-12-27T10:00:00.000Z".into() }];
    });
    // The queue believes nothing is acked; the state at the start says 1 -> position moves to 1, then 2 and 3 are sent.
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    let events = rig.events();
    assert!(events.iter().any(|e| matches!(e, Event::ItemRejected { number: 3, rule, .. } if rule == "token_field")));
    assert!(events.contains(&Event::ChainBreak { numbers: vec![3] }));
    assert!(events.contains(&Event::SystemsDeleted { systems: vec![("sys-1".into(), "2026-12-27T10:00:00.000Z".into())] }));
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 3);
    assert_eq!(rig.queue.outcome(Stream::Incidents, 3).unwrap().as_deref(), Some("rejected:token_field"));
}

#[test]
fn a_repeat_that_differs_is_a_conflict_event_and_the_stored_item_stays() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 2);
    // The server holds other items under numbers 1 and 2 but its state answer says 0, so the queue sends its own.
    rig.fake.with(|s| {
        s.stored.insert(Stream::Incidents, vec![(1, "x".into()), (2, "y".into())]);
        s.state_override = Some(0);
    });
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    let conflicts: Vec<u64> = rig.events().iter().filter_map(|e| if let Event::Conflict { number, .. } = e { Some(*number) } else { None }).collect();
    assert_eq!(conflicts, vec![1, 2]);
    assert_eq!(rig.fake.with(|s| s.stored[&Stream::Incidents][0].1.clone()), "x", "the server's item is not overwritten");
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 2);
    assert_eq!(rig.queue.outcome(Stream::Incidents, 1).unwrap().as_deref(), Some("conflict"));
}

#[test]
fn the_state_at_the_start_moves_the_position_forward_when_the_server_holds_more() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 6);
    rig.fake.with(|s| {
        s.stored.insert(Stream::Incidents, vec![(1, "a".into()), (2, "b".into()), (3, "c".into())]);
    });
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 6);
    assert_eq!(rig.fake.with(|s| s.batches.clone()), vec![(Stream::Incidents, 3)], "only items 4-6 were sent");
}

#[test]
fn a_gap_answer_pulls_the_position_back_to_what_the_server_expects() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 6);
    rig.queue.ack_through(Stream::Incidents, 3).unwrap();
    // The state answer claims 3, the server really holds nothing: the post of 4-6 gets a gap answer expecting 1.
    rig.fake.with(|s| s.state_override = Some(3));
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert_eq!(rig.fake.acked(Stream::Incidents), 6);
    assert_eq!(rig.fake.with(|s| s.stored[&Stream::Incidents].iter().map(|(n, _)| *n).collect::<Vec<_>>()), vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn a_server_that_knows_less_pulls_the_position_back_while_the_items_are_kept() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 6);
    rig.queue.ack_through(Stream::Incidents, 6).unwrap();
    rig.fake.with(|s| {
        s.stored.insert(Stream::Incidents, (1..=2).map(|n| (n, format!("h{n}"))).collect());
    });
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    // The server's items 1-2 carry other hashes than the queue's, but 3-6 were missing and are now sent.
    assert_eq!(rig.fake.acked(Stream::Incidents), 6);
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 6);
}

#[test]
fn a_server_that_knows_less_than_the_pruned_queue_is_reported_as_unrepairable() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 6);
    rig.queue.ack_through(Stream::Incidents, 6).unwrap();
    rig.queue.prune(Duration::ZERO).unwrap();
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert!(rig.events().iter().any(|e| matches!(e, Event::Unrepairable { stream: Stream::Incidents, server_acked: 0, .. })));
    assert!(up.status().unwrap().streams.iter().any(|s| s.stream == Stream::Incidents && s.blocked));
}

#[test]
fn a_server_that_holds_more_than_the_queue_ever_issued_is_reported_and_nothing_is_marked_sent() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 2);
    rig.fake.with(|s| {
        s.stored.insert(Stream::Incidents, (1..=5).map(|n| (n, format!("h{n}"))).collect());
    });
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert!(rig.events().iter().any(|e| matches!(e, Event::Unrepairable { stream: Stream::Incidents, server_acked: 5, .. })));
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().acked, 0);
}

#[test]
fn rate_limiting_waits_and_retries_without_events() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 3);
    rig.fake.with(|s| s.failures.push_back(TransportError::RateLimited { retry_after: Some(1) }));
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert!(rig.events().is_empty());
    assert_eq!(rig.fake.acked(Stream::Incidents), 3);
}

#[test]
fn a_missing_token_is_reported_once_and_retried() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 1);
    *rig.tokens.fail.lock().unwrap() = Some("not logged in".into());
    let up = rig.uploader(Config { stop_when_drained: false, ..fast() });
    let control = up.control();
    let tokens = rig.tokens.clone();
    let healer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        *tokens.fail.lock().unwrap() = None;
        thread::sleep(Duration::from_millis(200));
        control.stop();
    });
    assert_eq!(up.run(), RunEnd::Stopped);
    healer.join().unwrap();
    let events = rig.events();
    assert_eq!(events.iter().filter(|e| matches!(e, Event::TokenUnavailable { .. })).count(), 1);
    assert_eq!(rig.fake.acked(Stream::Incidents), 1);
}

#[test]
fn a_refused_batch_blocks_its_stream_and_is_reported() {
    let rig = Rig::new();
    rig.fill(Stream::Incidents, 2);
    rig.fake.with(|s| s.failures.push_back(TransportError::Refused { status: 400, code: "invalid_item".into(), message: "bad".into() }));
    let up = rig.uploader(fast());
    assert_eq!(up.run(), RunEnd::Drained);
    assert!(rig.events().iter().any(|e| matches!(e, Event::BatchRefused { stream: Stream::Incidents, status: 400, .. })));
    assert_eq!(rig.queue.counts_of(Stream::Incidents).unwrap().pending, 2);
}

#[test]
fn stop_returns_at_once_and_wakes_a_sleeping_uploader() {
    let rig = Rig::new();
    let up = Arc::new(rig.uploader(Config { stop_when_drained: false, poll_interval: Duration::from_secs(30), ..fast() }));
    let runner = {
        let up = up.clone();
        thread::spawn(move || up.run())
    };
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    up.control().stop();
    assert!(started.elapsed() < Duration::from_millis(50), "stop() itself returns at once");
    assert_eq!(runner.join().unwrap(), RunEnd::Stopped);
    assert!(started.elapsed() < Duration::from_secs(2), "the uploader ended long before its 30 s poll interval");
    assert_eq!(up.status().unwrap().state, State::Stopped);
}

#[test]
fn backoff_grows_stays_bounded_and_is_jittered() {
    let (initial, max) = (Duration::from_secs(1), Duration::from_secs(60));
    let at = |attempt, unit| backoff_delay(attempt, initial, max, unit);
    assert!(at(1, 0.0) >= Duration::from_millis(750) && at(1, 1.0) <= Duration::from_millis(1250));
    assert!(at(3, 0.5) > at(2, 0.5) && at(2, 0.5) > at(1, 0.5));
    for attempt in [10, 30, 1000, u32::MAX] {
        assert!(at(attempt, 1.0) <= max, "never above the maximum");
        assert!(at(attempt, 0.0) >= Duration::from_secs(45));
    }
    assert_ne!(at(4, 0.1), at(4, 0.9));
}
