//! The front listener (`partnerit-core front`, `src/front`): routing by the server name, unknown and not allowed accounts,
//! the limits, slow and malformed hellos, the start of an account's core, and that the core reads exactly the bytes the
//! client sent. The account's core is played by the test through the hand-off socket's core end, as the test's own uid.
#![cfg(target_os = "linux")]

use partnerit_core::front::directory::{Directory, Served};
use partnerit_core::front::handoff::{self, FrontLink};
use partnerit_core::front::limits::{Exceeded, KnownSources, Limits};
use partnerit_core::front::{Config, Front, Outcome, Refusal, Starter};
use partnerit_link::{early, WindowKeyPair};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;

/// The accounts of the tests: `operator` is served (as the test's own uid, so the test can play its core), `second` is
/// served under a uid nobody plays, `outsider` exists and is not allowed, everything else is unknown.
#[derive(Default)]
struct Accounts {
    /// The front does not serve the test's uid any more.
    not_served: AtomicBool,
    /// The system does not let `operator` log in.
    expired: AtomicBool,
    /// The system cannot be asked about `operator`.
    unanswered: AtomicBool,
    /// How long the system takes to answer for `second`, in milliseconds.
    slow_second: AtomicU64,
    /// How many times the system was asked.
    asked: AtomicUsize,
}

impl Directory for Accounts {
    fn served(&self, account: &str) -> Served {
        match account {
            "operator" => Served::Uid(uid()),
            "second" => Served::Uid(uid() + 1),
            "outsider" => Served::NotAllowed,
            _ => Served::Unknown,
        }
    }

    fn serves_uid(&self, asked: u32) -> bool {
        asked == uid() && !self.not_served.load(SeqCst)
    }

    fn may_log_in(&self, account: &str) -> io::Result<bool> {
        self.asked.fetch_add(1, SeqCst);
        if account == "second" {
            std::thread::sleep(Duration::from_millis(self.slow_second.load(SeqCst)));
            return Ok(true);
        }
        if self.unanswered.load(SeqCst) {
            return Err(io::Error::other("no answer"));
        }
        Ok(!self.expired.load(SeqCst))
    }
}

fn uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Records the accounts whose core the front asked for.
#[derive(Default)]
struct Asked(Mutex<Vec<String>>);

impl Starter for Asked {
    fn start(&self, account: &str) -> io::Result<()> {
        self.0.lock().unwrap().push(account.to_string());
        Ok(())
    }
}

struct Bed {
    addr: SocketAddr,
    handoff: PathBuf,
    asked: Arc<Asked>,
    accounts: Arc<Accounts>,
    outcomes: mpsc::UnboundedReceiver<Outcome>,
    _dir: tempfile::TempDir,
    run: tokio::task::JoinHandle<()>,
}

impl Drop for Bed {
    fn drop(&mut self) {
        self.run.abort();
    }
}

async fn bed(configure: impl FnOnce(&mut Config)) -> Bed {
    let dir = tempfile::tempdir().unwrap();
    let handoff = dir.path().join("handoff.sock");
    let mut config = Config::new("127.0.0.1:0".parse().unwrap(), handoff.clone());
    config.hello_time_limit = Duration::from_millis(400);
    config.core_time_limit = Duration::from_millis(1500);
    configure(&mut config);
    let asked = Arc::new(Asked::default());
    let accounts = Arc::new(Accounts::default());
    let (tx, outcomes) = mpsc::unbounded_channel();
    let front = Front::bind(config, accounts.clone(), asked.clone()).await.unwrap().observe(tx);
    let addr = front.local_addr().unwrap();
    let run = tokio::spawn(front.run());
    Bed { addr, handoff, asked, accounts, outcomes, _dir: dir, run }
}

impl Bed {
    async fn outcome(&mut self) -> Outcome {
        tokio::time::timeout(Duration::from_secs(5), self.outcomes.recv()).await.expect("an outcome in time").expect("the front runs")
    }

    async fn core(&self) -> FrontLink {
        FrontLink::connect(&self.handoff).await.unwrap()
    }
}

/// A TLS 1.3 ClientHello as a client sends it: one handshake record, with the server name when given.
fn client_hello(server_name: Option<&str>) -> Vec<u8> {
    proving_hello(server_name, None)
}

/// [`client_hello`] with an early proof (or what stands in its place) among the application protocols.
fn proving_hello(server_name: Option<&str>, proof: Option<&[u8]>) -> Vec<u8> {
    let mut ext = Vec::new();
    let mut put = |kind: u16, data: &[u8]| {
        ext.extend(kind.to_be_bytes());
        ext.extend((data.len() as u16).to_be_bytes());
        ext.extend(data);
    };
    if let Some(name) = server_name {
        let mut list = vec![0u8];
        list.extend((name.len() as u16).to_be_bytes());
        list.extend(name.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend(list);
        put(0, &data);
    }
    if let Some(proof) = proof {
        let mut data = (proof.len() as u16 + 1).to_be_bytes().to_vec();
        data.push(proof.len() as u8);
        data.extend(proof);
        put(16, &data);
    }
    put(43, &[2, 3, 4]); // supported_versions: TLS 1.3
    put(51, &[0, 38, 0, 29, 0, 32].iter().copied().chain([0x42u8; 32]).collect::<Vec<_>>()); // key_share
    let mut body = vec![3, 3];
    body.extend([0x11u8; 32]);
    body.push(32);
    body.extend([0x22u8; 32]);
    body.extend([0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0]);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![1];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut record = vec![22, 3, 1];
    record.extend((hs.len() as u16).to_be_bytes());
    record.extend(hs);
    record
}

/// Reads until the other end closes, at most 3 seconds.
async fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut got)).await;
    got
}

const UNRECOGNIZED_NAME: [u8; 7] = [21, 3, 3, 0, 2, 2, 112];

#[tokio::test]
async fn the_core_reads_exactly_the_bytes_the_client_sent_in_two_segments() {
    let mut bed = bed(|_| {}).await;
    let core = bed.core().await;
    let mut sent = client_hello(Some("operator.jump.example"));
    let after = b"\x14\x03\x03\x00\x01\x01 and the bytes after the hello".to_vec();
    let mut client = TcpStream::connect(bed.addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    // The hello in two segments, the second after a pause: the front must wait for it without consuming the first.
    let cut = 40;
    client.write_all(&sent[..cut]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    client.write_all(&sent[cut..]).await.unwrap();
    client.write_all(&after).await.unwrap();
    sent.extend(&after);

    let handed = tokio::time::timeout(Duration::from_secs(5), core.next()).await.unwrap().unwrap().expect("a connection");
    assert_eq!(bed.outcome().await, Outcome::Handed { source: "127.0.0.1".parse().unwrap(), account: "operator".into() });
    let mut handed = TcpStream::from_std(handed).unwrap();
    let mut got = vec![0u8; sent.len()];
    tokio::time::timeout(Duration::from_secs(5), handed.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, sent, "the core reads the connection from its first byte");
    // The connection is the client's own: the core answers on it directly.
    handed.write_all(b"from the core").await.unwrap();
    let mut answer = [0u8; 13];
    client.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"from the core");
    assert!(bed.asked.0.lock().unwrap().is_empty(), "a linked core is not started again");
}

#[tokio::test]
async fn an_unknown_and_a_not_allowed_account_get_the_same_answer() {
    let mut bed = bed(|_| {}).await;
    let _core = bed.core().await;
    for (name, why) in [
        ("nobody-here.jump.example", Refusal::UnknownAccount("nobody-here".into())),
        ("outsider.jump.example", Refusal::NotAllowed("outsider".into())),
        ("jumphost-without-account", Refusal::NoAccount(Some("jumphost-without-account".into()))),
    ] {
        let mut client = TcpStream::connect(bed.addr).await.unwrap();
        client.write_all(&client_hello(Some(name))).await.unwrap();
        assert_eq!(read_to_end(&mut client).await, UNRECOGNIZED_NAME, "{name}");
        assert_eq!(bed.outcome().await, Outcome::Refused { source: "127.0.0.1".parse().unwrap(), why }, "{name}");
    }
    let mut client = TcpStream::connect(bed.addr).await.unwrap();
    client.write_all(&client_hello(None)).await.unwrap();
    assert_eq!(read_to_end(&mut client).await, UNRECOGNIZED_NAME);
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::NoAccount(None), .. }));
    assert!(bed.asked.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn slow_and_malformed_hellos_are_closed() {
    let mut bed = bed(|_| {}).await;
    let mut slow = TcpStream::connect(bed.addr).await.unwrap();
    slow.write_all(&client_hello(Some("operator.jump.example"))[..20]).await.unwrap();
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::SlowHello, .. }));
    assert!(read_to_end(&mut slow).await.is_empty());

    let mut http = TcpStream::connect(bed.addr).await.unwrap();
    http.write_all(b"GET / HTTP/1.1\r\nHost: operator.jump.example\r\n\r\n").await.unwrap();
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::MalformedHello(_), .. }));
    assert!(read_to_end(&mut http).await.is_empty());

    let silent = TcpStream::connect(bed.addr).await.unwrap();
    drop(silent);
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::Closed, .. }));
}

#[tokio::test]
async fn connections_are_limited_per_source_and_per_account() {
    let limits = Limits { per_source: 3, per_account_source: 2, open_per_source: 2, ..Limits::default() };
    let mut bed = bed(|c| c.limits = limits).await;
    let core = bed.core().await;
    let hello = client_hello(Some("operator.jump.example"));
    // Two connections reach the account; the third is over the source's share of it.
    let mut kept = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(bed.addr).await.unwrap();
        c.write_all(&hello).await.unwrap();
        kept.push(c);
        assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
        core.next().await.unwrap().unwrap();
    }
    let mut third = TcpStream::connect(bed.addr).await.unwrap();
    third.write_all(&hello).await.unwrap();
    assert_eq!(bed.outcome().await, Outcome::Refused { source: "127.0.0.1".parse().unwrap(), why: Refusal::AccountLimit("operator".into()) });
    // The fourth connection of the source in the period is over the source's limit, whatever it says or does not say.
    let _fourth = TcpStream::connect(bed.addr).await.unwrap();
    assert_eq!(bed.outcome().await, Outcome::Refused { source: "127.0.0.1".parse().unwrap(), why: Refusal::Limit(Exceeded::Source) });
}

#[tokio::test]
async fn a_source_may_hold_only_so_many_connections_open() {
    let limits = Limits { open_per_source: 2, ..Limits::default() };
    let mut bed = bed(|c| {
        c.limits = limits;
        c.hello_time_limit = Duration::from_secs(5);
    })
    .await;
    // Two hellos that never finish hold the source's two places.
    let _a = TcpStream::connect(bed.addr).await.unwrap();
    let _b = TcpStream::connect(bed.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The third is heard, for a window key it might prove, and refused as soon as its hello proves none.
    let mut c = TcpStream::connect(bed.addr).await.unwrap();
    c.write_all(&client_hello(Some("operator.jump.example"))).await.unwrap();
    assert_eq!(bed.outcome().await, Outcome::Refused { source: "127.0.0.1".parse().unwrap(), why: Refusal::Limit(Exceeded::OpenPerSource) });
}

#[tokio::test]
async fn the_front_starts_the_accounts_core_and_hands_over_once_it_links() {
    let mut bed = bed(|_| {}).await;
    let mut client = TcpStream::connect(bed.addr).await.unwrap();
    let hello = client_hello(Some("operator.jump.example"));
    client.write_all(&hello).await.unwrap();
    // No core is linked: the front asks for one, and holds the connection.
    for _ in 0..50 {
        if !bed.asked.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(*bed.asked.0.lock().unwrap(), vec!["operator".to_string()]);
    // The started core links itself, as `serve_handed` does, and gets the waiting connection.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let core = tokio::spawn(handoff::serve_handed(bed.handoff.clone(), Duration::from_millis(50), Arc::default(), move |s| {
        let _ = tx.send(s);
    }));
    let handed = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
    assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
    let mut handed = TcpStream::from_std(handed).unwrap();
    let mut got = vec![0u8; hello.len()];
    handed.read_exact(&mut got).await.unwrap();
    assert_eq!(got, hello);
    core.abort();
}

#[tokio::test]
async fn a_connection_whose_core_never_links_is_closed_after_the_time_limit() {
    let mut bed = bed(|c| c.core_time_limit = Duration::from_millis(300)).await;
    let mut client = TcpStream::connect(bed.addr).await.unwrap();
    client.write_all(&client_hello(Some("operator.jump.example"))).await.unwrap();
    assert_eq!(bed.outcome().await, Outcome::Refused { source: "127.0.0.1".parse().unwrap(), why: Refusal::NoCore("operator".into()) });
    assert!(read_to_end(&mut client).await.is_empty());
}

#[tokio::test]
async fn a_core_that_went_away_is_replaced_by_the_next_one() {
    let mut bed = bed(|_| {}).await;
    let first = bed.core().await;
    drop(first);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = bed.core().await;
    let mut client = TcpStream::connect(bed.addr).await.unwrap();
    client.write_all(&client_hello(Some("operator.jump.example"))).await.unwrap();
    assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
    assert!(tokio::time::timeout(Duration::from_secs(5), second.next()).await.unwrap().unwrap().is_some());
}

#[tokio::test]
async fn a_core_refuses_a_socket_in_a_directory_others_may_write() {
    let bed = bed(|_| {}).await;
    let dir = bed.handoff.parent().unwrap().to_path_buf();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = FrontLink::connect(&bed.handoff).await.err().expect("refused");
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(FrontLink::connect(&bed.handoff).await.is_ok());
}

/// A connection to the front from another local address, with the hello for `account` sent.
async fn from(source: &str, bed: &Bed, account: &str) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
    let mut client = socket.connect(bed.addr).await.unwrap();
    client.write_all(&client_hello(Some(&format!("{account}.jump.example")))).await.unwrap();
    client
}

#[tokio::test]
async fn a_source_that_used_up_its_share_leaves_the_owner_a_place() {
    let mut bed = bed(|c| c.limits = Limits { per_account_source: 3, ..Limits::default() }).await;
    let core = bed.core().await;
    for i in 0..10 {
        let _stranger = from("127.0.0.2", &bed, "operator").await;
        let outcome = bed.outcome().await;
        if i < 3 {
            assert!(matches!(outcome, Outcome::Handed { .. }), "{i}: {outcome:?}");
            core.next().await.unwrap().unwrap();
        } else {
            assert!(matches!(outcome, Outcome::Refused { why: Refusal::AccountLimit(_), .. }), "{i}: {outcome:?}");
        }
    }
    let _owner = from("127.0.0.3", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
}

#[tokio::test]
async fn a_core_that_takes_nothing_costs_only_its_own_account_and_keeps_its_link() {
    let mut bed = bed(|c| {
        c.limits = Limits { per_source: 10_000, per_account_source: 10_000, per_account: 10_000, ..Limits::default() };
        c.hand_time_limit = Duration::from_millis(200);
        c.core_time_limit = Duration::from_millis(400);
    })
    .await;
    // The core is linked and takes nothing.
    let core = bed.core().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut clients = Vec::new();
    let mut handed = 0;
    loop {
        clients.push(from("127.0.0.1", &bed, "operator").await);
        match bed.outcome().await {
            Outcome::Handed { .. } => handed += 1,
            Outcome::Refused { why, .. } => {
                assert_eq!(why, Refusal::CoreBusy("operator".into()));
                break;
            }
        }
        assert!(handed < 100, "what waits for a core that takes nothing has a limit");
    }
    // Another account is served as before (its core is asked for).
    let _second = from("127.0.0.1", &bed, "second").await;
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::NoCore(a), .. } if a == "second"));
    assert_eq!(*bed.asked.0.lock().unwrap(), vec!["second".to_string()], "the linked core is not started again");
    // The core comes back to life on the same link: it takes what waited, and the next connection.
    for i in 0..handed {
        assert!(tokio::time::timeout(Duration::from_secs(5), core.next()).await.unwrap().unwrap().is_some(), "{i}");
    }
    let _again = from("127.0.0.1", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
    assert!(tokio::time::timeout(Duration::from_secs(5), core.next()).await.unwrap().unwrap().is_some());
}

#[tokio::test]
async fn an_account_that_may_not_log_in_gets_no_core_although_its_core_runs() {
    let mut bed = bed(|c| c.login_answer_lasts = Duration::from_millis(200)).await;
    let core = bed.core().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    bed.accounts.expired.store(true, SeqCst);
    for _ in 0..2 {
        let mut client = from("127.0.0.1", &bed, "operator").await;
        assert_eq!(read_to_end(&mut client).await, UNRECOGNIZED_NAME);
        assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::NoLogin(a), .. } if a == "operator"));
    }
    assert!(bed.asked.0.lock().unwrap().is_empty(), "no core is started for it either");
    assert!(tokio::time::timeout(Duration::from_millis(100), core.next()).await.is_err(), "its core got nothing");

    // Without an answer nothing is handed over.
    bed.accounts.unanswered.store(true, SeqCst);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let mut client = from("127.0.0.1", &bed, "operator").await;
    assert!(read_to_end(&mut client).await.is_empty());
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::LoginUnknown(_), .. }));

    bed.accounts.unanswered.store(false, SeqCst);
    bed.accounts.expired.store(false, SeqCst);
    let before = bed.accounts.asked.load(SeqCst);
    for _ in 0..3 {
        let _client = from("127.0.0.1", &bed, "operator").await;
        assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
    }
    assert_eq!(bed.accounts.asked.load(SeqCst), before + 1, "an answer serves the connections that follow it closely");
}

#[tokio::test]
async fn a_slow_answer_about_one_account_does_not_hold_up_another() {
    let mut bed = bed(|c| c.login_time_limit = Duration::from_millis(700)).await;
    let _core = bed.core().await;
    bed.accounts.slow_second.store(3000, SeqCst);
    let mut waiting = Vec::new();
    for _ in 0..5 {
        waiting.push(from("127.0.0.2", &bed, "second").await);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _client = from("127.0.0.1", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Handed { account, .. } if account == "operator"));
    for _ in 0..5 {
        assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::LoginUnknown(a), .. } if a == "second"));
    }
    assert_eq!(bed.accounts.asked.load(SeqCst), 2, "the five connections asked once together");
}

#[tokio::test]
async fn a_newer_core_closes_the_older_link_and_a_core_not_served_gets_none() {
    let mut bed = bed(|c| c.core_time_limit = Duration::from_millis(300)).await;
    let ended = |link: FrontLink| async move { tokio::time::timeout(Duration::from_secs(3), link.next()).await.expect("the front ended the link").unwrap().is_none() };
    let older = bed.core().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let newer = bed.core().await;
    assert!(ended(older).await);
    // More cores in a row than an account may hold links: each closes the one before, so the newest always gets in.
    let mut newest = newer;
    for _ in 0..8 {
        let next = bed.core().await;
        assert!(ended(newest).await);
        newest = next;
    }
    let _client = from("127.0.0.1", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
    assert!(newest.next().await.unwrap().is_some());

    bed.accounts.not_served.store(true, SeqCst);
    assert!(ended(bed.core().await).await);
}

#[tokio::test]
async fn one_account_holds_only_so_many_links_to_the_front() {
    let bed = bed(|_| {}).await;
    // Links that never say hello.
    let silent: Vec<_> = (0..12).map(|_| silent_link(&bed.handoff)).collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let open = silent.iter().filter(|s| !at_end(s)).count();
    assert_eq!(open, 4);
}

#[tokio::test]
async fn a_source_the_core_knows_gets_in_while_strangers_use_up_the_account() {
    let mut bed = bed(|c| c.limits = Limits { per_account: 2, ..Limits::default() }).await;
    let known = Arc::new(KnownSources::default());
    let (tx, mut handed) = mpsc::unbounded_channel();
    let core = tokio::spawn(handoff::serve_handed(bed.handoff.clone(), Duration::from_millis(50), known.clone(), move |s| {
        let _ = tx.send(s);
    }));
    for i in 0..4 {
        let _stranger = from(&format!("127.0.1.{i}"), &bed, "operator").await;
        assert_eq!(matches!(bed.outcome().await, Outcome::Handed { .. }), i < 2, "{i}");
    }
    let _owner = from("127.0.0.3", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::AccountLimit(_), .. }), "its links have not authenticated yet");
    // The core tells the front over the link it has, and says it again over a new one.
    known.add("127.0.0.3".parse().unwrap());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _owner = from("127.0.0.3", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Handed { .. }));
    let _stranger = from("127.0.1.9", &bed, "operator").await;
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::AccountLimit(_), .. }));
    for _ in 0..3 {
        assert!(handed.recv().await.is_some());
    }
    core.abort();
}

/// A window that proves its key gets in at an address whose share strangers used up, in every limit of the front, and
/// nobody else does: not without a proof, not with a wrong one, not with one that was used, and every one of them gets
/// the same answer.
#[tokio::test]
async fn a_window_key_has_a_share_that_strangers_at_its_address_cannot_use_up() {
    const NAME: &str = "operator.jump.example";
    let mut bed = bed(|c| c.limits = Limits { per_source: 20, unproved: 4, per_key: 2, ..Limits::default() }).await;
    let (ours, revoked) = (WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap());
    let accepted = Arc::new(Mutex::new(vec![ours.public(), revoked.public()]));
    let keys = accepted.clone();
    let known = Arc::new(KnownSources::with_keys(move || keys.lock().unwrap().clone()));
    let (tx, mut handed) = mpsc::unbounded_channel();
    let core = tokio::spawn(handoff::serve_handed(bed.handoff.clone(), Duration::from_millis(50), known.clone(), move |s| {
        let _ = tx.send(s);
    }));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let addr = bed.addr;
    let send = |bytes: Vec<u8>| {
        async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&bytes).await.unwrap();
            s
        }
    };
    // The flood: connections that say nothing hold every place of the address, and go on coming.
    let mut silent = Vec::new();
    for _ in 0..30 {
        silent.push(TcpStream::connect(bed.addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let hello = proving_hello(Some(NAME), Some(&early::proof(&ours, NAME).unwrap()));
    let _window = send(hello.clone()).await;
    let handed_one = tokio::time::timeout(Duration::from_secs(2), handed.recv()).await.expect("in time").unwrap();
    let mut got = vec![0u8; hello.len()];
    TcpStream::from_std(handed_one).unwrap().read_exact(&mut got).await.unwrap();
    assert_eq!(got, hello, "the core reads the proof itself");

    // Strangers, and the answers they get. Each is looked at alone, once the limit of the period is used up for good.
    drop(silent);
    tokio::time::sleep(Duration::from_millis(100)).await;
    while TcpStream::connect(bed.addr).await.is_ok() {
        if matches!(tokio::time::timeout(Duration::from_millis(600), bed.outcomes.recv()).await, Ok(Some(Outcome::Refused { why: Refusal::Limit(Exceeded::Source), .. }))) {
            break;
        }
    }
    while tokio::time::timeout(Duration::from_millis(600), bed.outcomes.recv()).await.is_ok() {}
    let stranger = WindowKeyPair::generate().unwrap();
    let hellos = [
        ("no proof", client_hello(Some(NAME))),
        ("a key the core does not accept", proving_hello(Some(NAME), Some(&early::proof(&stranger, NAME).unwrap()))),
        ("a used proof", hello),
        ("a proof for another account", proving_hello(Some(NAME), Some(&early::proof(&ours, "second.jump.example").unwrap()))),
        ("an account that does not exist", proving_hello(Some("nobody-here.jump.example"), Some(&early::proof(&stranger, "nobody-here.jump.example").unwrap()))),
        ("no hello", b"GET / HTTP/1.1\r\n\r\n".to_vec()),
    ];
    for (what, bytes) in hellos {
        let mut s = send(bytes).await;
        assert!(read_to_end(&mut s).await.is_empty(), "{what}: closed without a word");
        assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::Limit(Exceeded::Source), .. }), "{what}");
    }

    // The share is the key's own, and it has an end. A key revoked meanwhile has none once the core told the front.
    let prove = |key: &WindowKeyPair| proving_hello(Some(NAME), Some(&early::proof(key, NAME).unwrap()));
    accepted.lock().unwrap().pop();
    known.add("192.0.2.1".parse().unwrap());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _s = send(prove(&revoked)).await;
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::Limit(_), .. }), "revoked");
    let mut let_in = 0;
    for _ in 0..40 {
        let _s = send(prove(&ours)).await;
        match bed.outcome().await {
            Outcome::Handed { .. } => let_in += 1,
            other => {
                assert_eq!(other, Outcome::Refused { source: "127.0.0.1".parse().unwrap(), why: Refusal::AccountLimit("operator".into()) });
                break;
            }
        }
    }
    // What is left of the address's 30 connections to the account, then the key's own two.
    assert!((2..=31).contains(&let_in), "{let_in}");
    core.abort();
}

/// A connection whose last `close` waits a minute: what it still has to send is never read, and it was told to wait.
fn slow_to_close() -> (std::net::TcpStream, std::net::TcpStream) {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut ours = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    ours.set_nonblocking(true).unwrap();
    while ours.write(&[0u8; 65536]).is_ok() {}
    let linger = libc::linger { l_onoff: 1, l_linger: 60 };
    // SAFETY: the option's value is a whole `linger`.
    let r = unsafe { libc::setsockopt(ours.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&linger as *const libc::linger).cast(), std::mem::size_of_val(&linger) as _) };
    assert_eq!(r, 0);
    (ours, peer)
}

/// Sends one message with a descriptor attached.
fn send_with(sock: &std::os::fd::OwnedFd, data: &[u8], fd: i32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: data.len() };
    let mut control = [0u64; 4];
    // SAFETY: plain data and size computations; the control buffer is aligned and holds one header and one descriptor.
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<i32>(), fd);
        libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Descriptors sent to the front, in the hello, after it and on links the front has no place for, hold up nobody. With the
/// kernel's refusal the sender gets an error (Linux 6.16); without it the front leaves them where they are.
async fn descriptors_hold_up_nobody(kernel_refuses: bool) {
    use std::os::fd::AsRawFd;
    let mut bed = bed(|c| c.kernel_refuses_descriptors = kernel_refuses).await;
    let core = bed.core().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut peers = Vec::new();
    let mut links = Vec::new();
    let mut taken = 0;
    for i in 0..8 {
        let link = silent_link(&bed.handoff);
        let (connection, peer) = slow_to_close();
        let sent = if i % 2 == 0 {
            send_with(&link, handoff::HELLO, connection.as_raw_fd())
        } else {
            // SAFETY: the data is valid for its length.
            unsafe { libc::send(link.as_raw_fd(), handoff::HELLO.as_ptr().cast(), handoff::HELLO.len(), 0) };
            send_with(&link, b"K", connection.as_raw_fd())
        };
        match sent {
            Ok(()) => taken += 1,
            Err(e) => assert!(matches!(e.raw_os_error(), Some(libc::EPERM | libc::EPIPE | libc::ECONNRESET)), "{e}"),
        }
        peers.push(peer);
        links.push(link);
        // The test's own copy closes elsewhere: when nothing was sent it is the last one.
        std::thread::spawn(move || drop(connection));
    }
    if !kernel_refuses {
        assert!(taken > 0);
    }
    drop(links);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    let _client = from("127.0.0.1", &bed, "second").await;
    assert!(matches!(bed.outcome().await, Outcome::Refused { why: Refusal::NoCore(_), .. }));
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    drop((core, peers));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn descriptors_sent_to_the_front_hold_up_nobody() {
    descriptors_hold_up_nobody(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn descriptors_sent_to_the_front_of_an_older_kernel_hold_up_nobody() {
    descriptors_hold_up_nobody(false).await;
}

/// The access list of the hand-off socket after an account was barred, as the kernel takes and gives it.
#[tokio::test]
async fn an_account_that_sent_a_descriptor_may_not_connect_again() {
    use std::os::fd::AsRawFd;
    let bed = bed(|c| c.kernel_refuses_descriptors = false).await;
    let link = silent_link(&bed.handoff);
    let file = tempfile::tempfile().unwrap();
    send_with(&link, handoff::HELLO, file.as_raw_fd()).unwrap();
    let path = std::ffi::CString::new(bed.handoff.to_str().unwrap()).unwrap();
    let mut list = [0u8; 256];
    let mut n = -1;
    for _ in 0..50 {
        // SAFETY: NUL-terminated names and a buffer valid for its length.
        n = unsafe { libc::getxattr(path.as_ptr(), c"system.posix_acl_access".as_ptr(), list.as_mut_ptr().cast(), list.len()) };
        if n > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EOPNOTSUPP) {
        return; // a file system without access lists; the accounts already linked are still turned away
    }
    let entries: Vec<(u16, u16, u32)> = list[4..n as usize].chunks(8).map(|e| (u16::from_le_bytes([e[0], e[1]]), u16::from_le_bytes([e[2], e[3]]), u32::from_le_bytes(e[4..8].try_into().unwrap()))).collect();
    assert!(entries.contains(&(2, 0, uid())), "{entries:?}");
    assert!(entries.iter().any(|(tag, perm, _)| (*tag, *perm) == (0x20, 6)), "everybody else connects as before: {entries:?}");
    // The test's account owns the file, so the access list does not hold it; the front turns it away itself.
    let again = silent_link(&bed.handoff);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(at_end(&again));
}

fn silent_link(path: &std::path::Path) -> std::os::fd::OwnedFd {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: plain integers; the descriptor is this test's own.
    let fd = unsafe { OwnedFd::from_raw_fd(libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK, 0)) };
    // SAFETY: plain data.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    for (d, s) in addr.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
        *d = *s as _;
    }
    // SAFETY: `addr` is a whole sockaddr_un with a NUL-terminated path.
    let r = unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), std::mem::size_of_val(&addr) as _) };
    assert_eq!(r, 0, "{}", io::Error::last_os_error());
    fd
}

/// Whether the front closed the link.
fn at_end(fd: &std::os::fd::OwnedFd) -> bool {
    use std::os::fd::AsRawFd;
    let mut b = [0u8; 1];
    // SAFETY: `b` is valid for one byte.
    unsafe { libc::recv(fd.as_raw_fd(), b.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT) == 0 }
}
