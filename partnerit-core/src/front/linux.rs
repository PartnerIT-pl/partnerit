//! The front listener on Linux: the one WSS port of a jumphost (`[::]:7443`).
//!
//! It is the only service of PartnerIT, installed disabled by the package (`partnerit-core-front.service`), and runs as
//! its own unprivileged user. For each TCP connection it
//! 1. counts the source against the limits ([`super::limits`]): connections per period and connections held open;
//! 2. reads the TLS ClientHello without consuming it ([`super::hello`]) and takes the account from the server name
//!    `<account>.<jumphost>` ([`super::directory::account_of`]); a hello that is slow, malformed or has no such name ends the
//!    connection;
//! 3. serves only accounts of the group the administrator allows (`group` in the system file's `[front]` section;
//!    [`super::directory`]); an unknown account and one that is not allowed get the same answer, a TLS `unrecognized_name`
//!    alert;
//! 4. counts the account against its limit, and hands the untouched connection to the account's core over the hand-off
//!    socket ([`super::handoff`]); when no core of the account is connected, it asks for one ([`Starter`]: the template unit
//!    `partnerit-core@<account>.service`, which the front may start through the package's polkit rule) and holds the
//!    connection until that core connects or [`Config::core_time_limit`] passes.
//!
//! The front sees no plaintext and holds no key: the account's core terminates TLS with its own certificate authority
//! and checks the window key bound to the TLS exporter value. A core whose WSS switch is off refuses what it is handed.

use super::directory::{self, Directory, Served};
use super::handoff::{self, CoreLink};
use super::hello;
use super::limits::{Counters, Exceeded, Limits};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// Where the front listens when the system file names no address.
pub const LISTEN: &str = "[::]:7443";

/// A TLS fatal alert `unrecognized_name` (RFC 6066, section 3), sent in the clear before any handshake: the answer to a
/// server name the front does not serve.
const UNRECOGNIZED_NAME: [u8; 7] = [21, 3, 3, 0, 2, 2, 112];

/// What a front runs with.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// The hand-off socket ([`handoff::SOCKET`] for the system's front).
    pub handoff: PathBuf,
    pub limits: Limits,
    /// How long a client may take to send its whole ClientHello.
    pub hello_time_limit: Duration,
    /// How long a connection waits for its account's core to connect after the front asked for it.
    pub core_time_limit: Duration,
}

impl Config {
    pub fn new(listen: SocketAddr, handoff: PathBuf) -> Config {
        Config { listen, handoff, limits: Limits::default(), hello_time_limit: Duration::from_secs(5), core_time_limit: Duration::from_secs(30) }
    }
}

/// Starts an account's core when none is connected.
pub trait Starter: Send + Sync {
    /// Asks for the core of `account` to be started; it connects to the hand-off socket by itself once it runs.
    fn start(&self, account: &str) -> io::Result<()>;
}

/// The system's starter: `systemctl start --no-block partnerit-core@<account>.service`. The front's user may do that
/// for this template unit alone, through the package's polkit rule.
pub struct Systemd;

/// Where `systemctl` may be. Fixed places, not the front's `PATH`.
const SYSTEMCTL: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];

impl Starter for Systemd {
    fn start(&self, account: &str) -> io::Result<()> {
        let program = SYSTEMCTL.iter().map(Path::new).find(|p| p.is_file()).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "systemctl is not installed"))?;
        let out = std::process::Command::new(program)
            .args(["start", "--no-block", "--no-ask-password"])
            .arg(format!("partnerit-core@{account}.service"))
            .env_clear()
            .stdin(std::process::Stdio::null())
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("systemctl: {}", String::from_utf8_lossy(&out.stderr).trim())))
        }
    }
}

/// What became of one connection: logged, and given to an observer (the tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Handed to the core of `account`.
    Handed { source: IpAddr, account: String },
    Refused { source: IpAddr, why: Refusal },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Limit(Exceeded),
    /// The ClientHello did not arrive whole in time.
    SlowHello,
    /// The client closed the connection before its ClientHello was whole.
    Closed,
    MalformedHello(&'static str),
    /// The ClientHello names no account (no server name, or one that is not `<account>.<jumphost>`).
    NoAccount(Option<String>),
    UnknownAccount(String),
    NotAllowed(String),
    AccountLimit(String),
    /// The account's core did not connect within the time limit (or could not be asked for).
    NoCore(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Limit(e) => write!(f, "over the limit ({e:?})"),
            Refusal::SlowHello => f.write_str("the ClientHello did not arrive in time"),
            Refusal::Closed => f.write_str("closed before its ClientHello"),
            Refusal::MalformedHello(why) => write!(f, "malformed ClientHello: {why}"),
            Refusal::NoAccount(Some(name)) => write!(f, "the server name {name:?} names no account"),
            Refusal::NoAccount(None) => f.write_str("no server name"),
            Refusal::UnknownAccount(a) => write!(f, "no account {a:?}"),
            Refusal::NotAllowed(a) => write!(f, "the account {a:?} is not in the front's group"),
            Refusal::AccountLimit(a) => write!(f, "the account {a:?} is over its limit"),
            Refusal::NoCore(a) => write!(f, "the core of {a:?} did not connect"),
        }
    }
}

/// The cores connected to the hand-off socket, by uid.
#[derive(Default)]
struct Cores {
    by_uid: HashMap<u32, (u64, Arc<CoreLink>)>,
    next: u64,
    /// When the front last asked for the core of a uid.
    asked: HashMap<u32, Instant>,
}

struct Shared {
    config: Config,
    directory: Arc<dyn Directory>,
    starter: Arc<dyn Starter>,
    counters: Counters,
    cores: Mutex<Cores>,
    /// Counts registrations, so a waiting connection wakes when a core connects.
    registered: watch::Sender<u64>,
    observer: Option<mpsc::UnboundedSender<Outcome>>,
}

/// A bound front.
pub struct Front {
    shared: Arc<Shared>,
    tcp: TcpListener,
    handoff: handoff::Listener,
}

impl Front {
    /// Binds the WSS port and the hand-off socket.
    pub async fn bind(config: Config, directory: Arc<dyn Directory>, starter: Arc<dyn Starter>) -> io::Result<Front> {
        let tcp = TcpListener::bind(config.listen).await?;
        let handoff = handoff::Listener::bind(&config.handoff)?;
        let shared = Arc::new(Shared {
            counters: Counters::new(config.limits),
            config,
            directory,
            starter,
            cores: Mutex::new(Cores::default()),
            registered: watch::channel(0).0,
            observer: None,
        });
        Ok(Front { shared, tcp, handoff })
    }

    /// Every outcome also goes to `observer`.
    pub fn observe(mut self, observer: mpsc::UnboundedSender<Outcome>) -> Front {
        Arc::get_mut(&mut self.shared).expect("not running yet").observer = Some(observer);
        self
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// Serves until the future is dropped.
    pub async fn run(self) {
        let Front { shared, tcp, handoff } = self;
        let cores = tokio::spawn(accept_cores(shared.clone(), handoff));
        loop {
            match tcp.accept().await {
                Ok((stream, peer)) => {
                    tokio::spawn(connection(shared.clone(), stream, peer.ip()));
                }
                Err(e) => {
                    // Out of descriptors and the like: wait a moment rather than spin.
                    partnerit_pty::log(&format!("the front could not accept a connection: {e}"));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            if cores.is_finished() {
                partnerit_pty::log("the front's hand-off socket failed");
                return;
            }
        }
    }
}

async fn accept_cores(shared: Arc<Shared>, listener: handoff::Listener) {
    loop {
        let (link, uid) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                partnerit_pty::log(&format!("the hand-off socket failed: {e}"));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_secs(5), link.hello()).await.map_or(true, |r| r.is_err()) {
                return;
            }
            let link = Arc::new(link);
            let id = {
                let mut c = shared.cores.lock().unwrap_or_else(|p| p.into_inner());
                c.next += 1;
                let id = c.next;
                // A newer core of the same account replaces the older link (the older core has stopped, or is about to).
                c.by_uid.insert(uid, (id, link.clone()));
                c.asked.remove(&uid);
                id
            };
            partnerit_pty::debug(&format!("the core of uid {uid} linked to the front"));
            shared.registered.send_modify(|n| *n += 1);
            link.closed().await;
            let mut c = shared.cores.lock().unwrap_or_else(|p| p.into_inner());
            if c.by_uid.get(&uid).is_some_and(|(i, _)| *i == id) {
                c.by_uid.remove(&uid);
            }
        });
    }
}

impl Shared {
    fn outcome(&self, o: Outcome) {
        match &o {
            Outcome::Handed { source, account } => partnerit_pty::debug(&format!("{source}: handed to the core of {account}")),
            Outcome::Refused { source, why } => partnerit_pty::log(&format!("{source}: refused: {why}")),
        }
        if let Some(obs) = &self.observer {
            let _ = obs.send(o);
        }
    }

    fn core(&self, uid: u32) -> Option<(u64, Arc<CoreLink>)> {
        self.cores.lock().unwrap_or_else(|p| p.into_inner()).by_uid.get(&uid).cloned()
    }

    fn forget(&self, uid: u32, id: u64) {
        let mut c = self.cores.lock().unwrap_or_else(|p| p.into_inner());
        if c.by_uid.get(&uid).is_some_and(|(i, _)| *i == id) {
            c.by_uid.remove(&uid);
        }
    }

    /// Asks for the core of `account`, at most once per core time limit.
    async fn ask_for_core(self: &Arc<Self>, uid: u32, account: &str) -> io::Result<()> {
        {
            let mut c = self.cores.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            if c.asked.get(&uid).is_some_and(|t| now.duration_since(*t) < self.config.core_time_limit) {
                return Ok(());
            }
            c.asked.insert(uid, now);
        }
        let (starter, account) = (self.starter.clone(), account.to_string());
        tokio::task::spawn_blocking(move || starter.start(&account)).await.map_err(io::Error::other)?
    }
}

/// Ends a refused connection: what the client sent is read first, so that closing sends a FIN after `answer` rather
/// than a reset that could overtake it.
async fn close(mut stream: TcpStream, unread: usize, answer: &[u8]) {
    let mut sink = vec![0u8; unread.min(hello::MAX_PEEK)];
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut sink)).await;
    if !answer.is_empty() {
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(answer)).await;
    }
    let _ = stream.shutdown().await;
}

async fn connection(shared: Arc<Shared>, stream: TcpStream, source: IpAddr) {
    let refuse = |why: Refusal| Outcome::Refused { source, why };
    let _open = match shared.counters.connection(source) {
        Ok(o) => o,
        Err(e) => return shared.outcome(refuse(Refusal::Limit(e))),
    };
    let deadline = Instant::now() + shared.config.hello_time_limit;
    let (name, peeked) = match hello::peek(&stream, deadline).await {
        Ok(x) => x,
        Err(e) => {
            let why = match e {
                hello::NoHello::Slow => Refusal::SlowHello,
                hello::NoHello::Closed | hello::NoHello::Io(_) => Refusal::Closed,
                hello::NoHello::Malformed(why) => Refusal::MalformedHello(why),
            };
            return shared.outcome(refuse(why));
        }
    };
    let Some(account) = name.as_deref().and_then(directory::account_of).map(str::to_string) else {
        close(stream, peeked, &UNRECOGNIZED_NAME).await;
        return shared.outcome(refuse(Refusal::NoAccount(name)));
    };
    let directory = shared.directory.clone();
    let looked_up = account.clone();
    let served = tokio::task::spawn_blocking(move || directory.served(&looked_up)).await.unwrap_or(Served::NotAllowed);
    let uid = match served {
        Served::Uid(uid) => uid,
        // The same answer for both, so the front does not tell which accounts exist.
        Served::Unknown => {
            close(stream, peeked, &UNRECOGNIZED_NAME).await;
            return shared.outcome(refuse(Refusal::UnknownAccount(account)));
        }
        Served::NotAllowed => {
            close(stream, peeked, &UNRECOGNIZED_NAME).await;
            return shared.outcome(refuse(Refusal::NotAllowed(account)));
        }
    };
    if shared.counters.account(uid).is_err() {
        close(stream, peeked, &[]).await;
        return shared.outcome(refuse(Refusal::AccountLimit(account)));
    }
    let deadline = Instant::now() + shared.config.core_time_limit;
    let mut registered = shared.registered.subscribe();
    loop {
        if let Some((id, core)) = shared.core(uid) {
            match core.hand(stream.as_fd()).await {
                // The core has its own copy; this one closes without touching the connection.
                Ok(()) => return shared.outcome(Outcome::Handed { source, account }),
                Err(e) => {
                    partnerit_pty::debug(&format!("the core of {account} did not take a connection: {e}"));
                    shared.forget(uid, id);
                    continue;
                }
            }
        }
        if let Err(e) = shared.ask_for_core(uid, &account).await {
            partnerit_pty::log(&format!("the core of {account} could not be started: {e}"));
            close(stream, peeked, &[]).await;
            return shared.outcome(refuse(Refusal::NoCore(account)));
        }
        if tokio::time::timeout_at(deadline, registered.changed()).await.map_or(true, |r| r.is_err()) {
            close(stream, peeked, &[]).await;
            return shared.outcome(refuse(Refusal::NoCore(account)));
        }
    }
}
