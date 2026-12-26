//! The front listener on Linux: the one WSS port of a jumphost (`[::]:7443`).
//!
//! It is the only service of PartnerIT, installed disabled by the package (`partnerit-core-front.service`), and runs as
//! its own unprivileged user. For each TCP connection it
//! 1. counts the source against the limits ([`super::limits`]): connections per period and connections held open; one over
//!    them is let in only by the proof of a window key in its ClientHello;
//! 2. reads the TLS ClientHello without consuming it ([`super::hello`]) and takes the account from the server name
//!    `<account>.<jumphost>` ([`super::directory::account_of`]); a hello that is slow, malformed or has no such name ends the
//!    connection;
//! 3. serves only accounts of the group the administrator allows (`group` in the system file's `[front]` section;
//!    [`super::directory`]); an unknown account and one that is not allowed get the same answer, a TLS `unrecognized_name`
//!    alert;
//! 4. counts the source and the account against the account's limits, and asks whether the system lets the account log in
//!    now ([`Directory::may_log_in`]); an account that is expired or refused by PAM gets the answer of step 3;
//! 5. hands the untouched connection to the account's core over the hand-off socket ([`super::handoff`]); when no core of
//!    the account is connected, it asks for one ([`Starter`]: the template unit `partnerit-core@<account>.service`, which
//!    the front may start through the package's polkit rule) and holds the connection until that core connects or
//!    [`Config::core_time_limit`] passes.
//!
//! Every connection is a task of its own and every wait in it has a limit, so a core that does not answer costs only
//! connections of its own account. No lock is held while the front waits.
//!
//! The front sees no plaintext and holds no key: the account's core terminates TLS with its own certificate authority
//! and checks the window key bound to the TLS exporter value. The front knows only the public halves of the window keys the
//! core accepts, for the limits. A core whose WSS switch is off refuses what it is handed.

use super::directory::{self, Directory, Served};
use super::handoff::{self, CoreLink, Ended, NotTaken};
use super::arrival::{arrive, NotArrived};
use super::hello;
use super::limits::{Counters, Exceeded, Limits};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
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

/// Links to the hand-off socket one local account may hold at once: its core's, that of a core that is being replaced,
/// and room for a few whose hello is awaited.
const LINKS_PER_UID: usize = 4;

/// Links to the hand-off socket all local accounts together may hold.
const LINKS: usize = 1024;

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
    /// How long a linked core may take to accept one connection.
    pub hand_time_limit: Duration,
    /// How long the front waits for the system's answer whether an account may log in.
    pub login_time_limit: Duration,
    /// How long such an answer is used for the account's next connections.
    pub login_answer_lasts: Duration,
    /// Whether the kernel is asked to refuse descriptors sent to the hand-off socket ([`handoff`]); `false` only in the
    /// tests of the way of older kernels.
    pub kernel_refuses_descriptors: bool,
}

impl Config {
    pub fn new(listen: SocketAddr, handoff: PathBuf) -> Config {
        Config {
            listen,
            handoff,
            limits: Limits::default(),
            hello_time_limit: Duration::from_secs(5),
            core_time_limit: Duration::from_secs(30),
            hand_time_limit: Duration::from_secs(3),
            login_time_limit: Duration::from_secs(15),
            login_answer_lasts: Duration::from_secs(10),
            kernel_refuses_descriptors: true,
        }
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

impl Starter for Systemd {
    fn start(&self, account: &str) -> io::Result<()> {
        directory::systemctl(&["start", "--no-block", "--no-ask-password", &format!("partnerit-core@{account}.service")]).map(|_| ())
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
    /// The system does not let the account log in: it is expired, or PAM's account phase refuses it.
    NoLogin(String),
    /// The system could not be asked whether the account may log in.
    LoginUnknown(String),
    /// The account's core is linked and took the connection neither at once nor within the time limit.
    CoreBusy(String),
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
            Refusal::NoAccount(Some(name)) => write!(f, "the server name {} names no account", super::shown(name)),
            Refusal::NoAccount(None) => f.write_str("no server name"),
            Refusal::UnknownAccount(a) => write!(f, "no account {a:?}"),
            Refusal::NotAllowed(a) => write!(f, "the account {a:?} is not in the front's group"),
            Refusal::AccountLimit(a) => write!(f, "the account {a:?} is over its limit"),
            Refusal::NoLogin(a) => write!(f, "the system does not let the account {a:?} log in"),
            Refusal::LoginUnknown(a) => write!(f, "whether the account {a:?} may log in is not known"),
            Refusal::CoreBusy(a) => write!(f, "the core of {a:?} takes no connections"),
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
    /// Open links to the hand-off socket by uid, whether registered or not.
    links: HashMap<u32, usize>,
}

/// One open link to the hand-off socket; the count goes down when it is dropped.
struct LinkPlace {
    uid: u32,
    shared: Arc<Shared>,
}

impl Drop for LinkPlace {
    fn drop(&mut self) {
        let mut c = self.shared.lock_cores();
        if let Some(n) = c.links.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                c.links.remove(&self.uid);
            }
        }
    }
}

/// The system's last answer whether an account may log in, and when it came. The lock of one account is held while the
/// system is asked, so the account's connections ask once together.
type LoginAnswer = Arc<tokio::sync::Mutex<Option<(Instant, bool)>>>;

struct Shared {
    config: Config,
    directory: Arc<dyn Directory>,
    starter: Arc<dyn Starter>,
    counters: Counters,
    cores: Mutex<Cores>,
    logins: Mutex<HashMap<u32, LoginAnswer>>,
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
        let handoff = handoff::Listener::bind(&config.handoff, config.kernel_refuses_descriptors)?;
        let shared = Arc::new(Shared {
            counters: Counters::new(config.limits),
            config,
            directory,
            starter,
            cores: Mutex::new(Cores::default()),
            logins: Mutex::new(HashMap::new()),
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
    let listener = Arc::new(listener);
    loop {
        let (link, uid) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                partnerit_pty::log(&format!("the hand-off socket failed: {e}"));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(place) = shared.link_place(uid) else {
            partnerit_pty::debug(&format!("uid {uid} holds too many links to the front; another one is closed"));
            continue;
        };
        let (shared, listener) = (shared.clone(), listener.clone());
        tokio::spawn(async move {
            let _place = place;
            match tokio::time::timeout(Duration::from_secs(5), link.hello()).await {
                Ok(Ok(())) => {}
                Ok(Err(Ended::Descriptor)) => return listener.bar(uid),
                _ => return,
            }
            let directory = shared.directory.clone();
            if !tokio::task::spawn_blocking(move || directory.serves_uid(uid)).await.unwrap_or(false) {
                partnerit_pty::debug(&format!("the front does not serve uid {uid}; its core's link is closed"));
                return;
            }
            let link = Arc::new(link);
            let (id, replaced) = {
                let mut c = shared.lock_cores();
                c.next += 1;
                let id = c.next;
                // A newer core of the same account replaces the older link (the older core has stopped, or is about to).
                let replaced = c.by_uid.insert(uid, (id, link.clone()));
                c.asked.remove(&uid);
                (id, replaced)
            };
            if let Some((_, older)) = replaced {
                older.close();
            }
            partnerit_pty::debug(&format!("the core of uid {uid} linked to the front"));
            shared.registered.send_modify(|n| *n += 1);
            link.want_keys();
            let ended = link.listen(|said| shared.counters.said(uid, said)).await;
            shared.forget(uid, id);
            if matches!(ended, Ended::Descriptor) {
                listener.bar(uid);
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

    fn lock_cores(&self) -> MutexGuard<'_, Cores> {
        self.cores.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn core(&self, uid: u32) -> Option<(u64, Arc<CoreLink>)> {
        self.lock_cores().by_uid.get(&uid).cloned()
    }

    /// Drops the link `id` of `uid`, which is over, and closes it: a core that still runs then links itself again.
    fn forget(&self, uid: u32, id: u64) {
        let mut c = self.lock_cores();
        if c.by_uid.get(&uid).is_some_and(|(i, _)| *i == id) {
            if let Some((_, link)) = c.by_uid.remove(&uid) {
                link.close();
            }
        }
    }

    /// A place for one more link of `uid` to the hand-off socket; `None` when the account or all accounts hold too many.
    fn link_place(self: &Arc<Self>, uid: u32) -> Option<LinkPlace> {
        let mut c = self.lock_cores();
        if c.links.get(&uid).copied().unwrap_or(0) >= LINKS_PER_UID || c.links.values().sum::<usize>() >= LINKS {
            return None;
        }
        *c.links.entry(uid).or_default() += 1;
        Some(LinkPlace { uid, shared: self.clone() })
    }

    /// Whether the system lets `account` log in, asked at most once per [`Config::login_answer_lasts`].
    async fn may_log_in(&self, uid: u32, account: &str) -> io::Result<bool> {
        let answer = self.logins.lock().unwrap_or_else(|p| p.into_inner()).entry(uid).or_default().clone();
        let asked = async {
            let mut answer = answer.lock_owned().await;
            if let Some((at, may)) = *answer {
                if at.elapsed() < self.config.login_answer_lasts {
                    return Ok(may);
                }
            }
            let (directory, account) = (self.directory.clone(), account.to_string());
            // The lock goes along: when this connection gives up waiting, the next one waits for the same answer.
            tokio::task::spawn_blocking(move || {
                let may = directory.may_log_in(&account)?;
                *answer = Some((Instant::now(), may));
                Ok(may)
            })
            .await
            .map_err(io::Error::other)?
        };
        tokio::time::timeout(self.config.login_time_limit, asked).await.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time")))
    }

    /// Asks for the core of `account`, at most once per core time limit.
    async fn ask_for_core(self: &Arc<Self>, uid: u32, account: &str) -> io::Result<()> {
        {
            let mut c = self.lock_cores();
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
    let arrived = match arrive(&shared.counters, &stream, source, shared.config.hello_time_limit).await {
        Ok(a) => a,
        Err(NotArrived::Limit(e)) => return shared.outcome(refuse(Refusal::Limit(e))),
        Err(NotArrived::Hello(e)) => {
            let why = match e {
                hello::NoHello::Slow => Refusal::SlowHello,
                hello::NoHello::Closed | hello::NoHello::Io(_) => Refusal::Closed,
                hello::NoHello::Malformed(why) => Refusal::MalformedHello(why),
            };
            return shared.outcome(refuse(why));
        }
    };
    let (name, peeked) = (&arrived.hello.name, arrived.peeked);
    let Some(account) = name.as_deref().and_then(directory::account_of).map(str::to_string) else {
        close(stream, peeked, &UNRECOGNIZED_NAME).await;
        return shared.outcome(refuse(Refusal::NoAccount(name.clone())));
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
    let Ok(_waiting) = shared.counters.proved_account(uid, source, arrived.key.as_ref()) else {
        close(stream, peeked, &[]).await;
        return shared.outcome(refuse(Refusal::AccountLimit(account)));
    };
    match shared.may_log_in(uid, &account).await {
        Ok(true) => {}
        Ok(false) => {
            close(stream, peeked, &UNRECOGNIZED_NAME).await;
            return shared.outcome(refuse(Refusal::NoLogin(account)));
        }
        Err(e) => {
            partnerit_pty::log(&format!("the system could not be asked whether {account} may log in: {e}"));
            close(stream, peeked, &[]).await;
            return shared.outcome(refuse(Refusal::LoginUnknown(account)));
        }
    }
    let deadline = Instant::now() + shared.config.core_time_limit;
    let mut registered = shared.registered.subscribe();
    loop {
        if let Some((id, core)) = shared.core(uid) {
            match core.hand(stream.as_fd(), shared.config.hand_time_limit).await {
                // The core has its own copy; this one closes without touching the connection.
                Ok(()) => {
                    handoff::close_handed(stream);
                    return shared.outcome(Outcome::Handed { source, account });
                }
                // The link stays: the core may be slow, or the system out of room, and neither ends a working core.
                Err(NotTaken::Busy(e)) => {
                    partnerit_pty::debug(&format!("the core of {account} did not take a connection: {e}"));
                    close(stream, peeked, &[]).await;
                    return shared.outcome(refuse(Refusal::CoreBusy(account)));
                }
                Err(NotTaken::Gone(e)) => {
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
