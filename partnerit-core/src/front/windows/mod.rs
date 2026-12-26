//! The front listener on Windows (spike 9.0g): a Windows service, run as its own virtual account, that listens on
//! `0.0.0.0:7443` ([`rules::LISTEN`]). For each TCP connection it
//! 1. counts the source against the limits ([`super::limits`]); one over them is let in only by the proof of a window
//!    key in its ClientHello;
//! 2. reads the TLS ClientHello without consuming it ([`super::hello`]) and takes the account from the server name
//!    `<account>.<jumphost>` ([`rules::account_of`]);
//! 3. serves only local user accounts that are members of the group the administrator named at install and that are
//!    neither disabled nor expired ([`LocalGroup`]); an unknown account and one that is not allowed get the same answer,
//!    a TLS `unrecognized_name` alert;
//! 4. hands the untouched connection to the account's core over the front's pipe ([`pipe`]). When no core of the
//!    account is connected, it runs the account's task ([`task`]), which starts the core in the account's interactive
//!    session, and holds the connection until the core connects or [`rules::CORE_START_LIMIT`] passes. A task that
//!    cannot be run (the account's core is not set up for WSS) or a core that does not take the connection (its WSS
//!    switch is off) is answered with `handshake_failure`; a core that does not come (the account is not logged on,
//!    so there is no interactive session to start it in) with `access_denied`.
//!
//! Every connection is a task of its own and every wait in it has a limit, so a core that does not answer costs only
//! connections of its own account. No lock is held while the front waits.
//!
//! The front sees no plaintext and holds no key: the account's core terminates TLS with its own certificate authority
//! and checks the window key bound to the TLS exporter value.

pub mod core_side;
pub mod pipe;
pub mod service;
pub mod sys;
pub mod task;

use super::arrival::{arrive, NotArrived};
use super::hello;
use super::limits::{Counters, Exceeded, Limits, Said};
use super::rules;
use pipe::{Cores, HandError, Serves};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

/// What a front runs with.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub limits: Limits,
    /// How long a client may take to send its whole ClientHello.
    pub hello_time_limit: Duration,
    /// How long a connection waits for its account's core after the front ran the account's task.
    pub core_time_limit: Duration,
    /// How long a linked core may take to accept one connection, the wait for the ones before it included.
    pub hand_time_limit: Duration,
}

impl Config {
    pub fn new(listen: SocketAddr) -> Config {
        Config { listen, limits: Limits::default(), hello_time_limit: Duration::from_secs(5), core_time_limit: rules::CORE_START_LIMIT, hand_time_limit: Duration::from_secs(3) }
    }
}

/// What the front makes of an account name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// The front serves this account; its SID identifies its core on the pipe.
    Sid(String),
    Unknown,
    NotAllowed,
    /// The account is disabled or expired.
    NoLogin,
}

/// The accounts of one local group, named by its SID (so a translated group name does not matter).
pub struct LocalGroup {
    sid: String,
    /// The group's name as `NetUserGetLocalGroups` lists it, read once at the start.
    name: String,
}

impl LocalGroup {
    /// Fails when no group has `sid`: a front without its group would serve nobody, and says so at its start.
    pub fn new(sid: &str) -> io::Result<LocalGroup> {
        let name = sys::lookup_sid(sid)?.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no group has the SID {sid}")))?;
        Ok(LocalGroup { sid: sid.to_string(), name })
    }

    pub fn sid(&self) -> &str {
        &self.sid
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the front serves `account` (blocking: it asks the account database).
    pub fn served(&self, account: &str) -> Served {
        let Ok(Some(found)) = sys::lookup_name(account) else { return Served::Unknown };
        if !found.is_user {
            return Served::Unknown;
        }
        match sys::local_groups(account) {
            Ok(Some(groups)) if groups.iter().any(|g| g.eq_ignore_ascii_case(&self.name)) => {}
            Ok(None) => return Served::Unknown,
            _ => return Served::NotAllowed,
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(u64::MAX, |d| d.as_secs());
        match sys::account_state(account) {
            Ok(Some((flags, expires))) if rules::may_log_in(flags, expires, now) => Served::Sid(found.sid),
            Ok(Some(_)) => Served::NoLogin,
            Ok(None) => Served::Unknown,
            Err(e) => {
                partnerit_pty::log(&format!("whether the account {account} is enabled is not known: {e}"));
                Served::NotAllowed
            }
        }
    }

    /// Whether the front serves the account with this SID: its core may link itself to the front (blocking).
    pub fn serves_sid(&self, sid: &str) -> bool {
        matches!(sys::lookup_sid(sid), Ok(Some(name)) if self.served(&name) == Served::Sid(sid.to_string()))
    }
}

/// Why a connection was refused (logged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Limit(Exceeded),
    SlowHello,
    Closed,
    MalformedHello(&'static str),
    NoAccount(Option<String>),
    UnknownAccount(String),
    NotAllowed(String),
    AccountLimit(String),
    /// The account is disabled or expired.
    NoLogin(String),
    /// The account's core did not answer within the time limit.
    CoreBusy(String),
    /// The account's task could not be run: its core is not set up for WSS.
    NotSetUp(String),
    /// The account's core did not come after its task ran: the account has no interactive session.
    NoInteractiveSession(String),
    /// The account's core did not take the connection (its WSS switch is off, or it failed).
    CoreRefused(String),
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
            Refusal::UnknownAccount(a) => write!(f, "no local user account {a:?}"),
            Refusal::NotAllowed(a) => write!(f, "the account {a:?} is not in the front's group"),
            Refusal::AccountLimit(a) => write!(f, "the account {a:?} is over its limit"),
            Refusal::NoLogin(a) => write!(f, "the account {a:?} is disabled or expired"),
            Refusal::CoreBusy(a) => write!(f, "the core of {a:?} does not answer"),
            Refusal::NotSetUp(a) => write!(f, "the core of {a:?} is not set up for WSS (its task could not be run; run partnerit-core with the WSS switch set once as the account)"),
            Refusal::NoInteractiveSession(a) => write!(f, "no_interactive_session: the core of {a:?} did not start; the account is not logged on at the computer"),
            Refusal::CoreRefused(a) => write!(f, "the core of {a:?} did not take the connection (is its WSS switch set?)"),
        }
    }
}

/// What became of one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Handed { source: IpAddr, account: String },
    Refused { source: IpAddr, why: Refusal },
}

struct Shared {
    config: Config,
    group: Arc<LocalGroup>,
    counters: Counters,
    cores: Cores,
    next: AtomicU64,
}

/// A bound front.
pub struct Front {
    shared: Arc<Shared>,
    tcp: TcpListener,
}

impl Front {
    /// Binds the WSS port and the front's pipe.
    pub async fn bind(config: Config, group: LocalGroup) -> io::Result<Front> {
        let tcp = TcpListener::bind(config.listen).await?;
        let group = Arc::new(group);
        let allowed = group.clone();
        let serves: Serves = Arc::new(move |sid: &str| allowed.serves_sid(sid));
        let counters = Counters::new(config.limits);
        let told = counters.clone();
        let cores = pipe::listen(serves, Arc::new(move |sid: &str, said: Said| told.said(limit_key(sid), said)))?;
        Ok(Front { shared: Arc::new(Shared { counters, config, group, cores, next: AtomicU64::new(1) }), tcp })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// Serves until the future is dropped.
    pub async fn run(self) {
        loop {
            match self.tcp.accept().await {
                Ok((stream, peer)) => {
                    tokio::spawn(connection(self.shared.clone(), stream, peer.ip()));
                }
                Err(e) => {
                    partnerit_pty::log(&format!("the front could not accept a connection: {e}"));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

fn outcome(o: Outcome) {
    match &o {
        Outcome::Handed { source, account } => partnerit_pty::debug(&format!("{source}: handed to the core of {account}")),
        Outcome::Refused { source, why } => partnerit_pty::log(&format!("{source}: refused: {why}")),
    }
}

/// Ends a refused connection: the ClientHello the front peeked is read first, then the alert is written and the
/// sending side shut, and what the client still sends is read until it closes (at most a second). Windows resets a
/// socket closed with unread data, and the reset can overtake the alert (spike 9.0g saw refusals arrive as resets).
async fn close(mut stream: TcpStream, unread: usize, alert: Option<u8>) {
    let mut sink = vec![0u8; unread.min(hello::MAX_PEEK)];
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut sink)).await;
    if let Some(a) = alert {
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&rules::alert(a))).await;
    }
    let _ = stream.shutdown().await;
    let drain = async {
        let mut buf = [0u8; 1024];
        while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
    };
    let _ = tokio::time::timeout(Duration::from_secs(1), drain).await;
}

/// A number for the account's limit: the limits count by number, and an account is known by its SID here. Two SIDs
/// with the same number share one limit, which only makes the limit stricter for both.
fn limit_key(sid: &str) -> u32 {
    sid.bytes().fold(0x811c_9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x0100_0193))
}

async fn connection(shared: Arc<Shared>, stream: TcpStream, source: IpAddr) {
    let refuse = |why: Refusal| outcome(Outcome::Refused { source, why });
    let arrived = match arrive(&shared.counters, &stream, source, shared.config.hello_time_limit).await {
        Ok(a) => a,
        Err(NotArrived::Limit(e)) => return refuse(Refusal::Limit(e)),
        Err(NotArrived::Hello(e)) => {
            let why = match e {
                hello::NoHello::Slow => Refusal::SlowHello,
                hello::NoHello::Closed | hello::NoHello::Io(_) => Refusal::Closed,
                hello::NoHello::Malformed(why) => Refusal::MalformedHello(why),
            };
            return refuse(why);
        }
    };
    let (name, peeked) = (&arrived.hello.name, arrived.peeked);
    let Some(account) = name.as_deref().and_then(rules::account_of).map(str::to_string) else {
        close(stream, peeked, Some(rules::ALERT_UNRECOGNIZED_NAME)).await;
        return refuse(Refusal::NoAccount(name.clone()));
    };
    let looked_up = account.clone();
    let served = {
        let shared = shared.clone();
        tokio::task::spawn_blocking(move || shared.group.served(&looked_up)).await.unwrap_or(Served::NotAllowed)
    };
    let sid = match served {
        Served::Sid(sid) => sid,
        // The same answer for both, so the front does not tell which accounts exist.
        Served::Unknown => {
            close(stream, peeked, Some(rules::ALERT_UNRECOGNIZED_NAME)).await;
            return refuse(Refusal::UnknownAccount(account));
        }
        Served::NotAllowed => {
            close(stream, peeked, Some(rules::ALERT_UNRECOGNIZED_NAME)).await;
            return refuse(Refusal::NotAllowed(account));
        }
        Served::NoLogin => {
            close(stream, peeked, Some(rules::ALERT_UNRECOGNIZED_NAME)).await;
            return refuse(Refusal::NoLogin(account));
        }
    };
    let Ok(_waiting) = shared.counters.proved_account(limit_key(&sid), source, arrived.key.as_ref()) else {
        close(stream, peeked, None).await;
        return refuse(Refusal::AccountLimit(account));
    };
    let mut registered = shared.cores.subscribe();
    let mut started = false;
    let deadline = Instant::now() + shared.config.core_time_limit;
    loop {
        if let Some(core) = shared.cores.get(&sid) {
            let id = shared.next.fetch_add(1, Ordering::Relaxed);
            let socket = stream.as_raw_socket() as usize;
            match core.clone().hand(socket, id, shared.config.hand_time_limit).await {
                // The core has its own copy; this one closes without touching the connection (no shutdown).
                Ok(()) => return outcome(Outcome::Handed { source, account }),
                Err(HandError::Refused) | Err(HandError::NotTaken) => {
                    close(stream, peeked, Some(rules::ALERT_HANDSHAKE_FAILURE)).await;
                    return refuse(Refusal::CoreRefused(account));
                }
                // The link stays: a slow core is a working one.
                Err(HandError::Busy) => {
                    close(stream, peeked, Some(rules::ALERT_HANDSHAKE_FAILURE)).await;
                    return refuse(Refusal::CoreBusy(account));
                }
                Err(HandError::Io(e)) => {
                    partnerit_pty::debug(&format!("the core of {account} (pid {}) did not take a connection: {e}", core.pid()));
                    shared.cores.forget(&sid, &core);
                    continue;
                }
            }
        }
        if !started {
            started = true;
            let task_account = account.clone();
            match tokio::task::spawn_blocking(move || task::run(&task_account)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    partnerit_pty::log(&format!("the task of {account} could not be run: {e}"));
                    close(stream, peeked, Some(rules::ALERT_HANDSHAKE_FAILURE)).await;
                    return refuse(Refusal::NotSetUp(account));
                }
                Err(_) => {
                    close(stream, peeked, Some(rules::ALERT_HANDSHAKE_FAILURE)).await;
                    return refuse(Refusal::NotSetUp(account));
                }
            }
        }
        if tokio::time::timeout_at(deadline, registered.changed()).await.map_or(true, |r| r.is_err()) {
            close(stream, peeked, Some(rules::ALERT_ACCESS_DENIED)).await;
            return refuse(Refusal::NoInteractiveSession(account));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_front_s_sid_is_the_one_windows_gives_a_virtual_account() {
        // An existing virtual account of every Windows: NT SERVICE\TrustedInstaller.
        let a = sys::lookup_name(r"NT SERVICE\TrustedInstaller").unwrap().expect("TrustedInstaller");
        assert_eq!(a.sid, rules::service_sid("TrustedInstaller"));
    }

    #[test]
    fn accounts_and_their_groups_decide_what_the_front_serves() {
        let me = std::env::var("USERNAME").unwrap();
        let account = sys::lookup_name(&me).unwrap().expect("this account");
        assert!(account.is_user);
        assert_eq!(account.sid, sys::own_sid().unwrap());
        assert!(sys::lookup_name("no-such-account-partnerit").unwrap().is_none());
        // Administrators by its SID: its name is translated on other languages of Windows.
        let admins = LocalGroup::new("S-1-5-32-544").unwrap();
        assert!(!admins.name().is_empty());
        assert_eq!(admins.served("no-such-account-partnerit"), Served::Unknown);
        assert!(LocalGroup::new("S-1-5-21-1-2-3-999999").is_err(), "a group that does not exist");
        let groups = sys::local_groups(&me).unwrap().expect("this account's groups");
        println!("groups of {me}: {groups:?}");
        for g in &groups {
            let sid = sys::lookup_name(g).unwrap().expect("a listed group").sid;
            let group = LocalGroup::new(&sid).unwrap();
            assert_eq!(group.served(&me), Served::Sid(account.sid.clone()), "{g}");
            assert!(group.serves_sid(&account.sid) && !group.serves_sid(&sid), "{g}");
        }
        // Guests: this account is not in it (an account in Guests is never a test account).
        if !groups.iter().any(|g| sys::lookup_name(g).ok().flatten().is_some_and(|a| a.sid == "S-1-5-32-546")) {
            assert_eq!(LocalGroup::new("S-1-5-32-546").unwrap().served(&me), Served::NotAllowed);
        }
    }

    /// The account Windows makes disabled: Guest (its name is translated, its number is 501).
    #[test]
    fn a_disabled_account_is_not_served() {
        let me = sys::own_sid().unwrap();
        let guest = format!("{}-501", me.rsplit_once('-').unwrap().0);
        let Some(name) = sys::lookup_sid(&guest).unwrap() else { return };
        let (flags, expires) = sys::account_state(&name).unwrap().expect("the guest account");
        if flags & 2 == 0 {
            return;
        }
        assert!(!rules::may_log_in(flags, expires, 0));
        for g in sys::local_groups(&name).unwrap().expect("its groups") {
            let sid = sys::lookup_name(&g).unwrap().expect("a listed group").sid;
            assert_eq!(LocalGroup::new(&sid).unwrap().served(&name), Served::NoLogin, "{g}");
        }
    }

    #[test]
    fn a_core_grants_the_front_once_and_says_where_it_runs() {
        core_side::grant_front().unwrap();
        core_side::grant_front().unwrap();
        println!("interactive_session={}", core_side::interactive_session());
    }
}
