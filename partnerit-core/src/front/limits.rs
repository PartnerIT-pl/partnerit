//! The front's limits. It cannot see whether a link authenticates (the account's core terminates TLS and checks the
//! window key), so it limits connections: how many a source may open in a period, how many of one source and how many
//! altogether may reach one account in a period, how many a source may hold open at once (hellos being read and
//! connections waiting for their core), how many may wait for one account's core at once, and how many the front holds
//! open at all.
//!
//! The limits of an account count each source on its own first and all sources together much higher: a source that uses
//! up its own share leaves the account's owner, who comes from another address, a place.
//!
//! What the front cannot see, the account's core tells it: the addresses its links authenticated from
//! ([`KnownSources`]). A known source is held to its own share alone. It does not count towards the limits all sources
//! share, so however many strangers use those up, the account's owner reaches the core again from an address they used
//! before. The first link from a new address competes with the strangers.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Sources remembered of one account; the one that authenticated longest ago gives way.
pub const KNOWN: usize = 64;

/// Puts `source` at the end of `list` (the most recent), within [`KNOWN`]. Whether it was not in it.
fn remember(list: &mut VecDeque<IpAddr>, source: IpAddr) -> bool {
    let before = list.len();
    list.retain(|s| *s != source);
    let new = list.len() == before;
    list.push_back(source);
    while list.len() > KNOWN {
        list.pop_front();
    }
    new
}

/// The sources this core's links authenticated from, as the core keeps them (in memory) and tells the front.
pub struct KnownSources {
    list: Mutex<VecDeque<IpAddr>>,
    /// Counts the sources added, for whoever tells the front.
    added: watch::Sender<u64>,
}

impl Default for KnownSources {
    fn default() -> KnownSources {
        KnownSources { list: Mutex::default(), added: watch::channel(0).0 }
    }
}

impl KnownSources {
    /// A link from `source` has authenticated.
    pub fn add(&self, source: IpAddr) {
        if remember(&mut self.list.lock().unwrap_or_else(|p| p.into_inner()), source_key(source)) {
            self.added.send_modify(|n| *n += 1);
        }
    }

    pub fn contains(&self, source: IpAddr) -> bool {
        self.list.lock().unwrap_or_else(|p| p.into_inner()).contains(&source_key(source))
    }

    /// Every known source, the most recent last.
    pub fn all(&self) -> Vec<IpAddr> {
        self.list.lock().unwrap_or_else(|p| p.into_inner()).iter().copied().collect()
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.added.subscribe()
    }
}

/// The first byte of a core's message about its known sources; each source follows as the 16 bytes of its IPv6 (or
/// mapped IPv4) address.
const KNOWN_SOURCES: u8 = b'K';

/// Sources in one message on Linux: it fits the 64 bytes in which a front before these messages read what a core sent.
pub const KNOWN_PER_MESSAGE: usize = 3;

pub fn known_message(sources: &[IpAddr]) -> Vec<u8> {
    let mut m = vec![KNOWN_SOURCES];
    for s in sources {
        m.extend(match s {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        });
    }
    m
}

/// The sources of a [`known_message`]; `None` for any other message.
pub fn parse_known(m: &[u8]) -> Option<Vec<IpAddr>> {
    let (KNOWN_SOURCES, rest) = m.split_first().map(|(b, r)| (*b, r))? else { return None };
    let (sources, []) = rest.as_chunks::<16>() else { return None };
    (!sources.is_empty() && sources.len() <= KNOWN).then(|| sources.iter().map(|s| source_key(Ipv6Addr::from(*s).into())).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections one source address may open per [`Limits::period`].
    pub per_source: usize,
    /// Connections of one source that may reach one account per [`Limits::period`].
    pub per_account_source: usize,
    /// Connections of all sources together that may reach one account per [`Limits::period`].
    pub per_account: usize,
    pub period: Duration,
    /// Connections one source may hold open in the front at once.
    pub open_per_source: usize,
    /// Connections of one source that may wait for one account's core at once.
    pub waiting_per_account_source: usize,
    /// Connections of all sources together that may wait for one account's core at once.
    pub waiting_per_account: usize,
    /// Connections the front holds open at once.
    pub open: usize,
    /// Places beyond [`Limits::open`] that only a source known to some account may take.
    pub open_known: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        // A window retries a broken link after 1, 2, 4 … 30 s, so a person's windows stay far below these.
        Limits {
            per_source: 60,
            per_account_source: 30,
            per_account: 600,
            period: Duration::from_secs(60),
            open_per_source: 16,
            waiting_per_account_source: 8,
            waiting_per_account: 128,
            open: 1024,
            open_known: 256,
        }
    }
}

/// How many times each key was seen within the period.
struct Window<K> {
    seen: HashMap<K, VecDeque<Instant>>,
}

impl<K: Hash + Eq + Clone> Window<K> {
    /// Counts one more for `key` and says whether it is still within `max` per `period`.
    fn admit(&mut self, key: &K, max: usize, period: Duration, now: Instant) -> bool {
        if self.seen.len() > 4096 {
            self.seen.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < period));
        }
        let q = self.seen.entry(key.clone()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= period) {
            q.pop_front();
        }
        if q.len() >= max {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// The address a limit counts: an IPv4 address that arrived on the dual-stack socket as `::ffff:a.b.c.d` counts as
/// that IPv4 address, and an IPv6 address counts as its /64 network, which one customer or one machine holds whole.
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 => v4,
    }
}

struct State {
    sources: Window<IpAddr>,
    accounts: Window<u32>,
    account_sources: Window<(u32, IpAddr)>,
    open_by_source: HashMap<IpAddr, usize>,
    open: usize,
    /// Connections waiting for the core of an account, by source.
    waiting: HashMap<u32, HashMap<IpAddr, usize>>,
    /// The known sources of an account ([`KnownSources`]).
    known: HashMap<u32, VecDeque<IpAddr>>,
}

/// The counters of one front.
#[derive(Clone)]
pub struct Counters {
    limits: Limits,
    state: Arc<Mutex<State>>,
}

/// One open connection; the count goes down when it is dropped.
pub struct Open {
    source: IpAddr,
    state: Arc<Mutex<State>>,
}

impl Drop for Open {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.open = s.open.saturating_sub(1);
        if let Some(n) = s.open_by_source.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                s.open_by_source.remove(&self.source);
            }
        }
    }
}

/// One connection waiting for its account's core; the count goes down when it is dropped.
pub struct Waiting {
    account: u32,
    source: IpAddr,
    state: Arc<Mutex<State>>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(sources) = s.waiting.get_mut(&self.account) {
            if let Some(n) = sources.get_mut(&self.source) {
                *n -= 1;
                if *n == 0 {
                    sources.remove(&self.source);
                }
            }
            if sources.is_empty() {
                s.waiting.remove(&self.account);
            }
        }
    }
}

/// Which limit refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exceeded {
    /// The front holds as many connections as it may.
    Open,
    /// The source holds as many connections as it may.
    OpenPerSource,
    /// The source opened as many connections as it may in the period.
    Source,
    /// The account was reached as many times as it may be in the period, by this source or by all together.
    Account,
    /// As many connections wait for the account's core as may, of this source or of all together.
    Waiting,
}

impl Counters {
    pub fn new(limits: Limits) -> Counters {
        Counters {
            limits,
            state: Arc::new(Mutex::new(State {
                sources: Window { seen: HashMap::new() },
                accounts: Window { seen: HashMap::new() },
                account_sources: Window { seen: HashMap::new() },
                open_by_source: HashMap::new(),
                open: 0,
                waiting: HashMap::new(),
                known: HashMap::new(),
            })),
        }
    }

    /// A new connection from `source`: counted, and held open until the returned guard is dropped.
    pub fn connection(&self, source: IpAddr) -> Result<Open, Exceeded> {
        let source = source_key(source);
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if s.open >= self.limits.open && (s.open >= self.limits.open + self.limits.open_known || !s.known.values().any(|k| k.contains(&source))) {
            return Err(Exceeded::Open);
        }
        if s.open_by_source.get(&source).copied().unwrap_or(0) >= self.limits.open_per_source {
            return Err(Exceeded::OpenPerSource);
        }
        if !s.sources.admit(&source, self.limits.per_source, self.limits.period, Instant::now()) {
            return Err(Exceeded::Source);
        }
        s.open += 1;
        *s.open_by_source.entry(source).or_default() += 1;
        Ok(Open { source, state: self.state.clone() })
    }

    /// The core of `uid` says that links from `sources` authenticated.
    pub fn known(&self, uid: u32, sources: &[IpAddr]) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let list = s.known.entry(uid).or_default();
        for source in sources {
            remember(list, source_key(*source));
        }
    }

    /// A connection from `source` for the account of `uid`: counted, and waiting for the account's core until the
    /// returned guard is dropped. A connection over the source's own share does not count for the account, and one from
    /// a source the account's core knows counts for its own share alone.
    pub fn account(&self, uid: u32, source: IpAddr) -> Result<Waiting, Exceeded> {
        let source = source_key(source);
        let l = &self.limits;
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let known = s.known.get(&uid);
        let is_known = |source: &IpAddr| known.is_some_and(|k| k.contains(source));
        let strangers = s.waiting.get(&uid).map_or(0, |w| w.iter().filter(|(from, _)| !is_known(from)).map(|(_, n)| n).sum::<usize>());
        let own = s.waiting.get(&uid).and_then(|w| w.get(&source)).copied().unwrap_or(0);
        let known = is_known(&source);
        if own >= l.waiting_per_account_source || (!known && strangers >= l.waiting_per_account) {
            return Err(Exceeded::Waiting);
        }
        let now = Instant::now();
        if !s.account_sources.admit(&(uid, source), l.per_account_source, l.period, now) || (!known && !s.accounts.admit(&uid, l.per_account, l.period, now)) {
            return Err(Exceeded::Account);
        }
        *s.waiting.entry(uid).or_default().entry(source).or_default() += 1;
        Ok(Waiting { account: uid, source, state: self.state.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            per_source: 3,
            per_account_source: 2,
            per_account: 3,
            period: Duration::from_millis(200),
            open_per_source: 2,
            waiting_per_account_source: 1,
            waiting_per_account: 2,
            open: 3,
            open_known: 1,
        }
    }

    #[test]
    fn strangers_do_not_use_up_the_places_of_a_source_the_core_knows() {
        let c = Counters::new(limits());
        let at = |i: u8| -> IpAddr { format!("192.0.2.{i}").parse().unwrap() };
        let owner: IpAddr = "::ffff:192.0.2.99".parse().unwrap();
        c.known(1000, &[owner]);
        // Every place all sources share is taken: the open ones, the account's in the period and the waiting ones.
        let open: Vec<_> = (1..=3).map(|i| c.connection(at(i)).unwrap()).collect();
        let waiting: Vec<_> = (1..=2).map(|i| c.account(1000, at(i)).unwrap()).collect();
        assert_eq!((c.connection(at(4)).err(), c.account(1000, at(4)).err()), (Some(Exceeded::Open), Some(Exceeded::Waiting)));
        let place = c.connection(at(99)).expect("a place in the front");
        let link = c.account(1000, at(99)).expect("and at the core");
        drop((waiting, link));
        assert!(c.account(1000, at(5)).is_ok());
        assert_eq!(c.account(1000, at(6)).err(), Some(Exceeded::Account));
        // The known source's own share still holds, and it is known to its own account alone.
        assert!(c.account(1000, at(99)).is_ok());
        assert_eq!(c.account(1000, at(99)).err(), Some(Exceeded::Account));
        assert_eq!(c.connection(at(99)).err(), Some(Exceeded::Open), "the places kept for known sources have an end too");
        drop((open, place));
        for i in 1..=3 {
            assert!(c.account(1001, at(i)).is_ok());
        }
        assert_eq!(c.account(1001, at(99)).err(), Some(Exceeded::Account));
    }

    #[test]
    fn a_core_remembers_the_latest_sources_and_tells_them() {
        let known = KnownSources::default();
        let mut added = known.subscribe();
        let at = |i: usize| -> IpAddr { format!("198.51.{}.{}", i / 200, i % 200).parse().unwrap() };
        known.add(at(0));
        assert!(added.has_changed().unwrap());
        added.mark_unchanged();
        known.add(at(0));
        assert!(!added.has_changed().unwrap(), "the front knows it already");
        (1..=KNOWN).for_each(|i| known.add(at(i)));
        assert!(!known.contains(at(0)) && known.contains(at(KNOWN)) && known.all().len() == KNOWN);
        let v6: IpAddr = "2001:db8:1:2::7".parse().unwrap();
        known.add(v6);
        assert_eq!(known.all().last(), Some(&source_key(v6)));
        assert_eq!(parse_known(&known_message(&known.all())), Some(known.all()));
        assert!(known_message(&known.all()[..KNOWN_PER_MESSAGE]).len() <= 64);
        for wrong in [&b""[..], b"K", b"K123", b"T12345678", &known_message(&[at(1); KNOWN + 1])] {
            assert_eq!(parse_known(wrong), None);
        }
    }

    #[test]
    fn a_source_is_limited_per_period_and_in_open_connections() {
        let c = Counters::new(limits());
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let first = c.connection(a).unwrap();
        let second = c.connection(mapped).unwrap();
        assert_eq!(c.connection(a).err(), Some(Exceeded::OpenPerSource), "the mapped address is the same source");
        drop(first);
        let third = c.connection(a).unwrap();
        drop((second, third));
        assert_eq!(c.connection(a).err(), Some(Exceeded::Source));
        std::thread::sleep(Duration::from_millis(220));
        assert!(c.connection(a).is_ok());
    }

    #[test]
    fn the_front_is_limited_in_open_connections() {
        let c = Counters::new(limits());
        let held: Vec<_> = (1..=3).map(|i| c.connection(format!("192.0.2.{i}").parse().unwrap()).unwrap()).collect();
        assert_eq!(c.connection("192.0.2.9".parse().unwrap()).err(), Some(Exceeded::Open));
        drop(held);
        assert!(c.connection("192.0.2.9".parse().unwrap()).is_ok());
    }

    #[test]
    fn a_source_that_used_up_its_share_of_an_account_leaves_the_others_a_place() {
        let c = Counters::new(limits());
        let (stranger, owner, third): (IpAddr, IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), "192.0.2.3".parse().unwrap());
        assert!(c.account(1000, stranger).is_ok() && c.account(1000, stranger).is_ok());
        for _ in 0..5 {
            assert_eq!(c.account(1000, stranger).err(), Some(Exceeded::Account));
        }
        assert!(c.account(1000, owner).is_ok(), "the owner's address has its own share");
        assert_eq!(c.account(1000, third).err(), Some(Exceeded::Account), "all sources together have a limit too");
        assert!(c.account(1001, stranger).is_ok());
        std::thread::sleep(Duration::from_millis(220));
        assert!(c.account(1000, stranger).is_ok());
    }

    #[test]
    fn connections_waiting_for_an_accounts_core_are_limited() {
        let c = Counters::new(limits());
        let at = |i: u8| -> IpAddr { format!("192.0.2.{i}").parse().unwrap() };
        let first = c.account(1000, at(1)).unwrap();
        assert_eq!(c.account(1000, at(1)).err(), Some(Exceeded::Waiting));
        let _second = c.account(1000, at(2)).unwrap();
        assert_eq!(c.account(1000, at(3)).err(), Some(Exceeded::Waiting));
        assert!(c.account(1001, at(1)).is_ok(), "another account has its own places");
        drop(first);
        assert!(c.account(1000, at(3)).is_ok());
    }

    #[test]
    fn an_ipv6_source_is_its_64_network() {
        let key = |s: &str| source_key(s.parse().unwrap()).to_string();
        assert_eq!(key("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(key("2001:db8:1:2:ffff::1"), key("2001:db8:1:2::9"));
        assert_ne!(key("2001:db8:1:3::1"), key("2001:db8:1:2::1"));
        assert_eq!(key("::ffff:192.0.2.1"), "192.0.2.1");
        let c = Counters::new(limits());
        let held: Vec<_> = (1..=2).map(|i| c.connection(format!("2001:db8::{i}").parse().unwrap()).unwrap()).collect();
        assert_eq!(c.connection("2001:db8::3".parse().unwrap()).err(), Some(Exceeded::OpenPerSource));
        drop(held);
    }
}
