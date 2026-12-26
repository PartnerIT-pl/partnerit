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
//!
//! Strangers may be behind the same address, though. So the core also tells which window keys it accepts, and a connection
//! whose ClientHello proves one of them ([`partnerit_link::early`]) gets a place of that key's own share when the address or
//! the account has none left ([`Counters::proved_account`]). A share goes to who holds the key, so nobody else can use it up.
//! To see the proof the front has to read the hello of a connection that is over a limit: such connections wait in a few
//! places of their own ([`Counters::unproved`]), where a new one takes the place of the oldest instead of being turned
//! away. A window's hello comes right behind its connection; somebody who only holds places open keeps nobody out there.

use super::hello::Hello;
use partnerit_link::{early, WindowKey};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};

/// Sources remembered of one account; the one that authenticated longest ago gives way.
pub const KNOWN: usize = 64;

/// Window keys of one account the front is told; the ones accepted last.
pub const KEYS: usize = 64;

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

/// What a core knows of its windows and tells the front: the sources its links authenticated from (kept in memory), and
/// the window keys it accepts.
pub struct KnownSources {
    list: Mutex<VecDeque<IpAddr>>,
    accepted: Box<dyn Fn() -> Vec<WindowKey> + Send + Sync>,
    /// The keys accepted when a link last authenticated.
    keys: Mutex<Vec<WindowKey>>,
    /// Counts the changes, for whoever tells the front.
    added: watch::Sender<u64>,
}

impl Default for KnownSources {
    fn default() -> KnownSources {
        KnownSources::with_keys(Vec::new)
    }
}

impl KnownSources {
    /// `accepted` gives the window keys the core accepts at that moment, the oldest first.
    pub fn with_keys(accepted: impl Fn() -> Vec<WindowKey> + Send + Sync + 'static) -> KnownSources {
        KnownSources { list: Mutex::default(), accepted: Box::new(accepted), keys: Mutex::default(), added: watch::channel(0).0 }
    }

    /// A link from `source` has authenticated. The keys may have changed since the last one (a pairing, a revocation). A
    /// revoked key stays with the front until then; the core itself refuses it at once.
    pub fn add(&self, source: IpAddr) {
        let new = remember(&mut self.list.lock().unwrap_or_else(|p| p.into_inner()), source_key(source));
        let keys = self.keys();
        let changed = std::mem::replace(&mut *self.keys.lock().unwrap_or_else(|p| p.into_inner()), keys.clone()) != keys;
        if new || changed {
            self.added.send_modify(|n| *n += 1);
        }
    }

    /// The window keys the core accepts now, at most [`KEYS`].
    pub fn keys(&self) -> Vec<WindowKey> {
        let mut keys = (self.accepted)();
        keys.drain(..keys.len().saturating_sub(KEYS));
        keys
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

/// The one-byte message a front sends to a linked core: it takes [`keys_message`]. A core from before those messages
/// ignores it, and a front from before them, which would end the link over one, does not send it.
pub const WANTS_KEYS: &[u8] = b"W";

/// The first byte of a core's message about the window keys it accepts, which replaces the one before; each key follows
/// as its 32 bytes.
const ACCEPTED_KEYS: u8 = b'A';

/// The longest message a core sends to the front.
pub const LONGEST_MESSAGE: usize = 1 + 32 * KEYS;

pub fn keys_message(keys: &[WindowKey]) -> Vec<u8> {
    let mut m = vec![ACCEPTED_KEYS];
    keys.iter().for_each(|k| m.extend(k.as_bytes()));
    m
}

/// What a linked core said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// Its links authenticated from these addresses too.
    Known(Vec<IpAddr>),
    /// It accepts these window keys, and no others.
    Accepts(Vec<WindowKey>),
}

/// Reads a [`known_message`] or a [`keys_message`]; `None` for any other message.
pub fn parse_said(m: &[u8]) -> Option<Said> {
    let (first, rest) = m.split_first()?;
    match *first {
        KNOWN_SOURCES => {
            let (sources, []) = rest.as_chunks::<16>() else { return None };
            (!sources.is_empty() && sources.len() <= KNOWN).then(|| Said::Known(sources.iter().map(|s| source_key(Ipv6Addr::from(*s).into())).collect()))
        }
        ACCEPTED_KEYS => {
            let (keys, []) = rest.as_chunks::<32>() else { return None };
            if keys.len() > KEYS {
                return None;
            }
            keys.iter().map(WindowKey::from_bytes).collect::<Option<_>>().map(Said::Accepts)
        }
        _ => None,
    }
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
    /// Connections over a limit whose hello the front reads at once, to see whether it proves a window key.
    pub unproved: usize,
    /// Connections that prove one window key and may reach its account over the other limits per [`Limits::period`].
    pub per_key: usize,
    /// The ones of one window key that may wait for the account's core at once.
    pub waiting_per_key: usize,
    /// The ones of all window keys of one account that may wait for its core at once.
    pub waiting_proved: usize,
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
            unproved: 64,
            per_key: 30,
            waiting_per_key: 8,
            waiting_proved: 32,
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
    /// The same of the connections in a window key's own share, by key.
    proved: HashMap<u32, HashMap<WindowKey, usize>>,
    keys: Window<(u32, WindowKey)>,
    /// The window keys an account's core accepts.
    accepted: HashMap<u32, Vec<WindowKey>>,
    /// Every key of `accepted`, for the check of a proof.
    any_accepted: Arc<Vec<WindowKey>>,
    /// The connections over a limit whose hello is being read, the oldest first.
    unproved: VecDeque<(u64, oneshot::Sender<()>)>,
    next: u64,
    /// The known sources of an account ([`KnownSources`]).
    known: HashMap<u32, VecDeque<IpAddr>>,
}

/// The counters of one front.
#[derive(Clone)]
pub struct Counters {
    limits: Limits,
    proofs: Arc<early::Reader>,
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

/// Whose share a connection waiting for its account's core counts for.
enum Share {
    Source(IpAddr),
    Key(WindowKey),
}

/// One connection waiting for its account's core; the count goes down when it is dropped.
pub struct Waiting {
    account: u32,
    share: Share,
    state: Arc<Mutex<State>>,
}

/// One less for `of` among the connections of `account`.
fn less<K: Hash + Eq>(waiting: &mut HashMap<u32, HashMap<K, usize>>, account: u32, of: &K) {
    let Some(counts) = waiting.get_mut(&account) else { return };
    if let Some(n) = counts.get_mut(of) {
        *n -= 1;
        if *n == 0 {
            counts.remove(of);
        }
    }
    if counts.is_empty() {
        waiting.remove(&account);
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match &self.share {
            Share::Source(source) => less(&mut s.waiting, self.account, source),
            Share::Key(key) => less(&mut s.proved, self.account, key),
        }
    }
}

/// The place of one connection over a limit while the front reads its hello.
pub struct Unproved {
    id: u64,
    taken: oneshot::Receiver<()>,
    state: Arc<Mutex<State>>,
}

impl Unproved {
    /// Resolves when a newer connection took the place.
    pub async fn taken(&mut self) {
        let _ = (&mut self.taken).await;
    }
}

impl Drop for Unproved {
    fn drop(&mut self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).unproved.retain(|(id, _)| *id != self.id);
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
            proofs: Arc::default(),
            state: Arc::new(Mutex::new(State {
                sources: Window { seen: HashMap::new() },
                accounts: Window { seen: HashMap::new() },
                account_sources: Window { seen: HashMap::new() },
                open_by_source: HashMap::new(),
                open: 0,
                waiting: HashMap::new(),
                proved: HashMap::new(),
                keys: Window { seen: HashMap::new() },
                accepted: HashMap::new(),
                any_accepted: Arc::default(),
                unproved: VecDeque::new(),
                next: 0,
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

    /// A place in which the front reads the hello of a connection over a limit; the oldest gives way when all are taken.
    pub fn unproved(&self) -> Unproved {
        let (tx, taken) = oneshot::channel();
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.next += 1;
        let id = s.next;
        s.unproved.push_back((id, tx));
        while s.unproved.len() > self.limits.unproved {
            if let Some((_, oldest)) = s.unproved.pop_front() {
                let _ = oldest.send(());
            }
        }
        Unproved { id, taken, state: self.state.clone() }
    }

    /// The window key a hello proves, when the core of some account accepts it. The proof is used up, so every hello
    /// that has one comes here, needed or not: nobody who saw it can use it afterwards.
    pub fn proof(&self, hello: &Hello) -> Option<WindowKey> {
        let (name, proof) = (hello.name.as_deref()?, hello.proof.as_deref()?);
        let keys = self.state.lock().unwrap_or_else(|p| p.into_inner()).any_accepted.clone();
        self.proofs.check(proof, name, keys.iter())
    }

    /// A linked core of `uid` said something.
    pub fn said(&self, uid: u32, said: Said) {
        match said {
            Said::Known(sources) => self.known(uid, &sources),
            Said::Accepts(keys) => {
                let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
                s.accepted.insert(uid, keys);
                s.any_accepted = Arc::new(s.accepted.values().flatten().cloned().collect());
            }
        }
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
        Ok(Waiting { account: uid, share: Share::Source(source), state: self.state.clone() })
    }

    /// [`Counters::account`] for a connection that proved `key`: where the limits of its address and of the account
    /// refuse it, it counts for the share of the key, if the account's core accepts it.
    pub fn proved_account(&self, uid: u32, source: IpAddr, key: Option<&WindowKey>) -> Result<Waiting, Exceeded> {
        let refused = match (self.account(uid, source), key) {
            (Err(e), Some(key)) => (e, key),
            (r, _) => return r,
        };
        let (e, key) = refused;
        let l = &self.limits;
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !s.accepted.get(&uid).is_some_and(|keys| keys.contains(key)) {
            return Err(e);
        }
        let (own, all) = s.proved.get(&uid).map_or((0, 0), |w| (w.get(key).copied().unwrap_or(0), w.values().sum::<usize>()));
        if own >= l.waiting_per_key || all >= l.waiting_proved {
            return Err(Exceeded::Waiting);
        }
        if !s.keys.admit(&(uid, key.clone()), l.per_key, l.period, Instant::now()) {
            return Err(Exceeded::Account);
        }
        *s.proved.entry(uid).or_default().entry(key.clone()).or_default() += 1;
        Ok(Waiting { account: uid, share: Share::Key(key.clone()), state: self.state.clone() })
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
            unproved: 2,
            per_key: 2,
            waiting_per_key: 1,
            waiting_proved: 2,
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
        assert_eq!(parse_said(&known_message(&known.all())), Some(Said::Known(known.all())));
        assert!(known_message(&known.all()[..KNOWN_PER_MESSAGE]).len() <= 64);
        for wrong in [&b""[..], b"K", b"K123", b"T12345678", &known_message(&[at(1); KNOWN + 1])] {
            assert_eq!(parse_said(wrong), None);
        }
    }

    fn key() -> partnerit_link::WindowKeyPair {
        partnerit_link::WindowKeyPair::generate().unwrap()
    }

    #[test]
    fn a_proved_key_has_a_share_of_its_own_at_a_used_up_address() {
        let c = Counters::new(limits());
        let shared: IpAddr = "192.0.2.1".parse().unwrap();
        let (ours, second, foreign) = (key().public(), key().public(), key().public());
        c.said(1000, Said::Accepts(vec![ours.clone(), second.clone()]));
        c.said(1001, Said::Accepts(vec![foreign.clone()]));
        while c.account(1000, shared).is_ok() {}
        assert_eq!(c.proved_account(1000, shared, None).err(), Some(Exceeded::Account));
        assert_eq!(c.proved_account(1000, shared, Some(&foreign)).err(), Some(Exceeded::Account), "a key of another account");
        let first = c.proved_account(1000, shared, Some(&ours)).expect("the key's own share");
        assert_eq!(c.proved_account(1000, shared, Some(&ours)).err(), Some(Exceeded::Waiting));
        assert!(c.proved_account(1000, shared, Some(&second)).is_ok(), "another key has its own");
        drop(first);
        assert!(c.proved_account(1000, shared, Some(&ours)).is_ok());
        assert_eq!(c.proved_account(1000, shared, Some(&ours)).err(), Some(Exceeded::Account), "a share has an end too");
        c.said(1000, Said::Accepts(vec![second.clone()]));
        std::thread::sleep(Duration::from_millis(220));
        while c.account(1000, shared).is_ok() {}
        assert!(c.proved_account(1000, shared, Some(&second)).is_ok());
        assert_eq!(c.proved_account(1000, shared, Some(&ours)).err(), Some(Exceeded::Account), "revoked");
    }

    #[tokio::test]
    async fn a_connection_over_the_limit_takes_the_place_of_the_oldest() {
        let c = Counters::new(limits());
        let (mut first, mut second, mut third) = (c.unproved(), c.unproved(), c.unproved());
        let taken = |u: &mut Unproved| u.taken.try_recv().is_ok();
        assert!(taken(&mut first) && !taken(&mut second) && !taken(&mut third));
        drop(second);
        let _fourth = c.unproved();
        assert!(!taken(&mut third), "a place that became free is used first");
    }

    #[test]
    fn a_core_tells_the_keys_it_accepts_when_they_changed() {
        let accepted = Arc::new(Mutex::new(vec![key().public()]));
        let known = KnownSources::with_keys({
            let accepted = accepted.clone();
            move || accepted.lock().unwrap().clone()
        });
        let mut added = known.subscribe();
        let ip = "192.0.2.1".parse().unwrap();
        known.add(ip);
        added.mark_unchanged();
        known.add(ip);
        assert!(!added.has_changed().unwrap());
        accepted.lock().unwrap().push(key().public());
        known.add(ip);
        assert!(added.has_changed().unwrap());
        let keys = known.keys();
        assert_eq!(parse_said(&keys_message(&keys)), Some(Said::Accepts(keys)));
        assert_eq!(parse_said(&keys_message(&[])), Some(Said::Accepts(vec![])));
        accepted.lock().unwrap().extend((0..KEYS).map(|_| key().public()));
        let newest = accepted.lock().unwrap().last().cloned();
        assert_eq!((known.keys().len(), known.keys().last().cloned()), (KEYS, newest));
        assert_eq!(keys_message(&known.keys()).len(), LONGEST_MESSAGE);
        assert_eq!(parse_said(&[&keys_message(&known.keys())[..], &[0; 32]].concat()), None);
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
