//! The front's limits. It cannot see whether a link authenticates (the account's core terminates TLS and checks the
//! window key), so it limits connections: how many a source may open in a period, how many may reach one account in a
//! period, how many a source may hold open at once (hellos being read and connections waiting for their core), and how
//! many the front holds open at all.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections one source address may open per [`Limits::period`].
    pub per_source: usize,
    /// Connections that may reach one account per [`Limits::period`].
    pub per_account: usize,
    pub period: Duration,
    /// Connections one source may hold open in the front at once.
    pub open_per_source: usize,
    /// Connections the front holds open at once.
    pub open: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        // A window retries a broken link after 1, 2, 4 … 30 s, so a person's windows stay far below these.
        Limits { per_source: 60, per_account: 60, period: Duration::from_secs(60), open_per_source: 16, open: 1024 }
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
/// that IPv4 address.
pub fn source_key(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

struct State {
    sources: Window<IpAddr>,
    accounts: Window<u32>,
    open_by_source: HashMap<IpAddr, usize>,
    open: usize,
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

/// Which limit refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exceeded {
    /// The front holds as many connections as it may.
    Open,
    /// The source holds as many connections as it may.
    OpenPerSource,
    /// The source opened as many connections as it may in the period.
    Source,
    /// The account was reached as many times as it may be in the period.
    Account,
}

impl Counters {
    pub fn new(limits: Limits) -> Counters {
        Counters {
            limits,
            state: Arc::new(Mutex::new(State {
                sources: Window { seen: HashMap::new() },
                accounts: Window { seen: HashMap::new() },
                open_by_source: HashMap::new(),
                open: 0,
            })),
        }
    }

    /// A new connection from `source`: counted, and held open until the returned guard is dropped.
    pub fn connection(&self, source: IpAddr) -> Result<Open, Exceeded> {
        let source = source_key(source);
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if s.open >= self.limits.open {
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

    /// A connection for the account of `uid`.
    pub fn account(&self, uid: u32) -> Result<(), Exceeded> {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if s.accounts.admit(&uid, self.limits.per_account, self.limits.period, Instant::now()) {
            Ok(())
        } else {
            Err(Exceeded::Account)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits { per_source: 3, per_account: 2, period: Duration::from_millis(200), open_per_source: 2, open: 3 }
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
    fn an_account_is_limited_per_period() {
        let c = Counters::new(limits());
        assert!(c.account(1000).is_ok() && c.account(1000).is_ok());
        assert_eq!(c.account(1000), Err(Exceeded::Account));
        assert!(c.account(1001).is_ok());
        std::thread::sleep(Duration::from_millis(220));
        assert!(c.account(1000).is_ok());
    }
}
