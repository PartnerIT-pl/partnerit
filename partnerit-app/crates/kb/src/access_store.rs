//! The store side of the access entries: reading a host's entries and recording what a successful login tells
//! (see [`crate::access`]).

use partnerit_secrets::scan;
use time::OffsetDateTime;

use crate::access::{check_fact, default_id, group, split_host_port, valid_id, AccessEntry, AccessKey, GoneFact, Writer};
use crate::changes::{ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::{invalid, Result};
use crate::kb::{host_dir, line, new_uuid, rfc3339, ConnectionInput, ConnectionOutcome, Inner, Kb};
use crate::model::{check_uuid, is_channel_name, Confidence, Fact, Record, Value, CONNECTION_COLLECTOR_PREFIX, MAX_CURRENT_FACTS_PER_HOST, MAX_LIST_ITEMS};
use crate::store::{self, FACTS};

impl Kb {
    /// The access entries of a host (see [`crate::access`]), `systems` being the host's current systems (the placements
    /// whose agents' facts show with it). Retired entries only with `include_retired`.
    pub fn access_entries(&self, host: &str, systems: &[String], include_retired: bool) -> Vec<AccessEntry> {
        let host = host.to_ascii_lowercase();
        let systems: Vec<String> = systems.iter().map(|s| s.to_ascii_lowercase()).collect();
        let inner = self.lock();
        let (collected, gone): (Vec<&Fact>, Vec<GoneFact>) = match inner.hosts.get(&host) {
            Some(hs) => (hs.current.values().collect(), hs.gone.values().map(|(fact, at)| GoneFact { fact: fact.clone(), gone_at: at.clone() }).collect()),
            None => (Vec::new(), Vec::new()),
        };
        let agent = inner.agent_facts_of(&host, &systems);
        group(&collected, &gone, &agent, include_retired)
    }

    /// Records what a successful login tells about the way it came in, as collected facts of the collector
    /// `connection.<protocol>` under `access.<protocol>[<id>].…`: the address, port (or display, or URL), account and
    /// domain it used, `last_used` (the day) and the core in `reached_from`. A value the key already holds (from any
    /// source) is not written again, so a login changes nothing it already knows; a field that fails the check of the
    /// family is left out and named in [`ConnectionOutcome::refused`]. `at` defaults to now.
    pub fn record_connection(&self, host: &str, input: &ConnectionInput, at: Option<OffsetDateTime>) -> Result<ConnectionOutcome> {
        let host = check_uuid("host identifier", host)?;
        if !is_channel_name(&input.protocol) {
            return Err(invalid("connection protocol", &input.protocol, "must be a channel name"));
        }
        let protocol = input.protocol.as_str();
        let at = at.map(rfc3339).unwrap_or_else(|| self.now());
        let mut refused = Vec::new();
        let mut checked: Vec<(&'static str, Value)> = Vec::new();
        let mut try_field = |field: &'static str, value: Value| {
            let key = AccessKey::key(protocol, "x", field);
            match check_fact(&key, &value, Writer::Connection) {
                Ok(Some(v)) => checked.push((field, v)),
                _ => refused.push(field.to_string()),
            }
        };
        if let Some(a) = &input.address {
            try_field("address", Value::Text(a.clone()));
        }
        if let Some(p) = input.port {
            try_field("port", Value::Int(p));
        }
        if let Some(d) = input.display {
            try_field("display", Value::Int(d));
        }
        if let Some(u) = &input.url {
            try_field("url", Value::Text(u.clone()));
        }
        if let Some(a) = &input.account {
            try_field("account", Value::Text(a.clone()));
        }
        if let Some(d) = &input.domain {
            try_field("domain", Value::Text(d.clone()));
        }
        if let Some(v) = &input.via {
            try_field("via", Value::Text(v.clone()));
        }
        let get = |f: &str| checked.iter().find(|(n, _)| *n == f).map(|(_, v)| v.clone());
        let (address, port, display, url) = (get("address").map(|v| v.display()), get("port").and_then(int), get("display").and_then(int), get("url").map(|v| v.display()));
        let command = {
            let c: String = input.command.chars().filter(|c| !c.is_control()).take(500).collect();
            if scan(&c).is_empty() {
                c
            } else {
                partnerit_secrets::redact(&c).text
            }
        };

        let mut inner = self.lock();
        let own: Vec<String> = address.iter().cloned().chain(url.as_deref().and_then(|u| u.split_once("://")).map(|(_, r)| split_host_port(r.split('/').next().unwrap_or("")).0)).collect();
        let id = match &input.id {
            Some(id) if valid_id(id) => id.clone(),
            Some(id) => return Err(invalid("access id", id, "must be 1 to 32 characters of a-z, 0-9 and '-'")),
            None => {
                let base = default_id(protocol, None, port, display, url.as_deref(), &own).ok_or_else(|| invalid("access entry", protocol, "needs a port, a display or a url"))?;
                // The entry of that id is known at another address: this is another way in (two networks), not the same.
                match (entry_address(&inner, &host, protocol, &base), &address) {
                    (Some(k), Some(a)) if !k.eq_ignore_ascii_case(a) => default_id(protocol, Some(a), port, display, url.as_deref(), &[]).unwrap_or(base),
                    _ => base,
                }
            }
        };
        let hs = inner.hosts.get(&host).cloned().unwrap_or_default();
        let mut wanted: Vec<(String, Value)> = checked.into_iter().map(|(f, v)| (AccessKey::key(protocol, &id, f), v)).collect();
        wanted.push((AccessKey::key(protocol, &id, "last_used"), Value::Text(at[..10].to_string())));
        let reached_key = AccessKey::key(protocol, &id, "reached_from");
        let mut cores: Vec<String> = match hs.current.get(&reached_key).map(|f| &f.value) {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        let instance_of = |s: &str| s.rsplit_once(" (").map(|(_, i)| i.to_string()).unwrap_or_else(|| s.to_string());
        let before = cores.clone();
        let core = input.core.trim().to_string();
        if !core.is_empty() {
            match cores.iter().position(|c| instance_of(c) == instance_of(&core)) {
                Some(i) => cores[i] = core.clone(),
                None => cores.push(core.clone()),
            }
            if cores.len() > MAX_LIST_ITEMS {
                cores.remove(0);
            }
            if cores != before {
                if let Some(v) = check_fact(&reached_key, &Value::List(cores), Writer::Connection)? {
                    wanted.push((reached_key.clone(), v));
                }
            }
        }
        let collector = format!("{CONNECTION_COLLECTOR_PREFIX}{protocol}");
        let mut new_facts = Vec::new();
        let mut new_keys = 0;
        for (key, value) in wanted {
            let supersedes = match hs.current.get(&key) {
                Some(cur) if cur.value == value => continue,
                Some(cur) => Some(cur.id.clone()),
                None => {
                    if hs.current.len() + new_keys >= MAX_CURRENT_FACTS_PER_HOST {
                        continue;
                    }
                    new_keys += 1;
                    None
                }
            };
            new_facts.push(Fact {
                id: new_uuid(),
                host_id: host.clone(),
                key,
                value,
                collector: collector.clone(),
                command: command.clone(),
                collected_at: at.clone(),
                confidence: Confidence::Read,
                supersedes,
                origin: None,
            });
        }
        let outcome = ConnectionOutcome { id, written: new_facts.len(), refused };
        if new_facts.is_empty() {
            return Ok(outcome);
        }
        let lines: Vec<String> = new_facts.iter().cloned().map(Record::Fact).map(|r| line(&r)).collect();
        store::append_lines(&host_dir(self.root(), &host).join(FACTS), &lines)?;
        let state = inner.hosts.entry(host.clone()).or_default();
        state.records += lines.len();
        let mut events = Vec::new();
        for f in new_facts {
            state.gone.remove(&f.key);
            state.current.insert(f.key.clone(), f.clone());
            let ev = match f.supersedes.clone() {
                Some(old) => ChangeEvent::FactSuperseded { fact_id: f.id.clone(), host_id: host.clone(), supersedes: old, fact: f },
                None => ChangeEvent::FactAdded { fact_id: f.id.clone(), host_id: host.clone(), fact: f },
            };
            events.push((UNASSIGNED_SYSTEM_ID.to_string(), ev));
        }
        let now = self.now();
        // The facts are on disk, the changes are not yet: a failure here leaves facts the next open repairs.
        inner.changes_pending = true;
        self.push_changes(&mut inner, &now, events)?;
        inner.changes_pending = false;
        let _ = self.compact_if_due(&mut inner, &host);
        Ok(outcome)
    }
}

fn int(v: Value) -> Option<i64> {
    match v {
        Value::Int(n) => Some(n),
        _ => None,
    }
}

/// The address a host's entry of this id has now, from any source (the person's first).
fn entry_address(inner: &Inner, host: &str, protocol: &str, id: &str) -> Option<String> {
    let key = AccessKey::key(protocol, id, "address");
    if let Some(f) = inner.hosts.get(host).and_then(|h| h.current.get(&key)) {
        return Some(f.value.display());
    }
    let places: Vec<String> = inner.agent_facts.keys().filter(|(h, _)| h == host).filter_map(|(_, s)| s.clone()).collect();
    inner.agent_facts_of(host, &places).into_iter().filter(|f| f.key == key).max_by(|a, b| (a.is_person(), &a.recorded_at).cmp(&(b.is_person(), &b.recorded_at))).map(|f| f.value.display())
}
