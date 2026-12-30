//! The store side of the access entries: reading a host's entries and recording what a successful login tells
//! (see [`crate::access`]).

use std::collections::BTreeSet;

use partnerit_secrets::scan;
use time::OffsetDateTime;

use crate::access::{at_origin, binding_id, check_fact, default_id, group, is_binding_protocol, led_to_https, serial_id, split_host_port, url_host, valid_id, AccessEntry, AccessKey, GoneFact, Used, Writer, ROUTE_FIELDS};
use crate::changes::{ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::{invalid, Result};
use crate::kb::{host_dir, line, new_uuid, ConnectionInput, ConnectionOutcome, Inner, Kb, ReadAt};
use crate::model::{check_uuid, is_channel_name, Confidence, Fact, Gone, Record, Value, CONNECTION_COLLECTOR_PREFIX, MAX_CURRENT_FACTS_PER_HOST, MAX_LIST_ITEMS};
use crate::store::{self, FACTS};

/// What a core's discovery or check learned about one context or profile (see [`Kb::record_binding`]). A field that is
/// `None` was not looked at and keeps its value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingInput {
    /// `k8s` or `cloud`.
    pub protocol: String,
    /// The core: `<account>@<computer> (<instance>)`.
    pub core: String,
    /// The path of the configuration file.
    pub config: String,
    /// The name of the context (`k8s`) or of the profile (`cloud`).
    pub name: String,
    /// The API server as the configuration gives it; reduced to scheme, host, port and path.
    pub server: Option<String>,
    pub region: Option<String>,
    pub identity: Option<String>,
    pub login: Option<String>,
    pub rights: Option<String>,
    pub client_version: Option<String>,
    pub state: Option<String>,
    /// When the live check ran (UTC, RFC 3339); `None` when only the file was read.
    pub verified_at: Option<String>,
    /// The day an agent or the person last used it (`YYYY-MM-DD`).
    pub last_used: Option<String>,
    /// What the fact's command field says: the command of the check. It is shown in the documents of every system of the
    /// record, so it must not name a namespace.
    pub command: String,
}

impl Kb {
    /// The access entries of a host (see [`crate::access`]), `systems` being the host's current systems (the placements
    /// whose agents' facts show with it). Retired entries only with `include_retired`.
    pub fn access_entries(&self, host: &str, systems: &[String], include_retired: bool) -> Vec<AccessEntry> {
        entries_in(&self.lock(), host, systems, include_retired)
    }

    /// Records what a successful login tells about the way it came in, as collected facts of the collector
    /// `connection.<protocol>` under `access.<protocol>[<id>].…`: the address, port (or display, or URL), account and
    /// domain it used, `last_used` (the day) and the core in `reached_from`. They go to every entry that says what was used
    /// (see [`crate::access`]); without one the login makes an entry of its own. A value the key already holds (from any
    /// source) is not written again, so a login changes nothing it already knows; a field that fails the check of the
    /// family is left out and named in [`ConnectionOutcome::refused`]. `at` defaults to now.
    pub fn record_connection(&self, host: &str, input: &ConnectionInput, at: Option<OffsetDateTime>) -> Result<ConnectionOutcome> {
        self.record_connection_with(host, input, Confidence::Read, at)
    }

    /// [`Kb::record_connection`] of a session an agent opened: that it got in says nothing about whose host or forward it went
    /// through, so the route it chose (`via` and the forwards) waits for the person, and never replaces one this core knows
    /// from the configuration or from a connection of the person.
    pub fn record_agent_connection(&self, host: &str, input: &ConnectionInput, at: Option<OffsetDateTime>) -> Result<ConnectionOutcome> {
        self.record_connection_with(host, input, Confidence::ToConfirm, at)
    }

    fn record_connection_with(&self, host: &str, input: &ConnectionInput, route: Confidence, at: Option<OffsetDateTime>) -> Result<ConnectionOutcome> {
        let host = check_uuid("host identifier", host)?;
        if !is_channel_name(&input.protocol) {
            return Err(invalid("connection protocol", &input.protocol, "must be a channel name"));
        }
        let protocol = input.protocol.as_str();
        if is_binding_protocol(protocol) {
            return Err(invalid("connection protocol", protocol, "a context or profile is recorded by its check, not by a connection"));
        }
        let at = self.read_at(at);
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
        if let Some(k) = &input.kubernetes {
            try_field("kubernetes", Value::Text(k.clone()));
        }
        if let Some(k) = &input.aws_ssm {
            try_field("aws_ssm", Value::Text(k.clone()));
        }
        if let Some(k) = &input.gcp_iap {
            try_field("gcp_iap", Value::Text(k.clone()));
        }
        if let Some(k) = &input.azure_bastion {
            try_field("azure_bastion", Value::Text(k.clone()));
        }
        if protocol == "serial" {
            // Which computer the port belongs to is a part of the way in, not only of its history.
            try_field("core", Value::Text(input.core.clone()));
        }
        if let Some(p) = &input.serial_port {
            try_field("serial_port", Value::Text(p.clone()));
        }
        if let Some(l) = &input.line {
            try_field("line", Value::Text(l.clone()));
        }
        if let Some(r) = input.ready_lines {
            try_field("ready_lines", Value::Bool(r));
        }
        let get = |f: &str| checked.iter().find(|(n, _)| *n == f).map(|(_, v)| v.clone());
        let (address, port, display, mut url) = (get("address").map(|v| v.display()), get("port").and_then(int), get("display").and_then(int), get("url").map(|v| v.display()));
        let (serial_port, through) = (get("serial_port").map(|v| v.display()), ROUTE_FIELDS.map(|f| get(f).map(|v| v.display())));
        let command = clean_command(&input.command);

        let mut inner = self.lock();
        let used = Used { protocol, address: address.as_deref(), port, display, url: url.as_deref(), pages: &input.pages, route: through.clone() };
        let known: Vec<AccessEntry> = match &input.id {
            // An entry that only connections made is found by its default id.
            None => entries_in(&inner, &host, &input.systems, false).into_iter().filter(|e| !e.unnamed() && used.is(e)).collect(),
            Some(_) => Vec::new(),
        };
        if !known.is_empty() {
            let mut out = ConnectionOutcome { id: known[0].id.clone(), written: 0, refused };
            for e in &known {
                let fields = as_the_entry_says(checked.clone(), e, port, route);
                out.written += self.write_way(&mut inner, &host, protocol, &e.id, fields, input, &command, &at, route)?;
            }
            return Ok(out);
        }
        // A panel that sends http on to https is one way in, under the address it is really at. Not when the http address is
        // recorded already (also as a retired entry): that entry goes on.
        if let Some(led) = url.as_deref().and_then(|u| led_to_https(u, &input.pages)).filter(|_| input.id.is_none()) {
            if !url.as_deref().is_some_and(|u| at_origin(&entries_in(&inner, &host, &input.systems, true), u, &through)) {
                for (_, v) in checked.iter_mut().filter(|(f, _)| *f == "url") {
                    *v = Value::Text(led.clone());
                }
                url = Some(led);
            }
        }
        let own: Vec<String> = address.iter().cloned().chain(url.as_deref().and_then(|u| u.split_once("://")).map(|(_, r)| split_host_port(r.split('/').next().unwrap_or("")).0)).collect();
        let id = match &input.id {
            Some(id) if valid_id(id) => id.clone(),
            Some(id) => return Err(invalid("access id", id, "must be 1 to 32 characters of a-z, 0-9 and '-'")),
            None if protocol == "serial" => {
                let port = serial_port.ok_or_else(|| invalid("access entry", protocol, "needs a serial port"))?;
                serial_id(&input.core, &port)
            }
            None => {
                let base = default_id(protocol, None, port, display, url.as_deref(), &own).ok_or_else(|| invalid("access entry", protocol, "needs a port, a display or a url"))?;
                // The entry of that id is known at another address: this is another way in (two networks), not the same.
                match (entry_address(&inner, &host, protocol, &base), &address) {
                    (Some(k), Some(a)) if !k.eq_ignore_ascii_case(a) => default_id(protocol, Some(a), port, display, url.as_deref(), &[]).unwrap_or(base),
                    _ => base,
                }
            }
        };
        let written = self.write_way(&mut inner, &host, protocol, &id, checked, input, &command, &at, route)?;
        Ok(ConnectionOutcome { id, written, refused })
    }

    /// Writes what a connection used into the entry `id`, with the day and the core.
    #[allow(clippy::too_many_arguments)]
    fn write_way(&self, inner: &mut Inner, host: &str, protocol: &str, id: &str, fields: Vec<(&'static str, Value)>, input: &ConnectionInput, command: &str, at: &ReadAt, route: Confidence) -> Result<usize> {
        let hs = inner.hosts.get(host).cloned().unwrap_or_default();
        let mut wanted: Vec<(String, Value)> = fields.into_iter().map(|(f, v)| (AccessKey::key(protocol, id, f), v)).collect();
        // "On" is what an entry without the field means, so it is written only where "off" is recorded.
        let ready = AccessKey::key(protocol, id, "ready_lines");
        wanted.retain(|(k, v)| *k != ready || *v != Value::Bool(true) || hs.current.contains_key(&ready));
        wanted.push((AccessKey::key(protocol, id, "last_used"), Value::Text(at.time[..10].to_string())));
        let reached_key = AccessKey::key(protocol, id, "reached_from");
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
        self.append_connection_facts(inner, host, protocol, command, at, route, wanted)
    }

    /// Records one context of a cluster or one profile of a cloud account on one core, as collected facts of the collector
    /// `connection.<protocol>` under `access.<protocol>[<id>]...`, where the id is [`binding_id`]. As with
    /// [`Kb::record_connection`], a value that is known is not written again, and a field that fails its check is left
    /// out and named in [`ConnectionOutcome::refused`]. The caller makes sure that `record` is of the right kind.
    /// `at` defaults to now.
    pub fn record_binding(&self, record: &str, input: &BindingInput, at: Option<OffsetDateTime>) -> Result<ConnectionOutcome> {
        let record = check_uuid("host identifier", record)?;
        let protocol = input.protocol.as_str();
        if !is_binding_protocol(protocol) {
            return Err(invalid("binding protocol", protocol, "must be k8s or cloud"));
        }
        let id = binding_id(&input.core, &input.config, &input.name);
        let at = self.read_at(at);
        let name_field = if protocol == "k8s" { "context" } else { "profile" };
        // Without these the entry would not say what to use: an error, not a missing field.
        let mut wanted = Vec::new();
        for (field, value) in [("core", &input.core), ("config", &input.config), (name_field, &input.name)] {
            let key = AccessKey::key(protocol, &id, field);
            if let Some(v) = check_fact(&key, &Value::Text(value.clone()), Writer::Check)? {
                wanted.push((key, v));
            }
        }
        let mut refused = Vec::new();
        let optional = [
            ("server", &input.server),
            ("region", &input.region),
            ("identity", &input.identity),
            ("login", &input.login),
            ("rights", &input.rights),
            ("client_version", &input.client_version),
            ("state", &input.state),
            ("verified_at", &input.verified_at),
            ("last_used", &input.last_used),
        ];
        for (field, value) in optional {
            let Some(value) = value else { continue };
            let key = AccessKey::key(protocol, &id, field);
            match check_fact(&key, &Value::Text(value.clone()), Writer::Check) {
                Ok(Some(v)) => wanted.push((key, v)),
                _ => refused.push(field.to_string()),
            }
        }
        let mut inner = self.lock();
        let written = self.append_connection_facts(&mut inner, &record, protocol, &clean_command(&input.command), &at, Confidence::Read, wanted)?;
        Ok(ConnectionOutcome { id, written, refused })
    }

    /// The context or profile of a binding no longer reaches this record: the configuration file does not have it any more, or
    /// it names another cluster now. Its collected facts become gone, so the entry shows as outdated and keeps its
    /// history; what the person or an agent wrote about it stays. Returns whether there was anything to change.
    pub fn binding_gone(&self, record: &str, protocol: &str, id: &str) -> Result<bool> {
        let record = check_uuid("host identifier", record)?;
        if !is_binding_protocol(protocol) || !valid_id(id) {
            return Err(invalid("binding", id, "must be the id of a k8s or cloud entry"));
        }
        let prefix = AccessKey::entry_prefix(protocol, id);
        let mut inner = self.lock();
        let at = self.now();
        let Some(state) = inner.hosts.get_mut(&record) else { return Ok(false) };
        let gone: Vec<Gone> = state
            .current
            .values()
            .filter(|f| f.key.starts_with(&prefix))
            .map(|f| Gone { host_id: record.clone(), key: f.key.clone(), fact_id: f.id.clone(), collector: f.collector.clone(), gone_at: at.clone() })
            .collect();
        if gone.is_empty() {
            return Ok(false);
        }
        let lines: Vec<String> = gone.iter().cloned().map(Record::Gone).map(|r| line(&r)).collect();
        store::append_lines(&host_dir(self.root(), &record).join(FACTS), &lines)?;
        state.records += lines.len();
        for g in &gone {
            if let Some(f) = state.current.remove(&g.key) {
                state.gone.insert(g.key.clone(), (f, g.gone_at.clone()));
            }
        }
        let events = gone.into_iter().map(|g| (UNASSIGNED_SYSTEM_ID.to_string(), ChangeEvent::FactGone { fact_id: g.fact_id, host_id: g.host_id, key: g.key, collector: g.collector, gone_at: g.gone_at })).collect();
        inner.changes_pending = true;
        self.push_changes(&mut inner, &at, events)?;
        inner.changes_pending = false;
        let _ = self.compact_if_due(&mut inner, &record);
        Ok(true)
    }

    /// Appends the facts whose value is new, with the collector `connection.<protocol>`, and returns how many. `route` is how
    /// sure the way the session went through is.
    #[allow(clippy::too_many_arguments)]
    fn append_connection_facts(&self, inner: &mut Inner, host: &str, protocol: &str, command: &str, at: &ReadAt, route: Confidence, wanted: Vec<(String, Value)>) -> Result<usize> {
        let hs = inner.hosts.get(host).cloned().unwrap_or_default();
        let collector = format!("{CONNECTION_COLLECTOR_PREFIX}{protocol}");
        let mut new_facts = Vec::new();
        let mut new_keys = 0;
        for (key, value) in wanted {
            // A connection of the past does not bring back a way in that was deleted since.
            let Some(collected_at) = inner.statement_time(host, &hs, &key, at) else { continue };
            let is_route = ROUTE_FIELDS.iter().any(|f| key.ends_with(&format!(".{f}")));
            // The address of the page an agent went to does not replace the known one of the entry by itself.
            let other_url = key.ends_with(".url") && hs.current.get(&key).is_some_and(|cur| cur.confidence == Confidence::Read && cur.value != value);
            let confidence = if is_route || other_url { route } else { Confidence::Read };
            let supersedes = match hs.current.get(&key) {
                // Another core's fact is written again as this core's own, which it now is.
                Some(cur) if cur.origin.is_none() && (cur.confidence == Confidence::Read || confidence == Confidence::ToConfirm) && cur.value == value => continue,
                Some(cur) if cur.origin.is_none() && cur.confidence == Confidence::Read && confidence == Confidence::ToConfirm => continue,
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
                host_id: host.to_string(),
                key,
                value,
                collector: collector.clone(),
                command: command.to_string(),
                collected_at,
                confidence,
                supersedes,
                origin: None,
            });
        }
        let written = new_facts.len();
        if new_facts.is_empty() {
            return Ok(0);
        }
        let lines: Vec<String> = new_facts.iter().cloned().map(Record::Fact).map(|r| line(&r)).collect();
        store::append_lines(&host_dir(self.root(), host).join(FACTS), &lines)?;
        let state = inner.hosts.entry(host.to_string()).or_default();
        state.records += lines.len();
        let mut events = Vec::new();
        for f in new_facts {
            state.gone.remove(&f.key);
            state.current.insert(f.key.clone(), f.clone());
            let ev = match f.supersedes.clone() {
                Some(old) => ChangeEvent::FactSuperseded { fact_id: f.id.clone(), host_id: host.to_string(), supersedes: old, fact: f },
                None => ChangeEvent::FactAdded { fact_id: f.id.clone(), host_id: host.to_string(), fact: f },
            };
            events.push((UNASSIGNED_SYSTEM_ID.to_string(), ev));
        }
        let now = self.now();
        // The facts are on disk, the changes are not yet: a failure here leaves facts the next open repairs.
        inner.changes_pending = true;
        self.push_changes(inner, &now, events)?;
        inner.changes_pending = false;
        let _ = self.compact_if_due(inner, host);
        Ok(written)
    }
}

/// What a connection used, in the words of an entry that says the same: the forms may differ (`:443`, letter case, a login page),
/// and a value that only repeats another one (the host of the URL, the display of the port) was used with it.
fn as_the_entry_says(mut fields: Vec<(&'static str, Value)>, e: &AccessEntry, port: Option<i64>, route: Confidence) -> Vec<(&'static str, Value)> {
    let mut put = |field: &'static str, v: Value| match fields.iter_mut().find(|(f, _)| *f == field) {
        Some((_, old)) => *old = v,
        None => fields.push((field, v)),
    };
    if e.protocol == "web" {
        if let Some(u) = &e.url {
            put("url", Value::Text(u.clone()));
            if let Some(a) = e.address.as_ref().filter(|a| url_host(u).is_some_and(|h| h.eq_ignore_ascii_case(a.trim_end_matches('.')))) {
                put("address", Value::Text(a.clone()));
            }
        }
        // The name of a page behind a tunnel is the agent's choice (`to` of the tunnel says where it really leads). It waits with
        // the route; when the person has confirmed the route alone, the name still waits for them.
        let settled_route = ROUTE_FIELDS.iter().any(|f| e.settled(&[f]));
        if route == Confidence::ToConfirm && settled_route && !e.settled(&["url"]) {
            fields.retain(|(f, _)| !matches!(*f, "url" | "address"));
        }
    } else {
        if let Some(a) = &e.address {
            put("address", Value::Text(a.clone()));
        }
        if let Some(d) = e.display.filter(|d| port == Some(5900 + d)) {
            put("display", Value::Int(d));
        }
    }
    fields
}

/// [`Kb::access_entries`] under a lock that is held already.
pub(crate) fn entries_in(inner: &Inner, host: &str, systems: &[String], include_retired: bool) -> Vec<AccessEntry> {
    let host = host.to_ascii_lowercase();
    let systems: Vec<String> = systems.iter().map(|s| s.to_ascii_lowercase()).collect();
    let (collected, gone): (Vec<&Fact>, Vec<GoneFact>) = match inner.hosts.get(&host) {
        Some(hs) => (hs.current.values().collect(), hs.gone.values().map(|(fact, at)| GoneFact { fact: fact.clone(), gone_at: at.clone() }).collect()),
        None => (Vec::new(), Vec::new()),
    };
    let agent = inner.agent_facts_of(&host, &systems);
    group(&collected, &gone, &agent, include_retired)
}

/// Every entry of a host, the retired ones too, as it would be without those whose keys begin with one of `without`.
pub(crate) fn entries_without(inner: &Inner, host: &str, systems: &[String], without: &BTreeSet<String>) -> Vec<AccessEntry> {
    let stays = |key: &str| !without.iter().any(|p| key.starts_with(p));
    let systems: Vec<String> = systems.iter().map(|s| s.to_ascii_lowercase()).collect();
    let (collected, gone): (Vec<&Fact>, Vec<GoneFact>) = match inner.hosts.get(host) {
        Some(hs) => (
            hs.current.values().filter(|f| stays(&f.key)).collect(),
            hs.gone.values().filter(|(f, _)| stays(&f.key)).map(|(fact, at)| GoneFact { fact: fact.clone(), gone_at: at.clone() }).collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let agent: Vec<_> = inner.agent_facts_of(host, &systems).into_iter().filter(|f| stays(&f.key)).collect();
    group(&collected, &gone, &agent, true)
}

/// What a fact's command field keeps: one line of at most 500 characters, without secrets.
fn clean_command(command: &str) -> String {
    let c: String = command.chars().filter(|c| !c.is_control()).take(500).collect();
    if scan(&c).is_empty() {
        c
    } else {
        partnerit_secrets::redact(&c).text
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
