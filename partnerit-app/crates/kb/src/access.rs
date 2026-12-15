//! Access entries: how a host is reached, as facts of the key family `access.<protocol>[<id>].<field>`.
//!
//! An access entry is one way into a host (an SSH daemon on port 2222, an RDP server, a VNC display, a web
//! administration panel). It is not a new kind of record: its fields are ordinary facts of the host, written by four
//! sources, and this module is the key check of the family and the view that groups the facts into entries.
//!
//! - the person ([`Kb::add_person_fact`], author `user:<label>`), who wins;
//! - the collectors that read the host's own configuration (a collected fact, `read` or `to_confirm`);
//! - successful connections ([`Kb::record_connection`], collector `connection.<protocol>`);
//! - agents (`kb_fact`, [`Kb::add_agent_fact`]), whose entries need the person's confirmation.
//!
//! A host keeps at most one collected fact per key, so a configuration fact and a connection fact of the same key take
//! the place of each other (the newer value is current; the older stays in the history); the person's and the agent's
//! facts each keep their own slot ([`crate::AgentFact`]). So an entry shows at most three sources per field: the
//! person's, the collected one and the agent's.
//!
//! What an entry may hold, and never: only names, ports and addresses. A secret in a value is refused (the secret
//! detector runs on every text, a URL before it is reduced), an account is a name of at most 64 characters from a small
//! set, and a URL is reduced to scheme, host, port and path.

use std::collections::BTreeMap;

use partnerit_secrets::scan;
use serde::{Deserialize, Serialize};

use crate::error::{invalid, Error, Result};
use crate::model::{is_channel_name, is_connection_collector, AgentFact, Confidence, Fact, Value};

/// The first segment of every key of the family.
pub const ACCESS_PREFIX: &str = "access.";

/// The protocols the application opens sessions for; other channel names are accepted as entries too.
pub const ACCESS_PROTOCOLS: [&str; 4] = ["ssh", "rdp", "vnc", "web"];

/// The fields of an entry, in the order the view lists them.
pub const ACCESS_FIELDS: [&str; 12] = ["address", "port", "display", "url", "product", "label", "account", "domain", "via", "reached_from", "last_used", "retired"];

/// Longest id of an entry.
pub const MAX_ACCESS_ID: usize = 32;

/// Who writes a fact of the family; it decides which fields are allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Writer {
    /// An agent (`kb_fact`): not `retired`, `reached_from`, `last_used`.
    Agent,
    /// The person (a window command): not `reached_from`, `last_used`.
    Person,
    /// A successful connection: only the fields a login tells.
    Connection,
}

/// A key of the family, split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessKey {
    pub protocol: String,
    pub id: String,
    pub field: String,
}

impl AccessKey {
    /// `access.<protocol>[<id>].<field>`.
    pub fn key(protocol: &str, id: &str, field: &str) -> String {
        format!("{ACCESS_PREFIX}{protocol}[{id}].{field}")
    }

    /// `access.<protocol>[<id>].`, the prefix of every key of one entry.
    pub fn entry_prefix(protocol: &str, id: &str) -> String {
        format!("{ACCESS_PREFIX}{protocol}[{id}].")
    }
}

/// Whether `key` belongs to the family (it starts with `access.`).
pub fn is_access_key(key: &str) -> bool {
    key.starts_with(ACCESS_PREFIX)
}

/// Splits a key of the family. `None` when it is not in the family; an error when it is but does not have the shape
/// `access.<protocol>[<id>].<field>` with a protocol that is a channel name, a valid id and a known field.
pub fn parse_access_key(key: &str) -> Result<Option<AccessKey>> {
    let Some(rest) = key.strip_prefix(ACCESS_PREFIX) else { return Ok(None) };
    let bad = |reason: &'static str| invalid("access key", key, reason);
    let (protocol, rest) = rest.split_once('[').ok_or_else(|| bad("must be access.<protocol>[<id>].<field>"))?;
    let (id, field) = rest.split_once("].").ok_or_else(|| bad("must be access.<protocol>[<id>].<field>"))?;
    if !is_channel_name(protocol) {
        return Err(bad("the protocol must be a channel name (lowercase letters, digits and '-')"));
    }
    if !valid_id(id) {
        return Err(bad("the id must be 1 to 32 characters of a-z, 0-9 and '-'"));
    }
    if !ACCESS_FIELDS.contains(&field) {
        return Err(bad("the field must be one of address, port, display, url, product, label, account, domain, via, reached_from, last_used, retired"));
    }
    Ok(Some(AccessKey { protocol: protocol.to_string(), id: id.to_string(), field: field.to_string() }))
}

/// An id of an entry: 1 to 32 characters of lowercase letters, digits and `-`.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ACCESS_ID && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A short label for an id: lowercase letters and digits, other runs of characters become one `-`, cut to `max`.
pub fn slug(text: &str, max: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let mut out: String = out.trim_matches('-').chars().take(max).collect();
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// The default id of a new entry (design 3.1): the port (`2222`); prefixed by the slug of the address when the address
/// is not one of the host's own (`10-0-5-7-22`); for a web entry the scheme, the port and a slug of the path
/// (`https-4443-admin`). `own_addresses` are the host parts of the addresses the registry knows the host at.
/// `None` when the fields do not say enough (no port, display or url).
pub fn default_id(protocol: &str, address: Option<&str>, port: Option<i64>, display: Option<i64>, url: Option<&str>, own_addresses: &[String]) -> Option<String> {
    let own = |a: &str| own_addresses.iter().any(|o| o.eq_ignore_ascii_case(a));
    let base = if protocol == "web" {
        let url = url?;
        let (scheme, rest) = url.split_once("://")?;
        let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
        let (host, port) = split_host_port(authority);
        let port = port.map_or_else(|| if scheme == "https" { 443 } else { 80 }, i64::from);
        let mut id = format!("{scheme}-{port}");
        let path = slug(path, 12);
        if !path.is_empty() {
            id = format!("{id}-{path}");
        }
        if !own(&host) {
            id = format!("{}-{id}", slug(&host, 12));
        }
        return Some(id.chars().take(MAX_ACCESS_ID).collect::<String>().trim_end_matches('-').to_string());
    } else {
        match (port, display) {
            (Some(p), _) => p,
            (None, Some(d)) if protocol == "vnc" => 5900 + d,
            _ => return None,
        }
        .to_string()
    };
    let id = match address {
        Some(a) if !own(a) => format!("{}-{base}", slug(a, MAX_ACCESS_ID - base.len() - 1)),
        _ => base,
    };
    Some(id.chars().take(MAX_ACCESS_ID).collect::<String>().trim_end_matches('-').to_string())
}

/// `host` and the port of `host:port`, `[v6]:port` or a bare host.
pub(crate) fn split_host_port(authority: &str) -> (String, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            return (h.to_ascii_lowercase(), tail.strip_prefix(':').and_then(|p| p.parse().ok()));
        }
    }
    if authority.matches(':').count() == 1 {
        if let Some((h, p)) = authority.split_once(':') {
            return (h.to_ascii_lowercase(), p.parse().ok());
        }
    }
    (authority.to_ascii_lowercase(), None)
}

// ---- the check of one fact

fn secret_check(text: &str) -> Result<()> {
    match scan(text).first() {
        Some(hit) => Err(Error::SecretInFact { rule: hit.rule().id().to_string() }),
        None => Ok(()),
    }
}

fn text_of(key: &str, value: &Value) -> Result<String> {
    match value {
        Value::Text(t) => Ok(t.trim().to_string()),
        Value::Int(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::List(_) => Err(invalid("access value", key, "must be a single value, not a list")),
    }
}

fn int_of(key: &str, value: &Value, min: i64, max: i64, reason: &'static str) -> Result<i64> {
    let n = match value {
        Value::Int(n) => Some(*n),
        Value::Text(t) => t.trim().parse::<i64>().ok(),
        _ => None,
    };
    n.filter(|n| (min..=max).contains(n)).ok_or_else(|| invalid("access value", key, reason))
}

/// An account name: at most 64 characters of letters, digits, `.`, `_`, `-`, `@`, `$` and a space inside.
pub fn valid_account(s: &str) -> bool {
    let n = s.chars().count();
    n >= 1 && n <= 64 && !s.starts_with(' ') && !s.ends_with(' ') && s.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '$' | ' '))
}

/// A host name or an address (IPv4, IPv6 without brackets, a DNS name): 1 to 253 characters of letters, digits, `.`,
/// `-`, `_`, `:` and `%` (a zone).
pub fn valid_address(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'))
}

fn one_line(key: &str, s: &str, max: usize) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > max || t.chars().any(char::is_control) {
        return Err(invalid("access value", key, "must be one short line"));
    }
    Ok(t.to_string())
}

/// Reduces a URL to `scheme://host[:port]/path`: no user information, query or fragment. Only `http` and `https`.
pub fn reduce_url(url: &str) -> Result<String> {
    let bad = |reason: &'static str| invalid("access url", url, reason);
    let u = url.trim();
    if u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad("must not contain spaces or control characters"));
    }
    let (scheme, rest) = u.split_once("://").ok_or_else(|| bad("must be scheme://host[:port]/path"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(bad("the scheme must be http or https"));
    }
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = split_host_port(authority);
    if !valid_address(&host) {
        return Err(bad("the host is not a name or an address"));
    }
    if authority.ends_with(':') || (authority.contains(':') && port.is_none() && !authority.contains("::") && !authority.starts_with('[')) {
        return Err(bad("the port is not a number"));
    }
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    let port = port.map(|p| format!(":{p}")).unwrap_or_default();
    if path.len() > 200 {
        return Err(bad("the path is too long"));
    }
    let path = path.trim_end_matches('/');
    Ok(if path.is_empty() { format!("{scheme}://{host}{port}") } else { format!("{scheme}://{host}{port}/{path}") })
}

/// Checks a fact of the family `access.*` and returns its value in the stored form (a port as an integer, a URL
/// reduced). `Ok(None)` for a key outside the family. The writer decides which fields are allowed. A value with a
/// secret is refused with [`Error::SecretInFact`] before anything else is looked at.
pub(crate) fn check_fact(key: &str, value: &Value, writer: Writer) -> Result<Option<Value>> {
    let Some(parsed) = parse_access_key(key)? else { return Ok(None) };
    for s in match value {
        Value::Text(t) => vec![t.as_str()],
        Value::List(l) => l.iter().map(String::as_str).collect(),
        _ => Vec::new(),
    } {
        secret_check(s)?;
    }
    let AccessKey { protocol, field, .. } = &parsed;
    let denied = |reason: &'static str| Err(invalid("access field", key, reason));
    match (field.as_str(), writer) {
        ("retired", Writer::Agent | Writer::Connection) => return denied("only the person retires an entry"),
        ("reached_from" | "last_used", Writer::Agent | Writer::Person) => return denied("written only by a successful connection"),
        ("port", _) if protocol == "web" => return denied("a web entry has a url, not a port"),
        ("url", _) if protocol != "web" => return denied("only a web entry has a url"),
        ("display" | "via", _) if protocol != "vnc" => return denied("only a vnc entry has this field"),
        ("domain", _) if protocol != "rdp" => return denied("only an rdp entry has a domain"),
        _ => {}
    }
    let v = match field.as_str() {
        "address" => {
            let t = text_of(key, value)?;
            let t = t.trim_start_matches('[').trim_end_matches(']').to_string();
            if !valid_address(&t) {
                return Err(invalid("access value", key, "must be a host name or an address"));
            }
            Value::Text(t)
        }
        "port" => Value::Int(int_of(key, value, 1, 65535, "must be a port from 1 to 65535")?),
        "display" => Value::Int(int_of(key, value, 0, 59635, "must be a display number from 0 to 59635")?),
        "url" => {
            let t = text_of(key, value)?;
            // The secret detector sees the whole text first (a token in a query string), then the URL is reduced.
            secret_check(&t)?;
            let reduced = reduce_url(&t)?;
            secret_check(&reduced)?;
            Value::Text(reduced)
        }
        "product" | "label" => Value::Text(one_line(key, &text_of(key, value)?, 100)?),
        "account" => {
            let t = text_of(key, value)?;
            if !valid_account(&t) {
                return Err(invalid("access value", key, "must be an account name (at most 64 letters, digits and . _ - @ $), never a password"));
            }
            Value::Text(t)
        }
        "domain" => {
            let t = text_of(key, value)?;
            if t.is_empty() || t.len() > 64 || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
                return Err(invalid("access value", key, "must be a domain name"));
            }
            Value::Text(t)
        }
        "via" => {
            let t = text_of(key, value)?;
            let ok = t.split_once('@').is_some_and(|(account, hostport)| {
                valid_account(account) && {
                    let (h, p) = split_host_port(hostport);
                    valid_address(&h) && p.is_some()
                }
            });
            if !ok {
                return Err(invalid("access value", key, "must be account@host:port"));
            }
            Value::Text(t)
        }
        "retired" => match value {
            Value::Bool(b) => Value::Bool(*b),
            Value::Text(t) if t.trim() == "true" => Value::Bool(true),
            Value::Text(t) if t.trim() == "false" => Value::Bool(false),
            _ => return Err(invalid("access value", key, "must be true or false")),
        },
        "reached_from" => match value {
            Value::List(l) if l.iter().all(|i| !i.is_empty() && !i.chars().any(char::is_control)) => Value::List(l.clone()),
            _ => return Err(invalid("access value", key, "must be a list of cores")),
        },
        "last_used" => {
            let t = text_of(key, value)?;
            if t.len() != 10 || t.as_bytes()[4] != b'-' || t.as_bytes()[7] != b'-' || !t.bytes().enumerate().all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit()) {
                return Err(invalid("access value", key, "must be a date YYYY-MM-DD"));
            }
            Value::Text(t)
        }
        _ => return Err(invalid("access field", key, "unknown field")),
    };
    Ok(Some(v))
}

/// Checks a fact the person is about to write and returns its value in the stored form, without storing anything: for a
/// key of the family `access.*` the shape of the key, the field and the value (see [`Kb::add_person_fact`]); any other
/// key passes unchanged. The window commands check every field of an entry with it before the first is written.
pub fn check_person_fact(key: &str, value: &Value) -> Result<Value> {
    Ok(check_fact(key, value, Writer::Person)?.unwrap_or_else(|| value.clone()))
}

// ---- the view

/// Where one value of an entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// The person's own fact.
    Person,
    /// A collector that read the host's configuration.
    Configuration,
    /// A successful login (`connection.<protocol>`).
    Connection,
    /// An agent's fact (`kb_fact`).
    Agent,
}

/// One fact that gives a field of an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSource {
    pub field: String,
    pub kind: SourceKind,
    pub value: Value,
    /// When the fact was recorded or first read (UTC, RFC 3339).
    pub date: String,
    /// The basis of an agent's or the person's fact; the exact command of a collected one.
    pub basis: String,
    /// `read` or `to_confirm` for a collected fact; `None` for the person's and an agent's.
    pub confidence: Option<Confidence>,
    /// The fact's id: what `kb_access_confirm` takes.
    pub fact_id: String,
    /// The author of an agent's or the person's fact (`<cli>:<conversation>`, `user:<label>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Set when a later complete collection no longer found the fact in the host's configuration (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gone_at: Option<String>,
}

/// A value that differs from the winning one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDiffers {
    pub field: String,
    pub value: Value,
    pub kind: SourceKind,
    pub date: String,
    pub basis: String,
}

/// Why an entry is marked outdated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessOutdated {
    /// `gone`: a later complete collection no longer finds it in the host's configuration.
    pub reason: String,
    /// When (UTC, RFC 3339).
    pub since: String,
}

/// One way into a host, resolved from its facts (see the module).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEntry {
    pub protocol: String,
    pub id: String,
    pub address: Option<String>,
    pub port: Option<i64>,
    pub display: Option<i64>,
    pub url: Option<String>,
    pub product: Option<String>,
    pub label: Option<String>,
    pub account: Option<String>,
    pub domain: Option<String>,
    pub via: Option<String>,
    /// The cores that connected through this entry: `<account>@<computer> (<instance>)`.
    pub reached_from: Vec<String>,
    /// The day of the newest successful login through this entry (`YYYY-MM-DD`).
    pub last_used: Option<String>,
    /// The person retired the entry; it is listed only on request.
    pub retired: bool,
    /// Every fact that gives a field, the winner of each field first.
    pub sources: Vec<AccessSource>,
    /// The kind of the source that wins the entry's identifying field (`url` for web, else `port`, `display`,
    /// `address`): where the entry as a whole comes from.
    pub winner: Option<SourceKind>,
    /// Some field has another value in a source that did not win; `differs` lists them.
    pub conflict: bool,
    pub differs: Vec<AccessDiffers>,
    pub outdated: Option<AccessOutdated>,
    /// An identifying field (`address`, `port`, `display`, `url`) rests only on an agent's fact or a collected fact
    /// that is `to_confirm`: the person confirms before the first connection.
    pub needs_confirmation: bool,
    /// The newest date of any source (UTC, RFC 3339).
    pub updated: String,
}

/// One candidate for a field: the fact's data, in the order of precedence.
struct Candidate {
    field: String,
    kind: SourceKind,
    rank: u8,
    value: Value,
    date: String,
    basis: String,
    confidence: Option<Confidence>,
    fact_id: String,
    author: Option<String>,
    gone_at: Option<String>,
}

/// A collected fact that a later complete run no longer found.
pub(crate) struct GoneFact {
    pub fact: Fact,
    pub gone_at: String,
}

fn rank_of(kind: SourceKind, c: &Candidate) -> u8 {
    // The order of the design (3.4): the person, then a collected fact that was read, then a collected fact to be
    // confirmed, then an agent's, and last what a collector no longer finds. The one collected slot of a key means a
    // connection fact never meets a configuration fact of the same key.
    match kind {
        SourceKind::Person => 0,
        SourceKind::Configuration | SourceKind::Connection if c.gone_at.is_some() => 4,
        SourceKind::Configuration | SourceKind::Connection if c.confidence == Some(Confidence::ToConfirm) => 2,
        SourceKind::Configuration | SourceKind::Connection => 1,
        SourceKind::Agent => 3,
    }
}

/// Groups the facts of a host into entries. `collected` are its current collected facts, `gone` the collected facts a
/// later complete run no longer found, `agent` the agents' and the person's current facts (every place). Retired
/// entries are dropped unless `include_retired`.
pub(crate) fn group(collected: &[&Fact], gone: &[GoneFact], agent: &[&AgentFact], include_retired: bool) -> Vec<AccessEntry> {
    let mut by_entry: BTreeMap<(String, String), Vec<Candidate>> = BTreeMap::new();
    let mut push = |key: &str, mut c: Candidate| {
        if let Ok(Some(k)) = parse_access_key(key) {
            c.field = k.field;
            c.rank = rank_of(c.kind, &c);
            by_entry.entry((k.protocol, k.id)).or_default().push(c);
        }
    };
    for f in collected {
        if !is_access_key(&f.key) {
            continue;
        }
        let kind = if is_connection_collector(&f.collector) { SourceKind::Connection } else { SourceKind::Configuration };
        push(&f.key, Candidate { field: String::new(), kind, rank: 0, value: f.value.clone(), date: f.collected_at.clone(), basis: f.command.clone(), confidence: Some(f.confidence), fact_id: f.id.clone(), author: None, gone_at: None });
    }
    for g in gone {
        if !is_access_key(&g.fact.key) {
            continue;
        }
        let f = &g.fact;
        let kind = if is_connection_collector(&f.collector) { SourceKind::Connection } else { SourceKind::Configuration };
        push(&f.key, Candidate { field: String::new(), kind, rank: 0, value: f.value.clone(), date: f.collected_at.clone(), basis: f.command.clone(), confidence: Some(f.confidence), fact_id: f.id.clone(), author: None, gone_at: Some(g.gone_at.clone()) });
    }
    for f in agent {
        if !is_access_key(&f.key) {
            continue;
        }
        let kind = if f.is_person() { SourceKind::Person } else { SourceKind::Agent };
        push(&f.key, Candidate { field: String::new(), kind, rank: 0, value: f.value.clone(), date: f.recorded_at.clone(), basis: f.basis.clone(), confidence: None, fact_id: f.id.clone(), author: Some(f.author.clone()), gone_at: None });
    }
    let mut out = Vec::new();
    for ((protocol, id), mut cands) in by_entry {
        // Best first; of equal rank the newest.
        cands.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| b.date.cmp(&a.date)));
        let mut winners: BTreeMap<&str, &Candidate> = BTreeMap::new();
        for c in &cands {
            winners.entry(c.field.as_str()).or_insert(c);
        }
        let text = |f: &str| winners.get(f).map(|c| c.value.display());
        let int = |f: &str| winners.get(f).and_then(|c| match &c.value {
            Value::Int(n) => Some(*n),
            other => other.display().parse().ok(),
        });
        let retired = matches!(winners.get("retired").map(|c| &c.value), Some(Value::Bool(true)));
        if retired && !include_retired {
            continue;
        }
        let mut differs = Vec::new();
        for c in &cands {
            let w = winners[c.field.as_str()];
            if !std::ptr::eq(w, c) && w.value.display() != c.value.display() && !matches!(c.field.as_str(), "reached_from" | "last_used") {
                differs.push(AccessDiffers { field: c.field.clone(), value: c.value.clone(), kind: c.kind, date: c.date.clone(), basis: c.basis.clone() });
            }
        }
        let gone_since = cands.iter().filter_map(|c| c.gone_at.clone()).max();
        let live_configuration = cands.iter().any(|c| c.kind == SourceKind::Configuration && c.gone_at.is_none());
        let outdated = gone_since.filter(|_| !live_configuration).map(|since| AccessOutdated { reason: "gone".to_string(), since });
        let identifying = if protocol == "web" { ["url", "address", "port", "display"] } else { ["port", "display", "address", "url"] };
        let winner = identifying.iter().find_map(|f| winners.get(f)).map(|c| c.kind);
        let needs_confirmation = ["address", "port", "display", "url"].iter().filter_map(|f| winners.get(f)).any(|c| c.rank == 2 || c.rank == 3);
        let updated = cands.iter().map(|c| c.date.clone()).max().unwrap_or_default();
        let reached_from = match winners.get("reached_from").map(|c| &c.value) {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        let mut sources: Vec<AccessSource> = Vec::new();
        for c in &cands {
            sources.push(AccessSource {
                field: c.field.clone(),
                kind: c.kind,
                value: c.value.clone(),
                date: c.date.clone(),
                basis: c.basis.clone(),
                confidence: c.confidence,
                fact_id: c.fact_id.clone(),
                author: c.author.clone(),
                gone_at: c.gone_at.clone(),
            });
        }
        // The winner of each field first, in the order of the fields.
        sources.sort_by_key(|s| {
            let won = winners.get(s.field.as_str()).is_some_and(|w| w.fact_id == s.fact_id);
            (ACCESS_FIELDS.iter().position(|f| *f == s.field).unwrap_or(usize::MAX), !won)
        });
        out.push(AccessEntry {
            address: text("address"),
            port: int("port"),
            display: int("display"),
            url: text("url"),
            product: text("product"),
            label: text("label"),
            account: text("account"),
            domain: text("domain"),
            via: text("via"),
            reached_from,
            last_used: text("last_used"),
            retired,
            sources,
            winner,
            conflict: !differs.is_empty(),
            differs,
            outdated,
            needs_confirmation,
            updated,
            protocol,
            id,
        });
    }
    // By protocol (the four known ones first), what is current before what is outdated, then by id.
    out.sort_by_key(|e| (ACCESS_PROTOCOLS.iter().position(|p| *p == e.protocol).unwrap_or(ACCESS_PROTOCOLS.len()), e.protocol.clone(), e.outdated.is_some(), e.retired, e.id.clone()));
    out
}
