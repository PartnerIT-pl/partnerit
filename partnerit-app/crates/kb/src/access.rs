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
//! facts each keep their own slot ([`crate::AgentFact`]). So an entry shows at most four sources per field: the
//! person's, the collected one, the agent's and what a person of another core said.
//!
//! # Whose word counts
//!
//! An author `user:` and the confidence `read` count only for a fact that arose on this core. A fact that came from another
//! core ([`crate::Origin`]) is what that core said, whoever sent it: it is shown, it needs the person's confirmation, and it
//! never replaces what this core read or its person wrote. The rule is applied when the entries are made, from the stored
//! origin, so it holds for facts imported by an earlier version too.
//!
//! One exception: the server says of a fact whether the account that uploaded it is the person's own ([`crate::Origin::own`]).
//! What their other core read, and what they wrote there, is then theirs and needs no confirmation; an agent's fact and a
//! value still to be confirmed there stay so. What the person wrote on this core still comes before what they wrote there. A server that predates the flag says nothing, and every entry from elsewhere
//! is confirmed; so is a fact this core imported before the flag existed.
//!
//! # An agent's entry that was used
//!
//! An agent's word alone confirms nothing. What a session of this core connected to does, wherever an agent wrote the same: a
//! connection is recorded in every entry that says what it used ([`Used::is`]: the address and the port, or the URL, up to the
//! default port and a trailing slash, over the same route), whatever id the entry has. The route itself still waits when an
//! agent chose it, and an entry with another URL is another one. The entry that a connection had made for itself before the agent
//! named the panel then says nothing more, and [`group`] shows the two as one.
//!
//! # Bindings: the contexts of a cluster and the profiles of a cloud account
//!
//! The protocols `k8s` and `cloud` ([`BINDING_PROTOCOLS`]) belong to records that are no machines. An entry of theirs is a
//! *binding*: the context (or profile) with which one core reaches the record. A context is local to one account on one
//! machine, so the id contains the core ([`binding_id`]), and they have their own fields ([`AccessBinding`]) and none
//! of a machine's. The core's own check writes a binding ([`Kb::record_binding`]); what only a check can know (the
//! server, the identity, the rights, the state) neither the person nor an agent can write.
//!
//! What an entry may hold, and never: only names, ports and addresses. A secret in a value is refused (the secret
//! detector runs on every text, a URL before it is reduced), an account is a name of at most 64 characters from a small
//! set, and a URL is reduced to scheme, host, port and path.

use std::collections::BTreeMap;

use partnerit_secrets::scan;
use serde::{Deserialize, Serialize};

use crate::error::{invalid, Error, Result};
use crate::model::{PERSON_AUTHOR_PREFIX, is_channel_name, is_connection_collector, AgentFact, Confidence, Fact, Value};

/// The first segment of every key of the family.
pub const ACCESS_PREFIX: &str = "access.";

/// The protocols the application opens sessions for; other channel names are accepted as entries too.
pub const ACCESS_PROTOCOLS: [&str; 6] = ["ssh", "rdp", "vnc", "web", "telnet", "serial"];

/// The fields of an entry, in the order the view lists them.
pub const ACCESS_FIELDS: [&str; 20] = ["address", "port", "display", "url", "product", "label", "account", "domain", "via", "kubernetes", "aws_ssm", "gcp_iap", "azure_bastion", "core", "serial_port", "line", "ready_lines", "reached_from", "last_used", "retired"];

/// Whether a value says that the person emptied the field: an empty text, which no other writer may record. The fact stays
/// the person's, so it wins over what a configuration or a connection says, and the entry shows no value (history stays).
pub fn is_cleared(value: &Value) -> bool {
    matches!(value, Value::Text(t) if t.is_empty())
}

/// Whether the person may empty `field` of an entry of `protocol`. Not what the entry needs to lead anywhere (the address,
/// a web entry's URL, a serial port and the core whose computer has it), not what only a connection records, not `retired`;
/// of a binding only the person's own `label`.
pub fn clearable(protocol: &str, field: &str) -> bool {
    if is_binding_protocol(protocol) {
        return field == "label";
    }
    match field {
        "url" | "core" | "serial_port" | "reached_from" | "last_used" | "retired" => false,
        "address" => matches!(protocol, "web" | "serial"),
        _ => true,
    }
}

/// The fields that say what a connection goes through.
pub(crate) const ROUTE_FIELDS: [&str; 5] = ["via", "kubernetes", "aws_ssm", "gcp_iap", "azure_bastion"];

/// The protocols whose entries are bindings (see the module).
pub const BINDING_PROTOCOLS: [&str; 2] = ["k8s", "cloud"];
const K8S_FIELDS: [&str; 12] = ["core", "config", "context", "server", "identity", "rights", "client_version", "state", "verified_at", "label", "last_used", "retired"];
const CLOUD_FIELDS: [&str; 11] = ["core", "config", "profile", "region", "identity", "login", "state", "verified_at", "label", "last_used", "retired"];

/// The states of a binding and the kinds of login of a cloud profile. The last check found: the cluster, as recorded; a
/// login that no longer counts; no answer; another server in the configuration file; a cluster the registry cannot tell;
/// a credential plugin that waits for a person; no `kubectl` on the core; an error PartnerIT does not know.
const BINDING_STATES: [&str; 8] = ["ok", "login_expired", "unreachable", "moved", "ambiguous", "needs_person", "tool_missing", "failed"];
const LOGINS: [&str; 8] = ["sso", "role", "instance", "static", "process", "unknown", "user", "service_principal"];
/// Longest summary of rights, in bytes: a few words for each of some thirty namespaces.
const MAX_RIGHTS_BYTES: usize = 1000;

/// A DNS label as Kubernetes names a namespace: 1 to 63 of a-z, 0-9 and '-', not starting or ending with '-'.
pub fn valid_kubernetes_namespace(s: &str) -> bool {
    (1..=63).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-') && !s.ends_with('-')
}

/// A DNS subdomain as Kubernetes names a service or a pod: 1 to 253 of a-z, 0-9, '-' and '.', starting and ending with a
/// letter or digit.
pub fn valid_kubernetes_name(s: &str) -> bool {
    let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    (1..=253).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') && edge(s.bytes().next()) && edge(s.bytes().last())
}

/// `<namespace>/service/<name>:<port>` or `<namespace>/pod/<name>:<port>`: the `kubernetes` field of a web entry.
pub fn valid_kubernetes_forward(s: &str) -> bool {
    let Some((path, port)) = s.rsplit_once(':') else { return false };
    let port_ok = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p));
    let mut parts = path.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(ns), Some("service" | "pod"), Some(name), None) => port_ok && valid_kubernetes_namespace(ns) && valid_kubernetes_name(name),
        _ => false,
    }
}

/// The identifier of an EC2 instance (`i-` and 8 or 17 hexadecimal digits) or of a hybrid managed node of Systems Manager
/// (`mi-` and 17), as Session Manager takes it for `--target` (job-m9st).
pub fn valid_aws_instance_id(s: &str) -> bool {
    let hex = |t: &str| t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    match (s.strip_prefix("i-"), s.strip_prefix("mi-")) {
        (Some(t), _) => (t.len() == 8 || t.len() == 17) && hex(t),
        (_, Some(t)) => t.len() == 17 && hex(t),
        _ => false,
    }
}

/// The host a Session Manager port forward connects to from the instance (`AWS-StartPortForwardingSessionToRemoteHost`'s
/// `host`): a DNS name or an IPv4 address, at most 253 characters. No IPv6 address: the parameter is one text and the
/// form of an IPv6 address in it is not documented, so it is not offered.
pub fn valid_aws_remote_host(s: &str) -> bool {
    (1..=253).contains(&s.len()) && !s.starts_with('-') && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// `<instance>:<port>` or `<instance>/<host>:<port>`: the `aws_ssm` field of a web entry (job-m9st), what the core forwards
/// to through Session Manager.
pub fn valid_aws_ssm_forward(s: &str) -> bool {
    let Some((path, port)) = s.rsplit_once(':') else { return false };
    let port_ok = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p));
    port_ok
        && match path.split_once('/') {
            Some((target, host)) => valid_aws_instance_id(target) && valid_aws_remote_host(host),
            None => valid_aws_instance_id(path),
        }
}

/// The name of a Compute Engine instance as Google allows it (a lower-case letter, then lower-case letters, digits and
/// dashes, at most 63, not ending in a dash): `gcloud compute start-iap-tunnel`'s first argument (job-3ie8). It never
/// begins with a dash, so it cannot be taken for an option.
pub fn valid_gcp_instance_name(s: &str) -> bool {
    (1..=63).contains(&s.len()) && s.starts_with(|c: char| c.is_ascii_lowercase()) && !s.ends_with('-') && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `<zone>/<instance>:<port>`: the `gcp_iap` field of a web entry (job-3ie8), what the core forwards to through IAP TCP
/// forwarding.
pub fn valid_gcp_iap_forward(s: &str) -> bool {
    let Some((path, port)) = s.rsplit_once(':') else { return false };
    let port_ok = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p));
    port_ok && path.split_once('/').is_some_and(|(zone, instance)| crate::gcp::zone_name(zone) && valid_gcp_instance_name(instance))
}

/// `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`: the `azure_bastion` field of a web entry (job-jh8v),
/// what the core forwards to through an Azure Bastion native-client tunnel. The subscription is the record's binding, and
/// the VM is always in that subscription (the core refuses another), so neither is part of the text.
pub fn valid_azure_bastion_forward(s: &str) -> bool {
    use crate::azure::{bastion_name, resource_group_name, vm_name};
    let Some((path, port)) = s.rsplit_once(':') else { return false };
    let port_ok = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p));
    let parts: Vec<&str> = path.split('/').collect();
    port_ok && matches!(parts.as_slice(), [g, b, vg, v] if resource_group_name(g) && bastion_name(b) && resource_group_name(vg) && vm_name(v))
}

/// The name of a serial port of a core's computer, the `serial_port` field of a serial entry: `COM3` or a path under `/dev/`.
pub fn valid_serial_port(s: &str) -> bool {
    if let Some(n) = s.strip_prefix("COM") {
        return (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0');
    }
    s.len() <= 300 && s.strip_prefix("/dev/").is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_graphic() && !b"'\"`\\$;|&<>".contains(&b)) && rest.split('/').all(|p| !p.is_empty() && p != "." && p != ".."))
}

/// The settings of a serial line as `partnerit-console` writes them: `9600 8N1`, with ` rtscts` or ` xonxoff`.
pub fn valid_serial_line(s: &str) -> bool {
    let mut words = s.split(' ');
    let baud = words.next().is_some_and(|b| b.len() <= 8 && b.bytes().all(|c| c.is_ascii_digit()) && !b.starts_with('0') && b.parse::<u32>().is_ok_and(|b| (50..=12_000_000).contains(&b)));
    let shape = matches!(words.next().map(str::as_bytes), Some([b'5'..=b'8', b'N' | b'O' | b'E', b'1' | b'2']));
    baud && shape && matches!((words.next(), words.next()), (None | Some("rtscts" | "xonxoff"), None))
}

/// The instance in the name of a core, `<account>@<computer> (<instance>)`: it stays when the account or the computer is renamed.
fn core_instance(core: &str) -> &str {
    core.rsplit_once(" (").map_or(core, |(_, i)| i.trim_end_matches(')')).trim()
}

/// The id of the entry of one serial port of one core: the end of the port's name (there a name under `by-id` tells one adapter
/// from another) and a hash of the core and the name. `ttyUSB0` of two computers are two ways in.
pub fn serial_id(core: &str, port: &str) -> String {
    let instance = core_instance(core);
    let name = slug(port.rsplit('/').next().unwrap_or(port), usize::MAX);
    let tail: String = name.chars().skip(name.chars().count().saturating_sub(23)).collect();
    let hash = &crate::kb::sha256_hex(format!("{instance}\0{port}").as_bytes())[..8];
    format!("{}-{hash}", if tail.trim_matches('-').is_empty() { "port" } else { tail.trim_matches('-') })
}

pub fn is_binding_protocol(protocol: &str) -> bool {
    BINDING_PROTOCOLS.contains(&protocol)
}

/// The fields an entry of `protocol` can have, in the order the view lists them.
pub fn access_fields(protocol: &str) -> &'static [&'static str] {
    match protocol {
        "k8s" => &K8S_FIELDS,
        "cloud" => &CLOUD_FIELDS,
        _ => &ACCESS_FIELDS,
    }
}

/// The id of the binding of one context (or profile) in one configuration file on one core. `core` is
/// `<account>@<computer> (<instance>)`. The start is readable, the core and the hash of the rest make it unique: a context
/// name can be long and can differ from another only in characters that an id cannot hold.
pub fn binding_id(core: &str, config: &str, name: &str) -> String {
    let instance = core_instance(core);
    let hash = |t: &str| crate::kb::sha256_hex(t.as_bytes())[..8].to_string();
    let short: String = instance.strip_prefix("core-").unwrap_or("").chars().take(8).collect();
    let short = if short.len() == 8 && short.bytes().all(|b| b.is_ascii_hexdigit()) { short.to_ascii_lowercase() } else { hash(instance) };
    let name_part = slug(name, 14);
    format!("{}-{short}-{}", if name_part.is_empty() { "x" } else { &name_part }, hash(&format!("{instance}\0{config}\0{name}")))
}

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
    /// The core's own discovery or check of a context or profile: every field of a binding but the person's.
    Check,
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
    if is_binding_protocol(protocol) {
        if !access_fields(protocol).contains(&field) {
            return Err(bad("the field must be, for k8s, one of core, config, context, server, identity, rights, client_version, state, verified_at, label, last_used, retired; for cloud, one of core, config, profile, region, identity, login, state, verified_at, label, last_used, retired"));
        }
    } else if !ACCESS_FIELDS.contains(&field) {
        return Err(bad("the field must be one of address, port, display, url, product, label, account, domain, via, core, serial_port, line, ready_lines, reached_from, last_used, retired"));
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
    if is_binding_protocol(protocol) {
        match (field.as_str(), writer) {
            (_, Writer::Connection) => return denied("a context or profile is written by the check of the core, not by a connection"),
            ("retired", Writer::Agent | Writer::Check) => return denied("only the person retires an entry"),
            ("label", Writer::Check) => return denied("a label is given by a person or an agent"),
            ("server" | "identity" | "rights" | "client_version" | "state" | "verified_at" | "last_used", Writer::Agent | Writer::Person) => return denied("written only by PartnerIT's own check of the context or profile"),
            ("core" | "config" | "context" | "server" | "identity" | "rights" | "client_version" | "state" | "verified_at" | "profile" | "region" | "login", _) => return binding_value(key, field, value).map(Some),
            // `label`, `retired` and `last_used` are checked as for every entry.
            _ => {}
        }
    } else if writer == Writer::Check {
        return denied("the check of a context or profile writes only k8s and cloud entries");
    }
    match (field.as_str(), writer) {
        ("retired", Writer::Agent | Writer::Connection) => return denied("only the person retires an entry"),
        ("reached_from" | "last_used", Writer::Agent | Writer::Person) => return denied("written only by a successful connection"),
        ("port", _) if protocol == "web" => return denied("a web entry has a url, not a port"),
        ("url", _) if protocol != "web" => return denied("only a web entry has a url"),
        ("display", _) if protocol != "vnc" => return denied("only a vnc entry has this field"),
        // A web panel behind an SSH host has `via` too (job-vygv): before, only a VNC entry had one, so the way in of a
        // tunnelled web session lost its SSH end.
        ("via", _) if protocol != "vnc" && protocol != "web" => return denied("only a vnc or web entry has this field"),
        ("kubernetes" | "aws_ssm" | "gcp_iap" | "azure_bastion", _) if protocol != "web" => return denied("only a web entry has this field"),
        ("domain", _) if protocol != "rdp" => return denied("only an rdp entry has a domain"),
        ("core" | "serial_port" | "line" | "ready_lines", _) if protocol != "serial" => return denied("only a serial entry has this field"),
        ("address" | "port", _) if protocol == "serial" => return denied("a serial entry has a serial_port of a core's computer, not an address and a port"),
        _ => {}
    }
    if writer == Writer::Person && is_cleared(value) && clearable(protocol, field) {
        return Ok(Some(value.clone()));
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
        "kubernetes" => {
            let t = text_of(key, value)?;
            if !valid_kubernetes_forward(&t) {
                return Err(invalid("access value", key, "must be <namespace>/service/<name>:<port> or <namespace>/pod/<name>:<port>"));
            }
            Value::Text(t)
        }
        "aws_ssm" => {
            let t = text_of(key, value)?;
            if !valid_aws_ssm_forward(&t) {
                return Err(invalid("access value", key, "must be <instance id>:<port> or <instance id>/<host>:<port>"));
            }
            Value::Text(t)
        }
        "gcp_iap" => {
            let t = text_of(key, value)?;
            if !valid_gcp_iap_forward(&t) {
                return Err(invalid("access value", key, "must be <zone>/<instance>:<port>"));
            }
            Value::Text(t)
        }
        "azure_bastion" => {
            let t = text_of(key, value)?;
            if !valid_azure_bastion_forward(&t) {
                return Err(invalid("access value", key, "must be <bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>"));
            }
            Value::Text(t)
        }
        "core" => Value::Text(one_line(key, &text_of(key, value)?, 300)?),
        "serial_port" => {
            let t = text_of(key, value)?;
            if !valid_serial_port(&t) {
                return Err(invalid("access value", key, "must be the name of a serial port: COM3 or a path under /dev/"));
            }
            Value::Text(t)
        }
        "line" => {
            let t = text_of(key, value)?;
            if !valid_serial_line(&t) {
                return Err(invalid("access value", key, "must be the settings of a serial line, for example `9600 8N1` or `115200 8N1 rtscts`"));
            }
            Value::Text(t)
        }
        "retired" | "ready_lines" => match value {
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

/// One of the fields that only a binding has, in its stored form. An error does not repeat the value of a field that
/// could hold something private.
fn binding_value(key: &str, field: &str, value: &Value) -> Result<Value> {
    let t = text_of(key, value)?;
    let bad = |reason: &'static str| Err(invalid("access value", key, reason));
    let one_of = |list: &[&str], reason: &'static str| if list.contains(&t.as_str()) { Ok(t.clone()) } else { Err(invalid("access value", key, reason)) };
    let name = |s: &str| !s.is_empty() && s.len() <= 63 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    Ok(Value::Text(match field {
        "core" => one_line(key, &t, 300)?,
        "config" => {
            // Where the file is, never what is in it.
            let drive = t.as_bytes().get(1) == Some(&b':') && matches!(t.as_bytes().get(2), Some(b'\\' | b'/'));
            if !(t.starts_with('/') || t.starts_with("~/") || t.starts_with("\\\\") || drive) {
                return bad("must be the path of the configuration file (absolute or ~/), never its content");
            }
            one_line(key, &t, 500)?
        }
        "context" | "profile" => one_line(key, &t, 200)?,
        "server" => {
            let reduced = reduce_url(&t).map_err(|_| invalid("access value", key, "must be the address of the API server, https://host:port"))?;
            secret_check(&reduced)?;
            reduced
        }
        "region" => {
            if !name(&t) {
                return bad("must be a region as the provider names it");
            }
            t
        }
        "identity" => {
            let t = one_line(key, &t, 300)?;
            // `arn:aws:sts::<account>:assumed-role/<role>/<session>`: the session name can be a person's or a job's and
            // changes with every login.
            let t = if t.starts_with("arn:") { t.splitn(6, ':').nth(5).unwrap_or("").to_string() } else { t };
            match t.strip_prefix("assumed-role/") {
                Some(rest) => format!("assumed-role/{}", rest.split('/').next().unwrap_or("")),
                None if t.is_empty() => return bad("must name an identity"),
                None => t,
            }
        }
        "rights" => {
            let parts: Vec<&str> = t.split(';').map(str::trim).filter(|p| !p.is_empty()).collect();
            let ok = t == "cluster-admin" || (!parts.is_empty() && parts.iter().all(|p| p.split_once(':').is_some_and(|(n, r)| name(n) && !r.trim().is_empty() && r.chars().all(|c| c.is_ascii_alphanumeric() || " ,-_*/.".contains(c)))));
            // Refused, not cut: half a list of rights would read as the whole of it.
            if !ok || t.len() > MAX_RIGHTS_BYTES {
                return bad("must be cluster-admin or `<namespace>: <rights>; cluster: <rights>`, at most 1000 bytes");
            }
            parts.join("; ")
        }
        "client_version" => {
            if t.is_empty() || t.len() > 64 || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b" .+-_".contains(&b)) {
                return bad("must be the name and version of the client");
            }
            t
        }
        "state" => one_of(&BINDING_STATES, "must be ok, login_expired, unreachable, moved, ambiguous, needs_person, tool_missing or failed")?,
        "login" => one_of(&LOGINS, "must be sso, role, instance, static, process, user, service_principal or unknown")?,
        "verified_at" => {
            let b = t.as_bytes();
            let shape = (20..=30).contains(&b.len()) && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':' && b[b.len() - 1] == b'Z';
            if !shape || !b[..b.len() - 1].iter().all(|c| c.is_ascii_digit() || b"-T:.".contains(c)) {
                return bad("must be a time in UTC, YYYY-MM-DDTHH:MM:SSZ");
            }
            t
        }
        _ => return Err(invalid("access field", key, "unknown field")),
    }))
}

/// Checks a fact the person is about to write and returns its value in the stored form, without storing anything: for a
/// key of the family `access.*` the shape of the key, the field and the value (see [`Kb::add_person_fact`]); any other
/// key passes unchanged. The window commands check every field of an entry with it before the first is written.
pub fn check_person_fact(key: &str, value: &Value) -> Result<Value> {
    Ok(check_fact(key, value, Writer::Person)?.unwrap_or_else(|| value.clone()))
}

/// Whether a fact of a way in that arose at `new_at` takes the place of the current one of its key. The later one does,
/// but what this core read itself is never replaced by another core's reading, and replaces that one whatever the dates say.
/// Which cores came in and when is no way in: there the later one counts.
pub(crate) fn replaces(key: &str, cur: &Fact, new_at: &str, new_imported: bool) -> bool {
    let whose = matches!(parse_access_key(key), Ok(Some(k)) if !matches!(k.field.as_str(), "reached_from" | "last_used"));
    match (cur.origin.is_some(), new_imported) {
        (false, true) if whose => false,
        (true, false) if whose => true,
        _ => new_at > cur.collected_at.as_str(),
    }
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
    /// An agent's fact (`kb_fact`), or what a person of another core wrote (its author says which).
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
    /// `read` or `to_confirm` for a collected fact (one from another core is `to_confirm`); `None` for the person's and an
    /// agent's.
    pub confidence: Option<Confidence>,
    /// The fact's id: what `kb_access_confirm` takes.
    pub fact_id: String,
    /// The author of an agent's or the person's fact (`<cli>:<conversation>`, `user:<label>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Set when a later complete collection no longer found the fact in the host's configuration (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gone_at: Option<String>,
    /// The fact came from another core: this core has not read it, and nobody wrote it here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elsewhere: bool,
    /// A connection's fact that a session an agent opened left ([`crate::Kb::record_agent_connection`]): the agent chose the
    /// value, no configuration was read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_agent: bool,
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

/// What only an entry of the protocols `k8s` and `cloud` has: how one core reaches a cluster or a cloud account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessBinding {
    /// The core the context is on: `<account>@<computer> (<instance>)`.
    pub core: Option<String>,
    /// The path of the configuration file on that core.
    pub config: Option<String>,
    pub context: Option<String>,
    /// The API server the context named when it was last read.
    pub server: Option<String>,
    pub profile: Option<String>,
    pub region: Option<String>,
    pub identity: Option<String>,
    pub login: Option<String>,
    /// For a reader of one system reduce it with [`crate::rights_in_scope`].
    pub rights: Option<String>,
    pub client_version: Option<String>,
    /// `ok`, `login_expired`, `unreachable`, `moved`, `ambiguous`, `needs_person`, `tool_missing` or `failed`; `None`
    /// when no check has run.
    pub state: Option<String>,
    pub verified_at: Option<String>,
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
    /// A web panel inside a Kubernetes cluster (job-kps7), on the cluster's record: what the core forwards to,
    /// `<namespace>/service/<name>:<port>` or `<namespace>/pod/<name>:<port>`. The context is this core's binding of the
    /// cluster, so it is not part of the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<String>,
    /// A web panel on a private AWS host (job-m9st), on the account's record: what the core forwards to through Session
    /// Manager, `<instance id>:<port>` or `<instance id>/<host>:<port>`. The profile is this core's binding of the account,
    /// so it is not part of the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_ssm: Option<String>,
    /// A web panel on a private Compute Engine instance (job-3ie8), on the project's record: what the core forwards to
    /// through IAP TCP forwarding, `<zone>/<instance>:<port>`. The project is the record's binding, so it is not part of
    /// the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_iap: Option<String>,
    /// A web panel on a private Azure VM (job-jh8v), on the subscription's record: what the core forwards to through an
    /// Azure Bastion native-client tunnel, `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`. The
    /// subscription is the record's binding, so it is not part of the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_bastion: Option<String>,
    /// A serial entry: the core on whose computer the port is, `<account>@<computer> (<instance>)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core: Option<String>,
    /// A serial entry: the port by its stable name (`/dev/serial/by-id/...`, `COM3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_port: Option<String>,
    /// A serial entry: the settings of the line, `9600 8N1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    /// A serial entry: whether the port signals "ready" (DTR and RTS) when it opens. Absent means on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_lines: Option<bool>,
    /// The cores that connected through this entry: `<account>@<computer> (<instance>)`.
    pub reached_from: Vec<String>,
    /// The day of the newest successful login through this entry (`YYYY-MM-DD`).
    pub last_used: Option<String>,
    /// The person retired the entry; it is listed only on request.
    pub retired: bool,
    /// Every fact that gives a field, the winner of each field first.
    pub sources: Vec<AccessSource>,
    /// The kind of the source that wins the entry's identifying field (`url` for web, `serial_port` for serial, else `port`, `display`,
    /// `address`): where the entry as a whole comes from.
    pub winner: Option<SourceKind>,
    /// Some field has another value in a source that did not win; `differs` lists them.
    pub conflict: bool,
    pub differs: Vec<AccessDiffers>,
    pub outdated: Option<AccessOutdated>,
    /// An identifying field (`address`, `port`, `display`, `url`) or the route (`via` and the forwards) rests only on an
    /// agent's fact, on another core's or on a collected fact that is `to_confirm`: the person confirms before the first
    /// connection.
    pub needs_confirmation: bool,
    /// The newest date of any source (UTC, RFC 3339).
    pub updated: String,
    /// For the protocols `k8s` and `cloud` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<AccessBinding>,
}

impl AccessEntry {
    /// Whether each of these fields has a value, and the value shown is one the person wrote on this core or this core read
    /// itself: not an agent's, not another core's.
    pub fn settled(&self, fields: &[&str]) -> bool {
        // The value that is shown stands first among the sources of its field.
        fields.iter().all(|f| self.sources.iter().find(|s| s.field == *f).is_some_and(|s| !is_cleared(&s.value) && (s.kind == SourceKind::Person || s.confidence == Some(Confidence::Read))))
    }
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
    /// It came from another core.
    imported: bool,
    /// That core is one of this person's account.
    own: bool,
}

impl Candidate {
    fn collected(f: &Fact, gone_at: Option<String>) -> Candidate {
        let kind = if is_connection_collector(&f.collector) { SourceKind::Connection } else { SourceKind::Configuration };
        Candidate { field: String::new(), kind, rank: 0, value: f.value.clone(), date: f.collected_at.clone(), basis: f.command.clone(), confidence: Some(f.confidence), fact_id: f.id.clone(), author: None, gone_at, imported: f.origin.is_some(), own: f.origin.as_ref().is_some_and(|o| o.own) }
    }

    /// Whether the value may be used without asking the person: they wrote it, or a core of theirs read it.
    fn settled(&self) -> bool {
        self.kind == SourceKind::Person || (self.confidence == Some(Confidence::Read) && !self.from_another())
    }

    /// It came from another core that the server does not say is this person's.
    fn from_another(&self) -> bool {
        self.imported && !self.own
    }
}

/// The fields a person can confirm: not what only a connection or the core's own check writes, and not `retired`.
fn confirmable(field: &str) -> bool {
    !matches!(field, "retired" | "reached_from" | "last_used" | "server" | "identity" | "rights" | "client_version" | "state" | "verified_at")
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
        SourceKind::Configuration | SourceKind::Connection if !c.settled() => 2,
        SourceKind::Configuration | SourceKind::Connection => 1,
        SourceKind::Agent => 3,
    }
}

/// A URL as its origin (with the port written out) and its path, so that two ways to write one address are equal.
fn url_parts(url: &str) -> Option<(String, String)> {
    let reduced = reduce_url(url).ok()?;
    let (scheme, rest) = reduced.split_once("://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = split_host_port(authority);
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((format!("{scheme}://{}:{port}", host.trim_end_matches('.')), path.to_string()))
}

/// The `https` origin a panel opened with the `http` address `opened` led to: every page the session was on is there, on the
/// panel's own host. `None` when it was also on another page, so it is not known to be the panel's one address.
pub(crate) fn led_to_https(opened: &str, pages: &[String]) -> Option<String> {
    let (from, _) = url_parts(opened)?;
    let host = url_host(opened)?;
    let mut origins = pages.iter().map(|p| url_parts(p).filter(|(o, _)| o.starts_with("https://") && url_host(p).as_deref() == Some(host.as_str())).map(|(o, _)| o));
    let to = origins.next()??;
    (from.starts_with("http://") && origins.all(|o| o.as_deref() == Some(to.as_str()))).then(|| reduce_url(to.strip_suffix(":443").unwrap_or(&to)).ok())?
}

/// The host a URL names.
pub(crate) fn url_host(url: &str) -> Option<String> {
    let (origin, _) = url_parts(url)?;
    Some(split_host_port(origin.split_once("://")?.1).0)
}

fn port_of(protocol: &str, port: Option<i64>, display: Option<i64>) -> Option<i64> {
    port.or_else(|| display.filter(|_| protocol == "vnc").map(|d| 5900 + d))
}

/// What a connection used, to find the entries that say the same.
pub(crate) struct Used<'a> {
    pub protocol: &'a str,
    pub address: Option<&'a str>,
    pub port: Option<i64>,
    pub display: Option<i64>,
    pub url: Option<&'a str>,
    /// The pages of the panel the session was on ([`crate::ConnectionInput::pages`]).
    pub pages: &'a [String],
    /// In the order of [`ROUTE_FIELDS`].
    pub route: [Option<String>; 5],
}

impl Used<'_> {
    /// Whether the connection went through what `e` says. An entry without an address is at the host's own, and one without a
    /// port at the protocol's. What another core said is not taken over ([`crate::access`], "Whose word counts"), nor what the
    /// person retired.
    pub(crate) fn is(&self, e: &AccessEntry) -> bool {
        let target: &[&str] = if e.protocol == "web" { &["url"] } else { &["address", "port", "display"] };
        let elsewhere = target.iter().any(|f| e.sources.iter().find(|s| s.field == *f).is_some_and(|s| s.elsewhere));
        if e.protocol != self.protocol || e.retired || elsewhere || e.route() != self.route.each_ref().map(Option::as_deref) {
            return false;
        }
        if self.protocol == "web" {
            let Some(said) = e.url.as_deref().and_then(url_parts) else { return false };
            // A panel without a path is the whole origin; one with a path must have been open itself.
            return self.url.and_then(url_parts).is_some_and(|u| u == said) || self.pages.iter().filter_map(|p| url_parts(p)).any(|p| p.0 == said.0 && (said.1.is_empty() || p.1 == said.1));
        }
        let usual = match self.protocol {
            "ssh" => 22,
            "rdp" => 3389,
            "vnc" => 5900,
            "telnet" => 23,
            _ => return false,
        };
        let at = |a: &str, b: &str| a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'));
        let says_something = e.address.is_some() || e.port.is_some() || e.display.is_some();
        says_something && port_of("vnc", e.port, e.display).unwrap_or(usual) == port_of(self.protocol, self.port, self.display).unwrap_or(usual) && e.address.as_deref().is_none_or(|a| self.address.is_some_and(|b| at(a, b)))
    }
}

/// Whether an entry (also a retired one) is at the origin of `url`, over `route`.
pub(crate) fn at_origin(entries: &[AccessEntry], url: &str, route: &[Option<String>; 5]) -> bool {
    let origin = url_parts(url).map(|(o, _)| o);
    origin.is_some() && entries.iter().any(|e| e.protocol == "web" && e.route() == route.each_ref().map(Option::as_deref) && e.url.as_deref().and_then(url_parts).map(|(o, _)| o) == origin)
}

/// Whether two entries of one host are the same way in: one address and port, one URL, or one serial port of one core's computer, over
/// one route.
pub(crate) fn same_way(a: &AccessEntry, b: &AccessEntry) -> bool {
    let target = if a.protocol == "web" {
        matches!((a.url.as_deref().and_then(url_parts), b.url.as_deref().and_then(url_parts)), (Some(x), Some(y)) if x == y)
    } else if a.protocol == "serial" {
        let at = |e: &AccessEntry| Some((e.serial_port.clone()?, core_instance(e.core.as_deref()?).to_string()));
        at(a).is_some() && at(a) == at(b)
    } else {
        let at = |e: &AccessEntry| e.address.as_deref().map(|x| x.trim_end_matches('.').to_ascii_lowercase());
        at(a) == at(b) && port_of(&a.protocol, a.port, a.display) == port_of(&b.protocol, b.port, b.display)
    };
    a.protocol == b.protocol && target && a.route() == b.route()
}

impl AccessEntry {
    /// In the order of [`ROUTE_FIELDS`].
    fn route(&self) -> [Option<&str>; 5] {
        [&self.via, &self.kubernetes, &self.aws_ssm, &self.gcp_iap, &self.azure_bastion].map(|f| f.as_deref())
    }

    /// Whether only connections of this core say anything of it: nobody named it, and its id is made up from what was used.
    pub(crate) fn unnamed(&self) -> bool {
        !is_binding_protocol(&self.protocol) && self.sources.iter().all(|s| s.kind == SourceKind::Connection && !s.elsewhere)
    }
}

/// Shows an entry that only connections made as the named one that a connection has used since: one panel, one entry. Nothing
/// is stored, so the entry is there again when the named one is taken back. The named one counts also when the person retired it
/// after it was used; otherwise the panel would come back under its other id.
fn fold_unnamed(all: &mut Vec<AccessEntry>) {
    let (unnamed, mut named): (Vec<AccessEntry>, Vec<AccessEntry>) = std::mem::take(all).into_iter().partition(AccessEntry::unnamed);
    for u in unnamed {
        let same = |n: &AccessEntry| {
            let target = if u.protocol == "web" {
                // A web connection knows only the origin it was opened with, whatever page of it the named one is.
                let (a, b) = (u.url.as_deref().and_then(url_parts), n.url.as_deref().and_then(url_parts));
                matches!((a, b), (Some(a), Some(b)) if a == b || (a.1.is_empty() && a.0 == b.0))
            } else {
                u.port.is_some() && u.port == n.port && matches!((&u.address, &n.address), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b))
            };
            n.protocol == u.protocol && target && n.route() == u.route() && n.sources.iter().any(|s| s.kind == SourceKind::Connection && !s.elsewhere)
        };
        match named.iter_mut().find(|n| same(n)) {
            Some(n) => {
                n.last_used = n.last_used.take().max(u.last_used);
                n.reached_from.extend(u.reached_from.into_iter().filter(|c| !n.reached_from.contains(c)).collect::<Vec<_>>());
            }
            None => all.push(u),
        }
    }
    all.append(&mut named);
}

/// The fields that do not say where an entry leads, as whom, or what it is.
const BOOKKEEPING_FIELDS: [&str; 9] = ["last_used", "reached_from", "retired", "state", "verified_at", "rights", "login", "identity", "client_version"];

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
        push(&f.key, Candidate::collected(f, None));
    }
    for g in gone {
        if !is_access_key(&g.fact.key) {
            continue;
        }
        push(&g.fact.key, Candidate::collected(&g.fact, Some(g.gone_at.clone())));
    }
    for f in agent {
        if !is_access_key(&f.key) {
            continue;
        }
        // What the person wrote on another core of their own is the person's word here too.
        let own = f.origin.as_ref().is_some_and(|o| o.own);
        let kind = if f.is_person() || (own && f.author.starts_with(PERSON_AUTHOR_PREFIX)) { SourceKind::Person } else { SourceKind::Agent };
        push(&f.key, Candidate { field: String::new(), kind, rank: 0, value: f.value.clone(), date: f.recorded_at.clone(), basis: f.basis.clone(), confidence: None, fact_id: f.id.clone(), author: Some(f.author.clone()), gone_at: None, imported: f.origin.is_some(), own });
    }
    let mut out = Vec::new();
    for ((protocol, id), mut cands) in by_entry {
        // What a use or a check adds to an entry that is there says nothing of the way in by itself. It is left when a core of
        // the person used the entry after it was deleted elsewhere and before it heard of that; its next connection
        // writes the whole entry again.
        if cands.iter().all(|c| BOOKKEEPING_FIELDS.contains(&c.field.as_str())) {
            continue;
        }
        // Best first; of equal rank what arose on this core (what the person wrote here stays over what they wrote on
        // another core of theirs, whatever the dates say), then the newest.
        cands.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.imported.cmp(&b.imported)).then_with(|| b.date.cmp(&a.date)));
        let mut winners: BTreeMap<&str, &Candidate> = BTreeMap::new();
        for c in &cands {
            winners.entry(c.field.as_str()).or_insert(c);
        }
        // A field the person emptied has a winner that says "no value".
        let value_of = |f: &str| winners.get(f).filter(|c| !is_cleared(&c.value));
        let text = |f: &str| value_of(f).map(|c| c.value.display());
        let int = |f: &str| value_of(f).and_then(|c| match &c.value {
            Value::Int(n) => Some(*n),
            other => other.display().parse().ok(),
        });
        // A person of another core retires what other cores said, never an entry that anything of this core supports.
        let theirs = cands.iter().all(|c| c.imported);
        let retired = winners.get("retired").is_some_and(|c| c.value == Value::Bool(true) && (!c.imported || theirs));
        let mut differs = Vec::new();
        for c in &cands {
            let w = winners[c.field.as_str()];
            // An emptied field is no disagreement: the person asked for no value.
            if !std::ptr::eq(w, c) && w.value.display() != c.value.display() && !is_cleared(&w.value) && !is_cleared(&c.value) && !matches!(c.field.as_str(), "reached_from" | "last_used") {
                differs.push(AccessDiffers { field: c.field.clone(), value: c.value.clone(), kind: c.kind, date: c.date.clone(), basis: c.basis.clone() });
            }
        }
        let gone_since = cands.iter().filter_map(|c| c.gone_at.clone()).max();
        let live_configuration = cands.iter().any(|c| c.kind == SourceKind::Configuration && c.gone_at.is_none());
        let outdated = gone_since.filter(|_| !live_configuration).map(|since| AccessOutdated { reason: "gone".to_string(), since });
        let identifying = match protocol.as_str() {
            "web" => ["url", "address", "port", "display"],
            "k8s" => ["context", "config", "server", "core"],
            "cloud" => ["profile", "config", "region", "core"],
            "serial" => ["serial_port", "core", "line", "address"],
            _ => ["port", "display", "address", "url"],
        };
        // What the connection goes through decides who sees it, so it is confirmed like the address (`server` of a binding is
        // written by the core's check alone).
        let winner = identifying.iter().find_map(|f| value_of(f)).map(|c| c.kind);
        let needs_confirmation = identifying.iter().chain(&ROUTE_FIELDS).filter(|f| confirmable(f)).filter_map(|f| value_of(f)).any(|c| !c.settled());
        let updated = cands.iter().map(|c| c.date.clone()).max().unwrap_or_default();
        let reached_from = match winners.get("reached_from").map(|c| &c.value) {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        let mut sources: Vec<AccessSource> = Vec::new();
        for c in &cands {
            // Another person's `retired` is no value to confirm.
            if c.field == "retired" && c.imported {
                continue;
            }
            sources.push(AccessSource {
                field: c.field.clone(),
                kind: c.kind,
                value: c.value.clone(),
                date: c.date.clone(),
                basis: c.basis.clone(),
                confidence: c.confidence.map(|given| match (c.from_another(), confirmable(&c.field)) {
                    (true, true) => Confidence::ToConfirm,
                    (true, false) => Confidence::Read,
                    _ => given,
                }),
                fact_id: c.fact_id.clone(),
                author: c.author.clone(),
                gone_at: c.gone_at.clone(),
                elsewhere: c.imported,
                // Only an agent's session records a connection's fact that waits to be confirmed.
                by_agent: c.kind == SourceKind::Connection && c.confidence == Some(Confidence::ToConfirm),
            });
        }
        // The winner of each field first, in the order of the fields.
        sources.sort_by_key(|s| {
            let won = winners.get(s.field.as_str()).is_some_and(|w| w.fact_id == s.fact_id);
            (access_fields(&protocol).iter().position(|f| *f == s.field).unwrap_or(usize::MAX), !won)
        });
        let binding = is_binding_protocol(&protocol).then(|| AccessBinding {
            core: text("core"),
            config: text("config"),
            context: text("context"),
            server: text("server"),
            profile: text("profile"),
            region: text("region"),
            identity: text("identity"),
            login: text("login"),
            rights: text("rights"),
            client_version: text("client_version"),
            state: text("state"),
            verified_at: text("verified_at"),
        });
        out.push(AccessEntry {
            binding,
            address: text("address"),
            port: int("port"),
            display: int("display"),
            url: text("url"),
            product: text("product"),
            label: text("label"),
            account: text("account"),
            domain: text("domain"),
            via: text("via"),
            kubernetes: text("kubernetes"),
            aws_ssm: text("aws_ssm"),
            gcp_iap: text("gcp_iap"),
            azure_bastion: text("azure_bastion"),
            // A binding has its core in `binding`.
            core: text("core").filter(|_| protocol == "serial"),
            serial_port: text("serial_port"),
            line: text("line"),
            ready_lines: value_of("ready_lines").and_then(|c| match &c.value {
                Value::Bool(b) => Some(*b),
                _ => None,
            }),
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
    fold_unnamed(&mut out);
    out.retain(|e| include_retired || !e.retired);
    // By protocol (the known ones first), what is current before what is outdated, then by id.
    out.sort_by_key(|e| (ACCESS_PROTOCOLS.iter().position(|p| *p == e.protocol).unwrap_or(ACCESS_PROTOCOLS.len()), e.protocol.clone(), e.outdated.is_some(), e.retired, e.id.clone()));
    out
}
