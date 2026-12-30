//! The access entries of a host as the window's commands use them (job-w646.7, design `direct-connect.md` sections 3
//! and 10): how a host is reached over SSH, RDP, VNC and a web administration panel, recorded as facts in the knowledge
//! base (`partnerit_kb::access`) by the person, by collectors, by successful connections and by agents.
//!
//! All commands need the login and the knowledge base (`login_required` / `services_stopped`, `kb_unavailable`); a
//! host the registry does not know is `kb_unknown_host`; a bad value is `kb_invalid` (`data.detail`); a value that
//! looks like a secret is `kb_access_secret` (`data.detail` names the rule, never the text); an entry or a fact that
//! does not exist is `kb_access_unknown_entry` / `kb_access_unknown_fact`.
//!
//! # Commands
//!
//! `hostId` is also the `record_id` of a cluster or a cloud account: its contexts and profiles are the entries with the
//! protocols `k8s` and `cloud`, its panels those with `web` (also in `TargetRow.web_entries` of `registry_targets_list`,
//! job-x4mf), and the three commands that change an entry work on them.
//!
//! - `host_access {hostId, includeRetired?}` → `{host_id, entries:[Entry], fingerprints:[{kind, algorithm, value}], probe,
//!   probed_at}`; each `Entry` also has `last_check`, and `probe` is the state of the automatic probe (both are added by
//!   the command in `access_probe`).
//!   `Entry` is `partnerit_kb::AccessEntry`: `{protocol, id, address|null, port|null, display|null, url|null,
//!   product|null, label|null, account|null, domain|null, via|null, kubernetes?, aws_ssm?, gcp_iap?, azure_bastion?, core?, serial_port?, line?, reached_from:[string], last_used|null, retired,
//!   sources:[Source], winner:"person"|"configuration"|"connection"|"agent"|null, conflict, differs:[Differs],
//!   outdated:{reason:"gone", since}|null, needs_confirmation, updated}`, with `Source = {field, kind, value, date,
//!   basis, confidence:"read"|"to_confirm"|null, fact_id, author?, gone_at?, elsewhere?, by_agent?}` (every fact that gives a field,
//!   the winner of each field first; `elsewhere`: it came from another core, `by_agent`: a session an agent opened left it) and `Differs = {field, value, kind, date, basis}` (a value that lost to the winner).
//!   Entries are ordered by protocol (ssh, rdp, vnc, web, telnet, serial, others), current before outdated, then by id. Retired
//!   entries only with `includeRetired`. A `value` is an integer, a string, a boolean or a list of strings.
//! - `kb_access_set {hostId, protocol, id?, address?, port?, display?, url?, product?, label?, account?, domain?, via?,
//!   kubernetes?, awsSsm?, gcpIap?, azureBastion?, core?, serial_port?, line?, readyLines?, basis?}` → the `Entry`. Writes the person's facts of the given fields (a field that already has the person's
//!   value writes nothing). A field that is absent stays as it is; a field that is `null` is emptied: the person's fact "no
//!   value" (an empty text) is written where the entry shows a value, wins over what was read or connected, and the history
//!   stays. A given empty text is `kb_invalid`. What the entry needs cannot be emptied, `kb_access_field_needed`
//!   (`data.field`): `url` of a web entry, `address` of the others (but web and serial), `serial_port` and `core` of serial,
//!   the port and display of a VNC entry together, the tunnel of a cluster's or cloud account's web entry. `via: null` makes a
//!   host's web panel direct. A new web entry (no `id`) that would take the place of a recorded one is refused,
//!   `kb_access_entry_exists` (`data.protocol`, `data.entry`, `data.url`, `data.label`): the person edits that entry. Two
//!   different URLs that would get one id are two entries. A retired web entry that is added again comes back as the form
//!   says: what the form left empty (product, label, tunnel) is emptied.
//!   `readyLines` (serial, boolean): whether the port signals "ready" on DTR and RTS; absent means on.
//!   Without `id` the id is chosen (the port; the display's port for VNC; scheme, port and path
//!   for web; prefixed by the address when it is not one of the host's own) and a new entry needs `port` (or `display`
//!   for VNC, `url` for web, `serial_port` for serial, whose `core` is this one when none is given). Every field is checked before the first is written. Setting a field of a retired
//!   entry brings it back. `basis` defaults to "entered in the Systems view".
//!   A web entry with a tunnel (job-l24e) has one of `via`, `kubernetes`, `awsSsm`, `gcpIap`, `azureBastion`, in the forms
//!   an `Entry` shows them: `account@host:port`, `<namespace>/service|pod/<name>:<port>`, `<instance>[/<host>]:<port>`,
//!   `<zone>/<instance>:<port>`, `<bastion group>/<bastion>/<VM group>/<VM>:<port>`. `via` belongs to a host; the others to
//!   the record they lead into (`hostId` is the `record_id` of the cluster or the account, whose linked context, profile,
//!   project or subscription the opening uses): `kubernetes` to a cluster, the rest to an account of their provider. A web
//!   entry of such a record always has its tunnel, and no other protocol. Anything else is `kb_invalid`.
//! - `kb_access_confirm {hostId, protocol, id, factIds:[string]}` → the `Entry`. The person confirms facts of the
//!   entry: a person fact with the same value is written for each, so the other facts stay as history. Only the value the
//!   entry shows for a field can be confirmed (the first source of the field): one that lost to it, or lost since the
//!   window read the entry, is `kb_access_unknown_fact`, and nothing is written. Not for `retired`, `reached_from` and `last_used`.
//! - `kb_access_retire {hostId, protocol, id}` → the `Entry` (with `retired: true`). Hides the entry from `host_access`
//!   unless `includeRetired`; its history stays.
//!
//! - `kb_access_delete {hostId, protocol, id}` → `{host_id, protocol, id, facts}` (`facts`: how many current facts it had).
//!   Window only (`window_only` without a link): it cannot be undone, and no agent has a tool or a command for it. Only a
//!   retired entry, else `kb_access_not_retired`; one there is not is `kb_access_unknown_entry`. The entry's facts and their
//!   history are removed here, on the server (when it is reached) and from this person's other cores (`partnerit_kb`,
//!   `access_deletion.rs`); the addresses of the host in the registry stay. A new connection, collection or entry makes a
//!   new one.
//!
//! # Audit
//!
//! `access_entry_set`, `access_entry_confirmed` and `access_entry_retired`, written for the user with the host in the
//! record's own field. `data`: `{protocol, entry, fields:{<name>: <value>}}` (names, ports and addresses only), and
//! for `access_entry_set` `created`, for `access_entry_confirmed` `facts:[{fact_id, field, from}]` with the source kind.
//! `access_entry_deleted` is all that stays of a deleted entry: `{protocol, entry, fields:[<name>]}` without the values, and
//! `parts`, the ids of the entries that connections had made of the same way in and that went with it.
//! The fact changes themselves are in the knowledge base's change list, as for every fact. The records carry no
//! `window` object: the commands of this crate have no window identity yet.

use std::sync::Arc;

use partnerit_audit::{Context, Event};
use partnerit_feed::partnerit_kb::{
    AccessDeletion, access_clearable, check_person_fact, default_access_id, is_cleared_access, valid_access_id, AccessEntry, AccessKey, Error as KbError, Kb, PersonFactInput, Target, Value, access_fields, key_fits_kind,
};
use partnerit_feed::partnerit_systems::{Fingerprint, Host, Registry};
use partnerit_kb_tools::sources::host_part;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::ApiError;
use crate::kb_view::{context, detail, kb_error};
use crate::rt;
use crate::services::Services;

pub const SET: &str = "access_entry_set";
pub const CONFIRMED: &str = "access_entry_confirmed";
pub const RETIRED: &str = "access_entry_retired";

pub const DELETED: &str = "access_entry_deleted";

const SET_BASIS: &str = "entered in the Systems view";
const CONFIRM_BASIS: &str = "confirmed in the Systems view";

/// The answer of `host_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostAccess {
    pub host_id: String,
    pub entries: Vec<AccessEntry>,
    pub fingerprints: Vec<Fingerprint>,
}

/// The fields of `kb_access_set`; every one is optional, what is absent is left as it is and what is `null` is emptied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(remote = "Self")]
pub struct Fields {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<i64>,
    #[serde(default)]
    pub display: Option<i64>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub via: Option<String>,
    #[serde(default)]
    pub kubernetes: Option<String>,
    #[serde(default, rename = "awsSsm", alias = "aws_ssm")]
    pub aws_ssm: Option<String>,
    #[serde(default, rename = "gcpIap", alias = "gcp_iap")]
    pub gcp_iap: Option<String>,
    #[serde(default, rename = "azureBastion", alias = "azure_bastion")]
    pub azure_bastion: Option<String>,
    /// Serial: the core whose computer has the port; this core when it is absent.
    #[serde(default)]
    pub core: Option<String>,
    /// Serial: the port by its stable name.
    #[serde(default, alias = "serialPort")]
    pub serial_port: Option<String>,
    /// Serial: the settings of the line (`9600 8N1`).
    #[serde(default)]
    pub line: Option<String>,
    /// Serial: the "ready" lines.
    #[serde(default, rename = "readyLines", alias = "ready_lines")]
    pub ready_lines: Option<bool>,
    /// The fields that are `null` in the request, by their names in the knowledge base.
    #[serde(skip)]
    pub cleared: Vec<&'static str>,
}

/// The names a request may write a field with, and the field's name in the knowledge base.
const WIRE_NAMES: [(&str, &str); 23] = [
    ("address", "address"),
    ("port", "port"),
    ("display", "display"),
    ("url", "url"),
    ("product", "product"),
    ("label", "label"),
    ("account", "account"),
    ("domain", "domain"),
    ("via", "via"),
    ("kubernetes", "kubernetes"),
    ("awsSsm", "aws_ssm"),
    ("aws_ssm", "aws_ssm"),
    ("gcpIap", "gcp_iap"),
    ("gcp_iap", "gcp_iap"),
    ("azureBastion", "azure_bastion"),
    ("azure_bastion", "azure_bastion"),
    ("core", "core"),
    ("serial_port", "serial_port"),
    ("serialPort", "serial_port"),
    ("line", "line"),
    ("readyLines", "ready_lines"),
    ("ready_lines", "ready_lines"),
    ("basis", ""),
];

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Fields, D::Error> {
        let map = serde_json::Map::<String, serde_json::Value>::deserialize(d)?;
        let cleared = WIRE_NAMES.iter().filter(|(wire, field)| !field.is_empty() && map.get(*wire).is_some_and(serde_json::Value::is_null)).map(|(_, field)| *field).collect();
        let mut fields = Fields::deserialize(serde_json::Value::Object(map)).map_err(serde::de::Error::custom)?;
        fields.cleared = cleared;
        Ok(fields)
    }
}

impl Fields {
    /// The given fields as `(name, value)`, in the order of the family.
    fn given(&self) -> Vec<(&'static str, Value)> {
        let text = |name: &'static str, v: &Option<String>| v.as_ref().map(|t| (name, Value::Text(t.clone())));
        let mut out: Vec<(&'static str, Value)> = Vec::new();
        out.extend(text("address", &self.address));
        out.extend(self.port.map(|p| ("port", Value::Int(p))));
        out.extend(self.display.map(|d| ("display", Value::Int(d))));
        out.extend(text("url", &self.url));
        out.extend(text("product", &self.product));
        out.extend(text("label", &self.label));
        out.extend(text("account", &self.account));
        out.extend(text("domain", &self.domain));
        out.extend(text("via", &self.via));
        out.extend(text("kubernetes", &self.kubernetes));
        out.extend(text("aws_ssm", &self.aws_ssm));
        out.extend(text("gcp_iap", &self.gcp_iap));
        out.extend(text("azure_bastion", &self.azure_bastion));
        out.extend(text("core", &self.core));
        out.extend(text("serial_port", &self.serial_port));
        out.extend(text("line", &self.line));
        out.extend(self.ready_lines.map(|r| ("ready_lines", Value::Bool(r))));
        out
    }
}

/// What a write changed, for the audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub entry: AccessEntry,
    /// The fields written, with their stored values.
    pub fields: Vec<(String, Value)>,
    /// `kb_access_set`: the entry did not exist before.
    pub created: bool,
    /// `kb_access_confirm`: `(fact id, field, kind of the source confirmed)`.
    pub facts: Vec<(String, String, String)>,
}

pub(crate) fn host_of(registry: &Registry, id: &str) -> Result<Host, ApiError> {
    registry.host(&id.trim().to_ascii_lowercase()).ok_or_else(|| ApiError::new("kb_unknown_host"))
}

fn map_kb(e: KbError) -> ApiError {
    match e {
        KbError::SecretInFact { rule } => detail("kb_access_secret", format!("the value looks like a secret (rule {rule}); nothing was stored")),
        KbError::Invalid { .. } => detail("kb_invalid", e),
        KbError::UnknownAccessEntry(_) => ApiError::new("kb_access_unknown_entry"),
        KbError::AccessEntryNotRetired(_) => detail("kb_access_not_retired", e),
        e => kb_error(e),
    }
}

fn entries_of(kb: &Kb, host: &Host, include_retired: bool) -> Vec<AccessEntry> {
    kb.access_entries(&host.id, &host.systems, include_retired)
}

pub(crate) fn find(kb: &Kb, host: &Host, protocol: &str, id: &str) -> Option<AccessEntry> {
    entries_of(kb, host, true).into_iter().find(|e| e.protocol == protocol && e.id == id)
}

fn check_protocol_id(protocol: &str, id: &str) -> Result<(), ApiError> {
    if !partnerit_feed::partnerit_kb::is_channel_name(protocol) {
        return Err(detail("kb_invalid", "protocol must be a channel name: lowercase letters, digits and '-'"));
    }
    if !valid_access_id(id) {
        return Err(detail("kb_invalid", "the id must be 1 to 32 characters of a-z, 0-9 and '-'"));
    }
    Ok(())
}

fn write_person(kb: &Kb, host: &Host, label: &str, key: String, value: Value, basis: &str) -> Result<(), ApiError> {
    kb.add_person_fact(&host.id, &PersonFactInput { key, value, basis: basis.to_string(), label: label.to_string() }).map(|_| ()).map_err(map_kb)
}

/// The documents that show the host's facts are rewritten, as after an agent's `kb_fact`; a failure is not the
/// command's.
pub(crate) fn refresh_documents(registry: &Registry, kb: &Kb, host: &Host) {
    let catalog = partnerit_feed::catalog_of(registry);
    if let Ok(t) = Target::host(&host.id) {
        let _ = kb.write_document(&t, &catalog);
    }
    for s in &host.systems {
        if let Ok(t) = Target::system(s) {
            let _ = kb.write_document(&t, &catalog);
        }
    }
}

/// The access entries of a host and its fingerprints.
pub fn host_access(registry: &Registry, kb: &Kb, host_id: &str, include_retired: bool) -> Result<HostAccess, ApiError> {
    let host = host_of(registry, host_id)?;
    Ok(HostAccess { host_id: host.id.clone(), entries: entries_of(kb, &host, include_retired), fingerprints: host.fingerprints.clone() })
}

/// The tunnel a web entry of this record has, by its field: the one that leads into it. `None`: a host, whose panel is
/// reached directly or with `via`. An account without a provider is none that a forward leads into.
fn own_tunnel(host: &Host) -> Result<Option<&'static str>, &'static str> {
    use partnerit_feed::partnerit_systems::{Provider, RecordKind};
    match (host.kind, host.provider) {
        (RecordKind::Host, _) => Ok(None),
        (RecordKind::Cluster, _) => Ok(Some("kubernetes")),
        (RecordKind::CloudAccount, Some(Provider::Aws)) => Ok(Some("aws_ssm")),
        (RecordKind::CloudAccount, Some(Provider::Gcp)) => Ok(Some("gcp_iap")),
        (RecordKind::CloudAccount, Some(Provider::Azure)) => Ok(Some("azure_bastion")),
        (RecordKind::CloudAccount, None) => Err("the provider of the account is not known, so no web page behind a tunnel can be recorded on it"),
    }
}

/// The refusal of emptying a field the entry needs to lead anywhere.
fn field_needed(field: &str) -> ApiError {
    ApiError::with("kb_access_field_needed", json!({ "field": field, "detail": format!("The field {field} cannot be emptied: the entry needs it. Nothing was changed.") }))
}

/// Whether the entry shows a value for `field` (one the person emptied shows none).
fn shows(entry: Option<&AccessEntry>, field: &str) -> bool {
    entry.and_then(|e| e.sources.iter().find(|s| s.field == field)).is_some_and(|s| !is_cleared_access(&s.value))
}

/// Whether a web entry belongs to this record as it will be after the write (see the module). The opening takes the binding
/// of the record the entry is on, so a tunnel on another record could never be opened.
fn web_fits(host: &Host, given: &[(&'static str, Value)], cleared: &[&'static str], before: Option<&AccessEntry>) -> Result<(), ApiError> {
    let invalid = |why: String| detail("kb_invalid", why);
    let own = own_tunnel(host).map_err(|why| invalid(why.into()))?;
    let tunnels = ["via", "kubernetes", "aws_ssm", "gcp_iap", "azure_bastion"];
    if let Some((other, _)) = given.iter().find(|(f, _)| tunnels.contains(f) && *f != own.unwrap_or("via")) {
        return Err(invalid(match *other {
            "via" => "an SSH tunnel belongs to the entry of a host, not of a cluster or a cloud account".into(),
            "kubernetes" => "a port-forward belongs to the record of its cluster".into(),
            other => format!("`{other}` belongs to the record of its cloud account"),
        }));
    }
    let Some(own) = own else { return Ok(()) };
    if cleared.contains(&own) {
        return Err(field_needed(own));
    }
    if !given.iter().any(|(g, _)| *g == own) && !shows(before, own) {
        return Err(invalid(format!("a web page of a cluster or a cloud account is reached through a tunnel: give `{own}`")));
    }
    Ok(())
}

/// Writes the person's facts of an entry (see the module).
pub fn set(registry: &Registry, kb: &Kb, label: &str, host_id: &str, protocol: &str, id: Option<&str>, fields: &Fields, basis: Option<&str>) -> Result<Written, ApiError> {
    let host = host_of(registry, host_id)?;
    let protocol = protocol.trim().to_ascii_lowercase();
    // A cluster has contexts (`k8s`), an account profiles (`cloud`), a host everything else. Only the person may also record a
    // web page behind a tunnel on the first two: an agent's comes from a session that opened it.
    if protocol != "web" {
        key_fits_kind(&AccessKey::key(&protocol, "x", "label"), host.kind).map_err(|why| detail("kb_invalid", why))?;
    }
    let given = fields.given();
    if let Some((name, _)) = given.iter().find(|(_, v)| matches!(v, Value::Text(t) if t.trim().is_empty())) {
        return Err(detail("kb_invalid", format!("{name} is empty: send null to empty a field")));
    }
    if let Some(name) = fields.cleared.iter().find(|f| !access_clearable(&protocol, f)) {
        return Err(field_needed(name));
    }
    let own: Vec<String> = host.addresses.iter().filter_map(|a| host_part(&a.address)).collect();
    let url = fields.url.as_deref().map(partnerit_feed::partnerit_kb::reduce_access_url).transpose().map_err(map_kb)?;
    let adding = id.map(str::trim).is_none_or(str::is_empty);
    let new_id = |own: &[String]| {
        default_access_id(&protocol, fields.address.as_deref(), fields.port, fields.display, url.as_deref(), own)
            .ok_or_else(|| detail("kb_invalid", if protocol == "web" { "a new web entry needs a url" } else { "a new entry needs a port (or a display for vnc)" }))
    };
    let mut id = match id.map(str::trim).filter(|i| !i.is_empty()) {
        Some(id) => id.to_string(),
        None if protocol == "serial" => {
            let (Some(core), Some(port)) = (&fields.core, &fields.serial_port) else {
                return Err(detail("kb_invalid", "a new serial entry needs a serial_port and the core whose computer has it"));
            };
            partnerit_feed::partnerit_kb::serial_id(core.trim(), port.trim())
        }
        None => new_id(&own)?,
    };
    check_protocol_id(&protocol, &id)?;
    let mut before = find(kb, &host, &protocol, &id);
    // Adding a web panel says what the panel is; it must not keep the tunnel and the fields of one recorded before.
    let mut revived = false;
    if adding && protocol == "web" && url.is_some() {
        // Another URL of one of the host's own addresses can have the same short id: it is another panel.
        if before.as_ref().is_some_and(|e| e.url != url) {
            id = new_id(&[])?;
            before = find(kb, &host, &protocol, &id);
        }
        if let Some(e) = &before {
            if !e.retired {
                return Err(ApiError::with(
                    "kb_access_entry_exists",
                    json!({ "protocol": e.protocol, "entry": e.id, "url": e.url, "label": e.label, "detail": "This web page is recorded for the host already. Nothing was changed: edit that entry." }),
                ));
            }
            revived = true;
        }
    }
    // Every field is checked before the first is written, so a bad one leaves the entry as it was.
    let mut checked = Vec::new();
    for (name, value) in given {
        let key = AccessKey::key(&protocol, &id, name);
        let stored = check_person_fact(&key, &value).map_err(map_kb)?;
        checked.push((key, name, stored));
    }
    let given: Vec<(&'static str, Value)> = checked.iter().map(|(_, name, v)| (*name, v.clone())).collect();
    let mut cleared = fields.cleared.clone();
    if revived {
        let own = own_tunnel(&host).ok().flatten();
        let left_empty = ["product", "label", "via", "kubernetes", "aws_ssm", "gcp_iap", "azure_bastion"].into_iter().filter(|f| Some(*f) != own && !given.iter().any(|(g, _)| g == f));
        cleared.extend(left_empty.filter(|f| shows(before.as_ref(), f)));
    }
    for name in &cleared {
        check_person_fact(&AccessKey::key(&protocol, &id, name), &Value::Text(String::new())).map_err(map_kb)?;
    }
    if protocol == "vnc" && (cleared.contains(&"port") || cleared.contains(&"display")) {
        let left = |f: &str| given.iter().any(|(g, _)| *g == f) || (!cleared.contains(&f) && shows(before.as_ref(), f));
        if !left("port") && !left("display") {
            return Err(field_needed(if cleared.contains(&"port") { "port" } else { "display" }));
        }
    }
    if protocol == "web" {
        web_fits(&host, &given, &cleared, before.as_ref())?;
        if before.is_none() && fields.url.is_none() {
            return Err(detail("kb_invalid", "a new web entry needs a url"));
        }
    }
    let basis = basis.map(str::trim).filter(|b| !b.is_empty()).unwrap_or(SET_BASIS);
    let mut written = Vec::new();
    for (key, name, value) in checked {
        let current = kb.agent_facts(&host.id, &[]).into_iter().find(|f| f.key == key && f.is_person()).map(|f| f.value);
        if current.as_ref() == Some(&value) {
            continue;
        }
        write_person(kb, &host, label, key, value.clone(), basis)?;
        written.push((name.to_string(), value));
    }
    for name in cleared {
        if !shows(before.as_ref(), name) {
            continue;
        }
        let value = Value::Text(String::new());
        write_person(kb, &host, label, AccessKey::key(&protocol, &id, name), value.clone(), basis)?;
        written.push((name.to_string(), value));
    }
    if before.as_ref().is_some_and(|e| e.retired) && (revived || !written.is_empty()) {
        write_person(kb, &host, label, AccessKey::key(&protocol, &id, "retired"), Value::Bool(false), basis)?;
    }
    refresh_documents(registry, kb, &host);
    let entry = find(kb, &host, &protocol, &id).ok_or_else(|| detail("kb_invalid", "the entry has no fact yet: give at least one field"))?;
    vouch(registry, &host, &entry)?;
    Ok(Written { entry, fields: written, created: before.is_none(), facts: Vec::new() })
}

/// The person said that the host is reached at the address of this entry: one that only an agent's merge had brought counts now.
fn vouch(registry: &Registry, host: &Host, e: &AccessEntry) -> Result<(), ApiError> {
    let theirs = |field: &str| e.sources.iter().find(|s| s.field == field).is_some_and(|s| s.kind == partnerit_feed::partnerit_kb::SourceKind::Person);
    for (_, at) in [("url", &e.url), ("address", &e.address)].into_iter().filter(|(f, _)| theirs(f)) {
        if let Some(at) = at {
            registry.vouch_address(&host.id, at).map_err(|e| detail("kb_error", format!("the address could not be marked as confirmed: {e}")))?;
        }
    }
    Ok(())
}

/// The person confirms facts of an entry: a person fact with the same value for each. A fact that is not the one its field
/// shows is refused: the person has not seen it as the entry's value, and confirmed it would take that value's place.
pub fn confirm(registry: &Registry, kb: &Kb, label: &str, host_id: &str, protocol: &str, id: &str, fact_ids: &[String]) -> Result<Written, ApiError> {
    let host = host_of(registry, host_id)?;
    check_protocol_id(protocol, id)?;
    let entry = find(kb, &host, protocol, id).ok_or_else(|| ApiError::new("kb_access_unknown_entry"))?;
    if fact_ids.is_empty() {
        return Err(detail("kb_invalid", "factIds must name at least one fact"));
    }
    let mut chosen: Vec<(String, String, Value, String, String)> = Vec::new();
    for fid in fact_ids {
        let fid = fid.trim().to_ascii_lowercase();
        let source = entry.sources.iter().find(|s| s.fact_id == fid).ok_or_else(|| ApiError::with("kb_access_unknown_fact", json!({ "fact_id": fid })))?;
        if matches!(source.field.as_str(), "retired" | "reached_from" | "last_used") {
            return Err(detail("kb_invalid", format!("the field {} is not confirmed: it is the person's own or a connection's record", source.field)));
        }
        // The winner of each field stands first among its sources.
        if entry.sources.iter().find(|s| s.field == source.field).is_some_and(|shown| shown.fact_id != fid) {
            return Err(ApiError::with("kb_access_unknown_fact", json!({ "fact_id": fid })));
        }
        if chosen.iter().any(|c| c.3 == fid) {
            continue;
        }
        chosen.push((AccessKey::key(protocol, id, &source.field), source.field.clone(), source.value.clone(), fid, format!("{:?}", source.kind).to_ascii_lowercase()));
    }
    let mut written = Vec::new();
    let mut facts = Vec::new();
    for (key, field, value, fid, kind) in chosen {
        let stored = check_person_fact(&key, &value).map_err(map_kb)?;
        write_person(kb, &host, label, key, stored.clone(), CONFIRM_BASIS)?;
        written.push((field.clone(), stored));
        facts.push((fid, field, kind));
    }
    refresh_documents(registry, kb, &host);
    let entry = find(kb, &host, protocol, id).ok_or_else(|| ApiError::new("kb_access_unknown_entry"))?;
    vouch(registry, &host, &entry)?;
    Ok(Written { entry, fields: written, created: false, facts })
}

/// The person retires an entry: `retired = true`.
pub fn retire(registry: &Registry, kb: &Kb, label: &str, host_id: &str, protocol: &str, id: &str) -> Result<Written, ApiError> {
    let host = host_of(registry, host_id)?;
    check_protocol_id(protocol, id)?;
    if find(kb, &host, protocol, id).is_none() {
        return Err(ApiError::new("kb_access_unknown_entry"));
    }
    write_person(kb, &host, label, AccessKey::key(protocol, id, "retired"), Value::Bool(true), "retired in the Systems view")?;
    refresh_documents(registry, kb, &host);
    let entry = find(kb, &host, protocol, id).ok_or_else(|| ApiError::new("kb_access_unknown_entry"))?;
    Ok(Written { entry, fields: vec![("retired".to_string(), Value::Bool(true))], created: false, facts: Vec::new() })
}

/// The person deletes a retired entry completely. The addresses of the registry stay: a session or the person recorded that the
/// host is there, which the end of one way in does not change, and one that only an agent's merge brought still waits.
pub fn delete(registry: &Registry, kb: &Kb, host_id: &str, protocol: &str, id: &str) -> Result<AccessDeletion, ApiError> {
    let host = host_of(registry, host_id)?;
    check_protocol_id(protocol, id)?;
    let out = kb.delete_access_entry(&host.id, &host.systems, protocol, id).map_err(map_kb)?;
    refresh_documents(registry, kb, &host);
    Ok(out)
}

// ---- audit and the commands

fn fields_json(fields: &[(String, Value)]) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (name, value) in fields {
        debug_assert!(["ssh", "k8s", "cloud"].iter().any(|p| access_fields(p).contains(&name.as_str())));
        // An emptied field is recorded as `null`, as the request had it.
        let value = Some(value).filter(|v| !is_cleared_access(v));
        m.insert(name.clone(), serde_json::to_value(value).unwrap_or(serde_json::Value::Null));
    }
    serde_json::Value::Object(m)
}

pub(crate) fn audit(services: &Services, host_id: &str, kind: &'static str, data: serde_json::Value) {
    let Ok(running) = services.require_login() else { return };
    let ctx = Context { user_id: Some(services.user_label()), host_id: Some(host_id.to_string()), ..Context::default() };
    // The change is already stored; a log that cannot be written must not turn it into an error for the user.
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: kind.into(), data }) {
        eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
    }
}

/// A record of this core for a check or probe of an address (job-w646.15): no host, because the host's id belongs to
/// the registry of the core that lists it, not of this one.
pub(crate) fn audit_without_host(services: &Services, kind: &'static str, data: serde_json::Value) {
    let Ok(running) = services.require_login() else { return };
    let ctx = Context { user_id: Some(services.user_label()), ..Context::default() };
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: kind.into(), data }) {
        eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
    }
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    rt::spawn_blocking(f).await.map_err(|_| ApiError::new("unknown"))?
}

/// `kb_access_set`.
pub async fn kb_access_set(services: &Arc<Services>, host_id: String, protocol: String, id: Option<String>, fields: Fields, basis: Option<String>) -> Result<AccessEntry, ApiError> {
    let s = services.clone();
    let mut fields = fields;
    if protocol.trim().eq_ignore_ascii_case("serial") && fields.serial_port.is_some() && fields.core.as_deref().is_none_or(|c| c.trim().is_empty()) {
        fields.core = Some(services.require()?.knowledge.as_ref().map(|k| k.core_label().0).filter(|c| !c.is_empty()).ok_or_else(|| ApiError::new("kb_unavailable"))?);
    }
    let (host, w) = blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let w = set(&registry, &kb, &s.user_label(), &host_id, &protocol, id.as_deref(), &fields, basis.as_deref())?;
        Ok((host_id, w))
    })
    .await?;
    let host = host.trim().to_ascii_lowercase();
    audit(services, &host, SET, json!({ "protocol": w.entry.protocol, "entry": w.entry.id, "created": w.created, "fields": fields_json(&w.fields) }));
    Ok(w.entry)
}

/// `kb_access_confirm`.
pub async fn kb_access_confirm(services: &Arc<Services>, host_id: String, protocol: String, id: String, fact_ids: Vec<String>) -> Result<AccessEntry, ApiError> {
    let s = services.clone();
    let (host, w) = blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let w = confirm(&registry, &kb, &s.user_label(), &host_id, &protocol, &id, &fact_ids)?;
        Ok((host_id, w))
    })
    .await?;
    let host = host.trim().to_ascii_lowercase();
    let facts: Vec<serde_json::Value> = w.facts.iter().map(|(fact_id, field, from)| json!({ "fact_id": fact_id, "field": field, "from": from })).collect();
    audit(services, &host, CONFIRMED, json!({ "protocol": w.entry.protocol, "entry": w.entry.id, "fields": fields_json(&w.fields), "facts": facts }));
    Ok(w.entry)
}

/// `kb_access_retire`.
pub async fn kb_access_retire(services: &Arc<Services>, host_id: String, protocol: String, id: String) -> Result<AccessEntry, ApiError> {
    let s = services.clone();
    let (host, w) = blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let w = retire(&registry, &kb, &s.user_label(), &host_id, &protocol, &id)?;
        Ok((host_id, w))
    })
    .await?;
    let host = host.trim().to_ascii_lowercase();
    audit(services, &host, RETIRED, json!({ "protocol": w.entry.protocol, "entry": w.entry.id, "fields": fields_json(&w.fields) }));
    Ok(w.entry)
}

/// The answer of `kb_access_delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Deleted {
    pub host_id: String,
    pub protocol: String,
    pub id: String,
    pub facts: usize,
}

/// `kb_access_delete`. The event `kb_changed` follows from the change list, which grows by the deletion.
pub async fn kb_access_delete(services: &Arc<Services>, host_id: String, protocol: String, id: String) -> Result<Deleted, ApiError> {
    let s = services.clone();
    let host_id = host_id.trim().to_ascii_lowercase();
    let (h, p, i) = (host_id.clone(), protocol.clone(), id.clone());
    let out = blocking(move || {
        let (registry, kb, _) = context(&s)?;
        delete(&registry, &kb, &h, &p, &i)
    })
    .await?;
    audit(services, &host_id, DELETED, deletion_record(&protocol, &out));
    Ok(Deleted { host_id, protocol, id, facts: out.facts })
}

fn deletion_record(protocol: &str, d: &AccessDeletion) -> serde_json::Value {
    let (entry, parts) = d.entries.split_first().map_or(("", &[][..]), |(e, p)| (e.as_str(), p));
    json!({ "protocol": protocol, "entry": entry, "fields": d.fields, "parts": parts })
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_kb::{AgentFactInput, Confidence, ConnectionInput, ParseResult, ParsedFact, SourceKind, Subject};
    use partnerit_feed::partnerit_systems::{Evidence, FingerprintKind, Observation};

    const BY: &str = "alice.example";

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
    }

    fn fixture() -> (Fixture, Host) {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint1").unwrap();
        let host = match registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() {
            Observation::New { host } => host,
            other => panic!("expected a new host, got {other:?}"),
        };
        (Fixture { _dir: dir, registry, kb }, host)
    }

    #[test]
    fn the_kinds_keep_their_own_ways_in() {
        let (f, host) = fixture();
        let seen = partnerit_feed::partnerit_systems::ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap();
        let cluster = f.registry.create_cluster(&seen, "shop", None).unwrap();
        let ssh = Fields { port: Some(22), ..Fields::default() };
        let e = set(&f.registry, &f.kb, BY, &cluster.id, "ssh", None, &ssh, None).unwrap_err();
        assert_eq!(e.code, "kb_invalid");
        let label = Fields { label: Some("production".into()), ..Fields::default() };
        assert_eq!(set(&f.registry, &f.kb, BY, &host.id, "k8s", Some("prod"), &label, None).unwrap_err().code, "kb_invalid");
        assert!(f.kb.agent_facts(&cluster.id, &[]).is_empty() && f.kb.agent_facts(&host.id, &[]).is_empty(), "nothing was stored");
        assert_eq!(set(&f.registry, &f.kb, BY, &cluster.id, "k8s", Some("prod"), &label, None).unwrap().entry.label.as_deref(), Some("production"));
    }

    /// job-l24e, job-x4mf: the person records a panel behind a tunnel on the record the tunnel leads into.
    #[test]
    fn a_web_entry_with_a_tunnel_is_on_the_record_it_leads_into() {
        use partnerit_feed::partnerit_systems::{ClusterEvidence, Provider};
        let (f, host) = fixture();
        let args = |v: serde_json::Value| serde_json::from_value::<Fields>(v).unwrap();
        let web = |id: &str, entry: Option<&str>, fields: &Fields| set(&f.registry, &f.kb, BY, id, "web", entry, fields, None);
        let refused = |id: &str, v: serde_json::Value| {
            let e = web(id, None, &args(v)).unwrap_err();
            assert_eq!(e.code, "kb_invalid");
            assert!(f.kb.access_entries(id, &[], true).iter().all(|e| e.protocol != "web"), "nothing was stored");
        };

        let url = "https://grafana.example.test/";
        let cluster = f.registry.create_cluster(&ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "shop", None).unwrap();
        refused(&cluster.id, json!({"url": url}));
        refused(&cluster.id, json!({"url": url, "via": "tester@gate.example.test:22"}));
        refused(&cluster.id, json!({"url": url, "awsSsm": "i-0123456789abcdef0:3000"}));
        refused(&cluster.id, json!({"url": url, "kubernetes": "shop/deployment/grafana:3000"}));
        refused(&cluster.id, json!({"kubernetes": "shop/service/grafana:3000"}));
        let w = web(&cluster.id, None, &args(json!({"url": url, "label": "Grafana", "kubernetes": "shop/service/grafana:3000"}))).unwrap();
        assert!(w.created);
        assert_eq!((w.entry.url.as_deref(), w.entry.kubernetes.as_deref(), w.entry.needs_confirmation), (Some("https://grafana.example.test"), Some("shop/service/grafana:3000"), false));
        // Edited without the tunnel, which it keeps, and with another one; then retired. `host_access` delivers it.
        let id = w.entry.id.clone();
        assert_eq!(web(&cluster.id, Some(&id), &args(json!({"label": "Dashboards"}))).unwrap().entry.kubernetes.as_deref(), Some("shop/service/grafana:3000"));
        assert_eq!(web(&cluster.id, Some(&id), &args(json!({"kubernetes": "shop/pod/grafana-0:3000"}))).unwrap().entry.kubernetes.as_deref(), Some("shop/pod/grafana-0:3000"));
        assert_eq!(host_access(&f.registry, &f.kb, &cluster.id, false).unwrap().entries.len(), 1);
        assert!(retire(&f.registry, &f.kb, BY, &cluster.id, "web", &id).unwrap().entry.retired);
        assert!(host_access(&f.registry, &f.kb, &cluster.id, false).unwrap().entries.is_empty());

        for (provider, partition, account, field, forward) in [
            (Provider::Aws, "aws", "123456789012", "awsSsm", "i-0123456789abcdef0/lb.example.test:443"),
            (Provider::Gcp, "gcp", "123456789012", "gcpIap", "europe-west1-b/grafana-1:3000"),
            (Provider::Azure, "azure", "11111111-2222-4333-8444-555555555555", "azureBastion", "rg-net/bastion-1/rg-apps/grafana-1:3000"),
        ] {
            let a = account_record(&f.registry, provider, partition, account);
            let other = if field == "awsSsm" { json!({"url": url, "gcpIap": "europe-west1-b/grafana-1:3000"}) } else { json!({"url": url, "awsSsm": "i-0123456789abcdef0:80"}) };
            refused(&a.id, other);
            refused(&a.id, json!({"url": url, "kubernetes": "shop/service/grafana:3000"}));
            refused(&host.id, json!({"url": url, field: forward}));
            let e = web(&a.id, None, &args(json!({"url": url, field: forward}))).unwrap().entry;
            assert_eq!([e.aws_ssm, e.gcp_iap, e.azure_bastion].into_iter().flatten().collect::<Vec<_>>(), [forward], "{field}");
        }
        // The field's name as an entry has it is taken too.
        assert_eq!(args(json!({"aws_ssm": "i-0123456789abcdef0:80"})).aws_ssm.as_deref(), Some("i-0123456789abcdef0:80"));

        refused(&host.id, json!({"url": url, "kubernetes": "shop/service/grafana:3000"}));
        let e = web(&host.id, None, &args(json!({"url": url, "via": "tester@gate.example.test:22"}))).unwrap().entry;
        assert_eq!(e.via.as_deref(), Some("tester@gate.example.test:22"));
        assert_eq!(set(&f.registry, &f.kb, BY, &host.id, "ssh", None, &args(json!({"port": 22, "via": "tester@gate.example.test:22"})), None).unwrap_err().code, "kb_invalid");
    }

    fn account_record(registry: &Registry, provider: partnerit_feed::partnerit_systems::Provider, partition: &str, id: &str) -> Host {
        use partnerit_feed::partnerit_systems::{AccountAddition, AccountEvidence};
        match registry.add_account(&AccountEvidence::new(provider, partition, id).unwrap(), "shop", None).unwrap() {
            AccountAddition::Created(h) | AccountAddition::Known(h) => h,
        }
    }

    fn agent(key: &str, value: &str) -> AgentFactInput {
        AgentFactInput { subject: Subject::Network, name: None, key: Some(key.into()), value: value.into(), basis: "read from the runbook".into(), protocol: "web".into(), session: None, author: "claude:conv-example".into() }
    }

    fn connection(port: i64) -> ConnectionInput {
        ConnectionInput {
            protocol: "ssh".into(),
            id: None,
            address: Some("web01.example.test".into()),
            port: Some(port),
            display: None,
            url: None,
            account: Some("admin".into()),
            domain: None,
            via: None,
            kubernetes: None,
            aws_ssm: None,
            gcp_iap: None,
            azure_bastion: None,
            serial_port: None,
            line: None,
            ready_lines: None,
            pages: vec![],
            systems: vec![],
            core: "alice@jump-example (core-aaaa)".into(),
            command: "connected to web01.example.test from jump-example".into(),
        }
    }

    #[test]
    fn host_access_lists_the_entries_of_every_source_with_precedence_and_marks() {
        let (f, host) = fixture();
        // A configuration collector's fact (borrowed from a collector of this build), a connection, an agent, the person.
        let def = partnerit_feed::partnerit_kb::collectors().first().unwrap().id.to_string();
        let parsed = |facts: &[(&str, Value)]| ParseResult {
            collector: def.clone(),
            facts: facts.iter().map(|(k, v)| ParsedFact { key: (*k).into(), value: v.clone(), confidence: Confidence::Read }).collect(),
            unparsed: vec![],
            complete: true,
            secrets: vec![],
        };
        f.kb.record(&host.id, &parsed(&[("access.rdp[33890].port", Value::Int(33890)), ("access.rdp[3390].port", Value::Int(3390))]), Some(0), None).unwrap();
        f.kb.record(&host.id, &parsed(&[("access.rdp[33890].port", Value::Int(33890))]), Some(0), None).unwrap(); // 3390 is gone now
        f.kb.record_connection(&host.id, &connection(2222), None).unwrap();
        f.kb.add_agent_fact(&host.id, None, &agent("access.web[cockpit].url", "https://web01.example.test:9090/")).unwrap();
        f.kb.add_agent_fact(&host.id, None, &agent("access.ssh[2222].account", "root")).unwrap();

        let entry = |protocol: &str, id: &str| host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries.into_iter().find(|e| e.protocol == protocol && e.id == id);
        let panel = entry("web", "cockpit").unwrap();
        assert!(panel.needs_confirmation && panel.winner == Some(SourceKind::Agent));
        let fact_id = panel.sources[0].fact_id.clone();
        let c = confirm(&f.registry, &f.kb, BY, &host.id, "web", "cockpit", &[fact_id]).unwrap();
        assert!(!c.entry.needs_confirmation && c.entry.winner == Some(SourceKind::Person), "{:?}", c.entry);
        assert_eq!(c.entry.sources.len(), 2, "the agent's fact stays as history");

        set(&f.registry, &f.kb, BY, &host.id, "ssh", Some("2222"), &Fields { account: Some("ops".into()), ..Fields::default() }, None).unwrap();
        let ssh = entry("ssh", "2222").unwrap();
        assert_eq!((ssh.account.as_deref(), ssh.port), (Some("ops"), Some(2222)));
        assert!(ssh.conflict, "the connection used admin and an agent said root");
        assert_eq!(ssh.differs.len(), 2);
        assert_eq!(ssh.reached_from, vec!["alice@jump-example (core-aaaa)".to_string()]);

        let all = host_access(&f.registry, &f.kb, &host.id, false).unwrap();
        assert_eq!(all.host_id, host.id);
        assert_eq!(all.fingerprints.len(), 1);
        let order: Vec<(&str, &str, bool)> = all.entries.iter().map(|e| (e.protocol.as_str(), e.id.as_str(), e.outdated.is_some())).collect();
        assert_eq!(order, [("ssh", "2222", false), ("rdp", "33890", false), ("rdp", "3390", true), ("web", "cockpit", false)]);

        retire(&f.registry, &f.kb, BY, &host.id, "rdp", "3390").unwrap();
        assert_eq!(host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries.len(), 3);
        let with = host_access(&f.registry, &f.kb, &host.id, true).unwrap().entries;
        assert!(with.iter().any(|e| e.id == "3390" && e.retired));
        // The commands refuse what does not exist.
        assert_eq!(retire(&f.registry, &f.kb, BY, &host.id, "rdp", "nope").unwrap_err().code, "kb_access_unknown_entry");
        assert_eq!(confirm(&f.registry, &f.kb, BY, &host.id, "web", "cockpit", &["00000000-0000-4000-8000-000000000000".into()]).unwrap_err().code, "kb_access_unknown_fact");
        assert_eq!(host_access(&f.registry, &f.kb, "nope", false).unwrap_err().code, "kb_unknown_host");
    }

    /// An agent merged a record of its own into the host. The window's default to connect to stays the known address; what the
    /// person confirms counts from then on.
    #[test]
    fn an_address_an_agent_merged_in_counts_when_the_person_confirms_the_way_in() {
        use partnerit_feed::partnerit_systems::HostAddition;
        let (f, host) = fixture();
        let HostAddition::Created(second) = f.registry.add_host_by_agent("192.0.2.40", 443, None, "claude:conv-example", "the switch", true).unwrap() else { panic!() };
        let panel = ConnectionInput { protocol: "web".into(), address: None, port: None, account: None, url: Some("https://192.0.2.40".into()), ..connection(443) };
        f.kb.record_agent_connection(&second.id, &panel, None).unwrap();
        f.kb.merge_claimed_host(&host.id, &second.id).unwrap();
        let kept = f.registry.merge_claimed_hosts(&host.id, &second.id).unwrap();
        assert!(kept.newest_address().is_some_and(|a| !a.address.starts_with("192.0.2.40")), "{kept:?}");
        let e = find(&f.kb, &kept, "web", "https-443").unwrap();
        assert!(e.needs_confirmation);
        let w = confirm(&f.registry, &f.kb, BY, &host.id, "web", "https-443", &[e.sources.iter().find(|s| s.field == "url").unwrap().fact_id.clone()]).unwrap();
        assert!(!w.entry.needs_confirmation && f.registry.host(&host.id).unwrap().known_at("192.0.2.40:443"));
    }

    /// An address in the registry is the host's own: the end of a way in neither takes it away nor makes one that waits count.
    #[test]
    fn a_deleted_way_in_leaves_the_addresses_of_the_host_as_they_were() {
        use partnerit_feed::partnerit_systems::HostAddition;
        let (f, host) = fixture();
        let HostAddition::Created(second) = f.registry.add_host_by_agent("192.0.2.40", 443, None, "claude:conv-example", "the switch", true).unwrap() else { panic!() };
        let panel = ConnectionInput { protocol: "web".into(), address: None, port: None, account: None, url: Some("https://192.0.2.40".into()), ..connection(443) };
        f.kb.record_agent_connection(&second.id, &panel, None).unwrap();
        f.kb.merge_claimed_host(&host.id, &second.id).unwrap();
        f.registry.merge_claimed_hosts(&host.id, &second.id).unwrap();
        f.kb.record_connection(&host.id, &connection(22), None).unwrap();
        let before = f.registry.host(&host.id).unwrap();
        for (protocol, id) in [("web", "https-443"), ("ssh", "22")] {
            assert_eq!(delete(&f.registry, &f.kb, &host.id, protocol, id).unwrap_err().code, "kb_access_not_retired");
            retire(&f.registry, &f.kb, BY, &host.id, protocol, id).unwrap();
            assert!(delete(&f.registry, &f.kb, &host.id, protocol, id).unwrap().facts > 1);
            assert_eq!(delete(&f.registry, &f.kb, &host.id, protocol, id).unwrap_err().code, "kb_access_unknown_entry");
        }
        assert!(host_access(&f.registry, &f.kb, &host.id, true).unwrap().entries.is_empty());
        let after = f.registry.host(&host.id).unwrap();
        assert_eq!(after.addresses, before.addresses);
        assert!(!after.known_at("192.0.2.40:443") && after.newest_address().is_some_and(|a| a.address.starts_with("web01.example.test")), "{after:?}");
        assert_eq!(delete(&f.registry, &f.kb, &host.id, "Web x", "22").unwrap_err().code, "kb_invalid");
    }

    #[test]
    fn a_confirmation_never_writes_a_value_that_lost_to_the_one_shown() {
        let (f, host) = fixture();
        let (url, other) = ("https://web01.example.test", "https://other.example.test");
        let through = |via: Option<&str>| ConnectionInput { protocol: "web".into(), address: None, port: None, account: None, url: Some(url.into()), via: via.map(str::to_string), ..connection(443) };
        f.kb.record_connection(&host.id, &through(None), None).unwrap();
        f.kb.record_agent_connection(&host.id, &through(Some("admin@jump.example.test:22")), None).unwrap();
        f.kb.add_agent_fact(&host.id, None, &agent("access.web[https-443].url", other)).unwrap();
        let entry = || find(&f.kb, &host, "web", "https-443").unwrap();
        let e = entry();
        assert_eq!((e.url.as_deref(), e.needs_confirmation), (Some(url), true), "{e:?}");
        let id_of = |field: &str, value: &str| e.sources.iter().find(|s| s.field == field && s.value.display() == value).unwrap().fact_id.clone();
        let (via, lost) = (id_of("via", "admin@jump.example.test:22"), id_of("url", other));

        // With the losing address among them nothing is written, the route included.
        let err = confirm(&f.registry, &f.kb, BY, &host.id, "web", "https-443", &[via.clone(), lost]).unwrap_err();
        assert_eq!(err.code, "kb_access_unknown_fact");
        assert_eq!(entry(), e);

        let c = confirm(&f.registry, &f.kb, BY, &host.id, "web", "https-443", &[via.clone(), via]).unwrap();
        assert_eq!(c.fields.len(), 1, "one fact named twice is written once: {:?}", c.fields);
        assert_eq!((c.entry.url.as_deref(), c.entry.via.as_deref(), c.entry.needs_confirmation), (Some(url), Some("admin@jump.example.test:22"), false), "{:?}", c.entry);
        assert!(!c.entry.sources.iter().any(|s| s.kind == SourceKind::Person && s.field == "url"), "{:?}", c.entry);
    }

    #[test]
    fn host_access_set_chooses_the_id_checks_before_writing_and_refuses_secrets() {
        let (f, host) = fixture();
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        // The id is the port; an address that is not the host's own prefixes it.
        let w = set(&f.registry, &f.kb, BY, &host.id, "ssh", None, &Fields { port: Some(2222), address: Some("web01.example.test".into()), account: Some("ops".into()), ..Fields::default() }, None).unwrap();
        assert!(w.created && w.entry.id == "2222" && w.fields.len() == 3, "{w:?}");
        let w = set(&f.registry, &f.kb, BY, &host.id, "ssh", None, &Fields { port: Some(22), address: Some("10.0.5.7".into()), ..Fields::default() }, None).unwrap();
        assert_eq!(w.entry.id, "10-0-5-7-22");
        let w = set(&f.registry, &f.kb, BY, &host.id, "web", None, &Fields { url: Some("https://web01.example.test:4443/admin?x=1".into()), product: Some("Proxmox VE".into()), ..Fields::default() }, None).unwrap();
        assert_eq!((w.entry.id.as_str(), w.entry.url.as_deref()), ("https-4443-admin", Some("https://web01.example.test:4443/admin")));
        let w = set(&f.registry, &f.kb, BY, &host.id, "vnc", None, &Fields { display: Some(3), via: Some("ops@web01.example.test:22".into()), ..Fields::default() }, None).unwrap();
        assert_eq!((w.entry.id.as_str(), w.entry.display), ("5903", Some(3)));
        // Saying it again writes nothing.
        let again = set(&f.registry, &f.kb, BY, &host.id, "ssh", Some("2222"), &Fields { port: Some(2222), ..Fields::default() }, None).unwrap();
        assert!(again.fields.is_empty() && !again.created);

        // A new entry needs a port; a bad field leaves the entry as it was.
        assert_eq!(set(&f.registry, &f.kb, BY, &host.id, "ssh", None, &Fields { account: Some("ops".into()), ..Fields::default() }, None).unwrap_err().code, "kb_invalid");
        let err = set(&f.registry, &f.kb, BY, &host.id, "ssh", Some("2222"), &Fields { account: Some("a-new-account".into()), port: Some(70000), ..Fields::default() }, None).unwrap_err();
        assert_eq!(err.code, "kb_invalid");
        let ssh = host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries.into_iter().find(|e| e.id == "2222").unwrap();
        assert_eq!(ssh.account.as_deref(), Some("ops"), "nothing of the refused call was written");
        let err = set(&f.registry, &f.kb, BY, &host.id, "ssh", Some("2222"), &Fields { account: Some(token.clone()), ..Fields::default() }, None).unwrap_err();
        assert_eq!(err.code, "kb_access_secret");
        assert!(!err.data.to_string().contains(&token), "the secret is never echoed");
        let err = set(&f.registry, &f.kb, BY, &host.id, "ssh", Some("2222"), &Fields { label: Some(format!("jump {token}")), ..Fields::default() }, None).unwrap_err();
        assert_eq!(err.code, "kb_access_secret");

        // Setting a field of a retired entry brings it back.
        retire(&f.registry, &f.kb, BY, &host.id, "ssh", "2222").unwrap();
        assert!(host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries.iter().all(|e| e.id != "2222"));
        set(&f.registry, &f.kb, BY, &host.id, "ssh", Some("2222"), &Fields { label: Some("management VLAN".into()), ..Fields::default() }, None).unwrap();
        assert!(host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries.iter().any(|e| e.id == "2222" && !e.retired));
    }

    /// The request as the dispatcher reads it: the fields beside the other arguments.
    fn request(v: serde_json::Value) -> Fields {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Args {
            #[allow(dead_code)]
            host_id: String,
            #[serde(flatten)]
            fields: Fields,
        }
        let mut whole = json!({"hostId": "h"});
        whole.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        serde_json::from_value::<Args>(whole).unwrap().fields
    }

    #[test]
    fn a_null_empties_a_field_and_an_absent_one_stays() {
        let (f, host) = fixture();
        let fields = request(json!({"account": null, "awsSsm": null, "label": "a", "port": 22}));
        assert_eq!((fields.cleared.as_slice(), fields.label.as_deref(), fields.account, fields.port), (["account", "aws_ssm"].as_slice(), Some("a"), None, Some(22)));
        let set_ssh = |id: Option<&str>, v| set(&f.registry, &f.kb, BY, &host.id, "ssh", id, &request(v), None);
        // A connection recorded the account and the person adds a label.
        f.kb.record_connection(&host.id, &connection(22), None).unwrap();
        set_ssh(Some("22"), json!({"label": "gate"})).unwrap();
        // Absent: nothing changes. Null: the person's "no value" wins over what the connection said, and stays.
        assert!(set_ssh(Some("22"), json!({})).unwrap().fields.is_empty());
        let w = set_ssh(Some("22"), json!({"account": null, "label": null})).unwrap();
        assert_eq!(w.fields.len(), 2, "{w:?}");
        assert_eq!((w.entry.account.as_deref(), w.entry.label.as_deref(), w.entry.conflict, w.entry.needs_confirmation), (None, None, false, false), "{:?}", w.entry);
        assert_eq!(fields_json(&w.fields), json!({"account": null, "label": null}));
        assert!(set_ssh(Some("22"), json!({"account": null})).unwrap().fields.is_empty(), "emptied once");
        f.kb.record_connection(&host.id, &connection(22), None).unwrap();
        assert_eq!(host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries[0].account, None);
        assert_eq!(set_ssh(Some("22"), json!({"account": "ops"})).unwrap().entry.account.as_deref(), Some("ops"));
        // What the entry needs, and an empty text, are refused; nothing is written.
        for (v, field) in [(json!({"address": null, "label": "x"}), "address"), (json!({"serial_port": null}), "serial_port")] {
            let e = set_ssh(Some("22"), v).unwrap_err();
            assert_eq!((e.code, e.data["field"].as_str()), ("kb_access_field_needed", Some(field)));
        }
        assert_eq!(set_ssh(Some("22"), json!({"account": ""})).unwrap_err().code, "kb_invalid");
        assert_eq!(host_access(&f.registry, &f.kb, &host.id, false).unwrap().entries[0].label, None);
        // A VNC entry needs a port or a display.
        let vnc = |v| set(&f.registry, &f.kb, BY, &host.id, "vnc", Some("5901"), &request(v), None);
        vnc(json!({"port": 5901})).unwrap();
        assert_eq!(vnc(json!({"port": null})).unwrap_err().data["field"], "port");
        let e = vnc(json!({"port": null, "display": 1})).unwrap().entry;
        assert_eq!((e.port, e.display), (None, Some(1)));
        // A serial line's "ready" lines.
        let port = "/dev/ttyUSB0";
        let w = set(&f.registry, &f.kb, BY, &host.id, "serial", None, &request(json!({"core": "a@b (core-fake)", "serialPort": port, "readyLines": false})), None).unwrap();
        assert_eq!((w.entry.ready_lines, w.entry.serial_port.as_deref()), (Some(false), Some(port)));
        let w = set(&f.registry, &f.kb, BY, &host.id, "serial", Some(&w.entry.id), &request(json!({"readyLines": true})), None).unwrap();
        assert_eq!(w.entry.ready_lines, Some(true));
    }

    #[test]
    fn a_web_panel_that_is_added_again_is_refused_and_a_tunnel_can_be_taken_away() {
        let (f, host) = fixture();
        let web = |id: Option<&str>, v| set(&f.registry, &f.kb, BY, &host.id, "web", id, &request(v), None);
        let url = "https://web01.example.test:4443/admin";
        let w = web(None, json!({"url": url, "via": "ops@jump.example.test:22", "label": "old"})).unwrap();
        let e = web(None, json!({"url": url, "product": "Proxmox VE"})).unwrap_err();
        assert_eq!((e.code, e.data["entry"].as_str(), e.data["label"].as_str()), ("kb_access_entry_exists", Some(w.entry.id.as_str()), Some("old")));
        // Editing it makes it direct.
        let edited = web(Some(&w.entry.id), json!({"via": null})).unwrap().entry;
        assert_eq!((edited.via.as_deref(), edited.label.as_deref(), edited.product.as_deref()), (None, Some("old"), None), "{edited:?}");
        web(Some(&w.entry.id), json!({"via": "ops@jump.example.test:22"})).unwrap();
        // A retired one that is added again is what the form says, not what it was.
        retire(&f.registry, &f.kb, BY, &host.id, "web", &w.entry.id).unwrap();
        let back = web(None, json!({"url": url})).unwrap();
        assert_eq!((back.entry.id.as_str(), back.entry.retired, back.entry.via.as_deref(), back.entry.label.as_deref()), (w.entry.id.as_str(), false, None, None), "{:?}", back.entry);
        // The tunnel of a cluster's panel is needed.
        let seen = partnerit_feed::partnerit_systems::ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e2"), None).unwrap();
        let cluster = f.registry.create_cluster(&seen, "shop", None).unwrap();
        let panel = |id: Option<&str>, v| set(&f.registry, &f.kb, BY, &cluster.id, "web", id, &request(v), None);
        let w = panel(None, json!({"url": "http://grafana.example.test/", "kubernetes": "shop/service/grafana:3000"})).unwrap();
        let e = panel(Some(&w.entry.id), json!({"kubernetes": null})).unwrap_err();
        assert_eq!((e.code, e.data["field"].as_str()), ("kb_access_field_needed", Some("kubernetes")));
    }
}
