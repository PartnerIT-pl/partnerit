//! The data of the knowledge base: values, facts, the records of `facts.jsonl`, notes, targets, the caller's
//! catalogue of names, and the limits.

use std::collections::BTreeMap;

use partnerit_systems::{PlacementScope, RecordKind};
use serde::{Deserialize, Serialize};

use crate::error::{invalid, Result};

/// Longest text value, in bytes; a longer one is cut at a character boundary and ends with [`TRUNCATED_MARK`].
pub const MAX_TEXT_BYTES: usize = 1024;
/// Most items of a list value; further items are dropped and the list ends with [`TRUNCATED_MARK`].
pub const MAX_LIST_ITEMS: usize = 64;
/// Longest item of a list value, in bytes.
pub const MAX_LIST_ITEM_BYTES: usize = 256;
/// Longest key, in bytes.
pub const MAX_KEY_BYTES: usize = 200;
/// Most current facts of one host. A run that would add more new keys records the first ones (in key order) and
/// reports how many it dropped.
pub const MAX_CURRENT_FACTS_PER_HOST: usize = 5000;
/// The most a note takes, in bytes: its text, its basis and its references together, each as it is written in a JSON
/// line ([`json_bytes`]). The only ceiling of a note, and it comes from the transport: a note travels to the server in
/// one item of the synchronisation queue, which holds at most 256 KiB (`partnerit_sync::MAX_ITEM_BYTES`), and the
/// feeder replaces an item above 240 KiB by a stub that carries no text (`partnerit_feed::ITEM_LIMIT`). 200 000 bytes
/// leave 40 KiB for the rest of the item (identifiers, times, the author). `partnerit-feed` tests that the margin holds.
/// The basis of a fact is held to the same size.
pub const NOTE_ITEM_BYTES: usize = 200_000;
/// The size of `s` in a JSON line, quotation marks included: a line break takes two bytes there and a control character
/// six, so the size in the file or on the wire can be several times the length of the text.
pub fn json_bytes(s: &str) -> usize {
    serde_json::to_string(s).map_or(usize::MAX, |j| j.len())
}

/// The end of a value that was cut.
pub const TRUNCATED_MARK: &str = "…[truncated]";

/// The value of a fact: a string, an integer, a boolean or a short list of strings. A size in bytes is an integer
/// in bytes; a percentage an integer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Text(String),
    List(Vec<String>),
}

impl Value {
    pub fn text(s: impl Into<String>) -> Value {
        Value::Text(s.into())
    }

    /// The value as one line of text (a list joined with `, `).
    pub fn display(&self) -> String {
        match self {
            Value::Bool(b) => if *b { "yes".into() } else { "no".into() },
            Value::Int(n) => n.to_string(),
            Value::Text(s) => s.clone(),
            Value::List(l) => l.join(", "),
        }
    }

    /// Applies the size limits; true when something was cut.
    pub(crate) fn bound(&mut self) -> bool {
        match self {
            Value::Text(s) => cut(s, MAX_TEXT_BYTES),
            Value::List(l) => {
                let mut cutted = false;
                if l.len() > MAX_LIST_ITEMS {
                    l.truncate(MAX_LIST_ITEMS - 1);
                    l.push(TRUNCATED_MARK.to_string());
                    cutted = true;
                }
                for item in l.iter_mut() {
                    cutted |= cut(item, MAX_LIST_ITEM_BYTES);
                }
                cutted
            }
            _ => false,
        }
    }

    /// Every string inside the value, for the secret check.
    pub(crate) fn strings_mut(&mut self) -> Vec<&mut String> {
        match self {
            Value::Text(s) => vec![s],
            Value::List(l) => l.iter_mut().collect(),
            _ => Vec::new(),
        }
    }
}

/// Cuts `s` to at most `max` bytes (the mark included) at a character boundary; true when it did.
pub(crate) fn cut(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut end = max.saturating_sub(TRUNCATED_MARK.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str(TRUNCATED_MARK);
    true
}

/// How sure the value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Read from the system as it is.
    Read,
    /// Read, but its meaning could not be checked (an unknown output format, a value from a cache that may be
    /// stale, an inference from indirect signs). Shown as "to be confirmed".
    ToConfirm,
}

/// One fact: a value read from a host by a collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    /// UUID.
    pub id: String,
    pub host_id: String,
    /// A dotted path, with an index in brackets where a family has several members: `os.release.version_id`,
    /// `net.listen[tcp/443].process`, `fs[/var].size_bytes`.
    pub key: String,
    pub value: Value,
    /// The collector's identifier (`linux.identity`).
    pub collector: String,
    /// The exact command the value was read with.
    pub command: String,
    /// When the value was first read with this content (UTC, RFC 3339). Later runs that read the same value do not
    /// add a fact; they are recorded as runs.
    pub collected_at: String,
    pub confidence: Confidence,
    /// The id of the fact this one replaced (the previous value of the key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// Set for a fact another station collected and this one imported ([`crate::Kb::import`]); absent for a fact
    /// collected here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

/// Where an imported fact or note comes from. Every value is short public text checked before it is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// What it was imported from (`server`).
    pub from: String,
    /// The station (device id) that uploaded it, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// The identifier the other station gave the host (each station numbers its hosts itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,
    /// When it was imported here.
    pub imported_at: String,
    /// The server said the account that uploaded it is this person's own: what their other core read or they wrote
    /// there needs no confirmation here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own: bool,
    /// A note: the account that uploaded it, as the server names it. `None` from a server that does not say it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// A note: its identifier on the server, when a note of another account has that one here (see `notes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_id: Option<String>,
}

/// A key that a later complete run of its collector no longer reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gone {
    pub host_id: String,
    pub key: String,
    /// The fact that is gone.
    pub fact_id: String,
    pub collector: String,
    /// The run that no longer reported it.
    pub gone_at: String,
}

/// One run of a collector on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub host_id: String,
    pub collector: String,
    pub command: String,
    pub collected_at: String,
    pub exit_code: Option<i32>,
    /// The output was whole and understood; only a complete run marks keys gone.
    pub complete: bool,
    /// Facts the run reported (new, changed and unchanged).
    pub reported: usize,
}

/// One line of `facts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum Record {
    Fact(Fact),
    Gone(Gone),
    Run(Run),
}

/// What a note is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteKind {
    /// Something a person or an agent saw; `basis` says how they saw it.
    Observation,
    /// An inference; `basis` says what it rests on.
    Conclusion,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A note of a person or an agent, kept apart from the facts. A person's note can be changed and deleted by the person
/// who wrote it; every version is a line of its own with the same `id`, and [`crate::notes`] says which one counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// UUID.
    pub id: String,
    /// The document the note belongs to (`system:<uuid>`, `host:<uuid>`, `area:<id>`).
    pub document_id: String,
    pub kind: NoteKind,
    pub text: String,
    /// For an observation how it was seen, for a conclusion what it rests on.
    pub basis: String,
    /// A user identifier or `<cli>:<conversation>`.
    pub author: String,
    pub created_at: String,
    /// Fact keys the note refers to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    /// Set for a note imported from another station ([`crate::Kb::import`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    /// How many times the person changed the note ([`crate::Kb::edit_person_note`]); 0 for a note as it was written.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u32,
    /// When the person changed it last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<String>,
    /// Set when the person deleted the note, or an agent took an agent's note back: the line then has no text, basis or references, and nothing shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    /// For an agent's note that was taken back ([`crate::Kb::retract_note`]): the conversation that did it and why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_why: Option<String>,
    /// The system the note belongs to: the system of a system's note, the system of the placement for a host's note,
    /// `None` for an unplaced host note (written while the host had no system) and for an area's note. Not stored in
    /// the note's line: it is filled from the directory the line is read from (and the change list carries it as the
    /// change's own `system_id`), so the files keep their format.
    #[serde(skip)]
    pub system_id: Option<String>,
}

/// What an agent's fact is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subject {
    /// The operating system.
    Os,
    /// The version of a program or component.
    Version,
    /// A service or daemon running on the host.
    Service,
    /// A port the host listens on or connects to.
    Port,
    /// What the host does, in general or in one system.
    Role,
    /// Something the host needs or serves: another host, a database, a share, an external service.
    Dependency,
    /// Addresses, routes, names, VLANs.
    Network,
    /// Disks, volumes, shares, backups.
    Storage,
    /// Processors, memory, the machine or its virtualisation.
    Hardware,
    /// Installed software.
    Software,
    /// A setting and where it is kept.
    Config,
    /// Anything else about the architecture.
    Other,
}

impl Subject {
    pub const ALL: [Subject; 12] = [
        Subject::Os,
        Subject::Version,
        Subject::Service,
        Subject::Port,
        Subject::Role,
        Subject::Dependency,
        Subject::Network,
        Subject::Storage,
        Subject::Hardware,
        Subject::Software,
        Subject::Config,
        Subject::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Subject::Os => "os",
            Subject::Version => "version",
            Subject::Service => "service",
            Subject::Port => "port",
            Subject::Role => "role",
            Subject::Dependency => "dependency",
            Subject::Network => "network",
            Subject::Storage => "storage",
            Subject::Hardware => "hardware",
            Subject::Software => "software",
            Subject::Config => "config",
            Subject::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Subject> {
        Subject::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// The channels the application names today, for descriptions and examples: the session protocols, `local` (a shell on
/// the core's own computer) and `other` (a document, the person, another tool). The list is not a limit: a fact's
/// channel is any name [`is_channel_name`] accepts, so a new channel (a Telnet or a serial console) records facts with
/// its own name and no stored fact changes.
pub const KNOWN_CHANNELS: &[&str] = &["ssh", "rdp", "vnc", "web", "telnet", "serial", "local", "other"];

/// Whether `name` is a channel name: 1 to 32 bytes of lowercase ASCII letters, digits and `-`, starting with a letter.
pub fn is_channel_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty() && b.len() <= 32 && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The `collector` of an agent's fact, where a collected fact names its collector (search hits, the change list).
pub const AGENT_SOURCE: &str = "agent";

/// A fact an agent recorded while it worked (`kb_fact`), kept beside the collectors' facts and never mixed with them:
/// a collector's fact of the same key wins for display and the difference is shown as a conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFact {
    /// UUID.
    pub id: String,
    pub host_id: String,
    pub subject: Subject,
    /// A dotted key as the collectors use (`svc[nginx].role`, `net.listen[tcp/5432].process`); when the agent named none,
    /// `<subject>` or `<subject>[<name>]`.
    pub key: String,
    pub value: Value,
    /// How the agent learned it: the command and what it printed, the page or the screen it read.
    pub basis: String,
    /// The channel it was learned over: a channel name ([`is_channel_name`]), such as those of [`KNOWN_CHANNELS`].
    pub protocol: String,
    /// The session it came from (`ai-web01`), when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// `<cli>:<conversation>`.
    pub author: String,
    pub recorded_at: String,
    /// The agent's fact of the same key and place this one replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// The system of a placement's fact (the fact holds for the host within that system); `None` for a fact of the host
    /// in every system. Filled from the directory the line is read from, as for notes.
    #[serde(skip)]
    pub system_id: Option<String>,
    /// Where the fact comes from when it was learned on another core and downloaded from the server ([`crate::Kb::import`]);
    /// `None` for a fact an agent of this core recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    /// An agent took the fact of this key and place back: the line has no value, its author and basis are who did it and why,
    /// and nothing shows it (see `retract`). The facts this library returns never have it set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retracted: bool,
}

/// What a document, a note or a digest is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Target {
    /// A system (UUID): all its hosts.
    System(String),
    /// A host (UUID), in any number of systems.
    Host(String),
    /// An area (the `partnerit-beads` area identifier): what several systems share.
    Area(String),
}

impl Target {
    pub fn system(id: &str) -> Result<Target> {
        Ok(Target::System(check_uuid("system identifier", id)?))
    }

    pub fn host(id: &str) -> Result<Target> {
        Ok(Target::Host(check_uuid("host identifier", id)?))
    }

    pub fn area(id: &str) -> Result<Target> {
        check_area(id)?;
        Ok(Target::Area(id.to_string()))
    }

    /// `system:<uuid>`, `host:<uuid>` or `area:<id>`: the `document_id` of the change list.
    pub fn document_id(&self) -> String {
        match self {
            Target::System(id) => format!("system:{id}"),
            Target::Host(id) => format!("host:{id}"),
            Target::Area(id) => format!("area:{id}"),
        }
    }
}

/// A UUID in the 8-4-4-4-12 form, returned in lower case (the `partnerit-beads` rule for system identifiers; host
/// identifiers of `partnerit-systems` have the same form).
pub(crate) fn check_uuid(what: &'static str, id: &str) -> Result<String> {
    let id = id.to_ascii_lowercase();
    let groups: Vec<&str> = id.split('-').collect();
    let ok = groups.len() == 5 && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        Ok(id)
    } else {
        Err(invalid(what, &id, "must be a UUID (8-4-4-4-12 hexadecimal digits)"))
    }
}

/// The area rule of `partnerit-beads`.
pub(crate) fn check_area(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 63
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(invalid("area identifier", id, "must be 1-63 characters of a-z, 0-9, '-' and '_', starting with a letter or a digit"))
    }
}

/// Names the knowledge base does not own: the caller gives them from its registry of hosts and systems
/// (`partnerit-systems`) and from what the user said about a system's role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    pub systems: Vec<SystemInfo>,
    pub hosts: Vec<HostInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemInfo {
    pub id: String,
    pub name: String,
    /// What the system is for, when someone said so.
    pub role: Option<String>,
    /// The system groups (areas) the system is in, in the registry's order.
    #[serde(default)]
    pub areas: Vec<String>,
}

/// A record of the registry: a host, a cluster or a cloud account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub id: String,
    #[serde(default, skip_serializing_if = "RecordKind::is_host")]
    pub kind: RecordKind,
    /// The machine name of the registry; the label of a cluster or an account.
    pub name: Option<String>,
    /// The systems the host is placed in, in placement order (the registry's placements; the knowledge base keeps
    /// no copy of them).
    pub systems: Vec<String>,
    /// The part of a cluster or an account that belongs to a system, by the system's id (see [`crate::scope`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scopes: BTreeMap<String, PlacementScope>,
}

impl Catalog {
    pub fn system(&self, id: &str) -> Option<&SystemInfo> {
        self.systems.iter().find(|s| s.id == id)
    }

    pub fn host(&self, id: &str) -> Option<&HostInfo> {
        self.hosts.iter().find(|h| h.id == id)
    }

    /// What a record is; a record the catalogue does not list counts as a host.
    pub fn kind(&self, host: &str) -> RecordKind {
        self.host(host).map(|h| h.kind).unwrap_or_default()
    }

    /// The systems a host is placed in (empty for a host the catalogue does not list).
    pub fn systems_of(&self, host: &str) -> &[String] {
        self.host(host).map(|h| h.systems.as_slice()).unwrap_or(&[])
    }

    /// The hosts placed in `system`.
    pub fn hosts_in(&self, system: &str) -> impl Iterator<Item = &HostInfo> + '_ {
        let system = system.to_string();
        self.hosts.iter().filter(move |h| h.systems.contains(&system))
    }
}

/// The first 8 hex digits of a UUID (the `partnerit-systems` short form).
pub fn short_id(uuid: &str) -> String {
    uuid.chars().filter(|c| *c != '-').take(8).collect()
}

/// The prefix of the author of a fact the person wrote (`user:<label>`). Such a fact is written only by the window's
/// commands ([`crate::Kb::add_person_fact`]), never by a tool, and takes precedence over every other source of its key.
pub const PERSON_AUTHOR_PREFIX: &str = "user:";

/// The prefix of the collector of a connection fact (`connection.ssh`): a fact written after a successful login, not
/// read by a command ([`crate::Kb::record_connection`]).
pub const CONNECTION_COLLECTOR_PREFIX: &str = "connection.";

/// Whether `collector` is the collector id of a connection fact: `connection.` and a channel name.
pub fn is_connection_collector(collector: &str) -> bool {
    collector.strip_prefix(CONNECTION_COLLECTOR_PREFIX).is_some_and(is_channel_name)
}

/// The slot of a fact in the current-facts map of its place: the key; for a fact the person wrote, the key behind a
/// marker, so that the person's fact and an agent's fact of the same key are both kept (the person's takes precedence
/// for display, see [`crate::AccessEntry`]) and a later agent's fact never replaces the person's. A fact that arrived from
/// another core (`imported`) with a person's author has a slot of its own: it is what a person said there, and never takes
/// the place of what the person of this core wrote.
pub(crate) fn fact_slot(key: &str, author: &str, imported: bool) -> String {
    match (author.starts_with(PERSON_AUTHOR_PREFIX), imported) {
        (true, false) => format!("\u{1}person\u{1}{key}"),
        (true, true) => format!("\u{1}elsewhere\u{1}{key}"),
        (false, _) => key.to_string(),
    }
}

impl AgentFact {
    /// Whether the person of this core wrote this fact, in its window (see [`PERSON_AUTHOR_PREFIX`]). The author of a fact
    /// that came from another core is only what that core said, so it does not count here, also not from the person's own
    /// other core ([`Origin::own`] only spares the question in the view of the access entries).
    pub fn is_person(&self) -> bool {
        self.origin.is_none() && self.author.starts_with(PERSON_AUTHOR_PREFIX)
    }

    /// Whether a person is named as the author, on this core or another: which part of a document the fact stands in. It says
    /// no more than the author's name beside it does; [`AgentFact::is_person`] is the one that counts.
    pub fn names_person(&self) -> bool {
        self.author.starts_with(PERSON_AUTHOR_PREFIX)
    }

    pub(crate) fn slot(&self) -> String {
        fact_slot(&self.key, &self.author, self.origin.is_some())
    }

    /// Whether a collector's fact of the same key disagrees with this fact's value. The collected value wins for
    /// display; this is the one rule behind the conflict mark of the document, the digest, the outcome of recording
    /// a fact and the structured facts of the page.
    pub fn conflicts_with(&self, collected: &Fact) -> bool {
        // An emptied field of a way in is the person's "no value", not another value.
        !(crate::access::is_access_key(&self.key) && crate::access::is_cleared(&self.value)) && collected.value.display() != self.value.display()
    }
}
