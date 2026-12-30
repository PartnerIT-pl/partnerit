//! Import of facts and notes another station collected (downloaded from the server's registry) into this knowledge
//! base, marked with their [`Origin`].
//!
//! What arrives is data from other stations, so it passes the same checks as local input before anything is written:
//! identifiers must be UUIDs (they become directory and file references), keys are cleaned and bounded, values are
//! redacted (a secret becomes its marker and is reported by rule and key) and bounded, a fact needs a collector this
//! build knows, a non-empty command and a valid time, a note follows the rules of [`Kb::add_note`] (a note with a
//! secret is refused, not redacted). What fails is skipped and reported with the reason; the rest is imported.
//!
//! Rules that make an import repeatable:
//! - a fact or note whose id the host or document already has is skipped (importing twice changes nothing);
//! - a remote fact replaces the local current value of its key only when it was collected later; the local value
//!   wins otherwise (it is reported as `facts_older`), so a station's own reading is never overwritten by an older
//!   one;
//! - a way into a host (`access.*`) that this core read itself is not replaced at all: another core's reading is that core's
//!   word, and the entry it makes waits for the person (see [`crate::access`]);
//! - an agent's fact of another core is kept beside the local ones, in the agents' file of the host (or of the
//!   placement), and replaces the local current fact of its key and place only when it was recorded later;
//! - an agent's retraction made on another core (see `retract`) takes the fact away here when it is the later statement of the
//!   two, and is kept also when there was nothing to take away, so that the older value does not come back in a later import;
//! - what a person wrote on another core (author `user:`) has a slot of its own and never replaces what the person of this
//!   core wrote;
//! - a note that another core copied when it merged two records of this machine is known by its identifier as the note held here
//!   ([`crate::notes`]): the copy takes the held one's place, unless the held one is a later version, was deleted here, or was
//!   written here. When both come in one download, only the copy is taken. All this only when one account uploaded the note and
//!   the copy; otherwise the copy is a note of its own, and the held one stays. In the same way two accounts' notes under one
//!   identifier are two notes;
//! - a way in that the person deleted on another core of theirs is deleted here first, and what is not later than its deletion
//!   is not taken from anywhere (see [`crate::access_deletion`]);
//! - nothing is added to the change list (but the deletion of a way in that the server knows under another identifier of the
//!   host): the facts and notes are on the server already (an echo would upload them a
//!   second time under this station), and a later local reading of the same key supersedes the imported fact in the
//!   usual way. Moving a host's unplaced notes into the system is the caller's separate step ([`Kb::assign_host`]).

use std::collections::{BTreeMap, BTreeSet};

use partnerit_secrets::RedactionContext;
use serde::{Deserialize, Serialize};

use crate::access_deletion::DeletedEntry;
use crate::collect::{definition, SecretHit};
use crate::error::Result;
use crate::kb::{clean_key, host_dir, line, placement_dir, Kb};
use crate::access::{self, Writer};
use crate::model::{check_uuid, cut, fact_slot, is_connection_collector, PERSON_AUTHOR_PREFIX, is_channel_name, AgentFact, Confidence, Fact, Note, NoteKind, Origin, Record, Subject, Target, Value, MAX_CURRENT_FACTS_PER_HOST, MAX_KEY_BYTES, NOTE_ITEM_BYTES, json_bytes};
use crate::notes::server_id;
use crate::store::{self, AGENT_FACTS, FACTS, NOTES};

/// Longest command of an imported fact, in bytes.
pub const MAX_IMPORTED_COMMAND_BYTES: usize = 4000;
/// Most facts and most notes one import takes.
pub const MAX_IMPORT_ITEMS: usize = 20_000;

/// A fact of another station, as the caller parsed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedFact {
    pub id: String,
    pub key: String,
    pub value: Value,
    pub collector: String,
    pub command: String,
    pub collected_at: String,
    pub confidence: Confidence,
    /// The station that uploaded it.
    pub device: Option<String>,
    /// The other station's identifier of the host.
    pub remote_host: Option<String>,
    /// The server said the account that uploaded it is this person's own ([`Origin::own`]).
    #[serde(default)]
    pub own: bool,
}

/// A fact an agent of another core recorded, as the caller parsed it ([`crate::Kb::add_agent_fact`] made it there).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedAgentFact {
    pub id: String,
    pub key: String,
    pub value: Value,
    /// What the fact is about (`service`, `port`, ...); a name this build does not know becomes `other`.
    pub subject: Option<String>,
    pub basis: String,
    /// The channel it was learned over.
    pub protocol: String,
    pub session: Option<String>,
    /// `<cli>:<conversation>`.
    pub author: String,
    pub recorded_at: String,
    /// True when the fact holds for the host within the import's system; false when it holds for the host in every system.
    pub placement: bool,
    /// The station that uploaded it.
    pub device: Option<String>,
    /// The other station's identifier of the host.
    pub remote_host: Option<String>,
    /// The server said the account that uploaded it is this person's own ([`Origin::own`]).
    #[serde(default)]
    pub own: bool,
    /// The fact was taken back there ([`AgentFact::retracted`]); the value is not looked at.
    #[serde(default)]
    pub retracted: bool,
}

/// Which document an imported note belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteDocument {
    /// The system's document.
    System,
    /// The document of the local host the import is for.
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedNote {
    pub id: String,
    pub document: NoteDocument,
    pub kind: NoteKind,
    pub text: String,
    pub basis: String,
    pub author: String,
    pub created_at: String,
    #[serde(default)]
    pub refs: Vec<String>,
    /// The version of the note ([`Note::revision`], [`Note::edited_at`], [`Note::deleted_at`]).
    #[serde(default)]
    pub revision: u32,
    #[serde(default)]
    pub edited_at: Option<String>,
    #[serde(default)]
    pub deleted_at: Option<String>,
    pub device: Option<String>,
    /// The account that uploaded it, as the server says ([`Origin::account`]).
    #[serde(default)]
    pub account: Option<String>,
    /// The server said that this account is the person's own.
    #[serde(default)]
    pub own: bool,
}

/// A way into the host that the person deleted on another core of theirs ([`crate::ChangeEvent::AccessEntryDeleted`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedAccessDeletion {
    pub protocol: String,
    pub entry: String,
    pub deleted_at: String,
    /// The identifier of the host it was sent for.
    pub remote_host: String,
}

/// What to import, and from where (`from` is the [`Origin::from`] of every item, such as `server`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSet {
    pub from: String,
    pub facts: Vec<ImportedFact>,
    pub notes: Vec<ImportedNote>,
    pub agent_facts: Vec<ImportedAgentFact>,
    /// Taken over before the rest. Only this person's: what another one deletes stays here.
    #[serde(default)]
    pub access_deletions: Vec<ImportedAccessDeletion>,
}

/// An item that was not imported, and why (English, never the item's text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub facts_added: usize,
    /// The host has a fact with that id already.
    pub facts_known: usize,
    /// The local value of the key was collected at the same time or later; it stays.
    pub facts_older: usize,
    pub facts_rejected: Vec<Rejected>,
    pub notes_added: usize,
    pub notes_known: usize,
    /// Notes held here already whose author changed or deleted them on another core since.
    pub notes_updated: usize,
    pub notes_rejected: Vec<Rejected>,
    pub agent_facts_added: usize,
    /// Retractions taken over, also those of facts this core did not have.
    pub agent_facts_retracted: usize,
    /// The host has, or had, the agent's fact with that id.
    pub agent_facts_known: usize,
    /// The local agent's fact of the key and place was recorded at the same time or later; it stays.
    pub agent_facts_older: usize,
    pub agent_facts_rejected: Vec<Rejected>,
    /// Ways in that were deleted here because the person deleted them on another core.
    pub access_entries_deleted: usize,
    /// Secrets found in keys, values or commands: stored as their markers, reported by rule and key.
    pub secrets: Vec<SecretHit>,
    /// Values cut to the size limits.
    pub truncated_values: usize,
}

impl ImportReport {
    /// True when the import wrote nothing.
    pub fn is_empty(&self) -> bool {
        self.facts_added == 0 && self.notes_added == 0 && self.notes_updated == 0 && self.agent_facts_added == 0 && self.agent_facts_retracted == 0 && self.access_entries_deleted == 0
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fff…]Z` (also with `+00:00`) to the form this knowledge base writes (`.mmmZ`), or `None`.
pub(crate) fn normalize_time(s: &str) -> Option<String> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 20 || b.len() > 40 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r).filter(|x| x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse::<u32>().ok());
    let (year, month, day, hour, minute, second) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut rest = &s[19..];
    let mut millis = 0u32;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits: String = frac.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return None;
        }
        millis = format!("{digits:0<3}")[..3].parse().ok()?;
        rest = &frac[digits.len()..];
    }
    if rest != "Z" && rest != "z" && rest != "+00:00" {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"))
}

/// Short public text (a device id, an origin label): 1 to 200 characters, no control characters, no secret.
fn label(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty() && t.chars().count() <= 200 && !t.chars().any(char::is_control) && partnerit_secrets::scan(t).is_empty()).then(|| t.to_string())
}

fn command_ok(c: &str) -> bool {
    !c.trim().is_empty() && c.len() <= MAX_IMPORTED_COMMAND_BYTES && !c.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
}

fn reject(list: &mut Vec<Rejected>, id: &str, reason: &str) {
    list.push(Rejected { id: id.chars().take(80).filter(|c| !c.is_control()).collect(), reason: reason.to_string() });
}

impl Kb {
    /// Imports the facts and notes of `set` for the local `host`, which belongs to `system` (both UUIDs): the facts go
    /// into the host's own `facts.jsonl`, the system's notes into the system's `notes.jsonl` and the host's notes into
    /// the placement's (host, `system`), each marked with its [`Origin`]. See the module documentation for the checks
    /// and the rules.
    pub fn import(&self, host: &str, system: &str, set: &ImportSet) -> Result<ImportReport> {
        let host = check_uuid("host identifier", host)?;
        let system = check_uuid("system identifier", system)?;
        let from = label(&set.from).ok_or_else(|| crate::error::invalid("origin", "", "must be 1 to 200 characters of public text"))?;
        if set.facts.len() > MAX_IMPORT_ITEMS || set.notes.len() > MAX_IMPORT_ITEMS || set.agent_facts.len() > MAX_IMPORT_ITEMS || set.access_deletions.len() > MAX_IMPORT_ITEMS {
            return Err(crate::error::invalid("import", "", "too many facts, agents' facts or notes in one import"));
        }
        let mut report = ImportReport::default();
        let mut inner = self.lock();
        let now = self.now();
        let origin = |device: &Option<String>, remote_host: Option<String>, own: bool| Origin {
            from: from.clone(),
            device: device.as_deref().and_then(label),
            remote_host,
            imported_at: now.clone(),
            own,
            account: None,
            note_id: None,
        };

        // ---- deleted ways in, before the facts that would bring them back
        let mut deletions: Vec<DeletedEntry> = Vec::new();
        for d in &set.access_deletions {
            let Some(deleted_at) = normalize_time(&d.deleted_at) else { continue };
            // The server knows this host's facts by the identifier the deletion names: under another one it needs telling.
            let from_server = d.remote_host.eq_ignore_ascii_case(&host);
            let e = DeletedEntry { host_id: host.clone(), protocol: d.protocol.clone(), entry: d.entry.clone(), deleted_at, from_server };
            if !e.is_valid() || inner.deleted_at(&host, &e.prefix()).is_some_and(|at| at >= e.deleted_at.as_str()) {
                continue;
            }
            // One mark for an entry, the latest, also when it was deleted under several identifiers of the host.
            match deletions.iter_mut().find(|x| x.prefix() == e.prefix()) {
                Some(x) if (&x.deleted_at, x.from_server) >= (&e.deleted_at, e.from_server) => {}
                Some(x) => *x = e,
                None => deletions.push(e),
            }
        }
        report.access_entries_deleted = deletions.iter().filter(|e| inner.holds_entry(&host, &e.prefix())).count();
        self.delete_entries(&mut inner, deletions)?;

        // ---- facts
        let dir = host_dir(self.root(), &host);
        let known: BTreeSet<String> = store::read_lines::<Record>(&dir.join(FACTS))?
            .into_iter()
            .filter_map(|r| match r {
                Record::Fact(f) => Some(f.id),
                _ => None,
            })
            .collect();
        let mut current: BTreeMap<String, Fact> = inner.hosts.get(&host).map(|h| h.current.clone()).unwrap_or_default();
        let mut ctx = RedactionContext::new().without_excerpts();
        let mut accepted: Vec<Fact> = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut facts: Vec<&ImportedFact> = set.facts.iter().collect();
        // Oldest first, so that of two versions of one key the later one ends current.
        facts.sort_by(|a, b| a.collected_at.cmp(&b.collected_at).then(a.id.cmp(&b.id)));
        for f in facts {
            let Ok(id) = check_uuid("fact identifier", &f.id) else {
                reject(&mut report.facts_rejected, &f.id, "the fact identifier is not a UUID");
                continue;
            };
            if known.contains(&id) || !seen_ids.insert(id.clone()) {
                report.facts_known += 1;
                continue;
            }
            let collector_id = match definition(&f.collector) {
                Some((id, _)) => id.to_string(),
                None if is_connection_collector(&f.collector) => f.collector.clone(),
                None => {
                    reject(&mut report.facts_rejected, &id, "the collector is not known to this build");
                    continue;
                }
            };
            let Some(collected_at) = normalize_time(&f.collected_at) else {
                reject(&mut report.facts_rejected, &id, "the collection time is not a valid UTC time");
                continue;
            };
            if !command_ok(&f.command) {
                reject(&mut report.facts_rejected, &id, "the command is empty, too long or holds control characters");
                continue;
            }
            let mut key = clean_key(&f.key);
            let r = ctx.redact(&key);
            if !r.hits.is_empty() {
                key = r.text;
                cut(&mut key, MAX_KEY_BYTES);
                report.secrets.extend(r.hits.iter().map(|h| SecretHit::of(h, Some(key.clone()))));
            }
            if key.is_empty() {
                reject(&mut report.facts_rejected, &id, "the key is empty");
                continue;
            }
            let mut value = f.value.clone();
            for s in value.strings_mut() {
                let r = ctx.redact(s);
                if !r.hits.is_empty() {
                    *s = r.text;
                    report.secrets.extend(r.hits.iter().map(|h| SecretHit::of(h, Some(key.clone()))));
                }
            }
            // A context or profile of another core must have the form this core's own check would have written: the file
            // it names, never its content, an address without user information.
            if access::parse_access_key(&key).ok().flatten().is_some_and(|k| access::is_binding_protocol(&k.protocol)) {
                match access::check_fact(&key, &value, Writer::Check) {
                    Ok(Some(v)) => value = v,
                    _ => {
                        reject(&mut report.facts_rejected, &id, "the value does not have the form of its field of a context or profile");
                        continue;
                    }
                }
            }
            if value.bound() {
                report.truncated_values += 1;
            }
            let mut command = f.command.trim().to_string();
            let r = ctx.redact(&command);
            if !r.hits.is_empty() {
                command = r.text;
                report.secrets.extend(r.hits.iter().map(|h| SecretHit::of(h, Some(key.clone()))));
            }
            let remote_host = f.remote_host.as_deref().and_then(|h| check_uuid("host identifier", h).ok());
            if inner.closed(&host, &key, &collected_at, f.own) {
                report.facts_older += 1;
                continue;
            }
            let supersedes = match current.get(&key) {
                Some(cur) if !access::replaces(&key, cur, &collected_at, true) => {
                    report.facts_older += 1;
                    continue;
                }
                Some(cur) => Some(cur.id.clone()),
                None if current.len() >= MAX_CURRENT_FACTS_PER_HOST => {
                    reject(&mut report.facts_rejected, &id, "the host has the most current facts it may keep");
                    continue;
                }
                None => None,
            };
            let fact = Fact {
                id,
                host_id: host.clone(),
                key: key.clone(),
                value,
                collector: collector_id,
                command,
                collected_at,
                confidence: f.confidence,
                supersedes,
                origin: Some(origin(&f.device, remote_host, f.own)),
            };
            current.insert(key, fact.clone());
            accepted.push(fact);
        }
        let mut uniq = BTreeSet::new();
        report.secrets.retain(|s| uniq.insert((s.rule.clone(), s.key.clone())));
        if !accepted.is_empty() {
            let lines: Vec<String> = accepted.iter().cloned().map(Record::Fact).map(|r| line(&r)).collect();
            store::append_lines(&dir.join(FACTS), &lines)?;
            let state = inner.hosts.entry(host.clone()).or_default();
            state.records += lines.len();
            for f in &accepted {
                state.gone.remove(&f.key);
                state.current.insert(f.key.clone(), f.clone());
            }
            report.facts_added = accepted.len();
        }

        // ---- agents' facts
        let mut agents: Vec<&ImportedAgentFact> = set.agent_facts.iter().collect();
        // Oldest first, so that of two versions of one key the later one ends current.
        agents.sort_by(|a, b| a.recorded_at.cmp(&b.recorded_at).then(a.id.cmp(&b.id)));
        let mut by_place: BTreeMap<Option<String>, Vec<AgentFact>> = BTreeMap::new();
        // The ids each place has had, replaced facts included: the server may still hold an older version of a fact this core
        // wrote, which must not come back as another core's word.
        let mut held: BTreeMap<bool, BTreeSet<String>> = BTreeMap::new();
        for f in agents {
            let Ok(id) = check_uuid("fact identifier", &f.id) else {
                reject(&mut report.agent_facts_rejected, &f.id, "the fact identifier is not a UUID");
                continue;
            };
            let key = clean_key(&f.key);
            if key.is_empty() {
                reject(&mut report.agent_facts_rejected, &id, "the key is empty");
                continue;
            }
            if !is_channel_name(&f.protocol) {
                reject(&mut report.agent_facts_rejected, &id, "the channel is not a channel name");
                continue;
            }
            // The server does not repeat why a fact was taken back.
            let basis = Some(f.basis.trim()).filter(|b| !f.retracted || !b.is_empty()).unwrap_or("taken back on another core");
            if basis.is_empty() || json_bytes(basis) > NOTE_ITEM_BYTES {
                reject(&mut report.agent_facts_rejected, &id, "the basis is empty or takes more than 200000 bytes");
                continue;
            }
            let author = f.author.trim();
            if author.is_empty() || author.chars().count() > 100 || author.chars().any(char::is_control) {
                reject(&mut report.agent_facts_rejected, &id, "the author is not 1 to 100 characters without control characters");
                continue;
            }
            let session = f.session.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if session.is_some_and(|s| s.chars().count() > 100 || s.chars().any(char::is_control)) {
                reject(&mut report.agent_facts_rejected, &id, "the session is not 1 to 100 characters without control characters");
                continue;
            }
            let Some(recorded_at) = normalize_time(&f.recorded_at) else {
                reject(&mut report.agent_facts_rejected, &id, "the recording time is not a valid UTC time");
                continue;
            };
            if f.retracted && author.starts_with(PERSON_AUTHOR_PREFIX) {
                reject(&mut report.agent_facts_rejected, &id, "a person's fact is not taken back by a retraction");
                continue;
            }
            let mut value = if f.retracted { Value::Text(String::new()) } else { f.value.clone() };
            if value.bound() {
                report.truncated_values += 1;
            }
            // As a local agent's fact: one with a secret is refused, never stored redacted.
            let secret = [key.as_str(), basis, author].into_iter().chain(session).find_map(|p| partnerit_secrets::scan(p).first().map(|h| h.rule().id())).or_else(|| {
                value.strings_mut().into_iter().find_map(|s| partnerit_secrets::scan(s).first().map(|h| h.rule().id()))
            });
            if let Some(rule) = secret {
                reject(&mut report.agent_facts_rejected, &id, &format!("it holds what looks like a secret (rule {rule})"));
                continue;
            }
            // A way into a host has its own key family: a fact of another core that breaks its shape or value types is not taken.
            let fits = if f.retracted { access::parse_access_key(&key).map(|_| None) } else { access::check_fact(&key, &value, if author.starts_with(PERSON_AUTHOR_PREFIX) { Writer::Person } else { Writer::Agent }) };
            match fits {
                Ok(Some(v)) => value = v,
                Ok(None) => {}
                Err(_) => {
                    reject(&mut report.agent_facts_rejected, &id, "it is in the family access.* but is not a valid entry field");
                    continue;
                }
            }
            let place = (host.clone(), f.placement.then(|| system.clone()));
            let ids = match held.entry(f.placement) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let adir = place.1.as_ref().map_or_else(|| dir.clone(), |s| placement_dir(self.root(), &host, s));
                    e.insert(store::read_lines::<AgentFact>(&adir.join(AGENT_FACTS))?.into_iter().map(|f| f.id).collect())
                }
            };
            if ids.contains(&id) {
                report.agent_facts_known += 1;
                continue;
            }
            if inner.closed(&host, &key, &recorded_at, f.own) {
                report.agent_facts_older += 1;
                continue;
            }
            let slot = fact_slot(&key, author, true);
            // The last statement counts, a retraction too: an older value does not bring back what was taken back here.
            let last = inner.last_agent_fact(&place, &slot);
            if last.is_some_and(|l| l.recorded_at >= recorded_at) {
                report.agent_facts_older += 1;
                continue;
            }
            let full = if f.retracted { &inner.retracted_facts } else { &inner.agent_facts }.get(&place).is_some_and(|m| m.len() >= MAX_CURRENT_FACTS_PER_HOST && !m.contains_key(&slot));
            // A retraction that takes a fact away here is never refused for want of room.
            if full && !(f.retracted && last.is_some()) {
                reject(&mut report.agent_facts_rejected, &id, "the host has the most agents' facts it may keep");
                continue;
            }
            let fact = AgentFact {
                id,
                host_id: host.clone(),
                subject: f.subject.as_deref().and_then(Subject::parse).unwrap_or(Subject::Other),
                key: key.clone(),
                value,
                basis: basis.to_string(),
                protocol: f.protocol.clone(),
                session: session.map(str::to_string),
                author: author.to_string(),
                recorded_at,
                supersedes: last.map(|c| c.id.clone()),
                retracted: f.retracted,
                system_id: place.1.clone(),
                origin: Some(origin(&f.device, f.remote_host.as_deref().and_then(|h| check_uuid("host identifier", h).ok()), f.own)),
            };
            ids.insert(fact.id.clone());
            inner.put_agent_fact(place.clone(), fact.clone());
            by_place.entry(place.1).or_default().push(fact);
        }
        for (place, facts) in by_place {
            let adir = match &place {
                Some(s) => placement_dir(self.root(), &host, s),
                None => dir.clone(),
            };
            let lines: Vec<String> = facts.iter().map(line).collect();
            store::append_lines(&adir.join(AGENT_FACTS), &lines)?;
            let retracted = facts.iter().filter(|f| f.retracted).count();
            report.agent_facts_retracted += retracted;
            report.agent_facts_added += facts.len() - retracted;
        }

        // ---- notes
        let mut by_doc: BTreeMap<String, Vec<Note>> = BTreeMap::new();
        let mut updates: Vec<Note> = Vec::new();
        // The notes of the host's document by the identifiers a merge gives them: what is held here and is live counts before
        // what was deleted. One identifier may name a note of each account. The author must be the same, as for a later version.
        let host_document = Target::Host(host.clone()).document_id();
        let mut held_ids: BTreeMap<String, Vec<Note>> = BTreeMap::new();
        for n in inner.deleted_notes.values().chain(inner.notes.values().flatten()).filter(|n| n.document_id == host_document) {
            held_ids.entry(server_id(n).to_string()).or_default().push(n.clone());
        }
        let account = |n: &ImportedNote| n.account.as_deref().and_then(label);
        let arriving: BTreeSet<(String, &str, Option<String>)> = set.notes.iter().filter(|n| n.document == NoteDocument::Host).map(|n| (n.id.to_ascii_lowercase(), n.author.trim(), account(n))).collect();
        let mut copies: BTreeMap<String, Vec<&Note>> = BTreeMap::new();
        if !arriving.is_empty() {
            for live in [true, false] {
                for n in held_ids.values().flatten().filter(|n| n.deleted_at.is_none() == live) {
                    for c in crate::notes::copies_of(server_id(n)) {
                        copies.entry(c).or_default().push(n);
                    }
                }
            }
        }
        // Which notes have an identifier here, and the deleted ones: the server's identifier and the account (`None`: this core's own).
        type Named = (String, Option<Option<String>>);
        let named = |n: &Note| -> Named { (server_id(n).to_string(), n.origin.as_ref().map(|o| o.account.clone())) };
        let mut here: BTreeMap<String, Vec<Named>> = BTreeMap::new();
        for n in inner.notes.values().flatten().chain(inner.deleted_notes.values()) {
            here.entry(n.id.clone()).or_default().push(named(n));
        }
        let gone: BTreeSet<Named> = inner.deleted_notes.values().map(named).collect();
        // Held notes whose place a copy takes.
        let mut replaced: Vec<Note> = Vec::new();
        for n in &set.notes {
            let Ok(id) = check_uuid("note identifier", &n.id) else {
                reject(&mut report.notes_rejected, &n.id, "the note identifier is not a UUID");
                continue;
            };
            let target = match n.document {
                NoteDocument::System => Target::System(system.clone()),
                NoteDocument::Host => Target::Host(host.clone()),
            };
            let document_id = target.document_id();
            // Known in any system of the document (an id is a UUID, unique across them).
            // The identifier alone does not name it: another account may have taken that of a copy on the server first.
            let uploaded_by = account(n);
            let is_named = |(server, whose): &Named| *server == id && whose.as_ref().map_or(n.own, |a| *a == uploaded_by);
            let is_it = |x: &Note| is_named(&named(x));
            let held = inner.notes.iter().filter(|((d, _), _)| *d == document_id).find_map(|(_, v)| v.iter().find(|x| is_it(x))).cloned();
            if gone.contains(&(id.clone(), Some(uploaded_by.clone()))) || (n.own && gone.contains(&(id.clone(), None))) || by_doc.get(&document_id).is_some_and(|v| v.iter().any(is_it)) {
                // Deleted here: a deletion is final, whatever version the server has.
                report.notes_known += 1;
                continue;
            }
            let author = n.author.trim();
            // A note of this core has it, or nobody says whose this one is.
            if held.is_none() && here.get(&id).into_iter().flatten().any(|x| !is_named(x) && (x.1.is_none() || uploaded_by.is_none())) {
                report.notes_known += 1;
                continue;
            }
            // One account uploaded this note and the other one.
            let same_account = |other: Option<&String>| uploaded_by.is_some() && other == uploaded_by.as_ref();
            // The copy of a held note, or a note whose copy is held or arrives too (see the module).
            let mut original: Option<&Note> = None;
            if n.document == NoteDocument::Host && held.is_none() {
                // A copy that is held as this core's own was made here from this note: that needs no word of the server.
                let is_held = |h: &Note| h.author == author && h.origin.as_ref().is_none_or(|o| same_account(o.account.as_ref()));
                if crate::notes::copies_of(&id).any(|c| held_ids.get(&c).is_some_and(|v| v.iter().any(is_held)) || (uploaded_by.is_some() && arriving.contains(&(c, author, uploaded_by.clone())))) {
                    report.notes_known += 1;
                    continue;
                }
                let held_account = |h: &Note| h.origin.as_ref().and_then(|o| o.account.clone());
                let originals = || copies.get(&id).into_iter().flatten().copied().filter(|h| h.author == author);
                // The original of this core is not touched, and a deleted note does not come back, but as the note of another account.
                if originals().any(|h| h.origin.is_none() || (h.deleted_at.is_some() && (held_account(h).is_none() || uploaded_by.is_none() || held_account(h) == uploaded_by))) {
                    report.notes_known += 1;
                    continue;
                }
                original = originals().find(|h| same_account(held_account(h).as_ref()));
            }
            let (edited_at, deleted_at) = (n.edited_at.as_deref().and_then(normalize_time), n.deleted_at.as_deref().and_then(normalize_time));
            if let Some(at) = deleted_at {
                match held.as_ref().or(original) {
                    Some(h) if h.author == author => updates.push(crate::notes::deleted(h, at)),
                    _ => report.notes_known += 1,
                }
                continue;
            }
            // A held note is replaced only by a newer version of the same author; its place stays.
            let newer = held.as_ref().is_some_and(|h| h.author == author && crate::notes::version(n.revision, edited_at.as_deref(), n.text.trim(), n.basis.trim()) > crate::notes::version_of(h));
            let outdated = original.is_some_and(|h| crate::notes::version(n.revision, edited_at.as_deref(), n.text.trim(), n.basis.trim()) < crate::notes::version_of(h));
            if (held.is_some() && !newer) || outdated {
                report.notes_known += 1;
                continue;
            }
            let (text, basis) = (n.text.trim(), n.basis.trim());
            if text.is_empty() || basis.is_empty() {
                reject(&mut report.notes_rejected, &id, "the text or the basis is empty");
                continue;
            }
            if author.is_empty() || author.chars().count() > 100 || author.chars().any(char::is_control) {
                reject(&mut report.notes_rejected, &id, "the author is not 1 to 100 characters without control characters");
                continue;
            }
            let Some(created_at) = normalize_time(&n.created_at) else {
                reject(&mut report.notes_rejected, &id, "the creation time is not a valid UTC time");
                continue;
            };
            let refs: Vec<String> = n.refs.iter().map(|r| clean_key(r)).filter(|r| !r.is_empty()).collect();
            if crate::notes::note_bytes(text, basis, &refs) > NOTE_ITEM_BYTES {
                reject(&mut report.notes_rejected, &id, "it takes more than 200000 bytes");
                continue;
            }
            if let Some(rule) = [text, basis, author].into_iter().chain(refs.iter().map(String::as_str)).find_map(|p| partnerit_secrets::scan(p).first().map(|h| h.rule().id())) {
                // As a local note: a note with a secret is refused, never stored redacted.
                reject(&mut report.notes_rejected, &id, &format!("it holds what looks like a secret (rule {rule})"));
                continue;
            }
            if let Some(h) = held {
                updates.push(Note { kind: n.kind, text: text.to_string(), basis: basis.to_string(), refs, revision: n.revision, edited_at, ..h });
                continue;
            }
            replaced.extend(original.cloned());
            let local = crate::notes::local_id(&id, uploaded_by.as_deref().unwrap_or_default(), |local| here.get(local).into_iter().flatten().any(|x| !is_named(x)));
            here.entry(local.clone()).or_default().push((id.clone(), Some(uploaded_by.clone())));
            let note_id = (local != id).then_some(id);
            by_doc.entry(document_id.clone()).or_default().push(Note {
                id: local,
                document_id,
                kind: n.kind,
                text: text.to_string(),
                basis: basis.to_string(),
                author: author.to_string(),
                created_at,
                refs,
                origin: Some(Origin { account: uploaded_by.clone(), note_id, ..origin(&n.device, None, n.own) }),
                revision: n.revision,
                edited_at,
                deleted_at: None,
                deleted_by: None,
                deleted_why: None,
                system_id: Some(system.clone()),
            });
        }
        // What came is on the server already (see `history`), a change of an own note too; the first version of a note says it by its origin.
        inner.imported_versions.extend(updates.iter().chain(by_doc.values().flatten().filter(|n| n.revision > 0)).map(crate::notes::version_key));
        for n in updates {
            self.store_version(&mut inner, n)?;
            report.notes_updated += 1;
        }
        for (document_id, notes) in by_doc {
            let ndir = if document_id.starts_with("system:") { self.root().join("systems").join(&system) } else { placement_dir(self.root(), &host, &system) };
            // The held note is deleted here in the same write that brings its copy, so that a crash leaves neither both nor none.
            let gives_way = |n: &Note| Note { deleted_why: Some("its copy in a merged host record took its place".into()), ..crate::notes::deleted(n, now.clone()) };
            let (same_file, other_file): (Vec<Note>, Vec<Note>) = replaced.iter().filter(|n| n.document_id == document_id).map(gives_way).partition(|n| n.system_id.as_deref() == Some(system.as_str()));
            inner.imported_versions.extend(same_file.iter().chain(&other_file).map(crate::notes::version_key));
            let lines: Vec<String> = notes.iter().chain(&same_file).map(|n| inner.note_line(n)).collect();
            store::append_lines(&ndir.join(NOTES), &lines)?;
            report.notes_added += notes.len();
            // In file order, as a reopen reads them, so the document renders the same before and after a restart.
            inner.notes.entry((document_id, Some(system.clone()))).or_default().extend(notes);
            for n in same_file {
                inner.hold_version(n);
            }
            for n in other_file {
                self.store_version(&mut inner, n)?;
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_time;

    #[test]
    fn times_are_normalised_or_refused() {
        assert_eq!(normalize_time("2026-12-01T12:02:00Z").as_deref(), Some("2026-12-01T12:02:00.000Z"));
        assert_eq!(normalize_time("2026-12-01T12:02:00.5Z").as_deref(), Some("2026-12-01T12:02:00.500Z"));
        assert_eq!(normalize_time("2026-12-01T12:02:00.123456+00:00").as_deref(), Some("2026-12-01T12:02:00.123Z"));
        for bad in ["", "yesterday", "2026-13-01T00:00:00Z", "2026-12-01T12:02:00+02:00", "2026-12-01 12:02:00Z", "2026-12-01T12:02:00.Z", "2026-12-01T1a:02:00Z"] {
            assert!(normalize_time(bad).is_none(), "{bad}");
        }
    }
}
