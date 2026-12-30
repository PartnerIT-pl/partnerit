//! Deleting one way into a host completely ([`Kb::delete_access_entry`], job-d1re).
//!
//! A person retires an entry to hide it and can then delete it. Its facts go from every place: what collectors and
//! connections read with the history and the gone marks, what agents and persons recorded in the host's own files and in every
//! placement, the retractions, and in the change list the content of its changes, each of which keeps its number
//! ([`ChangeEvent::AccessEntryPurged`]). The steps and what happens when one of them stops are those of a deleted host
//! (see [`crate::deletion`]).
//!
//! # The mark
//!
//! What stays is a line in the host's [`DELETED_ACCESS`]: protocol, id and time, which is what the key of the entry's facts
//! holds and nothing else. It is needed because others still hold the entry: the server, another core of the person, a record
//! that is merged into this one. A statement about the entry that is not later than the mark is not taken from any of
//! them. A later one is: the way in was used, collected or written down again, and makes a new entry. So that no clock decides
//! it, the mark is dated after everything that is known of the entry, and what is recorded here afterwards is dated after
//! the mark. Another person's facts are taken only when this person's own statements made the entry again: their view of
//! the machine is not a reason to bring back what this person removed.
//!
//! The mark travels as the change [`ChangeEvent::AccessEntryDeleted`]. The server removes what this person's cores sent and gives
//! the mark to the person's other cores, which do the same ([`crate::ImportSet::access_deletions`]). A core that knows the machine
//! under an identifier of its own sends the mark once more under that one, because its facts are on the server under it.
//!
//! The addresses of the host in the registry stay: they say where the machine was, not how it is entered.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::access::{is_access_key, parse_access_key, valid_id, AccessEntry, AccessKey};
use crate::access_store::entries_without;
use crate::changes::{Change, ChangeEvent};
use crate::error::{Error, Result};
use crate::kb::{host_dir, is_uuid, line, placement_dir, HostState, Inner, Kb, ReadAt};
use crate::model::{check_uuid, is_channel_name, AgentFact, Record};
use crate::store::{self, Stage, AGENT_FACTS, CHANGES, FACTS};

/// The marks of the deleted entries of a host, in its directory.
pub(crate) const DELETED_ACCESS: &str = "deleted-access.jsonl";

/// A deleted entry: the mark, and an entry of the list of unfinished deletions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeletedEntry {
    pub host_id: String,
    pub protocol: String,
    pub entry: String,
    pub deleted_at: String,
    /// The mark came from the server, which has it under this host already: it is not sent back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_server: bool,
}

impl DeletedEntry {
    pub(crate) fn is_valid(&self) -> bool {
        is_uuid(&self.host_id) && is_channel_name(&self.protocol) && valid_id(&self.entry) && crate::import::normalize_time(&self.deleted_at).is_some_and(|t| t == self.deleted_at)
    }

    pub(crate) fn prefix(&self) -> String {
        AccessKey::entry_prefix(&self.protocol, &self.entry)
    }

    /// Whether the deletion takes away a statement about `key` of the time `at`.
    fn takes(&self, key: &str, at: &str) -> bool {
        at <= self.deleted_at.as_str() && key.starts_with(&self.prefix())
    }

    /// Whether the content of a change goes with the entry.
    pub(crate) fn takes_change(&self, c: &Change) -> bool {
        c.event.host() == Some(self.host_id.as_str())
            && match &c.event {
                ChangeEvent::FactAdded { fact, .. } | ChangeEvent::FactSuperseded { fact, .. } => self.takes(&fact.key, &fact.collected_at),
                ChangeEvent::FactGone { key, gone_at, .. } => self.takes(key, gone_at),
                ChangeEvent::AgentFactAdded { fact, .. } => self.takes(&fact.key, &fact.recorded_at),
                _ => false,
            }
    }

    /// The change that tells the server.
    pub(crate) fn change(&self) -> ChangeEvent {
        ChangeEvent::AccessEntryDeleted { document_id: format!("host:{}", self.host_id), host_id: self.host_id.clone(), protocol: self.protocol.clone(), entry: self.entry.clone(), deleted_at: self.deleted_at.clone() }
    }
}

/// What [`Kb::delete_access_entry`] removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessDeletion {
    /// The ids that were deleted: the entry, and those that connections had made of the same way in and that were shown as a
    /// part of it.
    pub entries: Vec<String>,
    /// The current facts, in every place.
    pub facts: usize,
    /// The names of the fields that had a value, never the values.
    pub fields: Vec<String>,
}

/// `access.<protocol>[<id>].` of a key of the family.
fn prefix_of(key: &str) -> Option<&str> {
    is_access_key(key).then(|| key.find("].").map(|i| &key[..i + 2])).flatten()
}

/// The marks of a host's directory, the last of each entry.
pub(crate) fn read_marks(inner: &mut Inner, dir: &Path, host: &str) -> Result<()> {
    for m in store::read_lines::<DeletedEntry>(&dir.join(DELETED_ACCESS))? {
        inner.mark_deleted(host, &m.prefix(), &m.deleted_at);
    }
    Ok(())
}

/// The steps of [`crate::deletion`] for the entries, without the change list. Returns whether a file held something of them.
pub(crate) fn remove_from_files(root: &Path, entries: &[&DeletedEntry]) -> Result<bool> {
    let mut by_host: BTreeMap<&str, Vec<&DeletedEntry>> = BTreeMap::new();
    for e in entries {
        by_host.entry(&e.host_id).or_default().push(e);
    }
    let mut held = false;
    for (host, entries) in by_host {
        let dir = host_dir(root, host);
        // The mark first: from here on nothing older is taken from anywhere.
        let marks = dir.join(DELETED_ACCESS);
        let known: Vec<DeletedEntry> = store::read_lines(&marks)?;
        let new: Vec<String> = entries.iter().filter(|e| !known.iter().any(|k| k.protocol == e.protocol && k.entry == e.entry && k.deleted_at >= e.deleted_at)).map(line).collect();
        store::append_lines(&marks, &new)?;

        let takes = |key: &str, at: &str| entries.iter().any(|e| e.takes(key, at));
        let of_entry = |key: &str| entries.iter().any(|e| key.starts_with(&e.prefix()));
        let records: Vec<Record> = store::read_lines(&dir.join(FACTS))?;
        let stay: BTreeSet<String> = records.iter().filter_map(|r| match r { Record::Fact(f) if of_entry(&f.key) && !takes(&f.key, &f.collected_at) => Some(f.id.clone()), _ => None }).collect();
        held |= rewrite(&dir.join(FACTS), records, |r| match r {
            Record::Fact(f) => !takes(&f.key, &f.collected_at),
            Record::Gone(g) => !of_entry(&g.key) || stay.contains(&g.fact_id),
            Record::Run(_) => true,
        })?;
        let placed = store::subdirs(&root.join("systems"), is_uuid)?;
        for dir in std::iter::once(dir.clone()).chain(placed.iter().map(|(s, _)| placement_dir(root, host, s))) {
            let path = dir.join(AGENT_FACTS);
            held |= rewrite(&path, store::read_lines::<AgentFact>(&path)?, |f| !takes(&f.key, &f.recorded_at))?;
        }
    }
    Ok(held)
}

/// Replaces a file by the lines that stay, when some do not. Returns whether it did.
fn rewrite<T: Serialize>(path: &Path, all: Vec<T>, stays: impl Fn(&T) -> bool) -> Result<bool> {
    let before = all.len();
    let kept: Vec<String> = all.iter().filter(|x| stays(x)).map(line).collect();
    if kept.len() == before {
        return Ok(false);
    }
    if kept.is_empty() {
        store::remove_file(path)?;
    } else {
        store::write_atomic(path, format!("{}\n", kept.join("\n")).as_bytes(), Stage::Complete)?;
    }
    Ok(true)
}

impl Inner {
    pub(crate) fn mark_deleted(&mut self, host: &str, prefix: &str, at: &str) {
        let mark = self.deleted_access.entry(host.to_string()).or_default().entry(prefix.to_string()).or_default();
        if mark.as_str() < at {
            *mark = at.to_string();
        }
    }

    /// When the entry `key` belongs to was deleted.
    pub(crate) fn deleted_at(&self, host: &str, key: &str) -> Option<&str> {
        self.deleted_access.get(host)?.get(prefix_of(key)?).map(String::as_str)
    }

    /// Whether a statement of the time `at` about `key` that comes from elsewhere is refused because the entry was deleted (see the
    /// module). `own`: it is this person's, from this core or another one.
    pub(crate) fn closed(&self, host: &str, key: &str, at: &str, own: bool) -> bool {
        let Some(mark) = self.deleted_at(host, key) else { return false };
        at <= mark || !(own || prefix_of(key).is_some_and(|p| self.made_again(host, p)))
    }

    /// Whether this person's own statements say something of the entry now.
    fn made_again(&self, host: &str, prefix: &str) -> bool {
        let own = |o: &Option<crate::Origin>| o.as_ref().is_none_or(|o| o.own);
        self.hosts.get(host).is_some_and(|h| h.current.values().any(|f| f.key.starts_with(prefix) && own(&f.origin)))
            || self.agent_facts.iter().any(|((h, _), m)| h == host && m.values().any(|f| f.key.starts_with(prefix) && own(&f.origin)))
    }

    /// [`HostState::statement_time`], and after the deletion of the entry. `None`: a reading of the past that is older than that.
    pub(crate) fn statement_time(&self, host: &str, hs: &HostState, key: &str, at: &ReadAt) -> Option<String> {
        let time = hs.statement_time(key, at);
        match self.deleted_at(host, key) {
            Some(mark) if time.as_str() <= mark => (!at.given).then(|| crate::retract::later(&time, mark)),
            _ => Some(time),
        }
    }

    /// Takes what the marks of `host` cover out of memory.
    pub(crate) fn drop_deleted_access(&mut self, host: &str) {
        let Some(marks) = self.deleted_access.get(host).cloned() else { return };
        let gone = |key: &str, at: &str| prefix_of(key).and_then(|p| marks.get(p)).is_some_and(|mark| at <= mark.as_str());
        if let Some(hs) = self.hosts.get_mut(host) {
            hs.current.retain(|k, f| !gone(k, &f.collected_at));
            hs.gone.retain(|k, (f, _)| !gone(k, &f.collected_at));
        }
        for facts in [&mut self.agent_facts, &mut self.retracted_facts] {
            for ((h, _), m) in facts.iter_mut() {
                if h == host {
                    m.retain(|_, f| !gone(&f.key, &f.recorded_at));
                }
            }
            facts.retain(|_, m| !m.is_empty());
        }
    }

    /// Whether anything is held of the entry, also that it is gone or was taken back.
    pub(crate) fn holds_entry(&self, host: &str, prefix: &str) -> bool {
        self.hosts.get(host).is_some_and(|h| h.current.keys().chain(h.gone.keys()).any(|k| k.starts_with(prefix)))
            || self.agent_facts.iter().chain(&self.retracted_facts).any(|((h, _), m)| h == host && m.values().any(|f| f.key.starts_with(prefix)))
    }
}

impl Kb {
    /// Removes a retired entry of `host` completely (see the module); `systems` are the host's current systems, with which the
    /// person sees it. An entry that is not retired is [`Error::AccessEntryNotRetired`], one there is not
    /// [`Error::UnknownAccessEntry`]. Irreversible; the documents of the host and its systems are the caller's to write again.
    ///
    /// The entries that connections made of the same way in, and that were shown as a part of this one, go with it: otherwise
    /// one of them would take its place in the list.
    pub fn delete_access_entry(&self, host: &str, systems: &[String], protocol: &str, id: &str) -> Result<AccessDeletion> {
        let host = check_uuid("host identifier", host)?;
        let mut inner = self.lock();
        let shown = entries_without(&inner, &host, systems, &BTreeSet::new());
        let entry = shown.iter().find(|e| e.protocol == protocol && e.id == id).ok_or_else(|| Error::UnknownAccessEntry(AccessKey::entry_prefix(protocol, id)))?;
        if !entry.retired {
            return Err(Error::AccessEntryNotRetired(AccessKey::entry_prefix(protocol, id)));
        }
        let mut prefixes = BTreeSet::from([AccessKey::entry_prefix(protocol, id)]);
        let was_shown = |e: &AccessEntry| shown.iter().any(|s| s.protocol == e.protocol && s.id == e.id);
        let parts: Vec<String> = entries_without(&inner, &host, systems, &prefixes).into_iter().filter(|e| !was_shown(e)).map(|e| e.id).collect();
        prefixes.extend(parts.iter().map(|p| AccessKey::entry_prefix(protocol, p)));

        let mut out = AccessDeletion::default();
        let mut fields = BTreeSet::new();
        let current = inner.hosts.get(&host).into_iter().flat_map(|h| h.current.keys()).chain(inner.agent_facts.iter().filter(|((h, _), _)| *h == host).flat_map(|(_, m)| m.values().map(|f| &f.key)));
        for key in current.filter(|k| prefix_of(k).is_some_and(|p| prefixes.contains(p))) {
            out.facts += 1;
            if let Ok(Some(k)) = parse_access_key(key) {
                fields.insert(k.field);
            }
        }
        out.fields = fields.into_iter().collect();
        let deleted_at = self.after_everything(&inner, &host, &prefixes)?;
        out.entries = std::iter::once(id.to_string()).chain(parts).collect();
        let entries = out.entries.iter().map(|e| DeletedEntry { host_id: host.clone(), protocol: protocol.to_string(), entry: e.clone(), deleted_at: deleted_at.clone(), from_server: false }).collect();
        self.delete_entries(&mut inner, entries)?;
        Ok(out)
    }

    /// Now, or just after the last statement about the entries that any file holds: a clock may have run ahead.
    fn after_everything(&self, inner: &Inner, host: &str, prefixes: &BTreeSet<String>) -> Result<String> {
        let ours = |key: &str| prefix_of(key).is_some_and(|p| prefixes.contains(p));
        let mut last: Option<String> = prefixes.iter().filter_map(|p| inner.deleted_at(host, p)).max().map(str::to_string);
        let mut seen = |key: &str, at: &str| {
            if ours(key) && last.as_deref().is_none_or(|l| l < at) {
                last = Some(at.to_string());
            }
        };
        for r in store::read_lines::<Record>(&host_dir(self.root(), host).join(FACTS))? {
            match r {
                Record::Fact(f) => seen(&f.key, &f.collected_at),
                Record::Gone(g) => seen(&g.key, &g.gone_at),
                Record::Run(_) => {}
            }
        }
        let placed = store::subdirs(&self.root().join("systems"), is_uuid)?;
        for dir in std::iter::once(host_dir(self.root(), host)).chain(placed.iter().map(|(s, _)| placement_dir(self.root(), host, s))) {
            for f in store::read_lines::<AgentFact>(&dir.join(AGENT_FACTS))? {
                seen(&f.key, &f.recorded_at);
            }
        }
        for c in store::read_lines::<Change>(&self.root().join(CHANGES))?.iter().filter(|c| c.event.host() == Some(host)) {
            match &c.event {
                ChangeEvent::FactAdded { fact, .. } | ChangeEvent::FactSuperseded { fact, .. } => seen(&fact.key, &fact.collected_at),
                ChangeEvent::FactGone { key, gone_at, .. } => seen(key, gone_at),
                ChangeEvent::AgentFactAdded { fact, .. } => seen(&fact.key, &fact.recorded_at),
                _ => {}
            }
        }
        let now = self.now();
        Ok(last.map_or_else(|| now.clone(), |l| crate::retract::later(&now, &l)))
    }

    /// Deletes entries whose marks are given. Once they are written down they count as deleted: a file that cannot be
    /// rewritten now is no failure, the rest is done by a later use or the next open.
    pub(crate) fn delete_entries(&self, inner: &mut Inner, entries: Vec<DeletedEntry>) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.begin_entries(inner, &entries)?;
        for e in &entries {
            inner.mark_deleted(&e.host_id, &e.prefix(), &e.deleted_at);
            inner.drop_deleted_access(&e.host_id);
        }
        match self.finish_now(inner) {
            Ok(_) | Err(Error::Io { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }
}
