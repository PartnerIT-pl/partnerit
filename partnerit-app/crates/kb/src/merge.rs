//! Joining the knowledge of two host records that turned out to be one machine ([`Kb::merge_host`]).
//!
//! A machine reached over two channels (an SSH host key and an RDP certificate are separate evidence) can first be
//! recorded as two hosts; when the registry learns they are one (`partnerit_systems::Registry::identify`), what the
//! absorbed record knew moves onto the kept one. Nothing is lost and nothing is invented:
//! - collectors' facts: per key the newer `collected_at` is current; the other value is dropped (the absorbed record's
//!   superseded history is not carried over), and a key that is gone on the kept host comes back only with a value read
//!   after that. A collector's last run is kept per collector, the later one;
//! - agents' facts: per place (the host's own, or a placement) and key the newer `recorded_at`, where a retraction is a
//!   statement like the others: the newer one takes the other record's older value away, and an older value does not come
//!   back over it. It is carried over also when the kept host has no such fact, for the imports that follow;
//! - notes: every note of the host's document in every placement and its unplaced notes, in the same place of the kept
//!   host. A note the kept host already has (same kind, text, basis, author and time) is not copied again,
//!   nor one that was deleted there. The deletions of the absorbed record are carried over with their identifiers, so that
//!   an import does not bring those notes back.
//!
//! What this core wrote gets a new identifier (the server keeps the absorbed record's rows under the old identifiers, hidden
//! because the registry takes its placements away) and is recorded as the ordinary change of its kind, so the
//! synchronisation needs no new item. The new identifier of a note follows from the old one, so that the other cores that hold
//! it see that it is the same note (see `notes`); of the facts of one key every core keeps the newest anyway.
//!
//! What was imported (it has an `origin`) keeps its identifier and is not recorded: it is another core's word, which the server
//! has from that core. Under a new identifier it would come back from the server a second time, and would be uploaded as
//! if this core's account had stated it. The absorbed record's files are removed once its content is on the kept host,
//! and a call can be repeated: after a crash it finds what is already there and does the rest. The documents of the
//! kept host and its systems are the caller's to write ([`Kb::write_document`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::changes::{ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::Result;
use crate::kb::{host_dir, line, new_uuid, placement_dir, Kb};
use crate::model::{check_uuid, AgentFact, Fact, Note, Record, MAX_CURRENT_FACTS_PER_HOST};
use crate::store::{self, AGENT_FACTS, DOCUMENT, FACTS, NOTES};

/// What [`Kb::merge_host`] carried over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostMerge {
    pub facts: usize,
    pub agent_facts: usize,
    pub notes: usize,
}

impl Kb {
    /// Moves the knowledge of host `absorb` onto host `keep` (see the module). Returns what was copied.
    pub fn merge_host(&self, keep: &str, absorb: &str) -> Result<HostMerge> {
        let keep = check_uuid("host identifier", keep)?;
        let absorb = check_uuid("host identifier", absorb)?;
        let mut out = HostMerge::default();
        if keep == absorb {
            return Ok(out);
        }
        let mut inner = self.lock();
        let now = self.now();
        let mut events: Vec<(String, ChangeEvent)> = Vec::new();

        // Collectors' facts and runs.
        if let Some(from) = inner.hosts.get(&absorb).cloned() {
            let into = inner.hosts.get(&keep).cloned().unwrap_or_default();
            let mut lines = Vec::new();
            let mut new_facts: Vec<Fact> = Vec::new();
            let mut room = MAX_CURRENT_FACTS_PER_HOST.saturating_sub(into.current.len());
            for (key, f) in &from.current {
                let supersedes = match into.current.get(key) {
                    Some(cur) if !crate::access::replaces(key, cur, &f.collected_at, f.origin.is_some()) => continue,
                    Some(cur) => Some(cur.id.clone()),
                    // The kept host's last word is that the key is gone: only a value read after that counts. The server
                    // compares with the time of the fact that is gone, which a clock that ran ahead may have dated later.
                    None if into.gone.get(key).is_some_and(|(last, gone_at)| f.collected_at <= *gone_at || f.collected_at <= last.collected_at) => continue,
                    None if room == 0 => continue,
                    None => {
                        room -= 1;
                        None
                    }
                };
                new_facts.push(Fact { id: if f.origin.is_some() { f.id.clone() } else { new_uuid() }, host_id: keep.clone(), supersedes, ..f.clone() });
            }
            lines.extend(new_facts.iter().cloned().map(Record::Fact).map(|r| line(&r)));
            let mut new_runs = Vec::new();
            for (collector, run) in &from.runs {
                if into.runs.get(collector).is_none_or(|r| r.collected_at < run.collected_at) {
                    let mut run = run.clone();
                    run.host_id = keep.clone();
                    lines.push(line(&Record::Run(run.clone())));
                    new_runs.push(run);
                }
            }
            if !lines.is_empty() {
                store::append_lines(&host_dir(self.root(), &keep).join(FACTS), &lines)?;
                let st = inner.hosts.entry(keep.clone()).or_default();
                st.records += lines.len();
                for f in &new_facts {
                    st.gone.remove(&f.key);
                    st.current.insert(f.key.clone(), f.clone());
                }
                for r in new_runs {
                    st.runs.insert(r.collector.clone(), r);
                }
            }
            out.facts = new_facts.len();
            for f in new_facts.into_iter().filter(|f| f.origin.is_none()) {
                let ev = match f.supersedes.clone() {
                    Some(old) => ChangeEvent::FactSuperseded { fact_id: f.id.clone(), host_id: keep.clone(), supersedes: old, fact: f },
                    None => ChangeEvent::FactAdded { fact_id: f.id.clone(), host_id: keep.clone(), fact: f },
                };
                events.push((UNASSIGNED_SYSTEM_ID.to_string(), ev));
            }
        }

        // Agents' facts, per place.
        let places: BTreeSet<Option<String>> = inner.agent_facts.keys().chain(inner.retracted_facts.keys()).filter(|(h, _)| *h == absorb).map(|(_, s)| s.clone()).collect();
        for place in &places {
            let from: BTreeMap<String, AgentFact> = inner.last_agent_facts(&(absorb.clone(), place.clone()));
            let into: BTreeMap<String, AgentFact> = inner.last_agent_facts(&(keep.clone(), place.clone()));
            let mut fresh = Vec::new();
            for f in from.values() {
                let supersedes = match into.get(&f.slot()) {
                    Some(cur) if cur.recorded_at >= f.recorded_at => continue,
                    Some(cur) => Some(cur.id.clone()),
                    None => None,
                };
                fresh.push(AgentFact { id: if f.origin.is_some() { f.id.clone() } else { new_uuid() }, host_id: keep.clone(), supersedes, ..f.clone() });
            }
            if fresh.is_empty() {
                continue;
            }
            let dir = match place {
                Some(s) => placement_dir(self.root(), &keep, s),
                None => host_dir(self.root(), &keep),
            };
            store::append_lines(&dir.join(AGENT_FACTS), &fresh.iter().map(line).collect::<Vec<_>>())?;
            let system_id = place.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
            for f in fresh {
                inner.put_agent_fact((keep.clone(), place.clone()), f.clone());
                out.agent_facts += usize::from(!f.retracted);
                if f.origin.is_none() {
                    events.push((system_id.clone(), ChangeEvent::AgentFactAdded { fact_id: f.id.clone(), host_id: keep.clone(), fact: f }));
                }
            }
        }

        // Notes, in the same place of the kept host.
        let (old_doc, new_doc) = (format!("host:{absorb}"), format!("host:{keep}"));
        let ids = |here: bool| -> BTreeSet<String> { inner.notes.values().flatten().chain(inner.deleted_notes.values()).filter(|n| (n.document_id == new_doc) == here).map(|n| n.id.clone()).collect() };
        let (here, elsewhere) = (ids(true), ids(false));
        // The identifier on the kept host; `None`: the note is there already, or was deleted there. One that another record has
        // is left by a merge that stopped halfway and was then made with another record: the next one is as good.
        let new_id = |n: &Note| {
            if n.origin.is_some() {
                return Some(n.id.clone()).filter(|id| !here.contains(id));
            }
            let id = crate::notes::copies_of(&n.id).find(|id| !elsewhere.contains(id)).unwrap_or_else(new_uuid);
            Some(id).filter(|id| !here.contains(id))
        };
        let note_keys: Vec<(String, Option<String>)> = inner.notes.keys().filter(|(d, _)| *d == old_doc).cloned().collect();
        for (_, place) in &note_keys {
            let from = inner.notes.get(&(old_doc.clone(), place.clone())).cloned().unwrap_or_default();
            let have = inner.notes.get(&(new_doc.clone(), place.clone())).cloned().unwrap_or_default();
            let same = |a: &Note, b: &Note| a.kind == b.kind && a.text == b.text && a.basis == b.basis && a.author == b.author && a.created_at == b.created_at;
            // A deleted note has no text left to compare.
            let deleted: Vec<&Note> = inner.deleted_notes.values().filter(|n| n.document_id == new_doc && n.system_id == *place).collect();
            let was_deleted = |n: &Note| deleted.iter().any(|d| d.kind == n.kind && d.author == n.author && d.created_at == n.created_at);
            let fresh: Vec<Note> = from
                .iter()
                .filter(|n| !have.iter().any(|h| same(h, n)) && !was_deleted(n))
                .filter_map(|n| Some(Note { id: new_id(n)?, document_id: new_doc.clone(), ..n.clone() }))
                .collect();
            if fresh.is_empty() {
                continue;
            }
            let dir = match place {
                Some(s) => placement_dir(self.root(), &keep, s),
                None => host_dir(self.root(), &keep),
            };
            store::append_lines(&dir.join(NOTES), &fresh.iter().map(|n| inner.note_line(n)).collect::<Vec<_>>())?;
            let system_id = place.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
            for n in fresh {
                inner.notes.entry((new_doc.clone(), place.clone())).or_default().push(n.clone());
                out.notes += 1;
                if n.origin.is_none() {
                    events.push((system_id.clone(), ChangeEvent::NoteAdded { document_id: new_doc.clone(), note_id: n.id.clone(), note: n }));
                }
            }
        }

        let deletions: Vec<Note> = inner.deleted_notes.values().filter(|n| n.document_id == old_doc).map(|n| Note { document_id: new_doc.clone(), ..n.clone() }).collect();
        for n in &deletions {
            let dir = match &n.system_id {
                Some(s) => placement_dir(self.root(), &keep, s),
                None => host_dir(self.root(), &keep),
            };
            store::append_lines(&dir.join(NOTES), &[inner.note_line(n)])?;
            inner.deleted_notes.insert(n.id.clone(), n.clone());
        }

        // The copies are on disk, their changes are not yet: a failure here leaves what the next open repairs.
        if !events.is_empty() {
            inner.changes_pending = true;
            self.push_changes(&mut inner, &now, events)?;
            inner.changes_pending = false;
        }

        // The absorbed record's content is on the kept host: its files go.
        let own = host_dir(self.root(), &absorb);
        for name in [FACTS, AGENT_FACTS, NOTES, DOCUMENT] {
            store::remove_file(&own.join(name))?;
        }
        let _ = std::fs::remove_dir(&own);
        for place in places.iter().flatten().chain(note_keys.iter().filter_map(|(_, p)| p.as_ref())).chain(deletions.iter().filter_map(|n| n.system_id.as_ref())) {
            let dir = placement_dir(self.root(), &absorb, place);
            for name in [AGENT_FACTS, NOTES] {
                store::remove_file(&dir.join(name))?;
            }
            let _ = std::fs::remove_dir(&dir);
        }
        inner.hosts.remove(&absorb);
        inner.agent_facts.retain(|(h, _), _| *h != absorb);
        inner.retracted_facts.retain(|(h, _), _| *h != absorb);
        inner.notes.retain(|(d, _), _| *d != old_doc);
        Ok(out)
    }
}
