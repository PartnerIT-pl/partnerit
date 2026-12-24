//! Joining the knowledge of two host records that turned out to be one machine ([`Kb::merge_host`]).
//!
//! A machine reached over two channels (an SSH host key and an RDP certificate are separate evidence) can first be
//! recorded as two hosts; when the registry learns they are one (`partnerit_systems::Registry::identify`), what the
//! absorbed record knew moves onto the kept one. Nothing is lost and nothing is invented:
//! - collectors' facts: per key the newer `collected_at` is current; the other value is dropped (the absorbed record's
//!   superseded history is not carried over). A collector's last run is kept per collector, the later one;
//! - agents' facts: per place (the host's own, or a placement) and key the newer `recorded_at`;
//! - notes: every note of the host's document in every placement and its unplaced notes, in the same place of the kept
//!   host. A note the kept host already has (same kind, text, basis, author and time) is not copied again.
//!
//! Every copy has a new identifier (the server keeps the absorbed record's rows under the old identifiers, hidden
//! because the registry takes its placements away) and is recorded as the ordinary change of its kind, so the
//! synchronisation needs no new item. The absorbed record's files are removed once its content is on the kept host,
//! and a call can be repeated: after a crash it finds what is already there and does the rest. The documents of the
//! kept host and its systems are the caller's to write ([`Kb::write_document`]).

use std::collections::BTreeMap;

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
                    None if room == 0 => continue,
                    None => {
                        room -= 1;
                        None
                    }
                };
                new_facts.push(Fact { id: new_uuid(), host_id: keep.clone(), supersedes, ..f.clone() });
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
                    st.current.insert(f.key.clone(), f.clone());
                }
                for r in new_runs {
                    st.runs.insert(r.collector.clone(), r);
                }
            }
            out.facts = new_facts.len();
            for f in new_facts {
                let ev = match f.supersedes.clone() {
                    Some(old) => ChangeEvent::FactSuperseded { fact_id: f.id.clone(), host_id: keep.clone(), supersedes: old, fact: f },
                    None => ChangeEvent::FactAdded { fact_id: f.id.clone(), host_id: keep.clone(), fact: f },
                };
                events.push((UNASSIGNED_SYSTEM_ID.to_string(), ev));
            }
        }

        // Agents' facts, per place.
        let places: Vec<Option<String>> = inner.agent_facts.keys().filter(|(h, _)| *h == absorb).map(|(_, s)| s.clone()).collect();
        for place in &places {
            let from: BTreeMap<String, AgentFact> = inner.agent_facts.get(&(absorb.clone(), place.clone())).cloned().unwrap_or_default();
            let into: BTreeMap<String, AgentFact> = inner.agent_facts.get(&(keep.clone(), place.clone())).cloned().unwrap_or_default();
            let mut fresh = Vec::new();
            for f in from.values() {
                let supersedes = match into.get(&f.slot()) {
                    Some(cur) if cur.recorded_at >= f.recorded_at => continue,
                    Some(cur) => Some(cur.id.clone()),
                    None => None,
                };
                fresh.push(AgentFact { id: new_uuid(), host_id: keep.clone(), supersedes, ..f.clone() });
            }
            if fresh.is_empty() {
                continue;
            }
            let dir = match place {
                Some(s) => placement_dir(self.root(), &keep, s),
                None => host_dir(self.root(), &keep),
            };
            store::append_lines(&dir.join(AGENT_FACTS), &fresh.iter().map(line).collect::<Vec<_>>())?;
            let map = inner.agent_facts.entry((keep.clone(), place.clone())).or_default();
            let system_id = place.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
            for f in fresh {
                map.insert(f.slot(), f.clone());
                out.agent_facts += 1;
                events.push((system_id.clone(), ChangeEvent::AgentFactAdded { fact_id: f.id.clone(), host_id: keep.clone(), fact: f }));
            }
        }

        // Notes, in the same place of the kept host.
        let (old_doc, new_doc) = (format!("host:{absorb}"), format!("host:{keep}"));
        let note_keys: Vec<(String, Option<String>)> = inner.notes.keys().filter(|(d, _)| *d == old_doc).cloned().collect();
        for (_, place) in &note_keys {
            let from = inner.notes.get(&(old_doc.clone(), place.clone())).cloned().unwrap_or_default();
            let have = inner.notes.get(&(new_doc.clone(), place.clone())).cloned().unwrap_or_default();
            let same = |a: &Note, b: &Note| a.kind == b.kind && a.text == b.text && a.basis == b.basis && a.author == b.author && a.created_at == b.created_at;
            let fresh: Vec<Note> = from.iter().filter(|n| !have.iter().any(|h| same(h, n))).map(|n| Note { id: new_uuid(), document_id: new_doc.clone(), ..n.clone() }).collect();
            if fresh.is_empty() {
                continue;
            }
            let dir = match place {
                Some(s) => placement_dir(self.root(), &keep, s),
                None => host_dir(self.root(), &keep),
            };
            store::append_lines(&dir.join(NOTES), &fresh.iter().map(line).collect::<Vec<_>>())?;
            let system_id = place.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
            for n in fresh {
                inner.notes.entry((new_doc.clone(), place.clone())).or_default().push(n.clone());
                out.notes += 1;
                events.push((system_id.clone(), ChangeEvent::NoteAdded { document_id: new_doc.clone(), note_id: n.id.clone(), note: n }));
            }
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
        for place in places.iter().flatten().chain(note_keys.iter().filter_map(|(_, p)| p.as_ref())) {
            let dir = placement_dir(self.root(), &absorb, place);
            for name in [AGENT_FACTS, NOTES] {
                store::remove_file(&dir.join(name))?;
            }
            let _ = std::fs::remove_dir(&dir);
        }
        inner.hosts.remove(&absorb);
        inner.agent_facts.retain(|(h, _), _| *h != absorb);
        inner.notes.retain(|(d, _), _| *d != old_doc);
        Ok(out)
    }
}
