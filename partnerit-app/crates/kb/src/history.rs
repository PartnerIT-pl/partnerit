//! The history of a host's `facts.jsonl`: the repair of facts whose changes were never written, and compaction.
//!
//! Repair. A run appends its facts and then its changes (two files, two writes). A crash between them leaves facts
//! that no change carries, so they would never reach the server. When the root is opened, every fact collected here
//! (no `origin`) whose id no `fact_added` or `fact_superseded` change names, and every gone record whose fact no
//! `fact_gone` change names, gets its change appended now. Their `at` is the time of the repair. An imported fact has
//! no change by design: it came from the server.
//!
//! Compaction. `facts.jsonl` only grows: every changed value is another line. The synchronisation reads
//! `changes.jsonl`, which carries each fact whole, never `facts.jsonl`, so the older versions of a key are not needed
//! there. A compacted file keeps the latest fact of each key, the gone record of a key whose latest fact is gone (so an
//! older fact of it that another station sends again is not taken for a new one) and the latest run of each collector,
//! and so replays to the same state. It is written to a temporary file and renamed over the old one. It is due when
//! the file has more than [`COMPACT_MIN_RECORDS`] lines and has doubled since its last compaction, and it is checked
//! when the root is opened and after each run. It waits while facts without their changes exist (a failed write of
//! changes in this session): their older versions are still to be repaired from the file.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::changes::{Change, ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::Result;
use crate::kb::{host_dir, line, Inner, Kb};
use crate::model::Record;
use crate::store::{self, Stage, FACTS};

/// A host's `facts.jsonl` is compacted automatically only above this many lines.
pub const COMPACT_MIN_RECORDS: usize = 1000;

/// What [`Kb::compact_history`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compaction {
    /// Hosts whose file was rewritten.
    pub hosts_compacted: usize,
    /// Lines removed over all hosts.
    pub records_removed: usize,
}

/// The changes of facts and gone records that no change in `changes` carries, in file order, for every host.
pub(crate) fn unsynced_events(histories: &[(String, Vec<Record>)], changes: &[Change]) -> Vec<(String, ChangeEvent)> {
    let mut added: BTreeSet<&str> = BTreeSet::new();
    let mut gone: BTreeSet<&str> = BTreeSet::new();
    for c in changes {
        match &c.event {
            ChangeEvent::FactAdded { fact_id, .. } | ChangeEvent::FactSuperseded { fact_id, .. } => {
                added.insert(fact_id);
            }
            ChangeEvent::FactGone { fact_id, .. } => {
                gone.insert(fact_id);
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (host, records) in histories {
        for r in records {
            let event = match r {
                Record::Fact(f) if f.origin.is_none() && !added.contains(f.id.as_str()) => match &f.supersedes {
                    Some(old) => ChangeEvent::FactSuperseded { fact_id: f.id.clone(), host_id: host.clone(), supersedes: old.clone(), fact: f.clone() },
                    None => ChangeEvent::FactAdded { fact_id: f.id.clone(), host_id: host.clone(), fact: f.clone() },
                },
                Record::Gone(g) if !gone.contains(g.fact_id.as_str()) => ChangeEvent::FactGone {
                    fact_id: g.fact_id.clone(),
                    host_id: g.host_id.clone(),
                    key: g.key.clone(),
                    collector: g.collector.clone(),
                    gone_at: g.gone_at.clone(),
                },
                _ => continue,
            };
            out.push((UNASSIGNED_SYSTEM_ID.to_string(), event));
        }
    }
    out
}

/// The records a compacted file keeps (see the module), in their old order.
pub(crate) fn compacted(records: Vec<Record>) -> Vec<Record> {
    let mut latest_fact: BTreeMap<&str, usize> = BTreeMap::new();
    let mut latest_run: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, r) in records.iter().enumerate() {
        match r {
            Record::Fact(f) => {
                latest_fact.insert(&f.key, i);
            }
            Record::Run(run) => {
                latest_run.insert(&run.collector, i);
            }
            Record::Gone(_) => {}
        }
    }
    let facts: BTreeSet<usize> = latest_fact.values().copied().collect();
    let runs: BTreeSet<usize> = latest_run.values().copied().collect();
    let keep: Vec<bool> = records
        .iter()
        .enumerate()
        .map(|(i, r)| match r {
            Record::Fact(_) => facts.contains(&i),
            Record::Run(_) => runs.contains(&i),
            // Only the record that marks the key's latest fact gone matters; an older one changes nothing on replay.
            Record::Gone(g) => latest_fact.get(g.key.as_str()).is_some_and(|j| matches!(&records[*j], Record::Fact(f) if f.id == g.fact_id)),
        })
        .collect();
    records.into_iter().zip(keep).filter_map(|(r, k)| k.then_some(r)).collect()
}

impl Kb {
    /// The repair of an open (see the module) and the first compactions.
    pub(crate) fn finish_open(&self, missing: Vec<(String, ChangeEvent)>) -> Result<()> {
        let mut inner = self.lock();
        if !missing.is_empty() {
            let now = self.now();
            self.push_changes(&mut inner, &now, missing)?;
        }
        let hosts: Vec<String> = inner.hosts.keys().cloned().collect();
        for h in hosts {
            self.compact_if_due(&mut inner, &h)?;
        }
        Ok(())
    }

    /// Compacts `host`'s facts when the file is due (see the module). Returns whether it was rewritten.
    pub(crate) fn compact_if_due(&self, inner: &mut Inner, host: &str) -> Result<bool> {
        let Some(hs) = inner.hosts.get(host) else { return Ok(false) };
        if inner.changes_pending || hs.records <= COMPACT_MIN_RECORDS.max(hs.compact_floor.saturating_mul(2)) {
            return Ok(false);
        }
        self.compact_host(inner, host)
    }

    fn compact_host(&self, inner: &mut Inner, host: &str) -> Result<bool> {
        let path = host_dir(self.root(), host).join(FACTS);
        let records = store::read_lines::<Record>(&path)?;
        let before = records.len();
        let kept = compacted(records);
        let Some(hs) = inner.hosts.get_mut(host) else { return Ok(false) };
        hs.compact_floor = kept.len();
        hs.records = before;
        if kept.len() >= before {
            return Ok(false);
        }
        let mut text = String::new();
        for r in &kept {
            text.push_str(&line(r));
            text.push('\n');
        }
        store::write_atomic(&path, text.as_bytes(), Stage::Complete)?;
        hs.records = kept.len();
        Ok(true)
    }

    /// Compacts every host's `facts.jsonl` now, whatever its size (see the module for what is kept). Nothing is
    /// done while facts wait for their changes.
    pub fn compact_history(&self) -> Result<Compaction> {
        let mut inner = self.lock();
        let mut out = Compaction::default();
        if inner.changes_pending {
            return Ok(out);
        }
        let hosts: Vec<String> = inner.hosts.keys().cloned().collect();
        for h in hosts {
            let before = inner.hosts[&h].records;
            if self.compact_host(&mut inner, &h)? {
                out.hosts_compacted += 1;
                out.records_removed += before - inner.hosts[&h].records;
            }
        }
        Ok(out)
    }
}
