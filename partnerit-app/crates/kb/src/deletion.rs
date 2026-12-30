//! Deleting what is known about a system or a host that left the registry ([`Kb::delete_system`], [`Kb::delete_host`]).
//!
//! A deletion takes several writes: directories are removed, then the change list is rewritten. So that one that stops in between is
//! finished, what is to be deleted is first written to [`DELETIONS`]:
//! 1. the identifier goes into the file. A failure here leaves everything as it was;
//! 2. the directories go. They go before the change list, because an open writes the changes of facts and notes that have none;
//! 3. the change list is rewritten, in one rename;
//! 4. the identifier leaves the file, which is removed when it was the last.
//!
//! From step 1 on it counts as deleted: nothing of it is read, and [`Kb::changes_since`] gives its changes without their
//! content, so the synchronisation does not send what still is in the files. The rest is done by the next open, before
//! anything is read, or by the next use of a knowledge base that stayed open (a file another program held on Windows, a full
//! disk). While it still cannot be done, the knowledge base works without it. Every step can be repeated.
//!
//! The caller deletes in the registry first. An identifier in the file therefore belongs to a record the registry no longer
//! has, and finishing takes nothing from one that is still there. A crash after the registry's write and before step 1 is
//! not seen here, because the knowledge base does not know the registry: the caller compares the two when it starts
//! ([`Kb::delete_left_behind`]).
//!
//! One way into a host is deleted by the same steps ([`Kb::delete_access_entry`], see [`crate::access_deletion`]): instead of a
//! directory its lines go from the files, and in step 3 the change that tells the server is added in the same rename, so that
//! it is there exactly when the content is not.
//!
//! An older build does not know the file and ignores it, as before there was one; the next open of this build does the rest.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::access_deletion::{remove_from_files, DeletedEntry};
use crate::changes::{Change, ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::{Error, Result};
use crate::kb::{host_dir, is_uuid, line, placement_dir, HostHoldings, Inner, Kb};
use crate::model::check_uuid;
use crate::store::{self, Stage, CHANGES};

/// The deletions that are not finished, in the root.
pub(crate) const DELETIONS: &str = "deletions.json";

/// The content of [`DELETIONS`]: identifiers of the registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Deletions {
    #[serde(default)]
    systems: Vec<String>,
    #[serde(default)]
    hosts: Vec<String>,
    /// Ways into hosts that stay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) entries: Vec<DeletedEntry>,
}

/// What [`Deletions::finish`] did.
pub(crate) struct Finished {
    /// A file held something of what was deleted.
    held: bool,
    /// The number of the last change, when changes were added.
    last_seq: Option<u64>,
}

impl Deletions {
    /// Reads the file and does what is left. What cannot be done now stays, and the caller leaves it out of what it reads.
    pub(crate) fn resume(root: &Path) -> Result<Deletions> {
        let path = root.join(DELETIONS);
        let mut all: Deletions = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| Error::Corrupt { path: path.clone(), line: 1, reason: e.to_string() })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Deletions::default()),
            Err(e) => return Err(store::io(&path)(e)),
        };
        // The identifiers become names of directories that are removed.
        if let Some(bad) = all.systems.iter().chain(&all.hosts).find(|id| !is_uuid(id)) {
            return Err(Error::Corrupt { path, line: 1, reason: format!("{:?} is not an identifier", bad.chars().take(80).collect::<String>()) });
        }
        if all.entries.iter().any(|e| !e.is_valid()) {
            return Err(Error::Corrupt { path, line: 1, reason: "a deleted way in is not named as one".into() });
        }
        match all.finish(root) {
            Ok(_) | Err(Error::Io { .. }) => Ok(all),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.systems.is_empty() && self.hosts.is_empty() && self.entries.is_empty()
    }

    pub(crate) fn has_system(&self, system: &str) -> bool {
        self.systems.iter().any(|s| s == system)
    }

    pub(crate) fn has_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h == host)
    }

    fn save(&self, root: &Path) -> Result<()> {
        store::write_atomic(&root.join(DELETIONS), line(self).as_bytes(), Stage::Complete)
    }

    /// Steps 2 to 4 for everything in the list, which is empty afterwards.
    fn finish(&mut self, root: &Path) -> Result<Finished> {
        let mut dirs: Vec<PathBuf> = self.systems.iter().map(|s| root.join("systems").join(s)).collect();
        if !self.hosts.is_empty() {
            let systems = store::subdirs(&root.join("systems"), is_uuid)?;
            for h in &self.hosts {
                dirs.push(host_dir(root, h));
                dirs.extend(systems.iter().map(|(s, _)| placement_dir(root, h, s)));
            }
        }
        let mut held = false;
        for dir in &dirs {
            held |= store::remove_dir(dir)?;
        }
        // A host that is deleted as a whole takes its entries along.
        let entries: Vec<&DeletedEntry> = self.entries.iter().filter(|e| !self.has_host(&e.host_id)).collect();
        held |= remove_from_files(root, &entries)?;
        let path = root.join(CHANGES);
        let mut changes = store::read_lines::<Change>(&path)?;
        let purged = self.purge(&mut changes);
        held |= purged;
        let mut last_seq = None;
        for event in entries.iter().filter(|e| !e.from_server).map(|e| e.change()) {
            if !changes.iter().any(|c| c.event == event) {
                let seq = changes.last().map_or(0, |c| c.seq) + 1;
                let ChangeEvent::AccessEntryDeleted { deleted_at, .. } = &event else { continue };
                changes.push(Change { seq, at: deleted_at.clone(), system_id: UNASSIGNED_SYSTEM_ID.to_string(), event });
                last_seq = Some(seq);
            }
        }
        if purged || last_seq.is_some() {
            let mut text = changes.iter().map(line).collect::<Vec<_>>().join("\n");
            text.push('\n');
            store::write_atomic(&path, text.as_bytes(), Stage::Complete)?;
        }
        store::remove_file(&root.join(DELETIONS))?;
        *self = Deletions::default();
        Ok(Finished { held, last_seq })
    }

    /// Takes the content out of the changes of what is deleted; each keeps its number, time and system. Returns whether any had some.
    pub(crate) fn purge(&self, changes: &mut [Change]) -> bool {
        let mut any = false;
        for c in changes {
            if let Some(event) = self.purged(c) {
                c.event = event;
                any = true;
            }
        }
        any
    }

    /// What takes the place of the content of a change; `None` for one that stays as it is.
    fn purged(&self, c: &Change) -> Option<ChangeEvent> {
        match c.event.host() {
            Some(h) if self.has_host(h) && !matches!(c.event, ChangeEvent::HostPurged { .. }) => Some(ChangeEvent::HostPurged { document_id: format!("host:{h}") }),
            // The facts the collectors read belong to the host, which stays.
            _ if self.has_system(&c.system_id)
                && matches!(
                    c.event,
                    ChangeEvent::NoteAdded { .. }
                        | ChangeEvent::NoteEdited { .. }
                        | ChangeEvent::NoteDeleted { .. }
                        | ChangeEvent::AgentFactAdded { .. }
                        | ChangeEvent::DocumentRegenerated { .. }
                        | ChangeEvent::HostPlaced { .. }
                ) =>
            {
                Some(ChangeEvent::SystemPurged { document_id: format!("system:{}", c.system_id) })
            }
            Some(h) if self.entries.iter().any(|e| e.takes_change(c)) => Some(ChangeEvent::AccessEntryPurged { document_id: format!("host:{h}") }),
            _ => None,
        }
    }
}

/// Takes the deleted system out of memory. Returns whether anything was there.
fn forget_system(inner: &mut Inner, system: &str) -> bool {
    let before = (inner.notes.len(), inner.agent_facts.len());
    let document = format!("system:{system}");
    inner.notes.retain(|(d, s), _| s.as_deref() != Some(system) && *d != document);
    inner.deleted_notes.retain(|_, n| n.system_id.as_deref() != Some(system) && n.document_id != document);
    inner.agent_facts.retain(|(_, s), _| s.as_deref() != Some(system));
    inner.retracted_facts.retain(|(_, s), _| s.as_deref() != Some(system));
    before != (inner.notes.len(), inner.agent_facts.len())
}

fn forget_host(inner: &mut Inner, host: &str) {
    let document = format!("host:{host}");
    inner.hosts.remove(host);
    inner.deleted_access.remove(host);
    inner.agent_facts.retain(|(h, _), _| h != host);
    inner.retracted_facts.retain(|(h, _), _| h != host);
    inner.notes.retain(|(d, _), _| *d != document);
    inner.deleted_notes.retain(|_, n| n.document_id != document);
}

impl Kb {
    /// Removes everything the knowledge base holds of a system that was deleted from the registry: its directory
    /// (`systems/<s>/`: the generated `ARCHITECTURE.md`, the system's notes, and for each placement the notes and the
    /// agents' facts of the placement), and in the change list the content of its changes. Returns whether anything was
    /// there. Stays: the facts of the hosts (they belong to the hosts, which stay in the registry), the host's own
    /// notes and documents, and the changes of fact kinds.
    ///
    /// The change list is append-only with numbers without gaps, so a change that carried the system's content (a note,
    /// an agent's fact of a placement, the hash of a document, a placement) is rewritten in place as
    /// [`ChangeEvent::SystemPurged`], with its `seq`, `at` and `system_id`, and the file is replaced atomically. What
    /// the server already took in is removed by the server's own handling of the deletion.
    ///
    /// Call it after the registry deleted the system: a deletion that fails or stops after its beginning is finished later by
    /// itself (see the module). The call can be repeated.
    pub fn delete_system(&self, system: &str) -> Result<bool> {
        let system = check_uuid("system identifier", system)?;
        let mut inner = self.lock();
        self.begin(&mut inner, |d| &mut d.systems, &system)?;
        let known = forget_system(&mut inner, &system);
        Ok(self.finish_now(&mut inner)? || known)
    }

    /// Removes what is known about a deleted host: its facts and their history, its ways in, its document, its notes and
    /// the agents' facts about it, also those of its placements, and their content in the change list (each change keeps
    /// its number, see [`ChangeEvent::HostPurged`]). The systems' own notes stay, also when they name the host. Returns
    /// what was held. Irreversible; the documents of its systems are the caller's to write again.
    ///
    /// Call it after the registry deleted the host, as [`Kb::delete_system`].
    pub fn delete_host(&self, host: &str) -> Result<HostHoldings> {
        let host = check_uuid("host identifier", host)?;
        let held = self.host_holdings(&host);
        let mut inner = self.lock();
        self.begin(&mut inner, |d| &mut d.hosts, &host)?;
        forget_host(&mut inner, &host);
        self.finish_now(&mut inner)?;
        Ok(held)
    }

    /// [`Kb::delete_system`] and [`Kb::delete_host`] for records of which something may have been left behind, because the
    /// caller stopped after it had deleted them in the registry and before it called those. The caller names only records whose
    /// deletion the registry has on record. Returns of how many something was still there; without any, nothing is written.
    pub fn delete_left_behind(&self, systems: &[String], hosts: &[String]) -> Result<usize> {
        let checked = |what, ids: &[String]| ids.iter().map(|id| check_uuid(what, id)).collect::<Result<Vec<String>>>();
        let all = Deletions { systems: checked("system identifier", systems)?, hosts: checked("host identifier", hosts)?, entries: Vec::new() };
        if all.is_empty() {
            return Ok(0);
        }
        let mut inner = self.lock();
        // The documents of the records: in the files, and named by the changes that would lose their content.
        let mut left: BTreeSet<String> = store::read_lines::<Change>(&self.root().join(CHANGES))?
            .iter()
            .filter_map(|c| match all.purged(c)? {
                ChangeEvent::SystemPurged { document_id } | ChangeEvent::HostPurged { document_id } => Some(document_id),
                _ => None,
            })
            .collect();
        let placed = store::subdirs(&self.root().join("systems"), is_uuid)?;
        left.extend(all.systems.iter().filter(|s| self.root().join("systems").join(s).exists()).map(|s| format!("system:{s}")));
        left.extend(all.hosts.iter().filter(|h| host_dir(self.root(), h).exists() || placed.iter().any(|(s, _)| placement_dir(self.root(), h, s).exists())).map(|h| format!("host:{h}")));
        if left.is_empty() {
            return Ok(0);
        }
        let mut next = inner.deletions.clone();
        next.systems.extend(all.systems.into_iter().filter(|s| left.contains(&format!("system:{s}"))));
        next.hosts.extend(all.hosts.into_iter().filter(|h| left.contains(&format!("host:{h}"))));
        next.save(self.root())?;
        for s in &next.systems {
            forget_system(&mut inner, s);
        }
        for h in &next.hosts {
            forget_host(&mut inner, h);
        }
        inner.deletions = next;
        self.finish_now(&mut inner)?;
        Ok(left.len())
    }

    /// Step 1: writes down that `id` is being deleted.
    fn begin(&self, inner: &mut Inner, list: fn(&mut Deletions) -> &mut Vec<String>, id: &str) -> Result<()> {
        let mut next = inner.deletions.clone();
        if !list(&mut next).iter().any(|x| x == id) {
            list(&mut next).push(id.to_string());
            next.save(self.root())?;
            inner.deletions = next;
        }
        Ok(())
    }

    /// Tries the deletions that stopped again. A failure is no failure of what the caller does: they stay in the list.
    pub(crate) fn finish_deletions(&self, inner: &mut Inner) {
        let _ = self.finish_now(inner);
    }

    /// Step 1 for ways in.
    pub(crate) fn begin_entries(&self, inner: &mut Inner, entries: &[DeletedEntry]) -> Result<()> {
        let mut next = inner.deletions.clone();
        next.entries.extend(entries.iter().cloned());
        next.save(self.root())?;
        inner.deletions = next;
        Ok(())
    }

    /// Steps 2 to 4 of an open knowledge base. Returns whether any file held something.
    pub(crate) fn finish_now(&self, inner: &mut Inner) -> Result<bool> {
        let done = inner.deletions.finish(self.root())?;
        if let Some(seq) = done.last_seq {
            inner.last_seq = seq;
        }
        Ok(done.held)
    }
}
