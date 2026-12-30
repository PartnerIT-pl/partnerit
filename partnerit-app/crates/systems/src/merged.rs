//! Which host record went into which: what the registry remembers after [`Registry::merge_hosts`] (job-92xi).
//!
//! The absorbed record is gone, but its identifier is still held elsewhere: by an open session, a permission of an agent, the
//! label `host:<short id>` of an issue, or the context of an agent that read it earlier. This list leads each of them to
//! the record that was kept. It is this core's own memory and is not synchronised: an identifier belongs to one core, and
//! the server knows a merge from the audit record of it. It needs no new version of the file: a build that does not know
//! the list ignores it and drops it at its next write, and loses nothing but this help.
//!
//! A merge on an agent's word alone ([`MergedHost::claimed`]) is followed only where nothing comes of it but a warning or an
//! audit record ([`Registry::current_id`]). A session or a permission of the absorbed record says nothing about the kept one: the
//! machine there is still the one that the agent named ([`Registry::proven_id`], [`View::host`]).
//!
//! An entry goes when the kept record is deleted. A record merged into one that is merged itself leads to the last.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::model::{short_id, Host};
use crate::store::State;
use crate::view::View;
use crate::{same_name, Registry};

fn is_false(b: &bool) -> bool {
    !b
}

/// One record that was merged into another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedHost {
    pub absorbed: String,
    pub kept: String,
    pub at: String,
    /// An agent said that the two are one machine, and no key or certificate proved it. A permission the person gave for the
    /// absorbed record does not then hold for the kept one: the person is asked again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub claimed: bool,
    /// The issues tied to the absorbed record have not all been given the label of the kept one yet. Written with the merge
    /// itself, so a crash, a missing `bd` or a locked database only postpones it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub issues_pending: bool,
}

/// What the registry makes of an agent's word that two records are one machine ([`Registry::judge_claim`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// Nothing contradicts it, and the second record brings no key or certificate: `keep` stays, `absorb` goes. `swapped`: the
    /// record the agent wanted to keep is the one that was never identified, so it is the one that goes.
    Join { swapped: bool },
    /// Both have a key or a certificate: only the person, or a proof, may unite them.
    BothIdentified,
    /// The record that would go is the one the person knows, or the older one that was used, and the other could be any machine
    /// the agent connected to: only the person may let that machine take its place.
    Established,
    /// The two machines have different names.
    NamesDiffer,
}

impl State {
    /// Where the record `id` went; `None` for a record that exists or was never merged.
    pub(crate) fn merged(&self, id: &str) -> Option<&MergedHost> {
        self.merged_hosts.iter().find(|m| m.absorbed == id).filter(|_| !self.hosts.iter().any(|h| h.id == id))
    }

    /// The record `id`, or the one it was merged into by more than an agent's word.
    pub(crate) fn proven(&self, id: &str) -> Option<&Host> {
        let id = self.merged(id).filter(|m| !m.claimed).map_or(id, |m| m.kept.as_str());
        self.hosts.iter().find(|h| h.id == id)
    }

    /// Notes that `absorb` went into `keep`; what had gone into `absorb` leads to `keep` too.
    pub(crate) fn note_merge(&mut self, keep: &str, absorb: &str, claimed: bool, now: &str) {
        for m in self.merged_hosts.iter_mut().filter(|m| m.kept == absorb) {
            m.kept = keep.to_string();
            m.claimed |= claimed;
        }
        self.merged_hosts.push(MergedHost { absorbed: absorb.to_string(), kept: keep.to_string(), at: now.to_string(), claimed, issues_pending: true });
    }
}

impl Registry {
    /// The record that `id` stands for now: `id` itself, or the record it was merged into, whoever said so. Not for what makes the
    /// kept host reached, known or allowed: that is [`Registry::proven_id`].
    pub fn current_id(&self, id: &str) -> String {
        self.read(|st| st.merged(id).map_or_else(|| id.to_string(), |m| m.kept.clone()))
    }

    /// [`Registry::current_id`] without the merges on an agent's word alone: `id` itself then, which names no record any more.
    pub fn proven_id(&self, id: &str) -> String {
        self.read(|st| st.proven(id).map_or_else(|| id.to_string(), |h| h.id.clone()))
    }

    /// The record into which the one named `id` (its identifier or short identifier) was merged; `None` when `id` names a
    /// record that exists, or none that was merged.
    pub fn merged_into(&self, id: &str) -> Option<Host> {
        self.read(|st| merged_into(st, id).cloned())
    }

    /// Whether the record `absorbed` was merged on an agent's word alone.
    pub fn merge_was_claimed(&self, absorbed: &str) -> bool {
        self.read(|st| st.merged_hosts.iter().any(|m| m.absorbed == absorbed && m.claimed))
    }

    /// The merges whose issues still have the label of the absorbed record, oldest first.
    pub fn merges_with_issues_pending(&self) -> Vec<MergedHost> {
        self.read(|st| st.merged_hosts.iter().filter(|m| m.issues_pending).cloned().collect())
    }

    /// Every issue of the absorbed record has the label of the kept one now.
    pub fn merge_issues_done(&self, absorbed: &str) -> Result<()> {
        self.mutate(|st, _| {
            st.merged_hosts.iter_mut().filter(|m| m.absorbed == absorbed).for_each(|m| m.issues_pending = false);
            Ok(())
        })
    }

    /// Whether an agent's word is enough to join two host records (see [`Claim`]). A merge cannot be undone and unites the keys
    /// by which machines are recognised later, so it is enough only when one of the two has none, and when the one that goes is not
    /// the one the person relies on: otherwise an agent could put a machine of its choice in the place of a known host, by
    /// naming its own record as the one to keep. `persons`: whether the person recorded anything about a record; the
    /// registry sees only what they gave the record itself. Changes nothing. The errors are those of [`Registry::check_merge`].
    pub fn judge_claim(&self, keep: &str, absorb: &str, persons: &dyn Fn(&str) -> bool) -> Result<Claim> {
        self.read(|st| {
            let (k, a) = crate::mergeable(st, keep, absorb)?;
            // Records stand in the order they were created.
            let older = |x: usize, y: usize| x < y;
            let (ki, ai) = (k, a);
            let (k, a) = (&st.hosts[k], &st.hosts[a]);
            if matches!((&k.machine_name, &a.machine_name), (Some(x), Some(y)) if !same_name(x, y)) {
                return Ok(Claim::NamesDiffer);
            }
            let known = |h: &Host| h.added_by_person.is_some() || h.given_name.is_some() || h.production == Some(crate::ProductionMark::Confirmed) || persons(&h.id);
            let used = |h: &Host| !h.not_connected_yet();
            let swapped = match (k.awaits_identity(), a.awaits_identity()) {
                (false, false) => return Ok(Claim::BothIdentified),
                (false, true) => false,
                (true, false) => true,
                // Neither has a key: the one that is better known stays, else the one asked for.
                (true, true) => match (known(a), used(a)).cmp(&(known(k), used(k))) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Equal => used(k) && older(ai, ki),
                    std::cmp::Ordering::Less => false,
                },
            };
            let ((stays, si), (goes, gi)) = if swapped { ((a, ai), (k, ki)) } else { ((k, ki), (a, ai)) };
            // What the person said of the record that goes would be taken as said of the other.
            let replaced = persons(&goes.id) || (!stays.awaits_identity() && !known(stays) && (known(goes) || (used(goes) && older(gi, si))));
            Ok(if replaced { Claim::Established } else { Claim::Join { swapped } })
        })
    }
}

fn merged_into<'a>(st: &'a State, id: &str) -> Option<&'a Host> {
    let id = id.trim();
    if st.hosts.iter().any(|h| h.id.eq_ignore_ascii_case(id) || h.short_id().eq_ignore_ascii_case(id)) {
        return None;
    }
    // The newest first: two absorbed records can share a short identifier, however unlikely.
    let m = st.merged_hosts.iter().rev().find(|m| m.absorbed.eq_ignore_ascii_case(id) || short_id(&m.absorbed).eq_ignore_ascii_case(id))?;
    st.hosts.iter().find(|h| h.id == m.kept)
}

impl View {
    /// [`Registry::merged_into`], only for a kept record that is in the scope of the view: an agent is told nothing about others.
    pub fn merged_into(&self, id: &str) -> Option<Host> {
        let kept = self.registry().merged_into(id)?.id;
        self.host(&kept).filter(|_| self.standing(&kept) == Some(crate::Standing::InScope))
    }
}
