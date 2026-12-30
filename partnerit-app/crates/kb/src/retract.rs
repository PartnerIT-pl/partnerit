//! Taking back what an agent recorded by mistake (`kb_retract`, job-7frg): a fact under a wrong key, a way into a host
//! that does not exist, a note that is wrong. Recording the right value under the same key replaces a wrong value; only
//! this removes a wrong key, entry or note.
//!
//! What any conversation recorded can be taken back, also what came from another core: the wrong record is often from an
//! earlier conversation. What a person wrote and what a collector or a connection read is not an agent's to take back, and
//! is refused here, whoever calls.
//!
//! # A tombstone
//!
//! No line is rewritten. A retracted fact gets a further line of the same key and place with [`AgentFact::retracted`],
//! without a value, whose author and basis are who took it back and why. It is kept apart from the current facts
//! ([`Inner::retracted_facts`]), so no reader has to know of it, and it is remembered, so that an older value that arrives
//! later (an import, a merge of two records) does not bring the fact back. A later `kb_fact` with the key does.
//!
//! It travels as the ordinary change `agent_fact_added`: the server orders the statements of one slot by their time, which
//! is the rule a retraction needs, and a change of a kind of its own would need the same fold a second time. For that rule
//! the time of a tombstone is always later than the time of the fact it takes back, whatever the clocks say.
//!
//! A note gets the deletion version of [`crate::notes`].

use std::collections::BTreeMap;

use time::{Date, Duration, Month, OffsetDateTime, Time};

use crate::changes::{ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::error::{Error, Result};
use crate::kb::{host_dir, line, new_uuid, placement_dir, rfc3339, secret_check, short_text, Inner, Kb};
use crate::model::{check_uuid, AgentFact, Note, Value, PERSON_AUTHOR_PREFIX};
use crate::store::{self, AGENT_FACTS};

/// Longest reason of a retraction, in characters.
pub const MAX_RETRACT_WHY: usize = 500;

/// Where agents' facts are held: the host, and the system of the placement or `None` for the host in every system.
pub(crate) type Place = (String, Option<String>);

/// A fact that was taken back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetractedFact {
    /// The fact as it was.
    pub fact: AgentFact,
    /// The id of the line that takes it back.
    pub retraction: String,
}

impl Inner {
    /// Makes `f` the statement that counts in its slot: a current fact, or a retraction that leaves the slot without one.
    pub(crate) fn put_agent_fact(&mut self, place: Place, f: AgentFact) {
        let slot = f.slot();
        let (to, from) = if f.retracted { (&mut self.retracted_facts, &mut self.agent_facts) } else { (&mut self.agent_facts, &mut self.retracted_facts) };
        if let Some(m) = from.get_mut(&place) {
            m.remove(&slot);
            if m.is_empty() {
                from.remove(&place);
            }
        }
        to.entry(place).or_default().insert(slot, f);
    }

    /// The last statement of a slot: the current fact, or the retraction that ended it.
    pub(crate) fn last_agent_fact(&self, place: &Place, slot: &str) -> Option<&AgentFact> {
        [&self.agent_facts, &self.retracted_facts].into_iter().find_map(|m| m.get(place)?.get(slot))
    }

    /// The last statement of every slot of a place.
    pub(crate) fn last_agent_facts(&self, place: &Place) -> BTreeMap<String, AgentFact> {
        [&self.agent_facts, &self.retracted_facts].into_iter().filter_map(|m| m.get(place)).flatten().map(|(k, f)| (k.clone(), f.clone())).collect()
    }
}

/// `now`, or the moment just after `than` when `now` is not later: the statement that follows another one is ordered after it
/// also when the other came from a core whose clock is ahead.
pub(crate) fn later(now: &str, than: &str) -> String {
    if now > than {
        return now.to_string();
    }
    parse_time(than).and_then(|t| t.checked_add(Duration::milliseconds(1))).map_or_else(|| now.to_string(), rfc3339)
}

/// The form this knowledge base writes (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn parse_time(s: &str) -> Option<OffsetDateTime> {
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<u16>().ok());
    let small = |r| n(r).and_then(|x| u8::try_from(x).ok());
    let date = Date::from_calendar_date(n(0..4)?.into(), Month::try_from(small(5..7)?).ok()?, small(8..10)?).ok()?;
    let time = Time::from_hms_milli(small(11..13)?, small(14..16)?, small(17..19)?, n(20..23)?).ok()?;
    Some(date.with_time(time).assume_utc())
}

/// Who takes something back and why, checked: `(by, why)`.
fn checked(by: &str, why: &str) -> Result<(String, String)> {
    // The secret check comes first: the other errors quote the beginning of what they refuse.
    secret_check(by)?;
    secret_check(why)?;
    let by = short_text("author of a retraction", by, 100)?;
    if by.starts_with(PERSON_AUTHOR_PREFIX) {
        return Err(crate::error::invalid("author of a retraction", &by, "the prefix `user:` belongs to the person, whose changes the window writes"));
    }
    Ok((by, short_text("reason of a retraction", why, MAX_RETRACT_WHY)?))
}

impl Kb {
    /// Takes back the agents' current facts of `host` with these ids, in whatever place each is held. `by` is the conversation
    /// (`<cli>:<conversation>`), `why` one line; both are kept in the tombstone. Refused as a whole, with nothing stored, when
    /// one of them is a person's ([`Error::NotAnAgents`]). An id that is not current any more is passed over: the result says
    /// what was taken back.
    pub fn retract_agent_facts(&self, host: &str, ids: &[String], by: &str, why: &str) -> Result<Vec<RetractedFact>> {
        let host = check_uuid("host identifier", host)?;
        let (by, why) = checked(by, why)?;
        let mut inner = self.lock();
        let held: Vec<(Place, AgentFact)> = inner
            .agent_facts
            .iter()
            .filter(|((h, _), _)| *h == host)
            .flat_map(|(place, m)| m.values().map(move |f| (place.clone(), f.clone())))
            .filter(|(_, f)| ids.contains(&f.id))
            .collect();
        if let Some((_, f)) = held.iter().find(|(_, f)| f.names_person()) {
            return Err(Error::NotAnAgents(f.key.clone()));
        }
        let now = self.now();
        let mut lines: BTreeMap<Place, Vec<String>> = BTreeMap::new();
        let mut events = Vec::new();
        let mut out = Vec::new();
        let mut tombstones = Vec::new();
        for (place, f) in held {
            let gone = AgentFact {
                id: new_uuid(),
                value: Value::Text(String::new()),
                basis: why.clone(),
                session: None,
                author: by.clone(),
                recorded_at: later(&now, &f.recorded_at),
                supersedes: Some(f.id.clone()),
                origin: None,
                retracted: true,
                ..f.clone()
            };
            lines.entry(place.clone()).or_default().push(line(&gone));
            let system_id = place.1.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
            events.push((system_id, ChangeEvent::AgentFactAdded { fact_id: gone.id.clone(), host_id: host.clone(), fact: gone.clone() }));
            out.push(RetractedFact { fact: f, retraction: gone.id.clone() });
            tombstones.push((place, gone));
        }
        if out.is_empty() {
            return Ok(out);
        }
        for ((_, system), lines) in &lines {
            let dir = system.as_ref().map_or_else(|| host_dir(self.root(), &host), |s| placement_dir(self.root(), &host, s));
            store::append_lines(&dir.join(AGENT_FACTS), lines)?;
        }
        for (place, gone) in tombstones {
            inner.put_agent_fact(place, gone);
        }
        self.push_changes(&mut inner, &now, events)?;
        Ok(out)
    }

    /// Takes back an agent's note: the deletion version of [`crate::notes`], with who and why. A person's note is refused
    /// ([`Error::NotAnAgents`]). Returns the note as it was.
    pub fn retract_note(&self, id: &str, by: &str, why: &str) -> Result<Note> {
        let id = check_uuid("note identifier", id)?;
        let (by, why) = checked(by, why)?;
        let mut inner = self.lock();
        let old = inner.notes.values().flatten().find(|n| n.id == id).cloned().ok_or_else(|| Error::UnknownNote(id.clone()))?;
        if old.author.starts_with(PERSON_AUTHOR_PREFIX) {
            return Err(Error::NotAnAgents(id));
        }
        let now = self.now();
        let gone = Note { deleted_by: Some(by), deleted_why: Some(why), ..crate::notes::deleted(&old, now.clone()) };
        self.delete_version(&mut inner, &old, gone, &now)?;
        Ok(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_statement_is_ordered_after_the_one_it_follows() {
        assert_eq!(later("2026-12-30T10:00:00.000Z", "2026-12-30T09:00:00.000Z"), "2026-12-30T10:00:00.000Z");
        assert_eq!(later("2026-12-30T10:00:00.000Z", "2026-12-30T10:00:00.000Z"), "2026-12-30T10:00:00.001Z");
        assert_eq!(later("2026-12-30T10:00:00.000Z", "2026-12-31T23:59:59.999Z"), "2027-01-01T00:00:00.000Z");
    }
}
