//! The questions the registry cannot answer alone: a live session shows a machine with the key of a known record, and the
//! registry does not know whether it is that record (job: unanswered clones). Only the person answers, in the window; no
//! agent and no MCP tool has this command.
//!
//! # What is asked
//!
//! For every open session (SSH, and the RDP, VNC and web sessions whose far end has a key or certificate) the registry's
//! read-only question [`Registry::lookup`] is asked with the session's own evidence. The open questions are the answers that
//! are not certain:
//! - `name_differs`: the machine's key is known, but it reports another machine name than the record's: a clone of the
//!   machine (its image copied), or the machine renamed. `candidates` is the record.
//! - `ambiguous`: several records share the key and nothing (name, address) tells which one this is. `candidates` are they.
//! - `key_changed`: no record has the key, but one has this address and this machine name: a reinstalled machine, or another
//!   one. `candidates` is the record.
//!
//! Until a question is answered the registry records nothing of the session, the session's row in the sessions panel shows the
//! machine's own name (or address) and none of a record's systems, the audit log binds no host to its records, an agent's
//! knowledge tools refuse (`machine_name_changed`, `host_key_changed`, `host_ambiguous`) and an agent of a workspace is not
//! let on the machine (`partnerit_systems::Recognised::Outside`).
//!
//! # Commands (window only: `window_only` without a link)
//!
//! - `host_questions` → `[HostQuestion]`: `{protocol, session, target, kind, evidence, reported:{machine_name?, address},
//!   candidates:[{host_id, short_id, name?, machine_name?, addresses:[string], systems:[string]}]}`. Read it again when the
//!   `sessions` event arrives and after an answer. `name` is the name shown (a person's own name wins over the machine's).
//!   `evidence` stands for what the session showed and which records it was compared with; the answer gives it back.
//! - `host_question_answer {protocol, session, kind, hostId, answer, evidence?}` → `{state:"answered", host_id, short_id,
//!   created:boolean}`. `kind` is the question's, `hostId` the record it names (for `ambiguous`: the record the person chose),
//!   `answer` is one of:
//!   - `another_machine` (all kinds): the machine is not any of the records; a new record is made from what the session
//!     showed (its key, name and address). Its name is the machine's own, so later connections find it by the name.
//!   - `same_machine` (`name_differs`: the record takes the machine's new name; `key_changed`: the record takes the new key).
//!   - `this_one` (`ambiguous`): the machine is the chosen record; it takes the address (and the name if it has none) and the
//!     other records that share the key lose that address, so the next connection finds the chosen one. Refused with
//!     `registry_invalid` when another record would be left without any address (a duplicate: delete it).
//!   The evidence is read from the live session, never taken from the arguments, and an answer is refused when the question is
//!   not the one on screen any more: `host_question_gone` (the session ended or the question was answered by someone else)
//!   or `host_question_changed` (another kind, another record, or other `evidence`: the session of this name shows another
//!   machine now). A window before v0.3.0 sends no `evidence`, and only the kind and the record are compared. `host_answer_invalid`: the answer does not fit the kind.
//!   Other errors: `login_required`, `registry_unavailable`, `registry_*` of the registry.
//! - `host_address_split {hostId, address}` → `{host_id, short_id, address}` (window only): for a record that was joined from two
//!   machines with the same name and key (a clone whose hostname was never changed, which the registry cannot tell from one
//!   machine reached at two addresses): "this address is another machine". The address moves to a new record with the same
//!   machine name and key. Refused for an address that is not the host's and for its only one (`registry_invalid`).
//!
//! # After the answer
//!
//! The registry keeps it (a record, a name, a key or an address), so the question is asked once: the next connection finds the
//! right record. The session's row, the audit log's host binding of the session's records, the core's reach of the host and the
//! agent's knowledge tools follow at once, without a reconnect (the connection is observed again, as when it was made). The
//! audit log gets `host_question_answered {kind, answer, protocol, session, address, machine_name?, host, created}`; the
//! changes go to the synchronisation as any registry change. No fingerprint value and no secret is written.

use crate::error::ApiError;
use crate::registry::registry_error;
use crate::rt;
use crate::services::{core_ref, observe_one, Running, Services};
use partnerit_audit::{Context, Event};
use partnerit_kb_tools::FarEnd;
use partnerit_systems::{Evidence, Fingerprint, Host, Lookup, Registry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

const ANSWERED: &str = "host_question_answered";
const SPLIT: &str = "host_address_split";

/// What the session showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reported {
    pub machine_name: Option<String>,
    pub address: String,
    /// The keys and certificates it showed. For `key_changed` the answer `same_machine` adds them to the record.
    pub fingerprints: Vec<Fingerprint>,
}

/// A record the question is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub host_id: String,
    pub short_id: String,
    pub name: Option<String>,
    pub machine_name: Option<String>,
    pub addresses: Vec<String>,
    pub systems: Vec<String>,
    /// The keys and certificates the record has.
    pub fingerprints: Vec<Fingerprint>,
}

/// One open question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostQuestion {
    pub protocol: String,
    pub session: String,
    pub target: String,
    /// `name_differs`, `ambiguous` or `key_changed`.
    pub kind: &'static str,
    pub evidence: String,
    pub reported: Reported,
    pub candidates: Vec<Candidate>,
}

/// The window's answer.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub protocol: String,
    pub session: String,
    pub kind: String,
    pub host_id: String,
    pub answer: String,
    #[serde(default)]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answered {
    pub state: &'static str,
    pub host_id: String,
    pub short_id: String,
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Split {
    pub host_id: String,
    pub short_id: String,
    pub address: String,
}

fn candidate(registry: &Registry, h: &Host) -> Candidate {
    let systems = registry.systems_of(&h.id).map(|v| v.into_iter().map(|s| s.name).collect()).unwrap_or_default();
    Candidate { host_id: h.id.clone(), short_id: h.short_id(), name: h.shown_name().map(str::to_string), machine_name: h.machine_name.clone(), addresses: h.addresses.iter().map(|a| a.address.clone()).collect(), systems, fingerprints: h.fingerprints.clone() }
}

/// The question a lookup is, with the record ids it names; `None` for a certain or an unknown machine.
fn question_of(registry: &Registry, lookup: Lookup) -> Option<(&'static str, Vec<Host>)> {
    let _ = registry;
    match lookup {
        Lookup::NameDiffers { host, .. } => Some(("name_differs", vec![host])),
        Lookup::Ambiguous { hosts } => Some(("ambiguous", hosts)),
        Lookup::KeyChanged { host } => Some(("key_changed", vec![host])),
        Lookup::Known { .. } | Lookup::Unknown | Lookup::Unidentified => None,
    }
}

/// What stands for a question as it was shown: the machine the session reached and the records it was compared with.
fn shown(evidence: &Evidence, kind: &str, hosts: &[Host]) -> String {
    let mut keys: Vec<String> = evidence.fingerprints.iter().map(|f| format!("{:?} {}", f.kind, f.value)).collect();
    keys.sort();
    let mut records: Vec<&str> = hosts.iter().map(|h| h.id.as_str()).collect();
    records.sort();
    partnerit_audit::chain::sha256_hex(json!([kind, evidence.address, evidence.machine_name, keys, records]).to_string().as_bytes())
}

/// The question about `evidence`, when it is still the one the answer was given to.
fn answered_question(registry: &Registry, evidence: &Evidence, a: &Answer) -> Result<(&'static str, Vec<Host>), ApiError> {
    let (kind, hosts) = question_of(registry, registry.lookup(evidence)).ok_or_else(gone)?;
    if kind != a.kind || !hosts.iter().any(|h| h.id == a.host_id) || a.evidence.as_ref().is_some_and(|e| *e != shown(evidence, kind, &hosts)) {
        return Err(changed());
    }
    Ok((kind, hosts))
}

fn changed() -> ApiError {
    ApiError::with("host_question_changed", json!({ "detail": "the question is not the one that was shown: read the questions again" }))
}

fn gone() -> ApiError {
    ApiError::with("host_question_gone", json!({ "detail": "the session is gone, or its machine is no longer a question" }))
}

/// The evidence of one session of this core, as the sessions panel and the gate read it.
fn evidence_of(running: &Running, protocol: &str, session: &str) -> Option<Evidence> {
    match protocol {
        "ssh" => running.ssh.host_evidence(session),
        other => match running.knowledge.as_ref()?.far_end(other, session) {
            Some(FarEnd::Evidence { evidence, .. }) => Some(evidence),
            _ => None,
        },
    }
}

/// The open questions of the sessions of this core.
pub fn questions(running: &Running, registry: &Registry) -> Vec<HostQuestion> {
    let mut out = Vec::new();
    for row in crate::sessions::rows_of(running).into_iter().filter(|r| r.phase != "closed" && r.kind != "tunnel") {
        let Some(evidence) = evidence_of(running, row.kind, &row.name) else { continue };
        let evidence = evidence.without_secret_name();
        let Some((kind, hosts)) = question_of(registry, registry.lookup(&evidence)) else { continue };
        out.push(HostQuestion {
            protocol: row.kind.to_string(),
            session: row.name,
            target: row.target,
            kind,
            evidence: shown(&evidence, kind, &hosts),
            reported: Reported { machine_name: evidence.machine_name.clone(), address: evidence.address.clone(), fingerprints: evidence.fingerprints.clone() },
            candidates: hosts.iter().map(|h| candidate(registry, h)).collect(),
        });
    }
    out
}

pub async fn host_questions(services: &Arc<Services>) -> Result<Vec<HostQuestion>, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let running = services.require_login()?;
        let registry = registry_of(&running)?;
        Ok(questions(&running, &registry))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

fn registry_of(running: &Running) -> Result<Arc<Registry>, ApiError> {
    running.systems.clone().ok_or_else(|| ApiError::with("registry_unavailable", json!({ "detail": "the registry of hosts and systems is not open" })))
}

fn audit(services: &Services, running: &Running, kind: &str, host: &str, data: serde_json::Value) {
    let ctx = Context { user_id: Some(services.user_label()), host_id: Some(host.to_string()), ..Context::default() };
    if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: kind.into(), data }) {
        eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
    }
}

/// Answers a question; see the module. The caller has checked that the call came from the window.
pub async fn host_question_answer(services: &Arc<Services>, a: Answer) -> Result<Answered, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let running = services.require_login()?;
        let registry = registry_of(&running)?;
        let invalid = || ApiError::with("host_answer_invalid", json!({ "detail": "this answer does not fit this question" }));
        // The machine is what the live session shows now, not what the page says.
        let evidence = evidence_of(&running, &a.protocol, &a.session).ok_or_else(gone)?.without_secret_name();
        let (kind, _) = answered_question(&registry, &evidence, &a)?;
        let host_id = a.host_id.clone();
        let created = a.answer == "another_machine";
        let named = match (kind, a.answer.as_str()) {
            (_, "another_machine") => registry.create_host(&evidence).map_err(registry_error)?,
            ("name_differs", "same_machine") => {
                let name = evidence.machine_name.clone().ok_or_else(changed)?;
                registry.set_machine_name(&host_id, &name).map_err(registry_error)?;
                registry.host(&host_id).ok_or_else(gone)?
            }
            ("key_changed", "same_machine") => {
                registry.add_fingerprints(&host_id, &evidence.fingerprints).map_err(registry_error)?;
                registry.host(&host_id).ok_or_else(gone)?
            }
            ("ambiguous", "this_one") => registry.settle_here(&host_id, &evidence).map_err(registry_error)?,
            _ => return Err(invalid()),
        };
        // The connection is observed again, as when it was made: the record gets the address and the core's reach, a new
        // record is announced, the knowledge layer files the connection, and the audit log binds the session's records.
        let id = match running.knowledge.as_ref() {
            Some(layer) => {
                layer.record_session_connection(&a.protocol, &a.session);
                registry.lookup(&evidence).known().map(|h| h.id)
            }
            None => observe_one(&Arc::downgrade(&services), &registry, &evidence, &core_ref(services.core())),
        };
        if a.protocol == "ssh" {
            if let (Some(id), Some(key)) = (id.as_deref(), running.ssh.session_key(&a.session)) {
                partnerit_audit::server::bind_host_id(&key, id);
            }
        }
        audit(
            &services,
            &running,
            ANSWERED,
            &named.id,
            json!({ "kind": kind, "answer": a.answer, "protocol": a.protocol, "session": a.session, "address": evidence.address, "machine_name": evidence.machine_name, "host": named.id, "created": created }),
        );
        crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { facts: true, settings: true, ..Default::default() });
        Ok(Answered { state: "answered", short_id: named.short_id(), host_id: named.id, created })
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// `host_address_split`: see the module.
pub async fn host_address_split(services: &Arc<Services>, host_id: String, address: String) -> Result<Split, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let running = services.require_login()?;
        let registry = registry_of(&running)?;
        let address = address.trim().to_string();
        let split = registry.split_address(&host_id, &address).map_err(registry_error)?;
        audit(&services, &running, SPLIT, &host_id, json!({ "host": host_id, "address": address, "new_host": split.id }));
        crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { facts: true, settings: true, ..Default::default() });
        Ok(Split { short_id: split.short_id(), host_id: split.id, address })
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_systems::{Fingerprint, FingerprintKind, Observation};

    /// The answer is about the machine the person saw: a session of the same name that shows another machine now, with the
    /// same kind of question about the same record, gets no answer.
    #[test]
    fn an_answer_holds_only_for_the_machine_that_was_shown() {
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::open(dir.path()).unwrap();
        let key = |v: &str| Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{v}")).unwrap();
        let of = |address: &str, name: &str| Evidence::new(address, 22, Some(name), vec![key("shared")]);
        let Observation::New { host } = r.observe(&of("web.example.test", "web")).unwrap() else { panic!() };
        let (first, second) = (of("192.0.2.1", "clone-1"), of("192.0.2.2", "clone-2"));
        let (kind, hosts) = question_of(&r, r.lookup(&first)).unwrap();
        let answer = |evidence| Answer { protocol: "ssh".into(), session: "ai-x".into(), kind: kind.into(), host_id: host.id.clone(), answer: "same_machine".into(), evidence };
        let seen = answer(Some(shown(&first, kind, &hosts)));
        assert_eq!(answered_question(&r, &first, &seen).unwrap().0, "name_differs");
        assert_eq!(answered_question(&r, &second, &seen).unwrap_err().code, "host_question_changed");
        // A window that does not know `evidence` is compared as before.
        assert!(answered_question(&r, &second, &answer(None)).is_ok());
    }
}
