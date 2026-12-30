//! The knowledge base of one data root: facts per host, notes per document, documents and the change list.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use partnerit_secrets::RedactionContext;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, UtcOffset};

use crate::changes::{Change, ChangeEvent, UNASSIGNED_SYSTEM_ID};
use crate::access::{self, Writer};
use crate::collect::{collector, definition, parse, ParseResult, SecretHit, Unparsed};
use crate::error::{invalid, Error, Result};
use crate::scope::Sight;
use crate::model::{
    check_area, check_uuid, cut, fact_slot, PERSON_AUTHOR_PREFIX, AgentFact, Catalog, Confidence, Fact, Gone, Note, NoteKind, Record, Run, Subject, Target, Value, is_channel_name,
    MAX_CURRENT_FACTS_PER_HOST, MAX_KEY_BYTES, NOTE_ITEM_BYTES, MAX_TEXT_BYTES, json_bytes,
};
use crate::store::{self, Stage, AGENT_FACTS, CHANGES, DOCUMENT, FACTS, NOTES};

type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// The output of one collector run, as the caller got it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorRun {
    pub collector: String,
    /// The raw output (standard output; the commands send their own errors to `/dev/null`). Already cut to the
    /// collector's bound by the caller, if it was longer.
    pub output: String,
    pub exit_code: Option<i32>,
}

/// What a run changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub collector: String,
    pub complete: bool,
    /// Keys seen for the first time.
    pub added: usize,
    /// Keys with a new value.
    pub superseded: usize,
    /// Keys with the same value as before (no fact appended).
    pub unchanged: usize,
    /// Keys of this collector that a complete run no longer reported.
    pub gone: usize,
    /// New keys not recorded because the host reached [`MAX_CURRENT_FACTS_PER_HOST`].
    pub dropped_over_limit: usize,
    /// Values cut to the size limits.
    pub truncated_values: usize,
    /// Secrets found in the output or in a value, by rule and key; their values were stored as markers. The caller
    /// raises the incident.
    pub secrets: Vec<SecretHit>,
    pub unparsed: Vec<Unparsed>,
}

/// A note to add (see [`Kb::add_note`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteInput {
    pub kind: NoteKind,
    pub text: String,
    /// For an observation how it was seen; for a conclusion what it rests on.
    pub basis: String,
    /// A user identifier or `<cli>:<conversation>`.
    pub author: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

/// A fact an agent learned (see [`Kb::add_agent_fact`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFactInput {
    pub subject: Subject,
    /// What the subject is (`nginx`, `tcp/5432`, `postgresql`); part of the default key.
    #[serde(default)]
    pub name: Option<String>,
    /// The key, when the agent states the value of a key the collectors use; default `<subject>` or
    /// `<subject>[<name>]`.
    #[serde(default)]
    pub key: Option<String>,
    pub value: String,
    pub basis: String,
    /// The channel it was learned over: a channel name ([`is_channel_name`]).
    pub protocol: String,
    #[serde(default)]
    pub session: Option<String>,
    /// `<cli>:<conversation>`.
    pub author: String,
}

/// What [`Kb::add_agent_fact`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFactOutcome {
    /// The stored fact, or the current one when nothing changed.
    pub fact: AgentFact,
    /// The current agent's fact of this key and place already had this value: nothing was appended.
    pub unchanged: bool,
    /// The value was cut to [`MAX_TEXT_BYTES`].
    pub truncated: bool,
    /// The collectors' current fact of the same key on the host, when there is one. It wins for display; when its
    /// value differs, the document shows the conflict.
    pub collected: Option<Fact>,
}

/// A fact the person wrote (see [`Kb::add_person_fact`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonFactInput {
    /// The key; for a way into a host `access.<protocol>[<id>].<field>`.
    pub key: String,
    pub value: Value,
    /// How the person said it ("entered in the Systems view", "confirmed in the Systems view").
    pub basis: String,
    /// The person's account label; the author is `user:<label>`.
    pub label: String,
}

/// What a successful login tells about the way it came in (see [`Kb::record_connection`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInput {
    /// `ssh`, `rdp`, `vnc`, `web` or another channel name.
    pub protocol: String,
    /// The entry's id; `None` chooses it: the port (the display's port for VNC, scheme and port for web), prefixed by
    /// the address when the host's entry of that id has another address.
    pub id: Option<String>,
    /// The host name or address connected to.
    pub address: Option<String>,
    pub port: Option<i64>,
    pub display: Option<i64>,
    /// The page opened (web), reduced to scheme, host, port and path.
    pub url: Option<String>,
    /// The account name used; never a secret.
    pub account: Option<String>,
    /// The Windows domain of the account (RDP).
    pub domain: Option<String>,
    /// `account@host:port` of the SSH end of a VNC or web tunnel.
    pub via: Option<String>,
    /// What a web panel inside a Kubernetes cluster is forwarded to (`<namespace>/service/<name>:<port>`), job-kps7.
    pub kubernetes: Option<String>,
    /// What a web panel on a private AWS host is forwarded to through Session Manager (`<instance id>:<port>` or
    /// `<instance id>/<host>:<port>`), job-m9st.
    #[serde(default)]
    pub aws_ssm: Option<String>,
    /// What a web panel on a private Compute Engine instance is forwarded to through IAP TCP forwarding
    /// (`<zone>/<instance>:<port>`), job-3ie8.
    #[serde(default)]
    pub gcp_iap: Option<String>,
    /// What a web panel on a private Azure VM is forwarded to through an Azure Bastion tunnel
    /// (`<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`), job-jh8v.
    #[serde(default)]
    pub azure_bastion: Option<String>,
    /// The serial port of the core's computer, by its stable name, and the settings of the line.
    #[serde(default)]
    pub serial_port: Option<String>,
    #[serde(default)]
    pub line: Option<String>,
    /// Serial: whether the port signalled "ready" (DTR and RTS). Absent means on, so `true` is written only over a
    /// recorded `false`.
    #[serde(default)]
    pub ready_lines: Option<bool>,
    /// The core that connected: `<account>@<computer> (<instance>)`.
    pub core: String,
    /// What the fact's command field says, for example `connected to web01:2222 from jump-01`.
    pub command: String,
}

/// What [`Kb::record_connection`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionOutcome {
    /// The id of the entry the facts went to.
    pub id: String,
    /// Facts appended (new fields, changed values, the day, the core).
    pub written: usize,
    /// Fields not recorded because their value failed the check of the family (for example an account that looks
    /// like a secret); the names only.
    pub refused: Vec<String>,
}

/// The parts of an agent's or person's fact, checked, before it is stored.
struct NewAgentFact {
    host: String,
    system: Option<String>,
    subject: Subject,
    key: String,
    value: Value,
    basis: String,
    protocol: String,
    session: Option<String>,
    author: String,
    truncated: bool,
}

pub(crate) fn secret_check(part: &str) -> Result<()> {
    match partnerit_secrets::scan(part).first() {
        Some(hit) => Err(Error::SecretInFact { rule: hit.rule().id().to_string() }),
        None => Ok(()),
    }
}

impl AgentFactOutcome {
    /// A collected fact of the same key with another value.
    pub fn conflict(&self) -> bool {
        self.collected.as_ref().is_some_and(|c| self.fact.conflicts_with(c))
    }
}

/// How much the knowledge base holds about a host ([`Kb::host_holdings`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostHoldings {
    /// Current facts: the collectors', the connections', the agents' and the person's.
    pub facts: usize,
    pub notes: usize,
}

/// The result of [`Kb::write_document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentWrite {
    pub path: PathBuf,
    pub sha256: String,
    /// False when the file already had exactly this content (nothing written, no change recorded).
    pub changed: bool,
}

/// The generated document as it lies on disk (see [`Kb::read_document`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDocument {
    pub path: PathBuf,
    /// The file's text (the generated facts part, the notes marker and the notes).
    pub text: String,
    /// SHA-256 of the file's bytes: the value the `document_regenerated` change carries.
    pub sha256: String,
    /// When the file was last written (UTC, `YYYY-MM-DDTHH:MM:SS.mmmZ`). The file is rewritten only when its content
    /// changes, so this is the time of the last change of the content, not of the last check.
    pub generated_at: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HostState {
    /// Newest fact per key, gone keys removed.
    pub current: BTreeMap<String, Fact>,
    /// Keys a later complete run of their collector no longer reported: the last fact and when it was gone. A key
    /// comes back into `current` (and leaves here) when a fact of it is recorded again.
    pub gone: BTreeMap<String, (Fact, String)>,
    /// Last run per collector.
    pub runs: BTreeMap<String, Run>,
    /// Lines of the host's `facts.jsonl` (see `history.rs`).
    pub records: usize,
    /// Lines the file had after its last compaction (0 before the first); the next one is due when it has grown to
    /// twice this and to the minimum.
    pub compact_floor: usize,
}

#[derive(Default)]
pub(crate) struct Inner {
    /// The hosts with facts or runs.
    pub hosts: BTreeMap<String, HostState>,
    /// By document id and the system the notes belong to (see [`Note::system_id`]): `(system:<s>, Some(s))`,
    /// `(host:<h>, Some(s))` for the placement (h, s), `(host:<h>, None)` for unplaced notes, `(area:<a>, None)`.
    pub notes: BTreeMap<(String, Option<String>), Vec<Note>>,
    /// Notes the person deleted, by id: kept out of `notes`, so that no reader shows them, and remembered, so that an
    /// import does not bring an old version back.
    pub deleted_notes: BTreeMap<String, Note>,
    /// Agents' current facts by (host, system of the placement or `None` for the host's own) and key.
    pub agent_facts: BTreeMap<(String, Option<String>), BTreeMap<String, AgentFact>>,
    /// The slots whose last statement took the fact back (see `retract`): kept out of `agent_facts`, so that no reader shows
    /// them, and remembered, so that an older value does not come back. A slot is in one of the two maps.
    pub retracted_facts: BTreeMap<(String, Option<String>), BTreeMap<String, AgentFact>>,
    pub last_seq: u64,
    /// A run's facts were written but its changes were not (the write failed); set until the knowledge base is opened
    /// again, whose recovery writes them. The history is not compacted meanwhile.
    pub changes_pending: bool,
}

impl Inner {
    /// The notes of a document in one system (`None`: unplaced, or an area's), in file order.
    pub(crate) fn notes_of(&self, document_id: &str, system: Option<&str>) -> &[Note] {
        self.notes.get(&(document_id.to_string(), system.map(str::to_string))).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The notes a host's document and digest show: its notes in each of `systems` (its current systems, in
    /// placement order), then its unplaced notes. Notes of a system the host has left are not among them.
    pub(crate) fn host_notes(&self, host: &str, systems: &[String]) -> Vec<&Note> {
        let doc = format!("host:{host}");
        let mut out: Vec<&Note> = systems.iter().flat_map(|s| self.notes_of(&doc, Some(s))).collect();
        out.extend(self.notes_of(&doc, None));
        out
    }

    /// The agents' current facts of a host shown with `systems` (the host's current systems, or the one system of a
    /// system's document): the host's own, then those of each placement in `systems`, in key order.
    pub(crate) fn agent_facts_of(&self, host: &str, systems: &[String]) -> Vec<&AgentFact> {
        let mut out: Vec<&AgentFact> = self.agent_facts.get(&(host.to_string(), None)).into_iter().flat_map(|m| m.values()).collect();
        for s in systems {
            out.extend(self.agent_facts.get(&(host.to_string(), Some(s.clone()))).into_iter().flat_map(|m| m.values()));
        }
        out
    }
}

/// Takes the agents' facts of one file into `inner`: the last line of a key counts.
fn read_agent_facts(inner: &mut Inner, dir: &Path, host: &str, system: Option<&str>) -> Result<()> {
    for mut f in store::read_lines::<AgentFact>(&dir.join(AGENT_FACTS))? {
        f.system_id = system.map(str::to_string);
        inner.put_agent_fact((host.to_string(), system.map(str::to_string)), f);
    }
    Ok(())
}

/// A short single-line text an agent gave (a name, a session): trimmed, without control characters, at most `max`
/// characters.
pub(crate) fn short_text(what: &'static str, s: &str, max: usize) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > max || t.chars().any(char::is_control) {
        return Err(Error::Invalid { what, value: t.chars().take(80).collect(), reason: "must be a short single line" });
    }
    Ok(t.to_string())
}

/// The knowledge base under one data root. Safe to share between threads; one instance per root per machine (a
/// second process gets [`Error::Locked`]).
///
/// Layout under the root (version 2; the same root as `partnerit-beads` may be used: the file names do not collide):
///
/// ```text
/// kb.lock                                            the process lock
/// layout.json                                        the layout version, {"version": 2}
/// changes.jsonl                                      the change list
/// hosts/<host-uuid>/facts.jsonl, ARCHITECTURE.md     the host's facts and runs, and the host's document, always here
/// hosts/<host-uuid>/notes.jsonl                      unplaced notes: written while the host had no system
/// hosts/<host-uuid>/agent-facts.jsonl                the facts agents recorded about the host
/// systems/<system-uuid>/notes.jsonl, ARCHITECTURE.md the system's own notes and its document
/// systems/<system-uuid>/hosts/<host-uuid>/notes.jsonl  the notes of the placement (host, system)
/// systems/<system-uuid>/hosts/<host-uuid>/agent-facts.jsonl  the agents' facts of the placement
/// areas/<area-id>/ARCHITECTURE.md, notes.jsonl       what the systems of an area share
/// ```
///
/// A host may belong to several systems. The knowledge base keeps no copy of where a host is: the caller's
/// [`Catalog`] gives the placements (from the registry, `partnerit-systems`). Facts belong to the host and never move. A
/// note belongs to a system, to a placement, or is unplaced; a system's document shows its own notes and the notes of
/// its current hosts in that system, never notes of another system. The notes of a placement the host has left stay
/// where they are, unshown, and show again when it comes back. When a host gets its first system, the caller moves
/// its unplaced notes there with [`Kb::assign_host`], recorded as `host_placed`.
///
/// An older layout is migrated when the root is opened (see `layout.rs`).
pub struct Kb {
    root: PathBuf,
    inner: Mutex<Inner>,
    clock: Clock,
    _lock: File,
}

pub(crate) fn rfc3339(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second(), t.millisecond())
}

pub(crate) fn new_uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the system random generator");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn is_uuid(s: &str) -> bool {
    check_uuid("", s).is_ok_and(|l| l == s)
}

/// The host's own directory: its facts, its document and its unplaced notes.
pub(crate) fn host_dir(root: &Path, host: &str) -> PathBuf {
    root.join("hosts").join(host)
}

/// Where the notes of the placement (host, system) are.
pub(crate) fn placement_dir(root: &Path, host: &str, system: &str) -> PathBuf {
    root.join("systems").join(system).join("hosts").join(host)
}

/// The directory of a note file: the placement's, the host's own (unplaced), the system's or the area's.
pub(crate) fn notes_dir(root: &Path, target: &Target, system: Option<&str>) -> PathBuf {
    match (target, system) {
        (Target::Host(h), Some(s)) => placement_dir(root, h, s),
        (Target::Host(h), None) => host_dir(root, h),
        (Target::System(s), _) => root.join("systems").join(s),
        (Target::Area(a), _) => root.join("areas").join(a),
    }
}

/// The notes of a file with the system they belong to filled in: the current version of each, the deleted ones put
/// into `deleted`.
fn read_notes(path: &Path, system: Option<&str>, deleted: &mut BTreeMap<String, Note>) -> Result<Vec<Note>> {
    let mut notes = crate::notes::current(store::read_lines::<Note>(path)?);
    for n in &mut notes {
        n.system_id = system.map(str::to_string);
    }
    let (live, gone): (Vec<Note>, Vec<Note>) = notes.into_iter().partition(|n| n.deleted_at.is_none());
    deleted.extend(gone.into_iter().map(|n| (n.id.clone(), n)));
    Ok(live)
}

/// Control characters become `_`; the key is cut to [`MAX_KEY_BYTES`] at a character boundary.
pub(crate) fn clean_key(key: &str) -> String {
    let mut k: String = key.trim().chars().map(|c| if c.is_control() { '_' } else { c }).collect();
    if k.len() > MAX_KEY_BYTES {
        let mut end = MAX_KEY_BYTES;
        while !k.is_char_boundary(end) {
            end -= 1;
        }
        k.truncate(end);
    }
    k
}

pub(crate) fn line<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("the record serialises")
}

/// `name: value` as one line, for the check for secrets: `config[db_password]` names `db_password`, `a.password` names `password`.
pub fn named_value(name: &str, value: &str) -> String {
    let n = name.trim().trim_end_matches(']');
    let n = n.rsplit(['[', ']']).next().unwrap_or(n);
    let n = n.trim_start_matches('.');
    let words: String = n.rsplit('.').next().unwrap_or(n).split_whitespace().collect::<Vec<_>>().join("_");
    format!("{words}: {value}")
}

impl Kb {
    /// Opens the knowledge base in `root` (creating it), taking the process lock and reading every file.
    pub fn open(root: &Path) -> Result<Kb> {
        Self::open_with_clock(root, Arc::new(OffsetDateTime::now_utc))
    }

    /// As [`Kb::open`] with an injected clock (tests).
    pub fn open_with_clock(root: &Path, clock: Arc<dyn Fn() -> OffsetDateTime + Send + Sync>) -> Result<Kb> {
        let lock = store::lock(root)?;
        crate::layout::migrate(root)?;
        let mut inner = Inner::default();
        let put = |inner: &mut Inner, document_id: String, system: Option<&str>, notes: Vec<Note>| {
            if !notes.is_empty() {
                inner.notes.insert((document_id, system.map(str::to_string)), notes);
            }
        };
        let mut histories: Vec<(String, Vec<Record>)> = Vec::new();
        for (h, dir) in store::subdirs(&root.join("hosts"), is_uuid)? {
            let mut hs = HostState::default();
            let records = store::read_lines::<Record>(&dir.join(FACTS))?;
            hs.records = records.len();
            for r in &records {
                match r.clone() {
                    Record::Fact(f) => {
                        hs.gone.remove(&f.key);
                        hs.current.insert(f.key.clone(), f);
                    }
                    Record::Gone(g) => {
                        if hs.current.get(&g.key).is_some_and(|f| f.id == g.fact_id) {
                            if let Some(f) = hs.current.remove(&g.key) {
                                hs.gone.insert(g.key.clone(), (f, g.gone_at.clone()));
                            }
                        }
                    }
                    Record::Run(r) => {
                        hs.runs.insert(r.collector.clone(), r);
                    }
                }
            }
            histories.push((h.clone(), records));
            if !hs.current.is_empty() || !hs.runs.is_empty() || !hs.gone.is_empty() {
                inner.hosts.insert(h.clone(), hs);
            }
            let notes = read_notes(&dir.join(NOTES), None, &mut inner.deleted_notes)?;
            put(&mut inner, format!("host:{h}"), None, notes);
            read_agent_facts(&mut inner, &dir, &h, None)?;
        }
        for (s, sdir) in store::subdirs(&root.join("systems"), is_uuid)? {
            let notes = read_notes(&sdir.join(NOTES), Some(&s), &mut inner.deleted_notes)?;
            put(&mut inner, format!("system:{s}"), Some(&s), notes);
            for (h, hdir) in store::subdirs(&sdir.join("hosts"), is_uuid)? {
                let notes = read_notes(&hdir.join(NOTES), Some(&s), &mut inner.deleted_notes)?;
            put(&mut inner, format!("host:{h}"), Some(&s), notes);
                read_agent_facts(&mut inner, &hdir, &h, Some(&s))?;
            }
        }
        for (a, adir) in store::subdirs(&root.join("areas"), |n| check_area(n).is_ok())? {
            let notes = read_notes(&adir.join(NOTES), None, &mut inner.deleted_notes)?;
            put(&mut inner, format!("area:{a}"), None, notes);
        }
        // A move of unplaced notes into a system that stopped after the notes were appended to the placement and
        // before the unplaced file was removed leaves both copies: the placed one counts. The next
        // [`Kb::assign_host`] removes the leftover file.
        let placed: BTreeSet<String> =
            inner.notes.iter().filter(|((d, s), _)| d.starts_with("host:") && s.is_some()).flat_map(|(_, v)| v.iter().map(|n| n.id.clone())).collect();
        for ((d, s), v) in inner.notes.iter_mut() {
            if d.starts_with("host:") && s.is_none() {
                v.retain(|n| !placed.contains(&n.id));
            }
        }
        // The same for a note that was deleted in its placement.
        let gone: BTreeSet<String> = inner.deleted_notes.keys().cloned().collect();
        for v in inner.notes.values_mut() {
            v.retain(|n| !gone.contains(&n.id));
        }
        inner.notes.retain(|_, v| !v.is_empty());
        let changes = store::read_lines::<Change>(&root.join(CHANGES))?;
        inner.last_seq = changes.last().map_or(0, |c| c.seq);
        let missing = crate::history::unsynced_events(&histories, &changes);
        drop(histories);
        let kb = Kb { root: root.to_path_buf(), inner: Mutex::new(inner), clock, _lock: lock };
        kb.finish_open(missing)?;
        Ok(kb)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn now(&self) -> String {
        rfc3339((self.clock)())
    }

    /// Appends changes with the next sequence numbers; the counter moves only when the write succeeded.
    pub(crate) fn push_changes(&self, inner: &mut Inner, at: &str, events: Vec<(String, ChangeEvent)>) -> Result<()> {
        let changes: Vec<Change> = events
            .into_iter()
            .enumerate()
            .map(|(i, (system_id, event))| Change { seq: inner.last_seq + 1 + i as u64, at: at.to_string(), system_id, event })
            .collect();
        let lines: Vec<String> = changes.iter().map(line).collect();
        store::append_lines(&self.root.join(CHANGES), &lines)?;
        inner.last_seq += changes.len() as u64;
        Ok(())
    }

    /// The host got a system in the registry: its unplaced notes (written while it had none) move into the placement
    /// (host, `system`), and the move is recorded as `host_placed` (from no system). Returns whether any note moved.
    ///
    /// The caller calls it when the host gets its first system; the notes do not move again. With no unplaced notes
    /// it does nothing (it only removes a leftover file of an interrupted move). A move is: the notes the placement does
    /// not have yet are appended to its file in one write, then the unplaced file is removed; a crash in between leaves
    /// both copies, which the next open counts once and the next call finishes.
    pub fn assign_host(&self, host: &str, system: &str) -> Result<bool> {
        let host = check_uuid("host identifier", host)?;
        let system = check_uuid("system identifier", system)?;
        let mut inner = self.lock();
        let document_id = format!("host:{host}");
        let src = host_dir(&self.root, &host).join(NOTES);
        let unplaced = inner.notes.get(&(document_id.clone(), None)).cloned().unwrap_or_default();
        if unplaced.is_empty() {
            if src.exists() {
                store::remove_file(&src)?;
            }
            return Ok(false);
        }
        let key = (document_id.clone(), Some(system.clone()));
        let have: BTreeSet<String> = inner.notes.get(&key).map(|v| v.iter().map(|n| n.id.clone()).collect()).unwrap_or_default();
        let moved: Vec<Note> = unplaced.into_iter().filter(|n| !have.contains(&n.id)).map(|n| Note { system_id: Some(system.clone()), ..n }).collect();
        let lines: Vec<String> = moved.iter().map(line).collect();
        store::append_lines(&placement_dir(&self.root, &host, &system).join(NOTES), &lines)?;
        store::remove_file(&src)?;
        inner.notes.remove(&(document_id.clone(), None));
        inner.notes.entry(key).or_default().extend(moved);
        let now = self.now();
        let ev = ChangeEvent::HostPlaced { document_id, host_id: host.clone(), from_system_id: UNASSIGNED_SYSTEM_ID.to_string() };
        self.push_changes(&mut inner, &now, vec![(system, ev)])?;
        Ok(true)
    }

    /// The host moves from system `from` to system `to` in the registry: its notes of the placement (host, `from`) move to
    /// the placement (host, `to`), with the same identifiers, and the move is recorded as `host_placed` (from `from`).
    /// Returns how many notes moved. The facts stay with the host (they are the host's own) and so do the agents'
    /// facts of the placement; the host's placement in any other system is not touched.
    ///
    /// A move is: the notes the placement does not have yet are appended to its file in one write, then the source file is
    /// removed; a crash in between leaves both copies, which the next open counts once and the next call finishes. With no
    /// notes it does nothing (it only removes a leftover file of an interrupted move), so a call can be repeated.
    pub fn move_host_notes(&self, host: &str, from: &str, to: &str) -> Result<usize> {
        let host = check_uuid("host identifier", host)?;
        let from = check_uuid("system identifier", from)?;
        let to = check_uuid("system identifier", to)?;
        if from == to {
            return Ok(0);
        }
        let mut inner = self.lock();
        let document_id = format!("host:{host}");
        let src = placement_dir(&self.root, &host, &from).join(NOTES);
        let key_from = (document_id.clone(), Some(from.clone()));
        let key_to = (document_id.clone(), Some(to.clone()));
        let notes = inner.notes.get(&key_from).cloned().unwrap_or_default();
        if notes.is_empty() {
            if src.exists() {
                store::remove_file(&src)?;
            }
            return Ok(0);
        }
        let have: BTreeSet<String> = inner.notes.get(&key_to).map(|v| v.iter().map(|n| n.id.clone()).collect()).unwrap_or_default();
        let moved: Vec<Note> = notes.into_iter().filter(|n| !have.contains(&n.id)).map(|n| Note { system_id: Some(to.clone()), ..n }).collect();
        let lines: Vec<String> = moved.iter().map(line).collect();
        let count = moved.len();
        store::append_lines(&placement_dir(&self.root, &host, &to).join(NOTES), &lines)?;
        store::remove_file(&src)?;
        inner.notes.remove(&key_from);
        inner.notes.entry(key_to).or_default().extend(moved);
        let now = self.now();
        let ev = ChangeEvent::HostPlaced { document_id, host_id: host, from_system_id: from };
        self.push_changes(&mut inner, &now, vec![(to, ev)])?;
        Ok(count)
    }

    /// Parses the output of one run and records it for `host` (see [`Kb::record`]).
    pub fn record_run(&self, host: &str, run: &CollectorRun, collected_at: Option<OffsetDateTime>) -> Result<RunOutcome> {
        if collector(&run.collector).is_none() {
            return Err(Error::UnknownCollector(run.collector.chars().take(80).collect()));
        }
        let parsed = parse(&run.collector, &run.output, run.exit_code);
        self.record(host, &parsed, run.exit_code, collected_at)
    }

    /// Records a parse result for `host` in the host's own `facts.jsonl` (whatever systems it belongs to: facts belong
    /// to the machine). `collected_at` defaults to now. The fact changes carry no system (the nil `system_id`).
    ///
    /// Every key and value passes the secret detector again before it is written (the parse result may come from
    /// anywhere): a hit is stored as its marker and returned in [`RunOutcome::secrets`]. A value equal to the current
    /// one appends nothing; a new value appends a fact that supersedes the old one; a complete run marks the keys of
    /// its collector it no longer reports as gone. One run is one append to the host's `facts.jsonl`.
    pub fn record(&self, host: &str, parsed: &ParseResult, exit_code: Option<i32>, collected_at: Option<OffsetDateTime>) -> Result<RunOutcome> {
        self.record_covering(host, parsed, exit_code, collected_at, &|_| parsed.complete)
    }

    /// [`Kb::record`] for a run that looked at a part of the record: a key of the collector that is no longer reported is
    /// gone only when `covered` says that this run looked at its place and saw all of it. A collection of a cluster reads
    /// the namespaces of one system, or finds one of several unreadable; the others keep their facts.
    /// `parsed.complete` then says whether the run saw everything, which decides only how fresh the facts count as.
    pub fn record_covering(&self, host: &str, parsed: &ParseResult, exit_code: Option<i32>, collected_at: Option<OffsetDateTime>, covered: &dyn Fn(&str) -> bool) -> Result<RunOutcome> {
        let host = check_uuid("host identifier", host)?;
        let (collector_id, collector_command) = definition(&parsed.collector).ok_or_else(|| Error::UnknownCollector(parsed.collector.chars().take(80).collect()))?;
        let at = collected_at.map(rfc3339).unwrap_or_else(|| self.now());
        let now = self.now();

        // Clean, redact and bound every value before anything is compared or written.
        let mut ctx = RedactionContext::new();
        let mut secrets = parsed.secrets.clone();
        let mut seen: BTreeMap<String, (Value, Confidence)> = BTreeMap::new();
        let mut truncated_values = 0;
        for f in &parsed.facts {
            let mut key = clean_key(&f.key);
            let r = ctx.redact(&key);
            if !r.hits.is_empty() {
                key = r.text;
                cut(&mut key, MAX_KEY_BYTES);
                secrets.extend(r.hits.iter().map(|h| SecretHit::of(h, Some(key.clone()))));
            }
            if key.is_empty() {
                continue;
            }
            let mut value = f.value.clone();
            for s in value.strings_mut() {
                let r = ctx.redact(s);
                if !r.hits.is_empty() {
                    *s = r.text;
                    secrets.extend(r.hits.iter().map(|h| SecretHit::of(h, Some(key.clone()))));
                }
            }
            if value.bound() {
                truncated_values += 1;
            }
            seen.insert(key, (value, f.confidence));
        }
        let mut uniq = BTreeSet::new();
        secrets.retain(|s| uniq.insert((s.rule.clone(), s.key.clone())));

        let mut inner = self.lock();
        let mut events = Vec::new();
        let hs = inner.hosts.get(&host).cloned().unwrap_or_default();
        let system_id = UNASSIGNED_SYSTEM_ID.to_string();
        let mut out = RunOutcome { collector: collector_id.to_string(), complete: parsed.complete, truncated_values, secrets, unparsed: parsed.unparsed.clone(), ..RunOutcome::default() };
        let mut new_facts = Vec::new();
        let mut new_keys = 0;
        for (key, (value, confidence)) in &seen {
            let supersedes = match hs.current.get(key) {
                // A way in that another core reported and this one now reads itself is written again: it counts as read only
                // when it was read here.
                Some(cur) if cur.value == *value && cur.confidence == *confidence && cur.collector == collector_id && !(cur.origin.is_some() && access::is_access_key(key)) => {
                    out.unchanged += 1;
                    continue;
                }
                Some(cur) => Some(cur.id.clone()),
                None => {
                    if hs.current.len() + new_keys >= MAX_CURRENT_FACTS_PER_HOST {
                        out.dropped_over_limit += 1;
                        continue;
                    }
                    new_keys += 1;
                    None
                }
            };
            if supersedes.is_some() {
                out.superseded += 1;
            } else {
                out.added += 1;
            }
            new_facts.push(Fact {
                id: new_uuid(),
                host_id: host.clone(),
                key: key.clone(),
                value: value.clone(),
                collector: collector_id.to_string(),
                command: collector_command.to_string(),
                collected_at: at.clone(),
                confidence: *confidence,
                supersedes,
                origin: None,
            });
        }
        let mut gone = Vec::new();
        for (key, cur) in &hs.current {
            if cur.collector == collector_id && !seen.contains_key(key) && covered(key) {
                gone.push(Gone { host_id: host.clone(), key: key.clone(), fact_id: cur.id.clone(), collector: collector_id.to_string(), gone_at: at.clone() });
            }
        }
        out.gone = gone.len();
        let run = Run {
            host_id: host.clone(),
            collector: collector_id.to_string(),
            command: collector_command.to_string(),
            collected_at: at.clone(),
            exit_code,
            complete: parsed.complete,
            reported: seen.len(),
        };
        let mut lines: Vec<String> = new_facts.iter().cloned().map(Record::Fact).map(|r| line(&r)).collect();
        lines.extend(gone.iter().cloned().map(Record::Gone).map(|r| line(&r)));
        lines.push(line(&Record::Run(run.clone())));
        store::append_lines(&host_dir(&self.root, &host).join(FACTS), &lines)?;

        let state = inner.hosts.entry(host.clone()).or_default();
        state.records += lines.len();
        for f in &new_facts {
            state.gone.remove(&f.key);
            state.current.insert(f.key.clone(), f.clone());
        }
        for g in &gone {
            if let Some(f) = state.current.remove(&g.key) {
                state.gone.insert(g.key.clone(), (f, g.gone_at.clone()));
            }
        }
        state.runs.insert(run.collector.clone(), run);
        for f in new_facts {
            let ev = match f.supersedes.clone() {
                Some(old) => ChangeEvent::FactSuperseded { fact_id: f.id.clone(), host_id: host.clone(), supersedes: old, fact: f },
                None => ChangeEvent::FactAdded { fact_id: f.id.clone(), host_id: host.clone(), fact: f },
            };
            events.push((system_id.clone(), ev));
        }
        for g in gone {
            events.push((system_id.clone(), ChangeEvent::FactGone { fact_id: g.fact_id, host_id: g.host_id, key: g.key, collector: g.collector, gone_at: g.gone_at }));
        }
        // The facts are on disk, the changes are not yet: a failure here leaves facts the next open repairs.
        inner.changes_pending = true;
        self.push_changes(&mut inner, &now, events)?;
        inner.changes_pending = false;
        // The run is recorded; a failed compaction is not its failure, and is tried again when due.
        let _ = self.compact_if_due(&mut inner, &host);
        Ok(out)
    }

    /// Adds a note to the document of `target`. For a host, `system` names the placement the note belongs to (the
    /// caller checks that the host is in that system), and `None` makes an unplaced note; for a system it must be
    /// `None` or the system itself, for an area `None`. Refused, with nothing stored, when the text, the basis, the
    /// author or a reference matches a secret rule ([`Error::SecretInNote`] names the rule, never the text).
    pub fn add_note(&self, target: &Target, system: Option<&str>, input: &NoteInput) -> Result<Note> {
        let target = self.checked_target(target)?;
        let system = system.map(|s| check_uuid("system identifier", s)).transpose()?;
        let system = match (&target, system) {
            (Target::Host(_), s) => s,
            (Target::System(t), None) => Some(t.clone()),
            (Target::System(t), Some(s)) if s == *t => Some(s),
            (Target::System(_), Some(_)) => return Err(invalid("note system", "", "a system's note belongs to that system")),
            (Target::Area(_), None) => None,
            (Target::Area(_), Some(_)) => return Err(invalid("note system", "", "an area's note belongs to no system")),
        };
        let crate::notes::Checked { text, basis, author, refs } = crate::notes::check(input)?;
        let mut inner = self.lock();
        let now = self.now();
        let document_id = target.document_id();
        let dir = notes_dir(&self.root, &target, system.as_deref());
        let system_id = system.clone().unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
        let note = Note {
            id: new_uuid(),
            document_id: document_id.clone(),
            kind: input.kind,
            text,
            basis,
            author,
            created_at: now.clone(),
            refs,
            origin: None,
            revision: 0,
            edited_at: None,
            deleted_at: None,
            deleted_by: None,
            deleted_why: None,
            system_id: system.clone(),
        };
        store::append_lines(&dir.join(NOTES), &[line(&note)])?;
        inner.notes.entry((document_id.clone(), system)).or_default().push(note.clone());
        self.push_changes(&mut inner, &now, vec![(system_id, ChangeEvent::NoteAdded { document_id, note_id: note.id.clone(), note: note.clone() })])?;
        Ok(note)
    }

    /// Records a fact an agent learned about `host` while it worked: of the host in every system (`system` `None`), or
    /// of the placement (host, `system`) (the caller checks that the host is in that system). Kept beside the
    /// collectors' facts, in `agent-facts.jsonl` of the host or of the placement, never mixed with them: the
    /// collectors' fact of the same key wins for display (see [`AgentFactOutcome::collected`]).
    ///
    /// The value is one line of text, cut to [`MAX_TEXT_BYTES`]. A value equal to the current agent's fact of the key and
    /// place appends nothing. Refused, with nothing stored, when the name, the key, the value, the basis, the session or
    /// the author matches a secret rule ([`Error::SecretInFact`] names the rule, never the text).
    pub fn add_agent_fact(&self, host: &str, system: Option<&str>, input: &AgentFactInput) -> Result<AgentFactOutcome> {
        let host = check_uuid("host identifier", host)?;
        let system = system.map(|s| check_uuid("system identifier", s)).transpose()?;
        let name = input.name.as_deref().map(str::trim).filter(|n| !n.is_empty()).map(|n| short_text("fact name", n, 200)).transpose()?;
        let key = match input.key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(k) => clean_key(k),
            None => match &name {
                Some(n) => clean_key(&format!("{}[{}]", input.subject.as_str(), n.replace(['[', ']'], "_"))),
                None => input.subject.as_str().to_string(),
            },
        };
        if key.is_empty() {
            return Err(invalid("fact key", "", "must not be empty"));
        }
        let mut value = input.value.trim().replace(['\r', '\n'], " ");
        if value.is_empty() {
            return Err(invalid("fact value", "", "must not be empty"));
        }
        let basis = input.basis.trim();
        if basis.is_empty() {
            return Err(invalid("fact basis", basis, "must say how it was learned"));
        }
        if json_bytes(basis) > NOTE_ITEM_BYTES {
            return Err(crate::notes::too_big("fact basis", json_bytes(basis)));
        }
        if !is_channel_name(&input.protocol) {
            return Err(invalid("fact protocol", &input.protocol, "must be a channel name: lowercase letters, digits and '-', at most 32 bytes"));
        }
        let session = input.session.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| short_text("fact session", s, 100)).transpose()?;
        let author = short_text("fact author", &input.author, 100)?;
        if author.starts_with(PERSON_AUTHOR_PREFIX) {
            return Err(invalid("fact author", &author, "the prefix `user:` belongs to the person, whose facts the window writes"));
        }
        // A password of no known form is told by its name, which stands in another field.
        let named: Vec<String> = [key.as_str()].into_iter().chain(name.as_deref()).map(|n| named_value(n, &value)).collect();
        for part in [key.as_str(), value.as_str(), basis, author.as_str()].into_iter().chain(named.iter().map(String::as_str)).chain(name.as_deref()).chain(session.as_deref()) {
            if let Some(hit) = partnerit_secrets::scan(part).first() {
                return Err(Error::SecretInFact { rule: hit.rule().id().to_string() });
            }
        }
        // A way into a host has its own key family and value types (port as an integer, a reduced URL): see `access`.
        let (value, truncated) = match access::check_fact(&key, &Value::Text(value.clone()), Writer::Agent)? {
            Some(v) => (v, false),
            None => {
                let truncated = cut(&mut value, MAX_TEXT_BYTES);
                (Value::Text(value), truncated)
            }
        };
        let fact = NewAgentFact { host, system, subject: input.subject, key, value, basis: basis.to_string(), protocol: input.protocol.clone(), session, author, truncated };
        self.store_agent_fact(fact)
    }

    /// Records a fact the person wrote about `host` (the window's command, never a tool): author `user:<label>`,
    /// channel `other`, kept beside the agents' facts of the same key without replacing them, and displayed in
    /// preference to every other source (see [`crate::AccessEntry`]). `label` is the person's account label. The value
    /// is checked like an agent's: a secret is refused, and a key of the family `access.*` must have its shape and its
    /// value types.
    pub fn add_person_fact(&self, host: &str, input: &PersonFactInput) -> Result<AgentFactOutcome> {
        let host = check_uuid("host identifier", host)?;
        let key = clean_key(&input.key);
        if key.is_empty() {
            return Err(invalid("fact key", "", "must not be empty"));
        }
        let basis = input.basis.trim();
        if basis.is_empty() {
            return Err(invalid("fact basis", basis, "must say how it was learned"));
        }
        if json_bytes(basis) > NOTE_ITEM_BYTES {
            return Err(crate::notes::too_big("fact basis", json_bytes(basis)));
        }
        let label = short_text("person label", &input.label, 90)?;
        let author = format!("{PERSON_AUTHOR_PREFIX}{label}");
        let mut value = input.value.clone();
        for part in [key.as_str(), basis, author.as_str()] {
            secret_check(part)?;
        }
        let mut truncated = false;
        match access::check_fact(&key, &value, Writer::Person)? {
            Some(v) => value = v,
            None => {
                for s in value.strings_mut() {
                    secret_check(s)?;
                }
                truncated = value.bound();
            }
        }
        let fact = NewAgentFact { host, system: None, subject: Subject::Network, key, value, basis: basis.to_string(), protocol: "other".to_string(), session: None, author, truncated };
        self.store_agent_fact(fact)
    }

    /// Appends one agent's or person's fact, whose parts are checked, and returns what was stored.
    fn store_agent_fact(&self, f: NewAgentFact) -> Result<AgentFactOutcome> {
        let NewAgentFact { host, system, subject, key, value, basis, protocol, session, author, truncated } = f;
        let slot = fact_slot(&key, &author, false);
        let mut inner = self.lock();
        let collected = inner.hosts.get(&host).and_then(|h| h.current.get(&key)).cloned();
        let place = (host.clone(), system.clone());
        let current = inner.agent_facts.get(&place).and_then(|m| m.get(&slot)).cloned();
        if let Some(cur) = &current {
            if cur.value == value {
                return Ok(AgentFactOutcome { fact: cur.clone(), unchanged: true, truncated, collected });
            }
        }
        let now = self.now();
        // After a retraction the new fact brings the key back, so it must be the later statement of the two everywhere.
        let retraction = inner.retracted_facts.get(&place).and_then(|m| m.get(&slot)).cloned();
        let recorded_at = retraction.as_ref().map_or_else(|| now.clone(), |r| crate::retract::later(&now, &r.recorded_at));
        let fact = AgentFact {
            id: new_uuid(),
            host_id: host.clone(),
            subject,
            key: key.clone(),
            value,
            basis,
            protocol,
            session,
            author,
            recorded_at,
            supersedes: current.or(retraction).map(|c| c.id),
            system_id: system.clone(),
            origin: None,
            retracted: false,
        };
        let dir = match &system {
            Some(s) => placement_dir(&self.root, &host, s),
            None => host_dir(&self.root, &host),
        };
        store::append_lines(&dir.join(AGENT_FACTS), &[line(&fact)])?;
        inner.put_agent_fact(place, fact.clone());
        let system_id = system.unwrap_or_else(|| UNASSIGNED_SYSTEM_ID.to_string());
        self.push_changes(&mut inner, &now, vec![(system_id, ChangeEvent::AgentFactAdded { fact_id: fact.id.clone(), host_id: host, fact: fact.clone() })])?;
        Ok(AgentFactOutcome { fact, unchanged: false, truncated, collected })
    }

    /// The agents' current facts of a host shown with `systems` (its current systems): its own, then those of each
    /// placement, each carrying its [`AgentFact::system_id`]. Facts of a system the host has left are not among them.
    pub fn agent_facts(&self, host: &str, systems: &[String]) -> Vec<AgentFact> {
        let host = host.to_ascii_lowercase();
        let systems: Vec<String> = systems.iter().map(|s| s.to_ascii_lowercase()).collect();
        self.lock().agent_facts_of(&host, &systems).into_iter().cloned().collect()
    }

    /// Identifiers in canonical form.
    pub(crate) fn checked_target(&self, target: &Target) -> Result<Target> {
        match target {
            Target::System(s) => Target::system(s),
            Target::Host(h) => Target::host(h),
            Target::Area(a) => Target::area(a),
        }
    }

    /// Where the document of `target` is written.
    pub fn document_path(&self, target: &Target) -> Result<PathBuf> {
        let target = self.checked_target(target)?;
        Ok(match &target {
            Target::System(s) => self.root.join("systems").join(s).join(DOCUMENT),
            Target::Host(h) => host_dir(&self.root, h).join(DOCUMENT),
            Target::Area(a) => self.root.join("areas").join(a).join(DOCUMENT),
        })
    }

    /// The document of `target` as written by [`Kb::write_document`], or `None` when it was never written. The text
    /// is read as it is (invalid UTF-8 is replaced); the caller decides what may be shown.
    pub fn read_document(&self, target: &Target) -> Result<Option<StoredDocument>> {
        let path = self.document_path(target)?;
        let io = |source| Error::Io { path: path.clone(), source };
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let modified = std::fs::metadata(&path).and_then(|m| m.modified()).map_err(io)?;
        Ok(Some(StoredDocument {
            sha256: sha256_hex(&bytes),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            generated_at: rfc3339(OffsetDateTime::from(modified)),
            path,
        }))
    }

    /// Renders the document of `target` (see [`crate::render`]).
    pub fn render<'a>(&self, target: &Target, catalog: impl Into<Sight<'a>>) -> Result<String> {
        let target = self.checked_target(target)?;
        Ok(crate::render::render(&self.lock(), &target, catalog.into()))
    }

    /// Whether a fact of the record with this key is one the reader may see: not of a namespace, a region or an account that
    /// belongs to systems outside the catalogue.
    pub fn shows_key<'a>(&self, catalog: impl Into<Sight<'a>>, host: &str, key: &str) -> bool {
        crate::scope::shows_key(&self.lock(), catalog.into(), &host.to_ascii_lowercase(), key)
    }

    /// The collected and the agents' current facts of a host as a reader with limits sees them, and the text of the
    /// record's own document uses: without the namespaces and regions of systems that are not in the catalogue.
    pub fn facts_seen<'a>(&self, catalog: impl Into<Sight<'a>>, host: &str) -> (Vec<Fact>, Vec<AgentFact>) {
        let (catalog, host) = (catalog.into(), host.to_ascii_lowercase());
        let target = Target::Host(host.clone());
        let inner = self.lock();
        let collected = crate::scope::state_in(&inner, catalog, &target, &host).current.values().cloned().collect();
        let agent = crate::scope::agent_facts_in(&inner, catalog, &target, &host, catalog.systems_of(&host)).into_iter().cloned().collect();
        (collected, agent)
    }

    /// Renders the document and writes it when its content changed, recording a `document_regenerated` change.
    pub fn write_document(&self, target: &Target, catalog: &Catalog) -> Result<DocumentWrite> {
        let target = self.checked_target(target)?;
        let path = self.document_path(&target)?;
        let mut inner = self.lock();
        let text = crate::render::render(&inner, &target, catalog.into());
        let sha256 = sha256_hex(text.as_bytes());
        if std::fs::read(&path).is_ok_and(|old| old == text.as_bytes()) {
            return Ok(DocumentWrite { path, sha256, changed: false });
        }
        store::write_atomic(&path, text.as_bytes(), Stage::Complete)?;
        // A host's document belongs to no one system (it shows the host's notes in each of them).
        let system_id = match &target {
            Target::System(s) => s.clone(),
            Target::Host(_) | Target::Area(_) => UNASSIGNED_SYSTEM_ID.to_string(),
        };
        let now = self.now();
        let ev = ChangeEvent::DocumentRegenerated { document_id: target.document_id(), sha256: sha256.clone(), bytes: text.len() };
        self.push_changes(&mut inner, &now, vec![(system_id, ev)])?;
        Ok(DocumentWrite { path, sha256, changed: true })
    }

    /// Searches facts, notes and names (see [`crate::search`]): the best `limit` hits (at most
    /// [`crate::MAX_SEARCH_LIMIT`]) and the number of all matches. Scope identifiers are compared in lower case.
    pub fn search<'a>(&self, query: &str, scope: &crate::Scope, catalog: impl Into<Sight<'a>>, limit: usize) -> (Vec<crate::SearchHit>, usize) {
        let scope = match scope {
            crate::Scope::All => crate::Scope::All,
            crate::Scope::System(s) => crate::Scope::System(s.to_ascii_lowercase()),
            crate::Scope::Host(h) => crate::Scope::Host(h.to_ascii_lowercase()),
        };
        crate::search::search(&self.lock(), catalog.into(), query, &scope, limit)
    }

    /// A short English text about `target` for an agent that has just connected, at most `max_bytes` (at least
    /// 200); it says plainly when nothing is known yet.
    pub fn system_digest<'a>(&self, target: &Target, catalog: impl Into<Sight<'a>>, max_bytes: usize) -> Result<String> {
        let target = self.checked_target(target)?;
        Ok(crate::search::digest(&self.lock(), catalog.into(), &target, max_bytes))
    }

    /// The current facts of a host, by key.
    pub fn facts(&self, host: &str) -> Vec<Fact> {
        let host = host.to_ascii_lowercase();
        self.lock().hosts.get(&host).map(|h| h.current.values().cloned().collect()).unwrap_or_default()
    }

    /// The collected and the agents' current facts of a host as one of its systems shows them: of a record with a scope
    /// in that system (a cluster, a cloud account) only those of the scope, like the system's document ([`crate::scope`]).
    pub fn facts_in_system<'a>(&self, catalog: impl Into<Sight<'a>>, host: &str, system: &str) -> Result<(Vec<Fact>, Vec<AgentFact>)> {
        let (catalog, host, target) = (catalog.into(), host.to_ascii_lowercase(), Target::system(system)?);
        let Target::System(system) = &target else { return Ok(Default::default()) };
        let inner = self.lock();
        let collected = crate::scope::state_in(&inner, catalog, &target, &host).current.values().cloned().collect();
        let agent = crate::scope::agent_facts_in(&inner, catalog, &target, &host, std::slice::from_ref(system)).into_iter().cloned().collect();
        Ok((collected, agent))
    }

    /// The last run of each collector on a host.
    pub fn runs(&self, host: &str) -> Vec<Run> {
        let host = host.to_ascii_lowercase();
        self.lock().hosts.get(&host).map(|h| h.runs.values().cloned().collect()).unwrap_or_default()
    }

    /// Every stored note of a document, in every system (also of systems a host has left), oldest first; each
    /// carries its [`Note::system_id`].
    pub fn notes(&self, target: &Target) -> Vec<Note> {
        let Ok(t) = self.checked_target(target) else { return Vec::new() };
        let doc = t.document_id();
        let mut v: Vec<Note> = self.lock().notes.iter().filter(|((d, _), _)| *d == doc).flat_map(|(_, n)| n.iter().cloned()).collect();
        // Stable on the time: notes of one moment keep their file order.
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        v
    }

    /// The notes of a document in one system (`None`: a host's unplaced notes, or an area's), oldest first.
    pub fn notes_in(&self, target: &Target, system: Option<&str>) -> Vec<Note> {
        let Ok(t) = self.checked_target(target) else { return Vec::new() };
        let system = system.map(str::to_ascii_lowercase);
        let mut v = self.lock().notes_of(&t.document_id(), system.as_deref()).to_vec();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        v
    }

    /// The notes shown for a host: its notes in each of `systems` (its current systems) and its unplaced notes,
    /// oldest first. Notes of a system the host has left are not among them.
    pub fn host_notes(&self, host: &str, systems: &[String]) -> Vec<Note> {
        let host = host.to_ascii_lowercase();
        let systems: Vec<String> = systems.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut v: Vec<Note> = self.lock().host_notes(&host, &systems).into_iter().cloned().collect();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        v
    }

    /// The hosts the knowledge base has data for (facts, runs, agents' facts or notes in any system).
    pub fn hosts(&self) -> Vec<String> {
        let inner = self.lock();
        let mut ids: BTreeSet<String> = inner.hosts.keys().cloned().collect();
        ids.extend(inner.notes.keys().filter_map(|(d, _)| d.strip_prefix("host:").map(str::to_string)));
        ids.extend(inner.agent_facts.keys().map(|(h, _)| h.clone()));
        ids.into_iter().collect()
    }

    /// Removes everything the knowledge base holds of a system that was deleted from the registry: its directory
    /// (`systems/<s>/`: the generated `ARCHITECTURE.md`, the system's notes, and for each placement the notes and the
    /// agents' facts of the placement), and in the change list the content of its changes. Returns whether anything was
    /// there. Stays: the facts of the hosts (they belong to the hosts, which stay in the registry), the host's own
    /// notes and documents, and the changes of fact kinds.
    ///
    /// The change list is append-only with numbers without gaps, so a change that carried the system's content (a note,
    /// an agent's fact of a placement, the hash of a document, a placement) is rewritten in place as
    /// [`ChangeEvent::SystemPurged`], with its `seq`, `at` and `system_id`, and the file is replaced atomically. What
    /// the server already took in is removed by the server's own handling of the deletion. The call can be repeated: a
    /// crash after the list was rewritten and before the directory was removed is finished by the next call.
    pub fn delete_system(&self, system: &str) -> Result<bool> {
        let system = check_uuid("system identifier", system)?;
        let mut inner = self.lock();
        let path = self.root.join(CHANGES);
        let mut changes = store::read_lines::<Change>(&path)?;
        let mut rewrite = false;
        for c in changes.iter_mut().filter(|c| c.system_id == system) {
            if matches!(c.event, ChangeEvent::NoteAdded { .. } | ChangeEvent::NoteEdited { .. } | ChangeEvent::NoteDeleted { .. } | ChangeEvent::AgentFactAdded { .. } | ChangeEvent::DocumentRegenerated { .. } | ChangeEvent::HostPlaced { .. }) {
                c.event = ChangeEvent::SystemPurged { document_id: format!("system:{system}") };
                rewrite = true;
            }
        }
        if rewrite {
            let mut text = changes.iter().map(line).collect::<Vec<_>>().join("\n");
            text.push('\n');
            store::write_atomic(&path, text.as_bytes(), Stage::Complete)?;
        }
        let dir = self.root.join("systems").join(&system);
        let existed = dir.exists();
        if existed {
            std::fs::remove_dir_all(&dir).map_err(store::io(&dir))?;
        }
        let before = (inner.notes.len(), inner.agent_facts.len());
        let document = format!("system:{system}");
        inner.notes.retain(|(d, s), _| s.as_deref() != Some(system.as_str()) && d != &document);
        inner.deleted_notes.retain(|_, n| n.system_id.as_deref() != Some(system.as_str()) && n.document_id != document);
        inner.agent_facts.retain(|(_, s), _| s.as_deref() != Some(system.as_str()));
        inner.retracted_facts.retain(|(_, s), _| s.as_deref() != Some(system.as_str()));
        Ok(existed || rewrite || before != (inner.notes.len(), inner.agent_facts.len()))
    }

    /// What the knowledge base holds about a host now, in every place: also the notes and agents' facts of systems it has
    /// left, which no document shows.
    pub fn host_holdings(&self, host: &str) -> HostHoldings {
        let inner = self.lock();
        let document = format!("host:{host}");
        HostHoldings {
            facts: inner.hosts.get(host).map_or(0, |h| h.current.len()) + inner.agent_facts.iter().filter(|((h, _), _)| h == host).map(|(_, m)| m.len()).sum::<usize>(),
            notes: inner.notes.iter().filter(|((d, _), _)| *d == document).map(|(_, n)| n.len()).sum(),
        }
    }

    /// Removes what is known about a deleted host: its facts and their history, its ways in, its document, its notes and
    /// the agents' facts about it, also those of its placements, and their content in the change list (each change keeps
    /// its number, see [`ChangeEvent::HostPurged`]). The systems' own notes stay, also when they name the host. Returns
    /// what was held. Irreversible; the documents of its systems are the caller's to write again.
    ///
    /// The files go before the change list is rewritten: the next open writes the changes of facts that have none, so a
    /// crash in between must not leave the facts without their changes.
    pub fn delete_host(&self, host: &str) -> Result<HostHoldings> {
        let host = check_uuid("host identifier", host)?;
        let held = self.host_holdings(&host);
        let mut inner = self.lock();
        let mut dirs = vec![host_dir(&self.root, &host)];
        dirs.extend(store::subdirs(&self.root.join("systems"), is_uuid)?.into_iter().map(|(s, _)| placement_dir(&self.root, &host, &s)));
        for dir in dirs.iter().filter(|d| d.exists()) {
            std::fs::remove_dir_all(dir).map_err(store::io(dir))?;
        }
        let document = format!("host:{host}");
        inner.hosts.remove(&host);
        inner.agent_facts.retain(|(h, _), _| *h != host);
        inner.retracted_facts.retain(|(h, _), _| *h != host);
        inner.notes.retain(|(d, _), _| *d != document);
        inner.deleted_notes.retain(|_, n| n.document_id != document);

        let path = self.root.join(CHANGES);
        let mut changes = store::read_lines::<Change>(&path)?;
        let mut rewrite = false;
        for c in changes.iter_mut().filter(|c| c.event.host() == Some(host.as_str()) && !matches!(c.event, ChangeEvent::HostPurged { .. })) {
            c.event = ChangeEvent::HostPurged { document_id: document.clone() };
            rewrite = true;
        }
        if rewrite {
            let mut text = changes.iter().map(line).collect::<Vec<_>>().join("\n");
            text.push('\n');
            store::write_atomic(&path, text.as_bytes(), Stage::Complete)?;
        }
        Ok(held)
    }

    /// Changes with a sequence number above `seq` (0 gives all), oldest first.
    pub fn changes_since(&self, seq: u64) -> Result<Vec<Change>> {
        let _guard = self.lock();
        Ok(store::read_lines::<Change>(&self.root.join(CHANGES))?.into_iter().filter(|c| c.seq > seq).collect())
    }

    /// The number of the last change, 0 when there is none.
    pub fn last_change(&self) -> u64 {
        self.lock().last_seq
    }
}
