//! The download side of the registry: asking the server about a host just observed ([`lookup_host`]) and attaching
//! the local host to a system another station made ([`attach_host`]). Blocking; call it from a worker thread.
//!
//! [`lookup_host`] never blocks the work: without a token, without the server, or with any refusal it answers
//! [`Lookup::NotKnownNow`] with the reason, and the caller goes on as if nothing were known.
//!
//! [`attach_host`], in this order, so that a refusal leaves nothing half done:
//! 1. downloads the system's description (every page of facts, at most [`MAX_FACT_PAGES`], and the pages of notes and of
//!    agents' facts);
//! 2. checks it: the identifier is the one asked for and a UUID, the name has no secret (else nothing is stored), and
//!    the prefix/area/name rules of `partnerit-systems`. A host that is in other systems is not refused: it gets one more
//!    placement (a host belongs to any number of systems);
//! 3. adopts the system with the same UUID, name, prefix and area (`Registry::adopt_system`: an existing local system
//!    of that UUID is kept as it is; a local prefix used by another system refuses the attach);
//! 4. adds the placement (the host keeps its other systems; one it has already changes nothing);
//! 5. imports into the knowledge base the facts of the remote hosts that share a fingerprint with the local host (the
//!    same machine as the other station knows it) and the notes of the system's document and of those hosts'
//!    documents (`Kb::import`: every value checked like local input, secrets become markers, a note with a secret
//!    is refused, each item marked with its origin) and the facts agents recorded on any core about those hosts. The
//!    agents' facts keep their channel, session, author, basis and date, are marked as coming from another core, and
//!    the collectors' fact of the same key still wins for display. The facts go to the host, the system's notes to the system and the
//!    hosts' notes to the placement (host, system); the server sends only the notes of this system. Facts of the system's other hosts are not imported: this station
//!    has no host record for machines it never reached, and it would make one when it does (matching by fingerprint);
//! 6. regenerates the system's and the host's documents from the facts and notes. The server holds no document
//!    text (only hashes), and the document is a function of facts, notes and names, so it is rebuilt here.
//!
//! Nothing the import writes is added to the change list, so what is downloaded is never uploaded again.
//!
//! Repeating an attach, also to a system the host is in already, repeats the import and changes nothing (the adoption
//! finds the system, the placement is in place, the import skips known ids, the documents have the same bytes).

use std::time::Duration;

use partnerit_kb::{Catalog, Confidence, DocumentWrite, HostInfo, ImportReport, ImportSet, ImportedAccessDeletion, ImportedAgentFact, ImportedFact, ImportedNote, Kb, NoteDocument, NoteKind, SystemInfo, Target, Value};
use partnerit_sync::{DescriptionPages, LookupCluster, LookupRequest, RegistryClient, RemoteSystem, SystemDescription, TokenSource, TransportError, WireFingerprint, AGENT_FACTS_MAX_PAGE, LOOKUP_MAX_FINGERPRINTS, NOTES_MAX_PAGE};
use partnerit_systems::{Adoption, DeletedWorkspace, FingerprintKind, Host, Reach, RecordKind, Registry, System, SystemWorkspace, Workspace, WorkspaceDownload};
use serde::Serialize;

/// Timeout of one request of the download side.
pub const REMOTE_TIMEOUT: Duration = Duration::from_secs(8);
/// Pages of facts an attach downloads at most ([`partnerit_sync::FACTS_MAX_PAGE`] each).
pub const MAX_FACT_PAGES: u32 = 40;
/// Pages of notes an attach downloads at most ([`NOTES_MAX_PAGE`] each): the 20 000 notes that 40 pages of 500 held before.
pub const MAX_NOTE_PAGES: u32 = 1000;
/// Pages of agents' facts an attach downloads at most ([`AGENT_FACTS_MAX_PAGE`] each).
pub const MAX_AGENT_FACT_PAGES: u32 = 400;

/// What the server knows about a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Lookup {
    /// Systems of the organisation that hold a host with one of the fingerprints (checked: identifiers are UUIDs,
    /// names are free of secrets).
    Known { systems: Vec<Candidate> },
    /// The server knows no system with such a host (or the host has no fingerprint to ask with).
    Unknown,
    /// No answer now (offline, no token, refused, an unreadable answer); `reason` is English text for a log or a hint.
    NotKnownNow { reason: String },
}

/// One system the server proposes, with what makes a choice possible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub system_id: String,
    pub name: Option<String>,
    pub prefix: Option<String>,
    /// The system groups; an item that fails the area rule is left out.
    pub areas: Vec<String>,
    /// Another system of the organisation uses the same prefix (the same machine in several systems is not a collision).
    pub collision: bool,
    /// The local host has this system already: attaching repeats the import, so a host can be offered "add to a
    /// second system" for the others.
    pub placed: bool,
    /// The system exists in the local registry already.
    pub local: bool,
    pub hosts: Vec<CandidateHost>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateHost {
    pub host_id: String,
    pub machine_name: Option<String>,
    pub same_machine_name: Option<bool>,
    pub last_seen_at: Option<String>,
    pub last_seen_by_user: Option<String>,
    pub last_seen_by_device: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    /// No answer from the server now; nothing was changed.
    #[error("the server cannot be asked now: {0}")]
    NotKnownNow(String),
    #[error("the server knows no system {0}")]
    UnknownSystem(String),
    /// The system was deleted on the server (410). A local copy is not touched: the caller marks it
    /// ([`Registry::mark_deleted_on_server`]) and the person decides.
    #[error("the system {system} was deleted on the server")]
    DeletedOnServer { system: String, deleted_at: String },
    /// What the server sent failed a check; nothing was changed. The reason never repeats the offending text.
    #[error("the server's description was not accepted: {0}")]
    Invalid(String),
    #[error("unknown local host {0}")]
    UnknownHost(String),
    /// A refusal of the local registry (a prefix used by another local system).
    #[error(transparent)]
    Registry(#[from] partnerit_systems::Error),
    #[error(transparent)]
    Kb(#[from] partnerit_kb::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttachReport {
    pub system: System,
    /// The system was added to the local registry now (false: it was there already).
    pub created: bool,
    /// Fields of an existing local system that differ from the server's (`name`, `prefix`, `areas`); kept local.
    pub differs: Vec<&'static str>,
    /// The remote hosts taken as this machine (they share a fingerprint with it).
    pub matched_hosts: Vec<String>,
    /// Facts whose value has a shape the knowledge base does not hold (not imported).
    pub unreadable_values: usize,
    pub import: ImportReport,
    pub system_document: DocumentWrite,
    pub host_document: DocumentWrite,
}

fn kind_name(k: FingerprintKind) -> &'static str {
    match k {
        FingerprintKind::SshHostKey => "ssh-host-key",
        FingerprintKind::RdpCertificate => "rdp-certificate",
        FingerprintKind::K8sCluster => "k8s-cluster",
        FingerprintKind::CloudAccount => "cloud-account",
    }
}

fn is_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5 && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A name for display: short, without control characters, a secret replaced by its marker.
fn clean_name(s: Option<&str>) -> Option<String> {
    let t: String = s?.trim().chars().filter(|c| !c.is_control()).take(200).collect();
    if t.is_empty() {
        return None;
    }
    Some(if partnerit_secrets::scan(&t).is_empty() { t } else { partnerit_secrets::redact(&t).text })
}

/// Calls the server with the current token, and once more with a renewed one when it is refused as invalid.
fn with_token<T>(tokens: &dyn TokenSource, call: impl Fn(&str) -> Result<T, TransportError>) -> Result<T, Unanswered> {
    let token = tokens.access_token(false).map_err(Unanswered::NoToken)?;
    match call(&token) {
        Err(TransportError::Unauthorized { code }) if code == "invalid_token" => {
            let token = tokens.access_token(true).map_err(Unanswered::NoToken)?;
            call(&token).map_err(Unanswered::Server)
        }
        r => r.map_err(Unanswered::Server),
    }
}

/// Why [`with_token`] has no answer.
enum Unanswered {
    NoToken(String),
    Server(TransportError),
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unanswered::NoToken(reason) => f.write_str(reason),
            Unanswered::Server(e) => e.fmt(f),
        }
    }
}

/// The names of the local registry, for rendering a document (each checked for secrets).
pub fn catalog_of(registry: &Registry) -> Catalog {
    Catalog {
        systems: registry
            .systems()
            .into_iter()
            .map(|s| SystemInfo { id: s.id, name: clean_name(Some(&s.name)).unwrap_or_default(), role: None, areas: s.areas })
            .collect(),
        hosts: registry.hosts().into_iter().map(|h| HostInfo { name: clean_name(h.shown_name()), id: h.id, kind: h.kind, systems: h.systems, scopes: h.scopes }).collect(),
    }
}

/// Asks the server which systems hold a host with one of the fingerprints of `host`. See [`Lookup`].
pub fn lookup_host(client: &RegistryClient, tokens: &dyn TokenSource, registry: &Registry, host: &Host) -> Lookup {
    // A record is found by its fingerprints, which find only a record of their own kind (a cluster is never taken for a machine). A cluster
    // whose UID could not be read has none: it is asked about by its address and certificate authority together, and what the server
    // answers is a candidate. The name of a cluster or an account is a label and is not sent as evidence.
    let cluster = (host.fingerprints.is_empty() && host.kind == RecordKind::Cluster)
        .then(|| Some(LookupCluster { address: host.addresses.first()?.address.clone(), authority: host.authorities.first()?.clone() }))
        .flatten();
    if host.fingerprints.is_empty() && cluster.is_none() {
        return Lookup::Unknown;
    }
    let request = LookupRequest {
        v: 1,
        fingerprints: host.fingerprints.iter().take(LOOKUP_MAX_FINGERPRINTS).map(|f| WireFingerprint { kind: kind_name(f.kind).into(), value: f.value.clone(), algorithm: None }).collect(),
        machine_name: host.is_host().then(|| host.machine_name.clone()).flatten(),
        cluster,
    };
    let answer = match with_token(tokens, |t| client.lookup(t, &request)) {
        Ok(a) => a,
        Err(e) => return Lookup::NotKnownNow { reason: e.to_string() },
    };
    // The placements now, not those of the snapshot the caller holds.
    let placed: Vec<String> = registry.host(&host.id).map_or_else(|| host.systems.clone(), |h| h.systems);
    let systems: Vec<Candidate> = answer.systems.into_iter().filter_map(|s| candidate(s, registry, &placed)).collect();
    if systems.is_empty() {
        Lookup::Unknown
    } else {
        Lookup::Known { systems }
    }
}

fn candidate(s: RemoteSystem, registry: &Registry, placed: &[String]) -> Option<Candidate> {
    let id = s.system_id.to_ascii_lowercase();
    if !is_uuid(&id) {
        return None;
    }
    Some(Candidate {
        local: registry.system(&id).is_some(),
        placed: placed.iter().any(|p| p.eq_ignore_ascii_case(&id)),
        system_id: id,
        name: clean_name(s.name.as_deref()),
        prefix: s.prefix.filter(|p| partnerit_systems::validate_prefix(p).is_ok()),
        areas: s.areas.into_iter().filter(|a| partnerit_systems::validate_area(a).is_ok()).collect(),
        collision: s.collision,
        hosts: s
            .hosts
            .into_iter()
            .filter(|h| is_uuid(&h.host_id.to_ascii_lowercase()))
            .map(|h| CandidateHost {
                host_id: h.host_id.to_ascii_lowercase(),
                machine_name: clean_name(h.machine_name.as_deref()),
                same_machine_name: h.same_machine_name,
                last_seen_at: clean_name(h.last_seen_at.as_deref()),
                last_seen_by_user: h.last_seen_by.user.as_ref().and_then(|u| clean_name(u.name.as_deref().or(Some(&u.id)))),
                last_seen_by_device: h.last_seen_by.device.as_ref().and_then(|d| clean_name(d.name.as_deref().or(Some(&d.id)))),
            })
            .take(50)
            .collect(),
    })
}

/// Downloads every page of the description of `system_id`: the facts, the notes and the agents' facts are paged
/// separately, and one request carries the next page of each. A server that does not page notes (no `notes_total` in
/// its answer) sends all of them with every page, so its notes are taken from the first answer only.
pub fn download_system(client: &RegistryClient, tokens: &dyn TokenSource, system_id: &str) -> Result<SystemDescription, AttachError> {
    download(client, tokens, system_id, false)
}

fn download(client: &RegistryClient, tokens: &dyn TokenSource, system_id: &str, refresh: bool) -> Result<SystemDescription, AttachError> {
    let mut first: Option<SystemDescription> = None;
    let mut facts_done = false;
    let mut notes_done = false;
    let mut notes_pages = 0u32;
    let mut agents_done = false;
    let mut agent_pages = 0u32;
    for page in 1..=MAX_FACT_PAGES.max(MAX_NOTE_PAGES).max(MAX_AGENT_FACT_PAGES) {
        // A finished side asks for the page after its last one, which is empty and cheap.
        let pages = DescriptionPages {
            facts: page,
            notes: if notes_done { notes_pages + 1 } else { page },
            agent_facts: if agents_done { agent_pages + 1 } else { page },
            refresh,
        };
        let d = match with_token(tokens, |t| client.system(t, system_id, pages)) {
            Ok(d) => d,
            Err(Unanswered::Server(TransportError::Refused { status: 404, .. })) => return Err(AttachError::UnknownSystem(system_id.to_string())),
            Err(Unanswered::Server(TransportError::SystemDeleted { deleted_at })) => return Err(AttachError::DeletedOnServer { system: system_id.to_string(), deleted_at }),
            Err(e) => return Err(AttachError::NotKnownNow(e.to_string())),
        };
        let got = d.facts.items.len();
        let total = d.facts.total;
        let paged_notes = d.notes_total;
        let got_notes = d.notes.len();
        let got_agents = d.agent_facts.len();
        let agents_total = d.agent_facts_total;
        match &mut first {
            None => first = Some(d),
            Some(f) => {
                if !facts_done {
                    f.facts.items.extend(d.facts.items);
                }
                if !notes_done && paged_notes.is_some() {
                    f.notes.extend(d.notes);
                }
                if !agents_done {
                    f.agent_facts.extend(d.agent_facts);
                }
            }
        }
        let f = first.as_ref().expect("set above");
        if !facts_done && (got == 0 || f.facts.items.len() as u64 >= total || page >= MAX_FACT_PAGES) {
            facts_done = true;
        }
        if !notes_done {
            notes_pages = page;
            if let Some(t) = paged_notes {
                if got_notes == 0 || got_notes < NOTES_MAX_PAGE as usize || f.notes.len() as u64 >= t || page >= MAX_NOTE_PAGES {
                    notes_done = true;
                }
            } else {
                notes_done = true;
            }
        }
        if !agents_done {
            agent_pages = page;
            if got_agents == 0 || got_agents < AGENT_FACTS_MAX_PAGE as usize || f.agent_facts.len() as u64 >= agents_total || page >= MAX_AGENT_FACT_PAGES {
                agents_done = true;
            }
        }
        if facts_done && notes_done && agents_done {
            break;
        }
    }
    first.ok_or_else(|| AttachError::NotKnownNow("no page was downloaded".into()))
}

/// Attaches the local `host_id` to the server's system `system_id`; `by` is the local user identifier. See the
/// module documentation for the steps and the outcomes.
pub fn attach_host(client: &RegistryClient, tokens: &dyn TokenSource, registry: &Registry, kb: &Kb, host_id: &str, system_id: &str, by: &str) -> Result<AttachReport, AttachError> {
    let system_id = system_id.trim().to_ascii_lowercase();
    if !is_uuid(&system_id) {
        return Err(AttachError::Invalid("the system identifier is not a UUID".into()));
    }
    let host = registry.host(host_id).ok_or_else(|| AttachError::UnknownHost(host_id.chars().take(80).collect()))?;
    only_hosts(&host)?;
    let description = download_system(client, tokens, &system_id)?;
    attach_described(registry, kb, &host, &system_id, by, &description)
}

/// A cluster or an account has no counterpart on the server until package 3b.
fn only_hosts(host: &Host) -> Result<(), AttachError> {
    if host.is_host() {
        return Ok(());
    }
    Err(partnerit_systems::Error::WrongKind { host: host.id.clone(), found: host.kind, needed: partnerit_systems::RecordKind::Host }.into())
}

/// Takes over the workspaces of the organisation from the server ([`Registry::sync_workspaces`]): the tree, and the workspace
/// of each system this core has. Returns whether anything changed here. Nothing is added to the change list. A server that
/// predates workspaces (404) has none to give: that is `Ok(false)`, not an error. The server's value of a field wins when its
/// time is equal to or later than the local one, so a local change that has not been sent yet stays.
///
/// It is not an upload and not a download of a system's knowledge, so it does not need a system to be attached: the refresh
/// pass asks it first, and attaching a host asks it at once, after the system is in the local registry.
pub fn refresh_workspaces(client: &RegistryClient, tokens: &dyn TokenSource, registry: &Registry) -> Result<bool, AttachError> {
    let not_now = |e: &dyn std::fmt::Display| AttachError::NotKnownNow(e.to_string());
    let token = tokens.access_token(false).map_err(|e| not_now(&e))?;
    let mut answer = client.workspaces(&token);
    if matches!(&answer, Err(TransportError::Unauthorized { code }) if code == "invalid_token") {
        let token = tokens.access_token(true).map_err(|e| not_now(&e))?;
        answer = client.workspaces(&token);
    }
    let answer = match answer {
        Ok(a) => a,
        Err(TransportError::Refused { status: 404, .. }) => return Ok(false),
        Err(e) => return Err(not_now(&e)),
    };
    let download = WorkspaceDownload {
        workspaces: answer
            .workspaces
            .into_iter()
            .map(|w| Workspace {
                id: w.workspace_id,
                name: w.name,
                parent: w.parent_id,
                created_at: w.created_at,
                created_by: w.created_by,
                name_at: w.name_at,
                parent_at: w.parent_at,
            })
            .collect(),
        deleted: answer.deleted.into_iter().map(|d| DeletedWorkspace { id: d.workspace_id, moved_to: d.moved_to, deleted_at: d.deleted_at, deleted_by: None }).collect(),
        systems: answer.systems.into_iter().map(|s| SystemWorkspace { system: s.system_id, workspace: s.workspace_id, at: s.at }).collect(),
    };
    Ok(registry.sync_workspaces(&download)?)
}

/// What one [`refresh_system`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefreshReport {
    /// Local hosts placed in the system that were brought up to date.
    pub hosts: usize,
    /// Facts, notes and agents' facts that were new to this core, a newer version of a note, a retraction or a deleted way in, all hosts
    /// together.
    pub added: usize,
    /// The local copy was marked as deleted on the server and is not any more: the server has the system again.
    pub back: bool,
}

/// Brings the local hosts placed in `system_id` up to date with the server: one download of the system's description,
/// then [`attach_described`] for each such host, which merges the cores that reached the machine (`reachable_from`) and
/// imports the facts and notes this core does not have, among them the agents' facts of other cores. Nothing is
/// uploaded again (the import is not in the change list) and a repeat that finds nothing new changes nothing. The
/// download is marked as a refresh, so the server's list of downloads, which shows who took a system's knowledge,
/// does not grow with every pass. A system the local registry does not hold, or one without a local host, is not
/// downloaded: [`AttachError::UnknownSystem`] is for a system the server dropped. A copy marked as deleted on the server is
/// asked about even without a host, and loses the mark when the server has the system again.
pub fn refresh_system(client: &RegistryClient, tokens: &dyn TokenSource, registry: &Registry, kb: &Kb, system_id: &str, by: &str) -> Result<RefreshReport, AttachError> {
    let system_id = system_id.trim().to_ascii_lowercase();
    if !is_uuid(&system_id) {
        return Err(AttachError::Invalid("the system identifier is not a UUID".into()));
    }
    let placed = |hosts: Vec<Host>| -> Vec<Host> { hosts.into_iter().filter(|h| h.is_host() && h.systems.iter().any(|s| s.eq_ignore_ascii_case(&system_id))).collect() };
    let marked = registry.system(&system_id).is_some_and(|s| s.deleted_on_server.is_some());
    if placed(registry.hosts()).is_empty() && !marked {
        return Ok(RefreshReport { hosts: 0, added: 0, back: false });
    }
    let description = download(client, tokens, &system_id, true)?;
    let back = marked && registry.back_on_server(&system_id)?.is_some();
    // The hosts after the download: one placed meanwhile is brought up to date too, one removed is not.
    let hosts = placed(registry.hosts());
    let mut report = RefreshReport { hosts: 0, added: 0, back };
    for host in &hosts {
        let Some(attached) = refresh_described(registry, kb, &host.id, &system_id, by, &description)? else { continue };
        report.hosts += 1;
        report.added += attached.import.facts_added + attached.import.notes_added + attached.import.notes_updated + attached.import.agent_facts_added + attached.import.agent_facts_retracted + attached.import.access_entries_deleted;
    }
    Ok(report)
}

/// The refresh of one host of the pass. `None` when the host has left the system since the pass began: the person decides
/// where a host belongs, and a refresh never places one.
fn refresh_described(registry: &Registry, kb: &Kb, host: &str, system_id: &str, by: &str, d: &SystemDescription) -> Result<Option<AttachReport>, AttachError> {
    // Read again for every host: the imports of the ones before it take their time.
    let Some(host) = registry.host(host).filter(|h| h.systems.iter().any(|s| s.eq_ignore_ascii_case(system_id))) else { return Ok(None) };
    bring(registry, kb, &host, system_id, by, d, false).map(Some)
}

/// [`attach_host`] with the description already downloaded (tests and callers that show it first).
pub fn attach_described(registry: &Registry, kb: &Kb, host: &Host, system_id: &str, by: &str, d: &SystemDescription) -> Result<AttachReport, AttachError> {
    bring(registry, kb, host, system_id, by, d, true)
}

/// `place`: the person attached the host now, so it is placed in the system.
fn bring(registry: &Registry, kb: &Kb, host: &Host, system_id: &str, by: &str, d: &SystemDescription, place: bool) -> Result<AttachReport, AttachError> {
    only_hosts(host)?;
    let header = &d.system;
    if header.system_id.to_ascii_lowercase() != system_id {
        return Err(AttachError::Invalid("the description is of another system".into()));
    }
    let name = header.name.as_deref().map(str::trim).filter(|n| !n.is_empty()).ok_or_else(|| AttachError::Invalid("the system has no name on the server".into()))?;
    if let Some(hit) = partnerit_secrets::scan(name).first() {
        return Err(AttachError::Invalid(format!("the system's name holds what looks like a secret (rule {})", hit.rule().id())));
    }
    let prefix = header.prefix.as_deref().ok_or_else(|| AttachError::Invalid("the system has no prefix on the server".into()))?;
    let (system, created, differs) = match registry.adopt_system(system_id, name, prefix, &header.areas, by)? {
        Adoption::Created(s) => (s, true, Vec::new()),
        Adoption::Existing { system, differs } => (system, false, differs),
    };
    // Whether this is the host's first placement is read before it is added: only then do its unplaced notes (written
    // while it had no system) move into the system.
    if place {
        let first_placement = registry.systems_of(&host.id)?.is_empty();
        registry.assign(&host.id, &system.id)?;
        if first_placement {
            kb.assign_host(&host.id, &system.id)?;
        }
    }

    // The remote hosts that are this machine: they share a fingerprint with it.
    let matched: Vec<String> = d
        .hosts
        .iter()
        .filter(|h| h.fingerprints.iter().any(|f| host.fingerprints.iter().any(|l| kind_name(l.kind) == f.kind && l.value == f.value)))
        // Clones of one image share the key and differ by the machine name: another name is another machine, whose facts,
        // notes and cores do not belong to this record. A record without a name on either side may be the same machine.
        .filter(|h| match (&h.machine_name, &host.machine_name) {
            (Some(remote), Some(local)) => partnerit_systems::same_machine_name(remote, local),
            _ => true,
        })
        .map(|h| h.host_id.to_ascii_lowercase())
        .filter(|h| is_uuid(h))
        .collect();
    // The cores of the organisation that reached this machine, as the server's shared registry knows them.
    let reach: Vec<Reach> = d
        .hosts
        .iter()
        .filter(|h| matched.contains(&h.host_id.to_ascii_lowercase()))
        .flat_map(|h| h.reachable_from.iter())
        .map(|r| Reach { instance: r.instance.clone(), host: r.host.clone(), account: r.account.clone(), last_connected: r.last_connected_at.clone() })
        .collect();
    // The server's list is the whole truth about the other cores: one it no longer names is dropped. Without a matched
    // host on the server there is no list to follow, and nothing is dropped.
    registry.sync_reach(&host.id, &reach, !matched.is_empty())?;
    // A record this core merged into another one stays on the server until the merge is uploaded, and after that without a
    // system. What it held was moved to the kept record here under new identifiers, so it would come back as a second copy.
    let matched: Vec<String> = matched.into_iter().filter(|h| registry.current_id(h) == *h).collect();
    let mut unreadable_values = 0;
    let facts = d
        .facts
        .items
        .iter()
        .filter(|f| matched.contains(&f.host_id.to_ascii_lowercase()))
        .filter_map(|f| match serde_json::from_value::<Value>(f.value.clone()) {
            Ok(v) => Some((f, v)),
            Err(_) => {
                // A value of another shape than the knowledge base's (an object, null) is not a fact here.
                unreadable_values += 1;
                None
            }
        })
        .map(|(f, value)| ImportedFact {
            id: f.fact_id.clone(),
            key: f.key.clone(),
            value,
            collector: f.collector.clone().unwrap_or_default(),
            command: f.command.clone().unwrap_or_default(),
            collected_at: f.collected_at.clone().unwrap_or_default(),
            confidence: if f.confidence.as_deref() == Some("to_confirm") { Confidence::ToConfirm } else { Confidence::Read },
            device: f.device.as_ref().map(|d| d.id.clone()),
            remote_host: Some(f.host_id.clone()),
            own: f.own,
        })
        .collect();
    // What agents learned about this machine on any core: of the host in every system or of this system (the server
    // sends no other). The server's identifier of the host is kept in the origin, as for the collectors' facts.
    let agent_facts = d
        .agent_facts
        .iter()
        .filter(|f| matched.contains(&f.host_id.to_ascii_lowercase()))
        .filter(|f| f.system_id.as_deref().is_none_or(|s| s.to_ascii_lowercase() == system.id))
        .filter_map(|f| match serde_json::from_value::<Value>(f.value.clone()) {
            // A retraction has no value.
            _ if f.retracted => Some((f, Value::text(""))),
            Ok(value) => Some((f, value)),
            Err(_) => {
                unreadable_values += 1;
                None
            }
        })
        .map(|(f, value)| ImportedAgentFact {
            id: f.fact_id.clone(),
            key: f.key.clone(),
            value,
            subject: f.subject.clone(),
            basis: f.basis.clone().unwrap_or_default(),
            protocol: f.channel.clone().unwrap_or_default(),
            session: f.session.clone(),
            author: f.author.clone().unwrap_or_default(),
            recorded_at: f.recorded_at.clone().unwrap_or_default(),
            placement: f.system_id.is_some(),
            device: f.device.as_ref().map(|d| d.id.clone()),
            remote_host: Some(f.host_id.clone()),
            own: f.own,
            retracted: f.retracted,
        })
        .collect();
    let system_doc = format!("system:{system_id}");
    let notes = d
        .notes
        .iter()
        .filter_map(|n| {
            let document = if n.document_id == system_doc {
                NoteDocument::System
            } else if n.document_id.strip_prefix("host:").is_some_and(|h| matched.contains(&h.to_ascii_lowercase())) {
                NoteDocument::Host
            } else {
                return None;
            };
            Some(ImportedNote {
                id: n.note_id.clone(),
                document,
                kind: if n.kind.as_deref() == Some("conclusion") { NoteKind::Conclusion } else { NoteKind::Observation },
                text: n.text.clone().unwrap_or_default(),
                basis: n.basis.clone().unwrap_or_default(),
                author: n.author.clone().unwrap_or_default(),
                created_at: n.created_at.clone().unwrap_or_default(),
                refs: n.refs.clone(),
                revision: n.revision,
                edited_at: n.edited_at.clone(),
                deleted_at: n.deleted_at.clone(),
                device: None,
                account: n.account.clone(),
                own: n.own,
            })
        })
        .collect();
    // Only this account's own come; what another person deletes stays here.
    let access_deletions = d
        .access_deletions
        .iter()
        .filter(|x| matched.contains(&x.host_id.to_ascii_lowercase()))
        .map(|x| ImportedAccessDeletion { protocol: x.protocol.clone(), entry: x.entry.clone(), deleted_at: x.deleted_at.clone(), remote_host: x.host_id.clone() })
        .collect();
    let import = kb.import(&host.id, &system.id, &ImportSet { from: "server".into(), facts, notes, agent_facts, access_deletions })?;
    let catalog = catalog_of(registry);
    let system_document = kb.write_document(&Target::system(&system.id)?, &catalog)?;
    let host_document = kb.write_document(&Target::host(&host.id)?, &catalog)?;
    Ok(AttachReport { system, created, differs, matched_hosts: matched, unreadable_values, import, system_document, host_document })
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_systems::{Evidence, FingerprintKind};

    /// The person takes a host out of the system while a pass brings the hosts before it up to date.
    #[test]
    fn a_refresh_never_places_a_host() {
        const SYS: &str = "aaaaaaaa-0000-4000-8000-000000000001";
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let key = partnerit_systems::Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:ZmFrZS1rZXktZm9yLWEtdGVzdA").unwrap();
        let host = r.create_host(&Evidence::new("web.example.test", 22, Some("web"), vec![key])).unwrap();
        let d: SystemDescription = serde_json::from_value(serde_json::json!({
            "v": 1, "system": {"system_id": SYS, "name": "Billing", "prefix": "bil"}, "hosts": [], "facts": {"items": [], "total": 0, "page": 1, "limit": 100}, "notes": []
        }))
        .unwrap();
        attach_described(&r, &kb, &host, SYS, "user-b", &d).unwrap();
        assert!(refresh_described(&r, &kb, &host.id, SYS, "user-b", &d).unwrap().is_some());
        r.unassign(&host.id, SYS).unwrap();
        let (registry_seq, kb_seq) = (r.last_change(), kb.last_change());
        assert!(refresh_described(&r, &kb, &host.id, SYS, "user-b", &d).unwrap().is_none());
        assert!(r.host(&host.id).unwrap().systems.is_empty());
        assert_eq!((r.last_change(), kb.last_change()), (registry_seq, kb_seq), "nothing was written");
        // An attach is the person's own action.
        attach_described(&r, &kb, &r.host(&host.id).unwrap(), SYS, "user-b", &d).unwrap();
        assert_eq!(r.host(&host.id).unwrap().systems, [SYS]);
    }
}
