//! Merging two records of one machine in the window (job-92xi). The person may merge any two host records after seeing what
//! will happen; an agent's own tool `kb_merge_hosts` is much narrower (`partnerit_kb_tools::merge_hosts`, which also has the
//! merge itself). Window only: no agent has these commands (`window_only`).
//!
//! # Commands
//!
//! Both need the login (`login_required`, `services_stopped`), the registry (`registry_unavailable`) and the knowledge base
//! (`kb_unavailable`), and work offline. `HostRow` and `SystemHead` are those of [`crate::registry`]. `keep` and `absorb` are
//! full host identifiers: `absorb` disappears.
//!
//! - `host_merge_info {keep, absorb}` → what the merge would do; changes nothing and contacts nothing:
//!   `{keep:HostRow, absorb:HostRow, moves:{facts, notes, ways_in, issues|null, systems:[SystemHead], addresses:[string], keys},
//!   differences:[Difference], proven, suggest_swap, sessions:[{kind, name, record:"keep"|"absorb"}], state}`.
//!   - `moves`: what leaves `absorb`. `facts` counts the collected and the agents' ones, `ways_in` the entries of the access list
//!     (they are facts too), `issues` is `null` when an issue database could not be read. `systems` and `addresses` are the ones
//!     `keep` does not have yet, `keys` is how many keys and certificates it gets.
//!   - `Difference`, the reasons for doubt, each a value of its own: `{code:"machine_names", keep, absorb}`: the machines report
//!     different names (two machines, or a renamed one); `{code:"keys", kind:"ssh-host-key"|"rdp-certificate", algorithm, keep:[value],
//!     absorb:[value]}`: both have a key of this kind and none in common (two machines, or a reinstalled one);
//!     `{code:"given_names", keep, absorb}`: a person named both; `keep`'s name stays;
//!     `{code:"workspaces", keep:[id], absorb:[id]}`: `absorb` is in a workspace that `keep` is not in. Its systems move with
//!     it, so the agents of their workspaces see the kept host afterwards; a workspace it has only itself is not taken over
//!     when `keep` has a system or a workspace.
//!   - `proven`: the machine reported a key that SSH saw at the same address: it is one machine.
//!   - `suggest_swap`: `keep` was never connected to and `absorb` was: the other direction is the usual one. It changes only which
//!     identifier, name and issue label stay.
//!   - `sessions`: open sessions of this core to either; they stay open and belong to the kept host afterwards.
//!   - `state`: give it back to `host_merge`.
//! - `host_merge {keep, absorb, state}` → `{state:"merged", host:HostRow, absorbed:{host_id, short_id, label}, moved:{facts,
//!   agent_facts, notes}, issues:{moved, failed, unread, done}|null, problems:[string]}`. Cannot be undone. `issues` is `null` when
//!   the issue databases took longer than 20 seconds; with `null` or `done: false` PartnerIT goes on by itself (at the next merge or
//!   start), and until then an issue with the old label shows the kept host. `problems` (English) did not stop the merge.
//!
//! Errors of both: `registry_unknown_host`, `registry_not_a_host` (a cluster or a cloud account), `host_merge_same` (`keep` and
//! `absorb` are one record). Of `host_merge` also `host_merge_changed`: something the preview showed is different now, and nothing
//! was merged; show the preview again. `state` covers both records' names, keys, addresses, systems and workspaces. It does not
//! cover the numbers in `moves` or the sessions: a working agent changes them all the time, and they decide nothing.
//! `registry_error` (`data.detail`): the merge failed; both records are there.
//!
//! # Being told of a merge
//!
//! After every merge of this core, whoever made it, the windows get the event `registry_hosts_merged` with `{kept:HostRow, absorbed:{host_id,
//! short_id, label}, by:"person"|"agent"|"partnerit", agent|null, how|null}` (`how` is the agent's own text: data), and
//! `kb_changed`. A tab or a page that shows `absorbed.host_id` goes on with `kept.host_id`. `registry_hosts_merged {}` returns the
//! merges of this login in the same form, whoever made them, oldest first, for a window that was away. Follow them in that order: a
//! record that was kept may be absorbed by a later one. The latest 20 of each `by` are kept, so a busy agent never pushes out the merges
//! of the person or those PartnerIT made on proof. Only the ones by agents are for announcing; the others are for following.
//!
//! # Audit
//!
//! `kb_host_merged` as for every merge, with the person in `user_id` and `data.evidence` `person`; `data.differences` names the
//! codes that were shown.

use std::sync::{Arc, Weak};

use partnerit_audit::chain::sha256_hex;
use partnerit_feed::partnerit_systems::{Fingerprint, Host, Registry};
use partnerit_kb_tools::merge_hosts::{join, joining, move_issues, proven, HostsJoined, IssuesMoved, JoinStores, Joined, ISSUES_WAIT, MERGED_KIND};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::ApiError;
use crate::registry::{head_of, host_row, shown, HostRow, SystemHead};
use crate::registry_person::{host_of, note_change, sessions_to, tied_issues, with, OpenSession, Stores};
use crate::rt;
use crate::services::{Running, Services};
use crate::ui;
use crate::workspaces::Places;

pub const MERGED_EVENT: &str = "registry_hosts_merged";

/// The most merges of each `by` kept for a window that was away.
const KEPT: usize = 20;

#[derive(Debug, Clone, Deserialize)]
pub struct Pair {
    pub keep: String,
    pub absorb: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Merge {
    pub keep: String,
    pub absorb: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Moves {
    pub facts: usize,
    pub notes: usize,
    pub ways_in: usize,
    pub issues: Option<usize>,
    pub systems: Vec<SystemHead>,
    pub addresses: Vec<String>,
    pub keys: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Difference {
    MachineNames { keep: String, absorb: String },
    Keys { kind: Value, algorithm: String, keep: Vec<String>, absorb: Vec<String> },
    GivenNames { keep: String, absorb: String },
    Workspaces { keep: Vec<String>, absorb: Vec<String> },
}

impl Difference {
    fn code(&self) -> &'static str {
        match self {
            Difference::MachineNames { .. } => "machine_names",
            Difference::Keys { .. } => "keys",
            Difference::GivenNames { .. } => "given_names",
            Difference::Workspaces { .. } => "workspaces",
        }
    }
}

/// An open session, and to which of the two records.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionOf {
    #[serde(flatten)]
    pub session: OpenSession,
    pub record: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostMergeInfo {
    pub keep: HostRow,
    pub absorb: HostRow,
    pub moves: Moves,
    pub differences: Vec<Difference>,
    pub proven: bool,
    pub suggest_swap: bool,
    pub sessions: Vec<SessionOf>,
    pub state: String,
}

/// The record that disappeared, for a page that still shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AbsorbedRow {
    pub host_id: String,
    pub short_id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostMerged {
    pub state: &'static str,
    pub host: HostRow,
    pub absorbed: AbsorbedRow,
    pub moved: Value,
    pub issues: Option<IssuesMoved>,
    pub problems: Vec<String>,
}

/// What the windows are told of a merge.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MergedView {
    pub kept: HostRow,
    pub absorbed: AbsorbedRow,
    pub by: &'static str,
    pub agent: Option<String>,
    pub how: Option<String>,
}

fn absorbed_row(h: &Host) -> AbsorbedRow {
    let label = h.shown_name().map(str::to_string).or_else(|| h.known_addresses().last().map(|a| a.address.clone())).unwrap_or_else(|| h.short_id());
    AbsorbedRow { host_id: h.id.clone(), short_id: h.short_id(), label: shown(&label) }
}

fn row(registry: &Registry, h: &Host) -> HostRow {
    host_row(h, &registry.clones(), &Places::of(registry))
}

/// Both records, checked. The identifiers are taken as they are: a record that was merged meanwhile is unknown, not followed.
fn pair(registry: &Registry, keep: &str, absorb: &str) -> Result<(Host, Host), ApiError> {
    let (k, a) = (host_of(registry, keep)?, host_of(registry, absorb)?);
    if k.id == a.id {
        return Err(ApiError::new("host_merge_same"));
    }
    Ok((k, a))
}

fn differences(k: &Host, a: &Host, workspaces: (&[String], &[String])) -> Vec<Difference> {
    let mut out = Vec::new();
    if let (Some(x), Some(y)) = (&k.machine_name, &a.machine_name) {
        if !partnerit_feed::partnerit_systems::same_machine_name(x, y) {
            out.push(Difference::MachineNames { keep: shown(x), absorb: shown(y) });
        }
    }
    let mut seen: Vec<&Fingerprint> = Vec::new();
    for f in &k.fingerprints {
        let same = |o: &&Fingerprint| o.kind == f.kind && o.algorithm == f.algorithm;
        if seen.iter().any(same) {
            continue;
        }
        seen.push(f);
        let of = |h: &Host| h.fingerprints.iter().filter(same).map(|x| x.value.clone()).collect::<Vec<_>>();
        let (keep, absorb) = (of(k), of(a));
        if !absorb.is_empty() && !keep.iter().any(|v| absorb.contains(v)) {
            out.push(Difference::Keys { kind: json!(f.kind), algorithm: f.algorithm.clone(), keep, absorb });
        }
    }
    if let (Some(x), Some(y)) = (&k.given_name, &a.given_name) {
        if x != y {
            out.push(Difference::GivenNames { keep: shown(x), absorb: shown(y) });
        }
    }
    let (kw, aw) = workspaces;
    if !aw.iter().all(|w| kw.contains(w)) {
        out.push(Difference::Workspaces { keep: kw.to_vec(), absorb: aw.to_vec() });
    }
    out
}

/// What the person decides on, of both records (see the module documentation).
fn state_of(k: &Host, a: &Host, rows: (&HostRow, &HostRow)) -> String {
    let of = |h: &Host, r: &HostRow| {
        let mut addresses: Vec<&str> = h.addresses.iter().map(|x| x.address.as_str()).collect();
        addresses.sort_unstable();
        json!([h.id, h.machine_name, h.given_name, h.fingerprints, addresses, h.systems, r.workspaces, h.awaits_identity()])
    };
    sha256_hex(json!([of(k, rows.0), of(a, rows.1)]).to_string().as_bytes())
}

fn kb_of<'a>(s: &Stores<'a>) -> Result<(&'a partnerit_feed::partnerit_kb::Kb, &'a partnerit_kb_tools::Settings), ApiError> {
    s.kb.zip(s.settings).ok_or_else(|| ApiError::with("kb_unavailable", json!({ "detail": "the knowledge base is not open" })))
}

/// `host_merge_info`: see the module. `sessions` gives the open sessions to a host.
pub fn info(s: &Stores<'_>, p: &Pair, sessions: impl Fn(&Host) -> Vec<OpenSession>) -> Result<HostMergeInfo, ApiError> {
    let (k, a) = pair(s.registry, &p.keep, &p.absorb)?;
    let (kb, _) = kb_of(s)?;
    let (keep, absorb) = (row(s.registry, &k), row(s.registry, &a));
    let held = kb.host_holdings(&a.id);
    let (issues, unread) = tied_issues(s, &a);
    let places = Places::of(s.registry);
    let mut open: Vec<SessionOf> = sessions(&k).into_iter().map(|session| SessionOf { session, record: "keep" }).collect();
    for session in sessions(&a) {
        if !open.iter().any(|o| o.session == session) {
            open.push(SessionOf { session, record: "absorb" });
        }
    }
    Ok(HostMergeInfo {
        moves: Moves {
            facts: held.facts,
            notes: held.notes,
            ways_in: kb.access_entries(&a.id, &a.systems, false).len(),
            issues: (s.beads.is_some() && unread == 0).then_some(issues.len()),
            systems: a.systems.iter().filter(|id| !k.systems.contains(id)).filter_map(|id| s.registry.system(id)).map(|x| head_of(&x, &places)).collect(),
            addresses: a.addresses.iter().filter(|x| !k.addresses.iter().any(|y| y.address == x.address)).map(|x| shown(&x.address)).collect(),
            keys: a.fingerprints.iter().filter(|f| !k.fingerprints.contains(f)).count(),
        },
        differences: differences(&k, &a, (&keep.workspaces, &absorb.workspaces)),
        proven: proven(s.registry, kb, &k.id, &a.id).is_some(),
        suggest_swap: k.awaits_identity() && !a.awaits_identity(),
        sessions: open,
        state: state_of(&k, &a, (&keep, &absorb)),
        keep,
        absorb,
    })
}

/// `host_merge` without the issues; the second value is the data of the audit record.
pub fn merge(s: &Stores<'_>, m: &Merge) -> Result<(Joined, Value), ApiError> {
    // From here to the end no other merge changes what is compared.
    let held = joining();
    let (k, a) = pair(s.registry, &m.keep, &m.absorb)?;
    let (kb, settings) = kb_of(s)?;
    let (keep, absorb) = (row(s.registry, &k), row(s.registry, &a));
    if state_of(&k, &a, (&keep, &absorb)) != m.state {
        return Err(ApiError::new("host_merge_changed"));
    }
    let shown_differences: Vec<&str> = differences(&k, &a, (&keep.workspaces, &absorb.workspaces)).iter().map(Difference::code).collect();
    let stores = JoinStores { registry: s.registry, kb, settings, catalog: &|| partnerit_feed::catalog_of(s.registry) };
    let mut joined = join(&stores, &held, &k.id, &a.id, false).map_err(|e| ApiError::with("registry_error", json!({ "detail": e })))?;
    if let Some(Err(e)) = s.probes.map(|p| p.forget(&a.id)) {
        joined.problems.push(format!("the results of the checks of the absorbed record could not be removed: {e}"));
    }
    let data = json!({
        "kept": k.id, "absorbed": a.id, "facts": joined.moved.facts, "agent_facts": joined.moved.agent_facts, "notes": joined.moved.notes,
        "evidence": "person", "differences": shown_differences, "problems": joined.problems.len(),
    });
    Ok((joined, data))
}

pub async fn host_merge_info(services: &Arc<Services>, p: Pair) -> Result<HostMergeInfo, ApiError> {
    with(services, move |_, running, s, _| info(s, &p, |h| sessions_to(running, h))).await
}

pub async fn host_merge(services: &Arc<Services>, m: Merge) -> Result<HostMerged, ApiError> {
    let (joined, registry, beads) = with(services, move |services, running, s, _| {
        let (joined, data) = merge(s, &m)?;
        for p in &joined.problems {
            eprintln!("[PartnerIT] host {} was merged into {}, but {p}", joined.absorbed.short_id(), joined.kept.short_id());
        }
        // An SSH session that could not be told apart between the two is the kept host's now.
        for o in sessions_to(running, &joined.kept).into_iter().filter(|o| o.kind == "ssh") {
            let known = running.ssh.host_evidence(&o.name).and_then(|e| s.registry.lookup(&e).known());
            if let (Some(h), Some(key)) = (known.filter(|h| h.id == joined.kept.id), running.ssh.session_key(&o.name)) {
                partnerit_audit::server::bind_host_id(&key, &h.id);
            }
        }
        note_change(services, running, s, MERGED_KIND, None, Some(&joined.kept.id), data);
        tell(services, running, s.registry, &HostsJoined { kept: joined.kept.clone(), absorbed: joined.absorbed.clone(), by_agent: None }, "person");
        Ok((joined, running.systems.clone(), running.beads.clone()))
    })
    .await?;
    let issues = match registry.clone() {
        Some(r) => tokio::time::timeout(ISSUES_WAIT, rt::spawn_blocking(move || move_issues(&r, beads.as_ref()))).await.ok().and_then(Result::ok),
        None => None,
    };
    if let Some(running) = services.running() {
        // The issues have another label: a list on the screen reads them again.
        crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { kb_seq: running.kb.as_ref().map_or(0, |k| k.last_change()), facts: true, ..Default::default() });
    }
    let host = registry.as_ref().and_then(|r| r.host(&joined.kept.id)).unwrap_or(joined.kept);
    Ok(HostMerged {
        state: "merged",
        host: registry.as_ref().map(|r| row(r, &host)).unwrap_or_else(|| host_row(&host, &Default::default(), &Default::default())),
        absorbed: absorbed_row(&joined.absorbed),
        moved: json!({ "facts": joined.moved.facts, "agent_facts": joined.moved.agent_facts, "notes": joined.moved.notes }),
        issues,
        problems: joined.problems,
    })
}

/// The latest merges of this login, for a window that was away (see the module).
pub fn registry_hosts_merged(services: &Arc<Services>) -> Result<Vec<MergedView>, ApiError> {
    Ok(services.require_login()?.merged_hosts())
}

/// Remembers a merge: the latest [`KEPT`] of each `by`, all of them oldest first.
pub(crate) fn keep(kept: &mut Vec<MergedView>, v: MergedView) {
    let by = v.by;
    kept.push(v);
    if kept.iter().filter(|m| m.by == by).count() > KEPT {
        if let Some(oldest) = kept.iter().position(|m| m.by == by) {
            kept.remove(oldest);
        }
    }
}

fn tell(services: &Services, running: &Running, registry: &Registry, j: &HostsJoined, by: &'static str) {
    running.forget_observed(&j.absorbed.id);
    let (agent, how) = j.by_agent.as_ref().map(|(a, h)| (shown(a), shown(h))).unzip();
    let view = MergedView { kept: row(registry, &j.kept), absorbed: absorbed_row(&j.absorbed), by, agent, how };
    running.note_merged(view.clone());
    ui::emit(&**services.ui(), MERGED_EVENT, view);
    crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { kb_seq: running.kb.as_ref().map_or(0, |k| k.last_change()), facts: true, settings: true, ..Default::default() });
}

/// The knowledge layer joined two records, for an agent or on evidence of its own. On a thread of its own: the caller may be a
/// connect.
pub(crate) fn announce_joined(services: &Weak<Services>, j: HostsJoined) {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let Some(services) = services.upgrade() else { return };
        if let Err(e) = crate::access_probe::ProbeState::new(services.data_dir()).forget(&j.absorbed.id) {
            eprintln!("[PartnerIT] the results of the checks of the merged host {} could not be removed: {e}", j.absorbed.short_id());
        }
        if let Some(running) = services.running() {
            if let Some(registry) = running.systems.clone() {
                tell(&services, &running, &registry, &j, if j.by_agent.is_some() { "agent" } else { "partnerit" });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_probe::ProbeState;
    use partnerit_beads::{Beads, Filter, NewIssue, Target as BeadsTarget};
    use partnerit_feed::partnerit_kb::{Kb, NoteInput, NoteKind, Target};
    use partnerit_feed::partnerit_systems::{ClusterEvidence, Evidence, FingerprintKind, HostAddition};
    use partnerit_kb_tools::{Settings, SETTINGS_FILE};

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
        settings: Settings,
        probes: ProbeState,
        beads: Option<Beads>,
    }

    impl Fixture {
        fn new(with_issues: bool) -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let registry = Registry::open(&dir.path().join("systems")).unwrap();
            let kb = Kb::open(&dir.path().join("kb")).unwrap();
            let settings = Settings::new(kb.root().join(SETTINGS_FILE));
            let probes = ProbeState::new(&dir.path().join("data"));
            let beads = with_issues.then(|| {
                let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecars/bin");
                let bd = partnerit_beads::VerifiedBd::locate(Some(&bin)).expect("the bundled bd (sidecars/fetch.sh)");
                Beads::new(partnerit_beads::Config::new(dir.path().join("beads"), "alice.example"), bd).unwrap()
            });
            Fixture { _dir: dir, registry, kb, settings, probes, beads }
        }

        fn stores(&self) -> Stores<'_> {
            Stores { registry: &self.registry, kb: Some(&self.kb), settings: Some(&self.settings), beads: self.beads.as_ref(), probes: Some(&self.probes) }
        }

        fn host(&self, address: &str, name: Option<&str>, key: (FingerprintKind, &str)) -> Host {
            let f = Fingerprint::new(key.0, "ED25519", &format!("SHA256:{}", key.1)).unwrap();
            self.registry.create_host(&Evidence::new(address, 22, name, vec![f])).unwrap()
        }

        fn info(&self, keep: &Host, absorb: &Host) -> Result<HostMergeInfo, ApiError> {
            let (k, a) = (keep.id.clone(), absorb.id.clone());
            info(&self.stores(), &Pair { keep: k.clone(), absorb: a.clone() }, |h| if h.id == a { vec![OpenSession { kind: "ssh", name: "user-web".into() }] } else { Vec::new() })
        }

        fn merge(&self, keep: &Host, absorb: &Host, state: &str) -> Result<(Joined, Value), ApiError> {
            merge(&self.stores(), &Merge { keep: keep.id.clone(), absorb: absorb.id.clone(), state: state.into() })
        }
    }

    const SSH: FingerprintKind = FingerprintKind::SshHostKey;

    #[test]
    fn the_preview_says_what_moves_and_what_differs_and_the_merge_does_it() {
        let f = Fixture::new(true);
        let (a, b) = (f.host("web01.example.test", Some("web01"), (SSH, "fakea")), f.host("192.0.2.2", Some("db01"), (SSH, "fakeb")));
        let shop = f.registry.create_system("Shop", "shop", &[], "alice.example").unwrap();
        f.registry.assign(&b.id, &shop.id).unwrap();
        let b = f.registry.host(&b.id).unwrap();
        let note = NoteInput { kind: NoteKind::Observation, text: "Runs the reports.".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] };
        f.kb.add_note(&Target::host(&b.id).unwrap(), Some(&shop.id), &note).unwrap();
        f.probes.remember_probe(&b.id);
        let db = f.beads.as_ref().unwrap().database(BeadsTarget::system(&shop.id).unwrap(), "shop").unwrap();
        db.ensure_created().unwrap();
        db.create(&NewIssue { title: "Replace the disk".into(), labels: vec![format!("host:{}", b.short_id())], ..NewIssue::default() }).unwrap();

        let before = (f.registry.last_change(), f.kb.last_change());
        let i = f.info(&a, &b).unwrap();
        assert_eq!((f.registry.last_change(), f.kb.last_change()), before, "a preview changes nothing");
        assert_eq!((i.moves.notes, i.moves.issues, i.moves.keys, i.moves.addresses.clone()), (1, Some(1), 1, vec!["192.0.2.2:22".to_string()]));
        assert_eq!(i.moves.systems.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [shop.id.as_str()]);
        assert_eq!(i.differences.iter().map(Difference::code).collect::<Vec<_>>(), ["machine_names", "keys"]);
        assert!(!i.proven && !i.suggest_swap);
        let v = serde_json::to_value(&i).unwrap();
        assert_eq!(v["sessions"], json!([{"kind": "ssh", "name": "user-web", "record": "absorb"}]));
        assert_eq!(v["differences"][1], json!({"code": "keys", "kind": "ssh-host-key", "algorithm": "ED25519", "keep": ["SHA256:fakea"], "absorb": ["SHA256:fakeb"]}));

        // The person may merge even so.
        let (joined, data) = f.merge(&a, &b, &i.state).unwrap();
        assert!(joined.problems.is_empty(), "{:?}", joined.problems);
        assert_eq!((&data["kept"], &data["absorbed"], &data["evidence"], &data["differences"]), (&json!(a.id), &json!(b.id), &json!("person"), &json!(["machine_names", "keys"])));
        let kept = f.registry.host(&a.id).unwrap();
        assert_eq!((kept.fingerprints.len(), kept.systems, f.registry.hosts().len()), (2, vec![shop.id.clone()], 1));
        assert!(f.kb.read_document(&Target::host(&a.id).unwrap()).unwrap().unwrap().text.contains("Runs the reports."));
        assert!(f.probes.probed_at(&b.id).is_none());
        // The issues follow; until then their label is read as the kept host's.
        assert_eq!(f.registry.merged_into(&b.short_id()).unwrap().id, a.id);
        let r = move_issues(&f.registry, f.beads.as_ref());
        assert_eq!((r.moved, r.done), (1, true));
        let of = |h: &Host| db.list(&Filter { labels: vec![format!("host:{}", h.short_id())], all: true, ..Filter::default() }).unwrap().len();
        assert_eq!((of(&a), of(&b)), (1, 0));
        assert_eq!(f.beads.as_ref().unwrap().existing(BeadsTarget::system(&shop.id).unwrap()).unwrap().map(|_| ()), Some(()));
    }

    #[test]
    fn a_change_in_between_is_noticed_and_nothing_is_merged() {
        let f = Fixture::new(false);
        let (a, b) = (f.host("web01.example.test", None, (SSH, "fakea")), f.host("192.0.2.2", None, (SSH, "fakeb")));
        let state = f.info(&a, &b).unwrap().state;
        assert_eq!(f.merge(&b, &a, &state).unwrap_err().code, "host_merge_changed", "the other direction is another question");
        assert_eq!(f.merge(&a, &b, "").unwrap_err().code, "host_merge_changed");
        // Knowledge that a working agent adds does not matter; what tells the machines apart does.
        let note = NoteInput { kind: NoteKind::Observation, text: "n".into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] };
        f.kb.add_note(&Target::host(&b.id).unwrap(), None, &note).unwrap();
        assert_eq!(f.info(&a, &b).unwrap().state, state);
        f.registry.set_machine_name(&b.id, "db01").unwrap();
        assert_eq!(f.merge(&a, &b, &state).unwrap_err().code, "host_merge_changed");
        assert_eq!((f.registry.hosts().len(), f.kb.host_holdings(&b.id).notes), (2, 1));
        let state = f.info(&a, &b).unwrap().state;
        f.merge(&a, &b, &state).unwrap();
        // A second click: the record is gone, and it is not followed to the kept one.
        assert_eq!(f.merge(&a, &b, &state).unwrap_err().code, "registry_unknown_host");
    }

    #[test]
    fn only_two_different_hosts_and_the_never_connected_one_is_suggested_to_go() {
        let f = Fixture::new(false);
        let a = f.host("web01.example.test", Some("web01"), (SSH, "fakea"));
        let HostAddition::Created(b) = f.registry.add_host_by_agent("192.0.2.2", 22, None, "claude:conv-test", "an inventory", true).unwrap() else { panic!() };
        let cluster = f.registry.create_cluster(&ClusterEvidence::new("https://api.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "prod-eu", None).unwrap();
        assert_eq!(f.info(&a, &a).unwrap_err().code, "host_merge_same");
        assert_eq!(f.info(&a, &cluster).unwrap_err().code, "registry_not_a_host");
        let mut unknown = b.clone();
        unknown.id = "00000000-0000-4000-8000-00000000dead".into();
        assert_eq!(f.info(&a, &unknown).unwrap_err().code, "registry_unknown_host");
        let i = f.info(&b, &a).unwrap();
        assert!(i.suggest_swap && i.differences.is_empty() && i.moves.issues.is_none());
        assert!(!f.info(&a, &b).unwrap().suggest_swap);
        // Without the knowledge base nothing is merged: its notes would stay on a record that is gone.
        let no_kb = Stores { kb: None, ..f.stores() };
        assert_eq!(merge(&no_kb, &Merge { keep: a.id.clone(), absorb: b.id.clone(), state: i.state }).unwrap_err().code, "kb_unavailable");
    }

    #[test]
    fn records_of_two_workspaces_are_named_because_their_agents_will_see_the_host() {
        let f = Fixture::new(false);
        let (a, b) = (f.host("web01.example.test", None, (SSH, "fakea")), f.host("192.0.2.2", None, (FingerprintKind::RdpCertificate, "fakeb")));
        let ws = |n: &str| f.registry.create_workspace(n, None, "alice.example").unwrap().id;
        let (one, two) = (ws("One"), ws("Two"));
        f.registry.set_host_workspace(&a.id, Some(&one)).unwrap();
        f.registry.set_host_workspace(&b.id, Some(&two)).unwrap();
        assert_eq!(f.info(&a, &b).unwrap().differences, [Difference::Workspaces { keep: vec![one], absorb: vec![two] }]);
    }

    #[test]
    fn a_busy_agent_pushes_out_only_merges_of_agents() {
        let f = Fixture::new(false);
        let h = f.host("web01.example.test", None, (SSH, "fakea"));
        let view = |by: &'static str, n: usize| MergedView { kept: row(&f.registry, &h), absorbed: AbsorbedRow { host_id: format!("{by}{n}"), short_id: String::new(), label: String::new() }, by, agent: None, how: None };
        let mut kept = Vec::new();
        keep(&mut kept, view("person", 0));
        for n in 0..KEPT + 5 {
            keep(&mut kept, view("agent", n));
        }
        keep(&mut kept, view("partnerit", 0));
        let ids: Vec<String> = kept.iter().map(|m| m.absorbed.host_id.clone()).collect();
        let expected: Vec<String> = std::iter::once("person0".to_string()).chain((5..KEPT + 5).map(|n| format!("agent{n}"))).chain(["partnerit0".to_string()]).collect();
        assert_eq!(ids, expected);
    }

    #[cfg(unix)]
    #[test]
    fn a_window_that_was_away_reads_every_merge_in_order() {
        use crate::services::{test_core, Ending, ServicesConfig};
        let dir = tempfile::tempdir().unwrap();
        let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), "/".into()));
        rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
        let gate = crate::gate::Gate::new(true);
        let services = Services::new(ServicesConfig {
            ui: Arc::new(crate::ui::NoUi),
            gate: gate.clone(),
            manager: manager.clone(),
            data_dir: dir.path().join("data"),
            runtime_dir: dir.path().join("run"),
            resource_dir: None,
            program: dir.path().join("bin/partnerit-core"),
            core: test_core(),
            standalone: true,
            hooks: Default::default(),
            kube: None,
        });
        services.want();
        rt::handle().block_on(services.start());
        let running = services.running().expect("the services run");
        let registry = running.systems.clone().unwrap();
        let commands = crate::dispatch::Commands { services: services.clone(), manager, gate, facets: Default::default() };
        let call = |command: &str, args: Value| -> Value {
            let args = serde_json::value::to_raw_value(&args).unwrap();
            let r = rt::handle().block_on(commands.call_from(Some(1), command, &args)).map_err(|e| e.code).unwrap();
            serde_json::from_str(r.get()).unwrap()
        };
        let host = |n: u8| registry.create_host(&Evidence::new(&format!("192.0.2.{n}"), 22, None, vec![Fingerprint::new(SSH, "ED25519", &format!("SHA256:fake{n}")).unwrap()])).unwrap();
        let hosts: Vec<Host> = (1..=4).map(host).collect();

        // The person, in some window; then an agent and PartnerIT on proof, which the knowledge layer reports.
        let pair = json!({ "keep": hosts[0].id, "absorb": hosts[1].id });
        let state = call("host_merge_info", pair.clone())["state"].clone();
        call("host_merge", json!({ "keep": hosts[0].id, "absorb": hosts[1].id, "state": state }));
        for (absorbed, by_agent) in [(&hosts[2], Some(("claude:conv-test".to_string(), "the same serial number".to_string()))), (&hosts[3], None)] {
            let before = running.merged_hosts().len();
            announce_joined(&Arc::downgrade(&services), HostsJoined { kept: hosts[0].clone(), absorbed: absorbed.clone(), by_agent });
            for _ in 0..200 {
                if running.merged_hosts().len() > before {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
        let all = call("registry_hosts_merged", json!({}));
        let read: Vec<(&str, &str, &str)> = all.as_array().unwrap().iter().map(|m| (m["by"].as_str().unwrap(), m["absorbed"]["host_id"].as_str().unwrap(), m["kept"]["host_id"].as_str().unwrap())).collect();
        let kept = hosts[0].id.as_str();
        assert_eq!(read, [("person", hosts[1].id.as_str(), kept), ("agent", hosts[2].id.as_str(), kept), ("partnerit", hosts[3].id.as_str(), kept)]);
        assert_eq!((&all[0]["agent"], &all[1]["how"]), (&Value::Null, &json!("the same serial number")));
        drop(running);
        services.stop_blocking(Ending::CoreStopped);
    }
}
