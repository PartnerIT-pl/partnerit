//! Workspaces: the tree, what a person does, the merge with the server's, and the file. All values are visibly fake.

use std::sync::{Arc, Mutex};

use partnerit_systems::{
    resolve, AgentRegistry, Catalog, ChangeKind, ClusterAddition, ClusterEvidence, DeletedWorkspace, Error, Evidence, Fingerprint, FingerprintKind, HostAddition, HostEdit, Observation, PlacementScope, Recognised, Registry,
    Standing, SystemAddition, SystemEdit, SystemWorkspace, View, Workspace, WorkspaceContent, WorkspaceDownload, FILE_NAME, MAX_WORKSPACES,
};
use serde_json::Value;
use time::OffsetDateTime;

const BY: &str = "alice.example";

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

/// The cases the server's TypeScript function is tested with too.
#[test]
fn the_tree_is_read_as_the_shared_cases_say() {
    let file: Value = serde_json::from_str(include_str!("fixtures/workspaces.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let workspaces: Vec<Workspace> = case["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| Workspace { id: text(&w["id"]).unwrap(), name: String::new(), parent: text(&w["parent"]), created_at: String::new(), created_by: String::new(), name_at: String::new(), parent_at: text(&w["parent_at"]).unwrap() })
            .collect();
        let deleted: Vec<DeletedWorkspace> =
            case["deleted"].as_array().unwrap().iter().map(|d| DeletedWorkspace { id: text(&d["id"]).unwrap(), moved_to: text(&d["moved_to"]), deleted_at: text(&d["deleted_at"]).unwrap(), deleted_by: None }).collect();
        let tree = resolve(&workspaces, &deleted);
        for (id, want) in case["parent"].as_object().unwrap() {
            assert!(tree.is_live(id), "{name}: {id} is live");
            assert_eq!(tree.parent(id), want.as_str(), "{name}: the parent of {id}");
        }
        for (id, want) in case["effective"].as_object().unwrap() {
            assert_eq!(tree.effective(id), want.as_str(), "{name}: {id} is read as");
        }
        for w in case["within"].as_array().unwrap() {
            let (id, scope) = (w["id"].as_str().unwrap(), w["scope"].as_str().unwrap());
            assert_eq!(tree.within(id, scope), w["within"].as_bool().unwrap(), "{name}: {id} within {scope}");
        }
    }
}

// ---- the registry

fn registry() -> (tempfile::TempDir, Registry) {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    (dir, r)
}

/// A registry whose clock stands where the test puts it.
fn at_clock(dir: &std::path::Path, start: OffsetDateTime) -> (Registry, Arc<Mutex<OffsetDateTime>>) {
    let clock = Arc::new(Mutex::new(start));
    let c = clock.clone();
    (Registry::open_with_clock(dir, Arc::new(move || *c.lock().unwrap())).unwrap(), clock)
}

fn evidence(host: &str, name: &str, key: &str) -> Evidence {
    Evidence::new(host, 22, Some(name), vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{key}")).unwrap()])
}

fn evidence_at(host: &str, port: u16, name: Option<&str>, key: &str) -> Evidence {
    Evidence::new(host, port, name, vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{key}")).unwrap()])
}

fn key(n: u8) -> String {
    format!("{:A<42}{}", "fake", (b'a' + n) as char)
}

fn machine(r: &Registry, host: &str, name: &str, n: u8) -> String {
    match r.observe(&evidence(host, name, &key(n))).unwrap() {
        Observation::New { host } => host.id,
        o => panic!("{o:?}"),
    }
}

fn system(r: &Registry, prefix: &str, workspace: Option<&str>) -> String {
    let id = r.create_system(&format!("System {prefix}"), prefix, &[], BY).unwrap().id;
    r.set_system_workspace(&id, workspace).unwrap();
    id
}

fn space(r: &Registry, name: &str, parent: Option<&str>) -> String {
    r.create_workspace(name, parent, BY).unwrap().id
}

fn file_version(dir: &std::path::Path) -> u64 {
    serde_json::from_slice::<Value>(&std::fs::read(dir.join(FILE_NAME)).unwrap()).unwrap()["version"].as_u64().unwrap()
}

#[test]
fn a_file_without_workspaces_keeps_its_version_and_one_with_them_is_version_6() {
    let (dir, r) = registry();
    let s = r.create_system("Shop", "shop", &[], BY).unwrap().id;
    let h = machine(&r, "192.0.2.1", "web", 0);
    r.assign(&h, &s).unwrap();
    r.unassign(&h, &s).unwrap();
    let text = std::fs::read_to_string(dir.path().join(FILE_NAME)).unwrap();
    assert!(file_version(dir.path()) < 6 && !text.contains("workspace"), "{text}");
    let w = space(&r, "Client X", None);
    r.set_system_workspace(&s, Some(&w)).unwrap();
    assert_eq!(file_version(dir.path()), 6);
    let before = (r.workspaces(), r.systems());
    drop(r);
    let r = Registry::open(dir.path()).unwrap();
    assert_eq!((r.workspaces(), r.systems()), before);
}

#[test]
fn a_workspace_that_came_from_the_server_alone_makes_the_file_version_6() {
    let (dir, r) = registry();
    let (other_dir, other) = registry();
    space(&other, "Client X", None);
    assert!(r.sync_workspaces(&WorkspaceDownload { workspaces: other.workspaces(), ..Default::default() }).unwrap());
    assert!(r.changes_since(0).is_empty(), "nothing to send back");
    assert_eq!(file_version(dir.path()), 6);
    drop(other_dir);
}

#[test]
fn names_depth_and_moves_are_checked_when_a_person_acts() {
    let (_d, r) = registry();
    let a = space(&r, "Client X", None);
    assert!(matches!(r.create_workspace("client x", None, BY), Err(Error::WorkspaceNameTaken(_))));
    let b = space(&r, "Client X", Some(&a));
    assert!(matches!(r.create_workspace("  ", None, BY), Err(Error::Invalid { .. })));
    assert!(matches!(r.create_workspace(&"x".repeat(101), None, BY), Err(Error::Invalid { .. })));
    assert!(matches!(r.create_workspace("y", Some("nowhere"), BY), Err(Error::UnknownWorkspace(_))));
    assert!(matches!(r.move_workspace(&a, Some(&b)), Err(Error::WorkspaceCycle(_))));
    assert!(matches!(r.move_workspace(&a, Some(&a)), Err(Error::WorkspaceCycle(_))));
    assert!(matches!(r.move_workspace(&b, None), Err(Error::WorkspaceNameTaken(_))));
    let (before, after) = r.rename_workspace(&b, "Production").unwrap();
    assert_eq!((before.name.as_str(), after.name.as_str()), ("Client X", "Production"));
    r.move_workspace(&b, None).unwrap();
    assert_eq!(r.workspace_tree().parent(&b), None);

    let mut deepest = a.clone();
    for i in 2..=8 {
        deepest = space(&r, &format!("level {i}"), Some(&deepest));
    }
    assert_eq!(r.workspace_tree().path(&deepest).len(), 8);
    assert!(matches!(r.create_workspace("level 9", Some(&deepest), BY), Err(Error::WorkspaceLimit { .. })));
    assert!(matches!(r.move_workspace(&b, Some(&deepest)), Err(Error::WorkspaceLimit { .. })));
    let seq = r.changes_since(0).len();
    r.rename_workspace(&b, "Production").unwrap();
    r.move_workspace(&b, None).unwrap();
    assert_eq!(r.changes_since(0).len(), seq, "what is so already is not a change");
    for i in r.workspaces().len()..MAX_WORKSPACES {
        space(&r, &format!("w{i}"), None);
    }
    assert!(matches!(r.create_workspace("one more", None, BY), Err(Error::WorkspaceLimit { .. })));
}

#[test]
fn a_deletion_moves_the_content_one_level_up_and_only_what_the_person_saw() {
    let (_d, r) = registry();
    let (a, z) = (space(&r, "Client X", None), space(&r, "Client Z", None));
    let b = space(&r, "Production", Some(&a));
    let c = space(&r, "Web", Some(&b));
    let s = system(&r, "shop", Some(&b));
    let h = machine(&r, "192.0.2.1", "web", 0);
    r.set_host_workspace(&h, Some(&b)).unwrap();
    let placed = machine(&r, "192.0.2.2", "db", 1);
    r.assign(&placed, &s).unwrap();
    let seen = r.workspace_content(&b).unwrap();
    assert_eq!(seen, WorkspaceContent { systems: vec![s.clone()], hosts: vec![h.clone()], children: vec![c.clone()] });

    let late = system(&r, "late", Some(&b));
    assert!(matches!(r.delete_workspace(&b, BY, Some(&seen)), Err(Error::WorkspaceChanged(_))));
    r.set_system_workspace(&late, Some(&z)).unwrap();
    let before = r.changes_since(0).len();
    let gone = r.delete_workspace(&b, BY, Some(&seen)).unwrap();
    assert_eq!((gone.moved_to.as_deref(), &gone.content, gone.workspace.name.as_str()), (Some(a.as_str()), &seen, "Production"));
    let changes = r.changes_since(before as u64);
    assert!(matches!(&changes[..], [c] if matches!(&c.kind, ChangeKind::WorkspaceDeleted { .. })), "one change: {changes:?}");
    assert_eq!(r.workspace_content(&a).unwrap(), WorkspaceContent { systems: vec![s.clone()], hosts: vec![h.clone()], children: vec![c.clone()] });
    assert_eq!(r.system(&s).unwrap().workspace.as_deref(), Some(b.as_str()), "the members are not written again");
    assert_eq!(r.host_workspaces()[&placed], [a.clone()]);
    assert!(matches!(r.set_system_workspace(&s, Some(&b)), Err(Error::UnknownWorkspace(_))));
    r.delete_workspace(&a, BY, None).unwrap();
    assert!(r.host_workspaces()[&h].is_empty(), "no workspace is above");
}

#[test]
fn a_host_that_leaves_its_last_system_stays_in_the_workspace() {
    let (_d, r) = registry();
    let (a, b) = (space(&r, "A", None), space(&r, "B", None));
    let (sa, sb, none) = (system(&r, "sa", Some(&a)), system(&r, "sb", Some(&b)), system(&r, "none", None));
    let h = machine(&r, "192.0.2.1", "web", 0);
    let own = || r.host(&h).unwrap().workspace;
    r.assign(&h, &sa).unwrap();
    r.assign(&h, &sb).unwrap();
    assert_eq!(r.host_workspaces()[&h], [a.clone(), b.clone()], "in both");
    assert!(matches!(r.set_host_workspace(&h, Some(&a)), Err(Error::HostFollowsSystems(_))));
    r.unassign(&h, &sa).unwrap();
    assert_eq!(own(), None, "it is still in a system");
    r.unassign(&h, &sb).unwrap();
    assert_eq!(own().as_deref(), Some(b.as_str()));
    // Through the person's edit.
    r.edit_host(&h, &HostEdit { systems: Some(vec![sa.clone()]), ..Default::default() }, false).unwrap();
    r.edit_host(&h, &HostEdit { systems: Some(vec![]), ..Default::default() }, false).unwrap();
    assert_eq!(own().as_deref(), Some(a.as_str()));
    // Through the deletion of the system.
    r.assign(&h, &sb).unwrap();
    r.delete_system(&sb, BY).unwrap();
    assert_eq!(own().as_deref(), Some(b.as_str()));
    // Out of a system in no workspace: in none, or it would show up where it was long ago.
    r.assign(&h, &none).unwrap();
    r.unassign(&h, &none).unwrap();
    assert_eq!(own(), None);
}

#[test]
fn a_merge_keeps_the_own_workspace_of_the_record_that_stays_or_takes_the_other_one() {
    let (_d, r) = registry();
    let (a, b) = (space(&r, "A", None), space(&r, "B", None));
    let (one, two, three) = (machine(&r, "192.0.2.1", "web", 0), machine(&r, "192.0.2.2", "web", 1), machine(&r, "192.0.2.3", "web", 2));
    r.set_host_workspace(&two, Some(&a)).unwrap();
    r.set_host_workspace(&three, Some(&b)).unwrap();
    assert_eq!(r.merge_hosts(&one, &two).unwrap().workspace.as_deref(), Some(a.as_str()));
    assert_eq!(r.merge_hosts(&one, &three).unwrap().workspace.as_deref(), Some(a.as_str()));
}

// ---- several cores

fn download(r: &Registry) -> WorkspaceDownload {
    let systems = r.systems().into_iter().filter_map(|s| Some(SystemWorkspace { system: s.id, workspace: s.workspace, at: s.workspace_at? })).collect();
    WorkspaceDownload { workspaces: r.workspaces(), deleted: Vec::new(), systems }
}

#[test]
fn the_server_value_wins_when_it_is_not_older_and_a_local_change_wins_over_what_the_person_saw() {
    let start = OffsetDateTime::from_unix_timestamp(1_797_415_200).unwrap();
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (ahead, _) = at_clock(d1.path(), start + time::Duration::HOUR);
    let (behind, clock) = at_clock(d2.path(), start);
    let w = space(&ahead, "First", None);
    assert!(behind.sync_workspaces(&download(&ahead)).unwrap());
    assert!(!behind.sync_workspaces(&download(&ahead)).unwrap(), "the same again changes nothing");

    // The clock here is an hour behind, and the person's change still counts as the later one.
    let (_, renamed) = behind.rename_workspace(&w, "Second").unwrap();
    assert!(renamed.name_at > ahead.workspace(&w).unwrap().name_at);
    assert!(!behind.sync_workspaces(&download(&ahead)).unwrap(), "the older value of the server does not come back");
    assert_eq!(behind.workspace(&w).unwrap().name, "Second");
    assert!(ahead.sync_workspaces(&download(&behind)).unwrap());
    assert_eq!(ahead.workspace(&w).unwrap().name, "Second");

    // A system here and not there is left alone, and so is an entry that is not valid.
    let s = system(&behind, "shop", Some(&w));
    *clock.lock().unwrap() += time::Duration::MINUTE;
    let none = |at: &str, system: &str| WorkspaceDownload { systems: vec![SystemWorkspace { system: system.into(), workspace: None, at: at.into() }], ..Default::default() };
    assert!(!behind.sync_workspaces(&none("2026-12-16T09:00:00.000Z", &s)).unwrap(), "older");
    assert!(!behind.sync_workspaces(&none("not a time", &s)).unwrap());
    assert!(!behind.sync_workspaces(&none("2026-12-16T11:00:00.000Z", "00000000-0000-4000-8000-000000000000")).unwrap());
    assert!(behind.sync_workspaces(&none("2026-12-16T11:00:00.000Z", &s)).unwrap());
    assert_eq!(behind.system(&s).unwrap().workspace, None);
}

#[test]
fn a_deletion_is_final_and_the_earliest_one_counts() {
    let (_d, r) = registry();
    let (a, b) = (space(&r, "A", None), space(&r, "B", None));
    let w = space(&r, "Gone", Some(&a));
    let s = system(&r, "shop", Some(&w));
    let known = r.workspace(&w).unwrap();
    let deleted = |to: &str, at: &str| WorkspaceDownload { deleted: vec![DeletedWorkspace { id: w.clone(), moved_to: Some(to.into()), deleted_at: at.into(), deleted_by: None }], ..Default::default() };
    assert!(r.sync_workspaces(&deleted(&a, "2127-01-02T00:00:00.000Z")).unwrap());
    let back = WorkspaceDownload { workspaces: vec![Workspace { name_at: "2128-01-01T00:00:00.000Z".into(), ..known }], ..Default::default() };
    assert!(!r.sync_workspaces(&back).unwrap(), "a later change does not bring it back");
    assert_eq!(r.workspace_content(&a).unwrap().systems, [s.clone()]);
    assert!(r.sync_workspaces(&deleted(&b, "2127-01-01T00:00:00.000Z")).unwrap());
    assert!(!r.sync_workspaces(&deleted(&a, "2127-01-02T00:00:00.000Z")).unwrap());
    assert_eq!(r.workspace_content(&b).unwrap().systems, [s]);
}

/// Two cores moved two workspaces into each other, and the later move is left out. What the person then does has the effect
/// the person sees.
#[test]
fn a_move_after_a_cycle_settles_the_workspace_that_is_shown_at_the_top() {
    let (_d, r) = registry();
    let (a, b, c) = (space(&r, "A", None), space(&r, "B", None), space(&r, "C", None));
    let set = |id: &str, parent: &str, at: &str| Workspace { parent: Some(parent.into()), parent_at: at.into(), ..r.workspace(id).unwrap() };
    // Later than the clock of any computer that runs this: `space` takes the real time.
    let both = WorkspaceDownload { workspaces: vec![set(&a, &b, "2127-01-01T00:00:00.000Z"), set(&b, &a, "2127-01-02T00:00:00.000Z")], ..Default::default() };
    r.sync_workspaces(&both).unwrap();
    assert_eq!((r.workspace_tree().parent(&a), r.workspace_tree().parent(&b)), (Some(b.as_str()), None));
    r.move_workspace(&a, Some(&c)).unwrap();
    let tree = r.workspace_tree();
    assert_eq!((tree.parent(&a), tree.parent(&b)), (Some(c.as_str()), None), "B does not jump into A");
}

// ---- what an agent sees

struct World {
    _dir: tempfile::TempDir,
    agents: AgentRegistry,
    /// The workspace of the agent, one below it and one beside it.
    here: String,
    below: String,
    beside: String,
    s_here: String,
    s_below: String,
    s_beside: String,
    s_none: String,
    web: String,
    /// In a system here and in one beside.
    shared: String,
    other: String,
}

fn world() -> World {
    let (dir, r) = registry();
    let here = space(&r, "Client X", None);
    let (below, beside) = (space(&r, "Production", Some(&here)), space(&r, "Client Y", None));
    let (s_here, s_below, s_beside, s_none) = (system(&r, "here", Some(&here)), system(&r, "below", Some(&below)), system(&r, "beside", Some(&beside)), system(&r, "none", None));
    let (web, shared, other) = (machine(&r, "192.0.2.1", "web", 0), machine(&r, "192.0.2.2", "shared", 1), machine(&r, "192.0.2.3", "other", 2));
    r.assign(&web, &s_below).unwrap();
    r.assign(&shared, &s_beside).unwrap();
    r.assign(&shared, &s_here).unwrap();
    r.assign(&other, &s_beside).unwrap();
    World { _dir: dir, agents: AgentRegistry::new(Arc::new(r)), here, below, beside, s_here, s_below, s_beside, s_none, web, shared, other }
}

fn system_ids(v: &View) -> Vec<String> {
    v.systems().into_iter().map(|s| s.id).collect()
}

fn host_ids(v: &View) -> Vec<String> {
    v.hosts().into_iter().map(|h| h.id).collect()
}

#[test]
fn a_view_without_a_workspace_is_the_whole_registry() {
    let w = world();
    let v = w.agents.view(None, &[]);
    let r = w.agents.person();
    assert_eq!((v.systems(), v.hosts()), (r.systems(), r.hosts()));
    assert_eq!(v.systems_of(&w.shared).unwrap(), r.systems_of(&w.shared).unwrap());
    assert!(v.outside("192.0.2.3").is_empty() && v.has_area("any"));
    assert!(matches!(v.observe(&evidence("192.0.2.9", "new", &key(9))).unwrap(), Observation::New { host } if host.workspace.is_none()));
    assert_eq!(v.recognise(&evidence("192.0.2.3", "other", &key(2))).unwrap(), Recognised::Visible(vec![r.host(&w.other).unwrap()]));
}

#[test]
fn a_view_has_its_workspace_the_ones_below_and_the_allowed_hosts_as_machines() {
    let w = world();
    let v = w.agents.view(Some(&w.here), &[]);
    assert_eq!(system_ids(&v), [w.s_here.clone(), w.s_below.clone()]);
    assert_eq!(host_ids(&v), [w.web.clone(), w.shared.clone()]);
    assert_eq!(v.host(&w.shared).unwrap().systems, [w.s_here.clone()], "the other system is not named");
    assert_eq!(v.systems_of(&w.shared).unwrap().len(), 1);
    assert!(v.system(&w.s_beside).is_none() && v.find_system("beside").is_none() && v.find_system("BELOW").is_some());
    assert!(v.host(&w.other).is_none() && matches!(v.systems_of(&w.other), Err(Error::UnknownHost(_))));
    assert!(matches!(v.hosts_of(&w.s_beside), Err(Error::UnknownSystem(_))));
    assert_eq!(v.catalog(), Catalog { systems: v.systems(), hosts: v.hosts() });
    assert!(v.system(&w.s_none).is_none(), "what has no workspace is outside");

    let v = w.agents.view(Some(&w.here), std::slice::from_ref(&w.other));
    let other = v.host(&w.other).unwrap();
    assert!(other.systems.is_empty() && other.workspace.is_none());
    assert_eq!((v.standing(&w.other), v.standing(&w.web)), (Some(Standing::Granted), Some(Standing::InScope)));
    assert_eq!(system_ids(&v).len(), 2, "its system stays out");

    // Below sees less; an unknown workspace sees nothing.
    assert_eq!(host_ids(&w.agents.view(Some(&w.below), &[])), [w.web.clone()]);
    let nowhere = w.agents.view(Some("nowhere"), &[]);
    assert!(nowhere.systems().is_empty() && nowhere.hosts().is_empty());
}

#[test]
fn a_view_follows_the_registry_at_once_and_a_deleted_workspace_keeps_its_content() {
    let w = world();
    let (v, up) = (w.agents.view(Some(&w.below), &[]), w.agents.view(Some(&w.here), &[]));
    w.agents.person().delete_workspace(&w.below, BY, None).unwrap();
    assert_eq!(host_ids(&v), [w.web.clone()]);
    assert_eq!(system_ids(&up).len(), 2);
    w.agents.person().set_system_workspace(&w.s_below, Some(&w.beside)).unwrap();
    assert!(v.systems().is_empty() && v.hosts().is_empty());
    assert_eq!(system_ids(&up), [w.s_here.clone()]);
}

#[test]
fn a_group_belongs_to_a_view_only_with_all_its_systems() {
    let w = world();
    let r = w.agents.person();
    let infra = SystemEdit { areas: Some(vec!["infra".into()]), ..Default::default() };
    for s in [&w.s_here, &w.s_below] {
        r.edit_system(s, &infra).unwrap();
    }
    let v = w.agents.view(Some(&w.here), &[]);
    assert!(v.has_area("infra") && !v.has_area("nobody"));
    r.edit_system(&w.s_beside, &infra).unwrap();
    assert!(!v.has_area("infra"));
}

#[test]
fn an_address_is_outside_when_only_hosts_outside_have_it() {
    let w = world();
    let v = w.agents.view(Some(&w.here), &[]);
    for spelled in ["192.0.2.3", "192.0.2.3:3389", "https://192.0.2.3:8443/x"] {
        assert_eq!(v.outside(spelled).iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), [w.other.as_str()], "{spelled}");
    }
    assert!(v.outside("192.0.2.1").is_empty() && v.outside("192.0.2.77").is_empty());
    assert!(w.agents.view(Some(&w.here), std::slice::from_ref(&w.other)).outside("192.0.2.3").is_empty());
}

/// A record an agent added is what the agent thinks is there: it does not answer for the machine that was reached.
#[test]
fn a_record_an_agent_added_does_not_bring_an_address_into_the_workspace() {
    let w = world();
    let v = w.agents.view(Some(&w.here), &[]);
    let outside = |address: &str| w.agents.view(Some(&w.here), &[]).outside(address).iter().map(|h| h.id.clone()).collect::<Vec<_>>();
    let HostAddition::Created(added) = v.add_host("192.0.2.3", 8443, None, "claude:c1", "found it", false).unwrap() else { panic!() };
    assert_eq!(outside("https://192.0.2.3:8443"), [w.other.clone()], "still the machine of the other workspace");
    // The person allowed that machine; an address that only added records have is nobody else's; a connection confirms a record.
    assert!(w.agents.view(Some(&w.here), std::slice::from_ref(&w.other)).outside("192.0.2.3").is_empty());
    v.add_host("192.0.2.90", 443, None, "claude:c1", "found it", false).unwrap();
    assert!(outside("192.0.2.90").is_empty());
    let Observation::Known { host, .. } = v.observe(&evidence_at("192.0.2.3", 8443, None, &key(6))).unwrap() else { panic!() };
    assert_eq!(host.id, added.id);
    assert!(outside("192.0.2.3").is_empty());
}

#[test]
fn a_session_with_a_machine_outside_is_recognised_and_records_nothing() {
    let w = world();
    let v = w.agents.view(Some(&w.here), &[]);
    let r = w.agents.person();
    // The machine of another workspace, reached under a name nobody knows.
    let e = evidence("192.0.2.50", "other", &key(2));
    assert_eq!(v.recognise(&e).unwrap(), Recognised::Outside(vec![r.host(&w.other).unwrap()]));
    let before = r.changes_since(0).len();
    assert!(matches!(v.observe(&e), Err(Error::OutsideWorkspace)));
    assert_eq!(r.changes_since(0).len(), before);
    // The person allowed it: it is recorded on the record, and shown as a machine only.
    let allowed = w.agents.view(Some(&w.here), std::slice::from_ref(&w.other));
    let Observation::Known { host, address_added: true, .. } = allowed.observe(&e).unwrap() else { panic!() };
    assert!(host.systems.is_empty());
    assert_eq!(r.host(&w.other).unwrap().addresses.len(), 2);
    // Another machine at an address and with a name that only an outside host has: two networks may use one address. It is
    // new here, and for an agent that sees everything the key of the known host changed.
    let twin = evidence("192.0.2.3", "other", &key(7));
    assert!(matches!(w.agents.view(None, &[]).recognise(&twin).unwrap(), Recognised::Visible(_)));
    assert_eq!(v.recognise(&twin).unwrap(), Recognised::Unknown);
    let Observation::New { host } = v.observe(&twin).unwrap() else { panic!() };
    assert_eq!(host.workspace.as_deref(), Some(w.here.as_str()));
    assert!(host_ids(&v).contains(&host.id));
    assert_eq!(v.recognise(&Evidence::new("192.0.2.3", 22, None, vec![])).unwrap(), Recognised::Unidentified);
}

#[test]
fn what_an_agent_adds_starts_in_its_workspace_and_only_what_it_sees_is_compared() {
    let w = world();
    let v = w.agents.view(Some(&w.here), &[]);
    let SystemAddition::Created(s) = v.create_system("System beside", "mine", &[], "claude:c1", "found it", false).unwrap() else { panic!("a similar name outside is not told") };
    assert_eq!(s.workspace.as_deref(), Some(w.here.as_str()));
    assert!(matches!(v.create_system("System here", "mine2", &[], "claude:c1", "found it", false).unwrap(), SystemAddition::Similar(list) if list.len() == 1));
    // A prefix is unique within a workspace: one used by a system outside does not refuse it (and is not revealed), one used in the
    // agent's own workspace does.
    assert!(matches!(v.create_system("Another", "beside", &[], "claude:c1", "found it", false).unwrap(), SystemAddition::Created(_)));
    assert!(matches!(v.create_system("Third", "here", &[], "claude:c1", "found it", false), Err(Error::DuplicatePrefix(_))));
    let HostAddition::Created(h) = v.add_host("192.0.2.3", 22, Some("other"), "claude:c1", "found it", false).unwrap() else { panic!() };
    assert_eq!(h.workspace.as_deref(), Some(w.here.as_str()));
    let HostAddition::Known(shared) = v.add_host("192.0.2.2", 22, None, "claude:c1", "found it", false).unwrap() else { panic!() };
    assert_eq!(shared.systems, [w.s_here.clone()]);

    v.assign(&h.id, &s.id).unwrap();
    assert!(matches!(v.assign(&h.id, &w.s_beside), Err(Error::UnknownSystem(_))));
    assert!(matches!(v.assign(&w.other, &s.id), Err(Error::UnknownHost(_))));
    let allowed = w.agents.view(Some(&w.here), std::slice::from_ref(&w.other));
    assert!(matches!(allowed.assign(&w.other, &s.id), Err(Error::OutsideWorkspace)), "the person places it");
}

#[test]
fn a_cluster_of_another_workspace_is_recognised_and_not_added_again() {
    let w = world();
    let uid = "5e1f3c6a-0000-4000-8000-00000000000a";
    let e = ClusterEvidence::new("https://k8s.example.test:6443", Some(uid), None).unwrap();
    let there = w.agents.view(Some(&w.beside), &[]);
    let here = w.agents.view(Some(&w.here), &[]);
    let ClusterAddition::Created(c) = there.add_cluster(&e, "shop", None, None).unwrap() else { panic!() };
    assert_eq!(c.workspace.as_deref(), Some(w.beside.as_str()));
    assert!(matches!(here.recognise_cluster(&e), Recognised::Outside(list) if list[0].id == c.id));
    assert!(matches!(here.add_cluster(&e, "mine", None, None), Err(Error::OutsideWorkspace)));
    assert!(matches!(there.add_cluster(&e, "again", None, None).unwrap(), ClusterAddition::Found(_)));
    let scope = PlacementScope { namespaces: vec!["shop-prod".into()], ..Default::default() };
    assert!(there.place(&c.id, &w.s_beside, &scope).unwrap());
    assert!(matches!(here.place(&c.id, &w.s_here, &scope), Err(Error::UnknownHost(_))));
    assert!(here.outside("k8s.example.test").is_empty(), "a cluster is not the far end of a session");
}

// ---- clones that nobody has confirmed

#[test]
fn a_machine_with_a_known_key_and_another_name_is_outside_until_it_is_allowed_itself() {
    let w = world();
    let v = w.agents.view(Some(&w.here), &[]);
    // `shared` is in a system of the agent's workspace; its clone reports another name at another address.
    let clone = evidence("192.0.2.20", "shared-dev", &key(1));
    let Recognised::Outside(stand_in) = v.recognise(&clone).unwrap() else { panic!("an unconfirmed clone must be outside") };
    let [machine_asked] = stand_in.as_slice() else { panic!("one machine is asked about") };
    assert!(machine_asked.id.starts_with("unconfirmed:") && machine_asked.id != w.shared, "it is not the record of the original");
    assert_eq!(machine_asked.machine_name.as_deref(), Some("shared-dev"));
    assert!(matches!(v.observe(&clone), Err(Error::OutsideWorkspace)), "nothing of the agent records or reads it");
    // The original is in view as before.
    assert!(matches!(v.recognise(&evidence("192.0.2.2", "shared", &key(1))).unwrap(), Recognised::Visible(_)));

    // A permission for the original's record does not open the clone.
    let original = w.agents.view(Some(&w.here), &[w.shared.clone()]);
    assert!(matches!(original.recognise(&clone).unwrap(), Recognised::Outside(_)));
    // A permission for the machine as reported opens it, and only it: not another clone, not the same name elsewhere.
    let allowed = w.agents.view(Some(&w.here), &[machine_asked.id.clone()]);
    assert!(matches!(allowed.recognise(&clone).unwrap(), Recognised::Visible(_)));
    assert!(matches!(allowed.recognise(&evidence("192.0.2.21", "shared-test", &key(1))).unwrap(), Recognised::Outside(_)));
    assert!(matches!(allowed.recognise(&evidence("192.0.2.21", "shared-dev", &key(1))).unwrap(), Recognised::Outside(_)), "another address is another machine");

    // A view without a workspace is not stricter than before.
    assert!(matches!(w.agents.view(None, &[]).recognise(&clone).unwrap(), Recognised::Visible(_)));
}

#[test]
fn clones_that_cannot_be_told_apart_are_outside_and_a_clone_that_was_confirmed_is_not() {
    let w = world();
    let r = w.agents.person();
    let v = w.agents.view(Some(&w.here), &[]);
    // The person said "another machine": the clone has its own record, and a connection by its name finds it.
    let own = r.create_host(&evidence("192.0.2.20", "shared-dev", &key(1))).unwrap();
    r.set_host_workspace(&own.id, Some(&w.here)).unwrap();
    assert!(matches!(v.recognise(&evidence("192.0.2.20", "shared-dev", &key(1))).unwrap(), Recognised::Visible(_)));
    // A third machine with the key that reports no name fits neither record by name or address.
    let nameless = Evidence::new("192.0.2.30", 22, None, vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:{}", key(1))).unwrap()]);
    let Recognised::Outside(asked) = v.recognise(&nameless).unwrap() else { panic!() };
    // The person allows the machine: that is no answer to which record it is, so nothing is written to any of them, and only
    // the records of the workspace are named.
    let allowed = w.agents.view(Some(&w.here), &[asked[0].id.clone()]);
    let before = (r.hosts(), r.changes_since(0).len());
    let Observation::Ambiguous { hosts } = allowed.observe(&nameless).unwrap() else { panic!("the oldest record is a guess") };
    assert_eq!(hosts.iter().map(|h| h.id.clone()).collect::<Vec<_>>(), [w.shared.clone(), own.id.clone()]);
    assert_eq!((r.hosts(), r.changes_since(0).len()), before);
    // From a workspace that sees neither of the records nothing is named.
    let empty = space(r, "Client Z", None);
    let beside = w.agents.view(Some(&empty), &[]);
    let Recognised::Outside(asked) = beside.recognise(&nameless).unwrap() else { panic!() };
    assert!(matches!(w.agents.view(Some(&empty), &[asked[0].id.clone()]).observe(&nameless), Err(Error::OutsideWorkspace)));
    assert_eq!(r.changes_since(0).len(), before.1 + 1, "only the new workspace");
}

// ---- one prefix per workspace

#[test]
fn a_prefix_is_unique_within_a_workspace_not_in_the_registry() {
    let (_d, r) = registry();
    let (w1, w2) = (space(&r, "Client X", None), space(&r, "Client Y", None));
    let first = system(&r, "alder", Some(&w1));
    // The same prefix in another workspace and in none is allowed; in the same workspace it is not.
    let second = r.create_system("Alder", "alder", &[], BY).unwrap();
    r.set_system_workspace(&second.id, Some(&w2)).unwrap();
    assert!(matches!(r.create_system("Alder again", "alder", &[], BY), Ok(_)), "no workspace is one place of its own");
    assert!(matches!(r.create_system("Alder again", "alder", &[], BY), Err(Error::DuplicatePrefix(_))));
    // A system cannot be moved into a workspace that uses its prefix, and nothing changes when it is refused.
    let third = r.systems().into_iter().find(|s| s.prefix == "alder" && s.workspace.is_none()).unwrap();
    let before = r.last_change();
    match r.set_system_workspace(&third.id, Some(&w1)) {
        Err(Error::PrefixUsed { system, name, .. }) => assert_eq!((system, name.as_str()), (first.clone(), "System alder")),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.last_change(), before);
    // A prefix edit is checked in the system's own workspace.
    let other = system(&r, "other", Some(&w2));
    let edit = |p: &str| SystemEdit { prefix: Some(p.into()), ..Default::default() };
    r.edit_system(&other, &edit("alder")).unwrap_err();
    r.edit_system(&other, &edit("later")).unwrap();
    assert!(matches!(r.edit_system(&other, &edit("alder")), Err(Error::DuplicatePrefix(_))), "the second workspace has alder already");
}

#[test]
fn deleting_a_workspace_is_refused_when_its_content_would_meet_its_own_prefix_one_level_up() {
    let (_d, r) = registry();
    let top = space(&r, "Top", None);
    let child = space(&r, "Child", Some(&top));
    let up = system(&r, "alder", Some(&top));
    let down = system(&r, "alder", Some(&child));
    assert_ne!(up, down);
    let before = r.last_change();
    match r.delete_workspace(&child, BY, None) {
        Err(Error::PrefixUsed { system, .. }) => assert_eq!(system, up),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.last_change(), before, "nothing changed");
    // Without the clash it works and the content is one level up.
    r.set_system_workspace(&up, None).unwrap();
    r.delete_workspace(&child, BY, None).unwrap();
    assert_eq!(r.system(&down).unwrap().workspace.as_deref(), Some(child.as_str()), "stored as it was, read one level up");
}

#[test]
fn an_agent_names_a_prefix_that_the_scope_holds_twice_and_gets_both() {
    let (_d, r) = registry();
    let top = space(&r, "Top", None);
    let child = space(&r, "Child", Some(&top));
    let (a, b) = (system(&r, "alder", Some(&top)), system(&r, "alder", Some(&child)));
    let agents = AgentRegistry::new(Arc::new(r));
    let whole = agents.view(None, &[]);
    let mut ids: Vec<String> = whole.find_systems("Alder").into_iter().map(|s| s.id).collect();
    ids.sort();
    let mut want = vec![a.clone(), b.clone()];
    want.sort();
    assert_eq!(ids, want);
    assert!(whole.find_system("alder").is_none(), "never the first of several");
    assert_eq!(whole.find_system(&a).map(|s| s.id), Some(a.clone()), "the id names one");
    // An agent of the child workspace holds one of them, and learns nothing of the other.
    let inside = agents.view(Some(&child), &[]);
    assert_eq!(inside.find_system("alder").map(|s| s.id), Some(b));
    assert_eq!(whole.workspace_name_of(&whole.find_systems(&a)[0]).as_deref(), Some("Top"));
}
