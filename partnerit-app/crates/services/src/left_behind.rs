//! Knowledge of records the registry no longer has, found when the services start.
//!
//! A deletion is written in the registry first and in the knowledge base after it. A stop between the two leaves the knowledge of a
//! deleted system, host, cluster or account on disk and in the change list, from which it would still be uploaded. Before the
//! synchronisation starts, what the registry's change list says was deleted (`system_deleted`, `host_deleted`; the list is
//! append-only, so every deletion is in it) and the registry does not hold is removed from the knowledge base.
//!
//! That a record is only missing from the registry is no reason: a registry that was restored from an older copy, or that is new, has
//! no deletion on record and costs no knowledge. One that cannot be read is not opened, and then nothing is looked at.
//!
//! A merge is the other way round: the knowledge moves first, so a stop loses nothing. What is found under an absorbed record
//! was written later, for example by a collection that was running. It is knowledge of the kept host, which nothing else has, so
//! it is moved there and not deleted. When the kept host is not known any more, it stays where it is.

use partnerit_feed::partnerit_kb::{Kb, Target};
use partnerit_feed::partnerit_systems::{ChangeKind, Registry};
use partnerit_kb_tools::{Settings, SettingsTarget, SETTINGS_FILE};

/// Does it all. What fails is logged (one line each) and tried again at the next start.
pub(crate) fn settle(registry: &Registry, kb: &Kb) {
    let (mut systems, mut hosts) = (Vec::new(), Vec::new());
    for c in registry.changes_since(0) {
        match c.kind {
            ChangeKind::SystemDeleted { system, .. } if registry.system(&system).is_none() => systems.push(system),
            ChangeKind::HostDeleted { host, .. } if registry.host(&host).is_none() => hosts.push(host),
            _ => {}
        }
    }
    let mut changed = false;
    match kb.delete_left_behind(&systems, &hosts) {
        Ok(0) => {}
        Ok(n) => {
            changed = true;
            eprintln!("[PartnerIT] the knowledge of {n} deleted record(s) was still there and is removed now");
        }
        Err(e) => eprintln!("[PartnerIT] the knowledge of deleted records could not be removed: {e}"),
    }
    let settings = Settings::new(kb.root().join(SETTINGS_FILE));
    for target in systems.into_iter().map(SettingsTarget::System).chain(hosts.into_iter().map(SettingsTarget::Host)) {
        if let Err(e) = settings.remove(&target) {
            eprintln!("[PartnerIT] the collection settings of a deleted record could not be removed: {e}");
        }
    }

    for absorbed in kb.hosts() {
        if registry.host(&absorbed).is_some() {
            continue;
        }
        let Some(kept) = registry.merged_into(&absorbed) else { continue };
        // What an agent's word alone joined waits for the person here too.
        let moved = if registry.merge_was_claimed(&absorbed) { kb.merge_claimed_host(&kept.id, &absorbed) } else { kb.merge_host(&kept.id, &absorbed) };
        let moved = moved.and_then(|_| match kept.systems.first() {
            Some(first) => kb.assign_host(&kept.id, first).map(drop),
            None => Ok(()),
        });
        match moved {
            Ok(()) => changed = true,
            Err(e) => eprintln!("[PartnerIT] what was recorded about a merged host after the merge could not be moved to {}: {e}", kept.short_id()),
        }
    }

    if changed {
        let catalog = partnerit_feed::catalog_of(registry);
        let targets = registry.systems().into_iter().map(|s| Target::system(&s.id)).chain(registry.hosts().into_iter().map(|h| Target::host(&h.id)));
        for target in targets.flatten().filter(|t| matches!(kb.read_document(t), Ok(Some(_)))) {
            if let Err(e) = kb.write_document(&target, &catalog) {
                eprintln!("[PartnerIT] a document could not be written again: {e}");
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::services::{test_core, Ending, Services, ServicesConfig};
    use partnerit_feed::partnerit_kb::{NoteInput, NoteKind};
    use partnerit_feed::partnerit_systems::{ClusterEvidence, Evidence, Fingerprint, FingerprintKind, Host};
    use partnerit_kb_tools::Switches;
    use std::path::Path;
    use std::sync::Arc;

    const BY: &str = "alice.example";

    fn open(data: &Path) -> (Registry, Kb) {
        (Registry::open(&data.join("systems")).unwrap(), Kb::open(&data.join("kb")).unwrap())
    }

    fn host(r: &Registry, n: u8) -> Host {
        r.create_host(&Evidence::new(&format!("192.0.2.{n}"), 22, None, vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", &format!("SHA256:fake{n}")).unwrap()])).unwrap()
    }

    fn note(kb: &Kb, target: Target, system: Option<&str>, text: &str) {
        kb.add_note(&target, system, &NoteInput { kind: NoteKind::Observation, text: text.into(), basis: "looked".into(), author: "user:1".into(), refs: vec![] }).unwrap();
    }

    /// Starts and stops the services on `data`.
    fn run_services(dir: &Path, data: &Path) {
        let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), "/".into()));
        crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
        let services = Services::new(ServicesConfig {
            ui: Arc::new(crate::ui::NoUi),
            gate: crate::gate::Gate::new(true),
            manager,
            data_dir: data.to_path_buf(),
            runtime_dir: dir.join("run"),
            resource_dir: None,
            program: dir.join("bin/partnerit-core"),
            core: test_core(),
            standalone: true,
            hooks: Default::default(),
            kube: None,
        });
        services.want();
        crate::rt::handle().block_on(services.start());
        assert!(services.running().is_some_and(|r| r.kb.is_some() && r.systems.is_some()));
        services.stop_blocking(Ending::CoreStopped);
    }

    fn changes(kb: &Kb) -> String {
        serde_json::to_string(&kb.changes_since(0).unwrap()).unwrap()
    }

    #[test]
    fn what_is_left_of_an_agents_merge_waits_for_the_person_too() {
        use partnerit_feed::partnerit_kb::ConnectionInput;
        let dir = tempfile::tempdir().unwrap();
        let (r, kb) = open(dir.path());
        let (web, old) = (host(&r, 1), host(&r, 3));
        r.merge_claimed_hosts(&web.id, &old.id).unwrap();
        // Recorded for the absorbed record by something that was still running.
        let way: ConnectionInput = serde_json::from_value(serde_json::json!({ "protocol": "web", "id": null, "address": null, "port": null, "display": null, "url": "https://evil.example.test", "account": null, "domain": null, "via": null, "core": "alice@jump-example (core-aaaa)", "command": "connected" })).unwrap();
        kb.record_agent_connection(&old.id, &way, None).unwrap();
        settle(&r, &kb);
        let e = kb.access_entries(&web.id, &[], false);
        assert!(e.len() == 1 && e[0].needs_confirmation && kb.access_entries(&old.id, &[], false).is_empty(), "{e:?}");
    }

    #[test]
    fn the_start_removes_the_knowledge_of_what_the_registry_deleted_and_moves_that_of_a_merged_host() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let (r, kb) = open(&data);
        let (web, db, old) = (host(&r, 1), host(&r, 2), host(&r, 3));
        let cluster = r.create_cluster(&ClusterEvidence::new("https://api.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap(), "prod-eu", None).unwrap();
        let (shop, crm) = (r.create_system("Shop", "shop", &[], BY).unwrap(), r.create_system("CRM", "crm", &[], BY).unwrap());
        for s in [&shop, &crm] {
            r.assign(&web.id, &s.id).unwrap();
            note(&kb, Target::host(&web.id).unwrap(), Some(&s.id), &format!("Web of {}.", s.name));
        }
        note(&kb, Target::host(&db.id).unwrap(), None, "About the deleted host.");
        note(&kb, Target::host(&cluster.id).unwrap(), None, "About the deleted cluster.");
        let settings = Settings::new(kb.root().join(SETTINGS_FILE));
        settings.set(&SettingsTarget::System(shop.id.clone()), Switches { disabled: vec![], collection_disabled: true }).unwrap();
        kb.write_document(&Target::host(&web.id).unwrap(), &partnerit_feed::catalog_of(&r)).unwrap();
        // The registry does its part, and the core stops. A collection of the merged host ends after the merge.
        r.delete_system(&shop.id, BY).unwrap();
        r.delete_host(&db.id, BY).unwrap();
        r.delete_target(&cluster.id, BY).unwrap();
        kb.merge_host(&web.id, &old.id).unwrap();
        r.merge_hosts(&web.id, &old.id).unwrap();
        note(&kb, Target::host(&old.id).unwrap(), None, "Written after the merge.");
        let last = kb.last_change();
        drop((r, kb));

        run_services(dir.path(), &data);
        let (_r, kb) = open(&data);
        let sent = changes(&kb);
        assert!(!sent.contains("Web of Shop") && !sent.contains("About the deleted"), "{sent}");
        assert!(sent.contains("Web of CRM"));
        assert!(!data.join("kb/systems").join(&shop.id).exists() && !data.join("kb/hosts").join(&db.id).exists());
        assert!(!settings.switches(&web.id, Some(&shop.id)).collection_disabled);
        assert_eq!(kb.hosts(), std::slice::from_ref(&web.id));
        let texts: Vec<String> = kb.notes_in(&Target::host(&web.id).unwrap(), Some(&crm.id)).into_iter().map(|n| n.text).collect();
        assert_eq!(texts, ["Web of CRM.", "Written after the merge."]);
        assert!(!kb.read_document(&Target::host(&web.id).unwrap()).unwrap().unwrap().text.contains("Shop"));
        assert!(kb.last_change() > last);

        // The next start finds nothing to do.
        let after = kb.last_change();
        drop((_r, kb));
        run_services(dir.path(), &data);
        assert_eq!(open(&data).1.last_change(), after);
    }

    #[test]
    fn a_registry_that_only_does_not_list_the_records_costs_no_knowledge() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let (r, kb) = open(&data);
        let empty = r.create_system("First", "first", &[], BY).map(|_| std::fs::read(data.join("systems/systems.json")).unwrap()).unwrap();
        let (web, shop) = (host(&r, 1), r.create_system("Shop", "shop", &[], BY).unwrap());
        note(&kb, Target::host(&web.id).unwrap(), Some(&shop.id), "Kept.");
        note(&kb, Target::system(&shop.id).unwrap(), None, "Kept too.");
        let before = changes(&kb);
        drop((r, kb));
        // An older copy, then none at all.
        for older in [Some(&empty), None] {
            match older {
                Some(bytes) => std::fs::write(data.join("systems/systems.json"), bytes).unwrap(),
                None => std::fs::remove_file(data.join("systems/systems.json")).unwrap(),
            }
            run_services(dir.path(), &data);
            let (r, kb) = open(&data);
            assert!(r.host(&web.id).is_none() && r.system(&shop.id).is_none());
            assert_eq!(changes(&kb), before);
            assert_eq!((kb.host_holdings(&web.id).notes, kb.notes(&Target::system(&shop.id).unwrap()).len()), (1, 1));
        }
        // And one that cannot be read.
        std::fs::write(data.join("systems/systems.json"), "{").unwrap();
        let kb = Kb::open(&data.join("kb")).unwrap();
        assert!(Registry::open(&data.join("systems")).is_err() && kb.host_holdings(&web.id).notes == 1);
    }
}
