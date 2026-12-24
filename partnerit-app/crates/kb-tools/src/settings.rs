//! The user's switches of the collection: collectors turned off per system (or per host while it has no system), and
//! the whole collection turned off. One small JSON file next to the knowledge base, written atomically. Read on every
//! collection, so a change applies at once.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// The file name below the knowledge base's root (it does not collide with the knowledge base's own files).
pub const SETTINGS_FILE: &str = "collection-settings.json";

/// The switches of one system or host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Switches {
    /// Collector identifiers that do not run.
    #[serde(default)]
    pub disabled: Vec<String>,
    /// Nothing is collected at all.
    #[serde(default)]
    pub collection_disabled: bool,
}

/// What the switches belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsTarget {
    /// A system (UUID): all its hosts.
    System(String),
    /// A host (UUID): its own switches, which apply whether or not it is in systems.
    Host(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    systems: BTreeMap<String, Switches>,
    #[serde(default)]
    hosts: BTreeMap<String, Switches>,
}

/// The switches that apply to a host, and where each part comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effective {
    /// The union.
    pub switches: Switches,
    /// The host's own switches (if any are set), then each system's that has any set.
    pub sources: Vec<(SettingsTarget, Switches)>,
}

/// The settings file.
pub struct Settings {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Settings {
    pub fn new(path: impl Into<PathBuf>) -> Settings {
        Settings { path: path.into(), lock: Mutex::new(()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> File {
        std::fs::read(&self.path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// The switches that apply to a host: its system's when it has one, its own otherwise.
    pub fn switches(&self, host: &str, system: Option<&str>) -> Switches {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let f = self.read();
        match system {
            Some(s) => f.systems.get(&s.to_ascii_lowercase()).cloned().unwrap_or_default(),
            None => f.hosts.get(&host.to_ascii_lowercase()).cloned().unwrap_or_default(),
        }
    }

    /// The switches that apply to a host in any number of systems (owner's decision, 2026-12-10): the union of the
    /// host's own switches and those of every system it is in. A collector switched off by any of them is skipped,
    /// and the collection is off when any of them turns it off, so placing a host in a system never starts a
    /// collector someone switched off on it. `sources` lists every non-empty contribution, host first, then the
    /// systems in the order given, for a view that shows who set what.
    pub fn effective(&self, host: &str, systems: &[String]) -> Effective {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let f = self.read();
        let mut sources = Vec::new();
        if let Some(sw) = f.hosts.get(&host.to_ascii_lowercase()) {
            sources.push((SettingsTarget::Host(host.to_ascii_lowercase()), sw.clone()));
        }
        for s in systems {
            if let Some(sw) = f.systems.get(&s.to_ascii_lowercase()) {
                sources.push((SettingsTarget::System(s.to_ascii_lowercase()), sw.clone()));
            }
        }
        sources.retain(|(_, sw)| sw.collection_disabled || !sw.disabled.is_empty());
        let mut switches = Switches::default();
        for (_, sw) in &sources {
            switches.disabled.extend(sw.disabled.iter().cloned());
            switches.collection_disabled |= sw.collection_disabled;
        }
        switches.disabled.sort();
        switches.disabled.dedup();
        Effective { switches, sources }
    }

    /// Forgets the switches of `target` (a deleted system's); returns whether there were any. The file is not touched
    /// when there were none.
    pub fn remove(&self, target: &SettingsTarget) -> std::io::Result<bool> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut f = self.read();
        let had = match target {
            SettingsTarget::System(s) => f.systems.remove(&s.to_ascii_lowercase()).is_some(),
            SettingsTarget::Host(h) => f.hosts.remove(&h.to_ascii_lowercase()).is_some(),
        };
        if had {
            self.write(&f)?;
        }
        Ok(had)
    }

    fn write(&self, f: &File) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(f).map_err(std::io::Error::other)?)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// Gives the host `keep` what is switched off on `absorb` as well; the switches of `absorb` stay until its record is gone.
    pub fn join_hosts(&self, keep: &str, absorb: &str) -> std::io::Result<()> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut f = self.read();
        let Some(more) = f.hosts.get(&absorb.to_ascii_lowercase()).filter(|s| **s != Switches::default()).cloned() else { return Ok(()) };
        let kept = f.hosts.entry(keep.to_ascii_lowercase()).or_default();
        kept.disabled.extend(more.disabled);
        kept.disabled.sort();
        kept.disabled.dedup();
        kept.collection_disabled |= more.collection_disabled;
        self.write(&f)
    }

    /// Sets the switches of `target` (the window's settings, or a test). Unknown collector identifiers are kept: the
    /// plan ignores them.
    pub fn set(&self, target: &SettingsTarget, switches: Switches) -> std::io::Result<()> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut f = self.read();
        let mut sw = switches;
        sw.disabled.sort();
        sw.disabled.dedup();
        match target {
            SettingsTarget::System(s) => f.systems.insert(s.to_ascii_lowercase(), sw),
            SettingsTarget::Host(h) => f.hosts.insert(h.to_ascii_lowercase(), sw),
        };
        self.write(&f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_per_system_and_per_host() {
        let d = tempfile::tempdir().unwrap();
        let s = Settings::new(d.path().join(SETTINGS_FILE));
        let sys = "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21";
        let host = "1b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21";
        assert_eq!(s.switches(host, Some(sys)), Switches::default());
        s.set(&SettingsTarget::System(sys.into()), Switches { disabled: vec!["linux.packages".into(), "linux.packages".into()], collection_disabled: false }).unwrap();
        s.set(&SettingsTarget::Host(host.into()), Switches { disabled: vec![], collection_disabled: true }).unwrap();
        assert_eq!(s.switches(host, Some(sys)).disabled, vec!["linux.packages".to_string()]);
        assert!(s.switches(host, None).collection_disabled);
        assert!(!s.switches(host, Some(sys)).collection_disabled);
    }

    #[test]
    fn removing_the_switches_of_a_system_leaves_the_others() {
        let d = tempfile::tempdir().unwrap();
        let s = Settings::new(d.path().join(SETTINGS_FILE));
        let (a, b) = ("5a1d0c3e-0000-4000-8000-00000000000a", "5a1d0c3e-0000-4000-8000-00000000000b");
        let off = Switches { disabled: vec!["ports".into()], collection_disabled: true };
        s.set(&SettingsTarget::System(a.into()), off.clone()).unwrap();
        s.set(&SettingsTarget::System(b.into()), off.clone()).unwrap();
        assert!(s.remove(&SettingsTarget::System(a.to_ascii_uppercase())).unwrap());
        assert_eq!(s.switches("h", Some(a)), Switches::default());
        assert_eq!(s.switches("h", Some(b)), off);
        assert!(!s.remove(&SettingsTarget::System(a.into())).unwrap(), "nothing to remove the second time");
        assert!(!d.path().join("collection-settings.json.tmp").exists());
    }

    #[test]
    fn joined_hosts_keep_what_was_switched_off_on_either() {
        let d = tempfile::tempdir().unwrap();
        let s = Settings::new(d.path().join(SETTINGS_FILE));
        let (keep, gone) = ("5a1d0c3e-0000-4000-8000-000000000001", "5a1d0c3e-0000-4000-8000-000000000002");
        s.join_hosts(keep, gone).unwrap();
        assert!(!s.path().exists(), "nothing to write");
        s.set(&SettingsTarget::Host(keep.into()), Switches { disabled: vec!["ports".into()], collection_disabled: false }).unwrap();
        s.set(&SettingsTarget::Host(gone.into()), Switches { disabled: vec!["packages".into(), "ports".into()], collection_disabled: true }).unwrap();
        s.join_hosts(keep, gone).unwrap();
        s.join_hosts(keep, gone).unwrap();
        assert_eq!(s.switches(keep, None), Switches { disabled: vec!["packages".into(), "ports".into()], collection_disabled: true });
    }

    #[test]
    fn effective_switches_are_the_union_of_the_host_and_its_systems() {
        let d = tempfile::tempdir().unwrap();
        let s = Settings::new(d.path().join(SETTINGS_FILE));
        let host = "5a1d0c3e-0000-4000-8000-000000000001";
        let (a, b) = ("5a1d0c3e-0000-4000-8000-00000000000a".to_string(), "5a1d0c3e-0000-4000-8000-00000000000b".to_string());
        let off = |ids: &[&str], all: bool| Switches { disabled: ids.iter().map(|x| x.to_string()).collect(), collection_disabled: all };
        s.set(&SettingsTarget::Host(host.into()), off(&["ports"], false)).unwrap();
        s.set(&SettingsTarget::System(a.clone()), off(&["packages", "ports"], false)).unwrap();
        s.set(&SettingsTarget::System(b.clone()), off(&[], false)).unwrap();
        let e = s.effective(host, &[a.clone(), b.clone()]);
        assert_eq!(e.switches, off(&["packages", "ports"], false));
        assert_eq!(e.sources.len(), 2, "a system with nothing switched off is not a source");
        assert_eq!(e.sources[0].0, SettingsTarget::Host(host.into()));
        // The host's own switches keep applying after it is placed.
        assert_eq!(s.effective(host, &[b.clone()]).switches, off(&["ports"], false));
        s.set(&SettingsTarget::System(b.clone()), off(&[], true)).unwrap();
        assert!(s.effective(host, &[a, b]).switches.collection_disabled);
        assert_eq!(s.effective("5a1d0c3e-0000-4000-8000-000000000002", &[]), Effective::default());
    }
}
