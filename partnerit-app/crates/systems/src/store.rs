//! The registry file: one JSON document, written atomically, guarded by a lock file.
//!
//! Format versions:
//! - 1: a host has `system` (one system or `null`);
//! - 2: a host has `systems`, the list of its placements in the order they were added (a host may belong to several
//!   systems). A version 1 file is read by folding its `system` into `systems`; it is written as version 2 at the next
//!   change, and from then on an older build refuses it ([`Error::NewerVersion`]). The change list is the same in both;
//! - 3: the registry also keeps `deleted_systems` (the tombstones of deleted systems, see
//!   [`crate::Registry::delete_system`]) and its change list may hold `system_deleted`. A build that does not know the
//!   kind could not read the change list, so it refuses a version 3 file with [`Error::NewerVersion`] instead of
//!   reporting it as corrupt. A version 1 or 2 file is read as it is and written as version 3 at the next change;
//! - 4: the registry holds, or held, a Kubernetes cluster or a cloud account: a record with a `kind`, and the change
//!   kinds and fingerprint kinds that only such records have. A record without a `kind` is a host. An older build would
//!   take a cluster for a machine and offer to connect to it, and would drop its scope and its marks at the next
//!   write, so it has to refuse the file ([`Error::NewerVersion`], the file stays untouched).
//!   A registry that never held one is still written as version 3, byte for byte as before: an older build loses
//!   nothing in it, so going back to the previous release keeps working until the first cluster is added;
//! - 5: the change list holds what only a person's edits write: a changed area or prefix, a given name, a corrected address
//!   or machine name of a host that awaits its identity, a deleted host. An older build cannot read these kinds, so it has
//!   to refuse the file. Adding a system or a host by hand writes the old kinds (unless the host gets a name of the
//!   person's) and keeps the old version;
//! - 6: the registry holds, or held, a workspace: the lists `workspaces` and `deleted_workspaces`, the field `workspace` of a
//!   system or a host, and the change kinds of them. An older build would drop the tree at its next write and show every
//!   agent everything, so it has to refuse the file. The version follows the content and not only the change list, because
//!   workspaces that came from the server are not in the list. Without any of this the file is as before;
//! - 7: a system is in several system groups: `areas` (a list) replaces `area` (one identifier or `null`) in a system, in
//!   `system_created` and in `system_area_set`. An older file is read by folding `area` into a one-item list. An older build
//!   would read `areas` as no group and drop it at its next write, so a registry where a system has a group, or a change
//!   names one, has to be refused by it. Without any group the file is as before, except that the empty `area` key is no
//!   longer written (an older build reads its absence as no group).

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::merged::MergedHost;
use crate::model::{Change, ChangeKind, DeletedSystem, Host, System};
use crate::workspace::{DeletedWorkspace, Workspace};

/// The newest format version; this build reads it and every older one, and writes the oldest that holds the content
/// ([`State::version_needed`]).
pub const FORMAT_VERSION: u64 = 7;
/// What a registry of machines alone is written as.
const HOSTS_ONLY_VERSION: u64 = 3;
/// What a registry with clusters or accounts and without a person's edits is written as.
const OTHER_KINDS_VERSION: u64 = 4;
/// What a registry with a person's edits and without workspaces is written as.
const PERSON_EDITS_VERSION: u64 = 5;
/// What a registry with workspaces and without system groups is written as.
const WORKSPACES_VERSION: u64 = 6;
pub const FILE_NAME: &str = "systems.json";
const LOCK_NAME: &str = "systems.lock";
const TEMP_NAME: &str = "systems.json.tmp";
/// How long [`Store::open`] waits for a busy lock, and how often it tries.
const LOCK_WAIT: Duration = Duration::from_millis(300);
const LOCK_RETRY: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct State {
    pub version: u64,
    pub hosts: Vec<Host>,
    pub systems: Vec<System>,
    /// The tombstones of deleted systems: kept for good, so that nothing brings a deleted system back.
    #[serde(default)]
    pub deleted_systems: Vec<DeletedSystem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<Workspace>,
    /// Kept for good, as `deleted_systems`: what still names a deleted workspace is read through its tombstone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_workspaces: Vec<DeletedWorkspace>,
    /// The records that were merged into others; see [`crate::merged`](mod@crate::merged).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_hosts: Vec<MergedHost>,
    /// Append-only.
    pub changes: Vec<Change>,
}

impl State {
    /// The oldest format version that holds this content. The change list is append-only, so a registry that once had a
    /// cluster keeps version 4, one a person once edited version 5, one that once had a workspace version 6, and one where a system once had a group version 7.
    pub fn version_needed(&self) -> u64 {
        let has_areas = self.systems.iter().any(|s| !s.areas.is_empty())
            || self.changes.iter().any(|c| matches!(&c.kind, ChangeKind::SystemCreated { areas, .. } | ChangeKind::SystemAreaSet { areas, .. } if !areas.is_empty()));
        if has_areas {
            return FORMAT_VERSION;
        }
        let has_workspaces = !self.workspaces.is_empty()
            || !self.deleted_workspaces.is_empty()
            || self.systems.iter().any(|s| s.workspace_at.is_some())
            || self.hosts.iter().any(|h| h.workspace_at.is_some())
            || self.changes.iter().any(|c| c.kind.about_workspaces());
        if has_workspaces {
            return WORKSPACES_VERSION;
        }
        let edited = self.changes.iter().any(|c| {
            matches!(
                c.kind,
                ChangeKind::SystemAreaSet { .. }
                    | ChangeKind::SystemPrefixSet { .. }
                    | ChangeKind::HostGivenNameSet { .. }
                    | ChangeKind::HostAddressRemoved { .. }
                    | ChangeKind::HostNameSet { machine_name: None, .. }
                    | ChangeKind::HostDeleted { .. }
            )
        });
        if edited {
            return PERSON_EDITS_VERSION;
        }
        let host_only = self.changes.iter().all(|c| !matches!(&c.kind, ChangeKind::HostCreated { kind, .. } if !kind.is_host())) && self.hosts.iter().all(Host::is_host);
        if host_only {
            HOSTS_ONLY_VERSION
        } else {
            OTHER_KINDS_VERSION
        }
    }

    pub fn empty() -> Self {
        Self { version: FORMAT_VERSION, hosts: Vec::new(), systems: Vec::new(), deleted_systems: Vec::new(), workspaces: Vec::new(), deleted_workspaces: Vec::new(), merged_hosts: Vec::new(), changes: Vec::new() }
    }
}

pub(crate) struct Store {
    path: PathBuf,
    /// Holds the exclusive lock until the store is dropped.
    _lock: File,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io { path: path.to_path_buf(), source }
}

impl Store {
    /// Takes the lock and reads the file; a missing file is an empty registry (nothing is written yet).
    pub fn open(dir: &Path) -> Result<(Store, State)> {
        fs::create_dir_all(dir).map_err(io(dir))?;
        let lock_path = dir.join(LOCK_NAME);
        let lock = OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path).map_err(io(&lock_path))?;
        // A busy lock is tried again for a short time before it is reported. The lock belongs to the open file, and a
        // child process that this process is starting holds a copy of every open file from its creation until it
        // executes its program. A registry that was just closed here can therefore look locked for a moment, although
        // no other registry has the directory. A real second holder keeps the lock for longer than the wait.
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(LOCK_RETRY),
                Err(TryLockError::WouldBlock) => return Err(Error::Locked { dir: dir.to_path_buf(), lock: lock_path }),
                Err(TryLockError::Error(e)) => return Err(io(&lock_path)(e)),
            }
        }
        let path = dir.join(FILE_NAME);
        let state = match fs::read(&path) {
            Ok(bytes) => parse(&path, &bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::empty(),
            Err(e) => return Err(io(&path)(e)),
        };
        Ok((Store { path, _lock: lock }, state))
    }

    pub fn save(&self, state: &State) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(state).expect("the state serialises");
        write_atomic(&self.path, &bytes, Stage::Complete)
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn parse(path: &Path, bytes: &[u8]) -> Result<State> {
    let corrupt = |reason: String| Error::Corrupt { path: path.to_path_buf(), reason };
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| corrupt(e.to_string()))?;
    let version = value.get("version").and_then(|v| v.as_u64()).ok_or_else(|| corrupt("no format version".into()))?;
    if version > FORMAT_VERSION {
        return Err(Error::NewerVersion { path: path.to_path_buf(), found: version, supported: FORMAT_VERSION });
    }
    let mut value = value;
    if version < 2 {
        fold_version_1(&mut value).map_err(|reason| corrupt(reason.into()))?;
    }
    let mut state: State = serde_json::from_value(value).map_err(|e| corrupt(e.to_string()))?;
    // The next change sets the version the content needs then (`Registry::mutate`).
    state.version = FORMAT_VERSION;
    Ok(state)
}

/// Version 1 to version 2: each host's `system` (a UUID or `null`) becomes `systems` (a list of zero or one).
fn fold_version_1(value: &mut serde_json::Value) -> std::result::Result<(), &'static str> {
    let Some(hosts) = value.get_mut("hosts").and_then(|h| h.as_array_mut()) else { return Ok(()) };
    for host in hosts {
        let Some(h) = host.as_object_mut() else { return Err("a host is not an object") };
        let systems = match h.remove("system") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(s @ serde_json::Value::String(_)) => vec![s],
            Some(_) => return Err("a host's system is neither a string nor null"),
        };
        h.insert("systems".into(), serde_json::Value::Array(systems));
    }
    Ok(())
}

/// How far a write goes; `BeforeRename` simulates a crash after the temporary file is complete.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Complete,
    #[cfg(test)]
    BeforeRename,
}

/// Temporary file next to the target (permissions 0600 on Unix), flushed to disk, then renamed over the target.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], stage: Stage) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(TEMP_NAME);
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp).map_err(io(&tmp))?;
    #[cfg(unix)]
    {
        // An old temporary file keeps its mode; make sure of it.
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(io(&tmp))?;
    }
    f.write_all(bytes).map_err(io(&tmp))?;
    f.sync_all().map_err(io(&tmp))?;
    drop(f);
    #[cfg(test)]
    if stage == Stage::BeforeRename {
        return Ok(());
    }
    let _ = stage;
    fs::rename(&tmp, path).map_err(io(path))?;
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_before_rename_keeps_the_old_file_valid() {
        let dir = tempfile::tempdir().unwrap();
        {
            let (store, mut state) = Store::open(dir.path()).unwrap();
            state.hosts.push(Host { id: "11111111-1111-4111-8111-111111111111".into(), machine_name: Some("old".into()), ..Host::default() });
            store.save(&state).unwrap();
            // The next write completes its temporary file and "crashes" before the rename.
            state.hosts[0].machine_name = Some("new".into());
            write_atomic(store.path(), &serde_json::to_vec_pretty(&state).unwrap(), Stage::BeforeRename).unwrap();
        }
        assert!(dir.path().join(TEMP_NAME).exists(), "the crash left the temporary file");
        let (store, state) = Store::open(dir.path()).unwrap();
        assert_eq!(state.hosts[0].machine_name.as_deref(), Some("old"), "the old file is still the registry");
        // The leftover does not stop the next write.
        let mut state = state;
        state.hosts[0].machine_name = Some("newer".into());
        store.save(&state).unwrap();
        drop(store);
        assert_eq!(Store::open(dir.path()).unwrap().1.hosts[0].machine_name.as_deref(), Some("newer"));
    }

    #[cfg(unix)]
    #[test]
    fn file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (store, state) = Store::open(dir.path()).unwrap();
        store.save(&state).unwrap();
        let mode = fs::metadata(dir.path().join(FILE_NAME)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
