//! The layout version of a data root and the migration from the first layout.
//!
//! Layout 1 kept a host's whole directory under its one system (`systems/<s>/hosts/<h>/` with `facts.jsonl`,
//! `notes.jsonl` and `ARCHITECTURE.md`) or under `hosts/<h>/` while it had none, and moved the directory when the host
//! moved. Layout 2 (a host may belong to several systems) keeps a host's facts and its document in `hosts/<h>/` for
//! good; `systems/<s>/hosts/<h>/notes.jsonl` holds only the notes of the placement (host, system), and
//! `hosts/<h>/notes.jsonl` the unplaced notes.
//!
//! The migration runs when [`MARKER`] is missing, under the process lock, before anything is read:
//! 1. it checks every old `facts.jsonl` first: when the new place of a host's facts is taken (by a `hosts/<h>/` file
//!    or by a second old directory of the same host), the open is refused with [`Error::LayoutConflict`] naming both
//!    files, and nothing is changed. Layout 1 allowed one directory per host, so this does not happen on its own;
//! 2. it renames every `systems/<s>/hosts/<h>/facts.jsonl` and `ARCHITECTURE.md` into `hosts/<h>/` (each rename is
//!    atomic; the document is generated, so a document already at the new place is replaced). `notes.jsonl` stays: its
//!    notes are the notes of the placement, which is where they are;
//! 3. it writes [`MARKER`] last. A migration interrupted before that is redone by the next open: the files already
//!    renamed are no longer at the old place, and the rest are renamed then.
//!
//! No change is recorded: the files move, the facts and notes do not change, and the server derives placements from
//! the registry stream.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::kb::is_uuid;
use crate::store::{self, Stage, DOCUMENT, FACTS};

/// The marker file of the layout version, in the root.
pub(crate) const MARKER: &str = "layout.json";
/// The layout this build writes and reads.
pub(crate) const LAYOUT_VERSION: u64 = 2;

#[derive(Serialize, Deserialize)]
struct Marker {
    version: u64,
}

/// Brings the data root to [`LAYOUT_VERSION`] (see the module).
pub(crate) fn migrate(root: &Path) -> Result<()> {
    let marker = root.join(MARKER);
    match std::fs::read(&marker) {
        Ok(bytes) => {
            let m: Marker = serde_json::from_slice(&bytes).map_err(|e| Error::Corrupt { path: marker.clone(), line: 1, reason: e.to_string() })?;
            if m.version > LAYOUT_VERSION {
                return Err(Error::NewerLayout { root: root.to_path_buf(), found: m.version, supported: LAYOUT_VERSION });
            }
            if m.version == LAYOUT_VERSION {
                return Ok(());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(store::io(&marker)(e)),
    }

    // Every old host directory, in a fixed order.
    let mut old: Vec<(String, PathBuf)> = Vec::new();
    for (_, sdir) in store::subdirs(&root.join("systems"), is_uuid)? {
        for (h, hdir) in store::subdirs(&sdir.join("hosts"), is_uuid)? {
            old.push((h, hdir));
        }
    }

    // 1. Conflicts, before anything is renamed.
    let mut claimed: Vec<(String, PathBuf)> = Vec::new();
    for (h, hdir) in &old {
        let from = hdir.join(FACTS);
        if !from.exists() {
            continue;
        }
        let to = root.join("hosts").join(h).join(FACTS);
        if to.exists() {
            return Err(Error::LayoutConflict { old: from, new: to });
        }
        if let Some((_, first)) = claimed.iter().find(|(c, _)| c == h) {
            return Err(Error::LayoutConflict { old: from, new: first.clone() });
        }
        claimed.push((h.clone(), from));
    }

    // 2. The renames.
    for (h, hdir) in &old {
        let to_dir = root.join("hosts").join(h);
        for name in [FACTS, DOCUMENT] {
            let from = hdir.join(name);
            if from.exists() {
                store::rename_file(&from, &to_dir.join(name))?;
            }
        }
    }

    // 3. The marker, last.
    let bytes = serde_json::to_vec(&Marker { version: LAYOUT_VERSION }).expect("the marker serialises");
    store::write_atomic(&marker, &bytes, Stage::Complete)
}
