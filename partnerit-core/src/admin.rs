//! The commands that manage window keys on the core's computer, with or without a running core:
//!
//! - `partnerit-core pair` issues a one-time pairing code into the code file in the core's private runtime directory
//!   (the state directory, next to the socket) and prints it;
//! - `partnerit-core windows list` lists the keys in `authorized_windows`;
//! - `partnerit-core windows revoke <key>` removes a key. The revocation is listed for the next window that attaches,
//!   and the core writes its audit record (`window_key_revoked`) when it next sweeps the changes; a window attached
//!   with that key loses its link at the same sweep.

use crate::authorized::{AuthorizedWindows, Entry};
use crate::key_changes::{self, KeyChanges};
use partnerit_link::{CodeFile, KeyChange, PairingCode};
use partnerit_services::services::create_private_dir;
use std::io;
use std::path::Path;

/// What `windows revoke` says about the login: the command does not talk to the core or the server, so it cannot say more.
pub const REVOKED_COPY: &str = "If that window held a copy of the core's login, the copy stays valid on the server until the core makes it useless. \
The core does that when it runs, reaches the server and is signed in; one that is not signed in does it after its next login. \
To end the copy at once, an administrator revokes the core's device on the server.";

/// Issues a new pairing code for the core whose state directory is `state_dir` (made private when missing).
pub fn pair(state_dir: &Path) -> io::Result<PairingCode> {
    create_private_dir(state_dir)?;
    CodeFile::in_dir(state_dir).issue()
}

/// The keys the core accepts.
pub fn list(data_dir: &Path) -> Vec<Entry> {
    AuthorizedWindows::in_data_dir(data_dir).entries()
}

/// Revokes the key that is `key_text` or starts with it (see [`AuthorizedWindows::revoke`]) and records the change.
pub fn revoke(data_dir: &Path, key_text: &str) -> io::Result<Option<Entry>> {
    let Some(entry) = AuthorizedWindows::in_data_dir(data_dir).revoke(key_text)? else { return Ok(None) };
    let change = KeyChange {
        event: key_changes::REVOKED.into(),
        key: entry.key.to_text(),
        at: key_changes::now(),
        window: None,
        label: (!entry.label.is_empty()).then(|| entry.label.clone()),
        transport: None,
        by: "command".into(),
    };
    KeyChanges::in_data_dir(data_dir).add(change, false)?;
    Ok(Some(entry))
}
