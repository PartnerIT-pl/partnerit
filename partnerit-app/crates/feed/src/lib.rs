//! The producers of the synchronisation. The queue (`partnerit-sync`) numbers and uploads items; this crate puts into it
//! what the application knows: the audit log, the Beads journals, the secret incidents and the knowledge-base change
//! list. It does not touch the network; the window runs [`Feeder::run`] next to the uploader and installs a [`QueueSink`]
//! (`src-tauri/src/sync.rs`).
//!
//! # Streams
//!
//! | stream | source | item | what the server indexes by |
//! |---|---|---|---|
//! | `audit` | the log file, [`AuditSource`] | the record as stored (`prev`, `hash`, `device`, `seq`, `kind`, …), or a stub | `kind`, `seq`; the chain check uses `prev`, `hash`, `device` |
//! | `beads` | `partnerit-beads` journals, [`Beads`](partnerit_beads::Beads) | `event`, or `snapshot`…`snapshot_end` | `database_id`, `kind`, `seq` |
//! | `incidents` | [`QueueSink`] | `incident`, `incident_state` | `incident_id`, `kind` |
//! | `kb` | `Kb::changes_since` | the change as it is, or a stub | `system_id`, `fact_id` or `document_id`, `kind` |
//! | `registry` | `partnerit_systems::Registry::changes_since` | the change mapped to the wire, or a stub | `kind`, `host_id` or `system_id` |
//!
//! The details of each shape are in the module documentation of [`audit`](crate::AuditSource), `beads` and
//! `incidents`; the Rust copy of the server's index rule is [`check_index`], and no item that fails it is enqueued
//! (the server refuses the whole batch with it, and the uploader then blocks the stream).
//!
//! # Why a restart cannot store anything twice
//!
//! The server de-duplicates by **number** only: `(device, stream, number)`. The queue gives every `enqueue` a new
//! number, so a payload that is enqueued twice is two different items to the server (and a repeated audit record is
//! a chain break). The identities in the payloads (`seq`, `database_id`, `incident_id`, …) are indexes, not keys.
//! Making a repeat harmless therefore has to happen before the queue:
//!
//! 1. A source enqueues, and only then records how far it got: each enqueue returns the item's number, and the cursor
//!    file stores the position **and the number** of the last item it covers (`queued`). The reverse order is
//!    impossible, because the cursor is built from numbers that `enqueue` has already returned.
//! 2. A crash between an enqueue and the cursor write leaves the queue ahead of the cursor, never behind it.
//! 3. [`Feeder::open`] compares: every item of the queue above `queued` is read back (`Queue::items_after`) and the
//!    cursor is moved over it by the identity the payload carries (audit `seq` and `hash`; Beads `database_id` and
//!    journal position; kb and registry `seq`). Those items are not enqueued again; they are reported as
//!    [`Warning::Recovered`]. A lost cursor file is therefore rebuilt from the queue as far as the queue still has the
//!    items (acknowledged items are kept for the retention time).
//! 4. A source never loses an item. What cannot be sent as it is (too large, a secret) is sent as a *stub* that keeps
//!    the identity, so the queue holds exactly one item per source item and the fold of point 3 is exact.
//! 5. One exception can wait: what is about clusters and cloud accounts stays here when the feeder is opened with
//!    [`Config::hold_other_kinds`] (off by default since the server folds them). The cursor moves past such a change and remembers its number as *held*, so the hosts
//!    behind it are not delayed. The numbers of the two change lists have no gaps, so the fold still is exact: a number
//!    missing between two items of the queue is a held one.
//!
//! What stays possible: an *interrupted full export* of a Beads database (its parts are in the queue, its
//! `snapshot_end` is not). The cursor does not move over it, the next pump makes a new export under a new
//! `export_id`, and a reader ignores parts without their end. The server's own rewind (it was restored from a backup)
//! makes the uploader send the same numbers again; those are the duplicates the server counts, with the same
//! payload bytes.
//!
//! The cursor file is `feed-cursor.json` in the feeder's directory, see [`mod@crate::cursor`] for its format. Two
//! feeders on one queue are not supported: the queue's own lock admits one process, and one feeder per queue.
//!
//! # Secrets
//!
//! Before an `audit`, `beads` or `kb` item is enqueued it passes `partnerit_secrets::scan` once more (the serialised text and
//! every string). On a hit nothing is sent as it was, and the report names the rule, never the text:
//!
//! - audit: the writer redacts, so a hit is a defect. The record is sent as a stub (chain fields kept, `data` empty,
//!   `withheld: {reason: "secret", rule}`) so the chain on the server does not break, and [`Warning::Secret`] says so.
//! - Beads: an issue exists and the manager must see that it does. The strings are replaced by their
//!   `[REDACTED:<type>:<n>]` markers, the item lists them in `redacted` (pointer and rule), and the warning says
//!   `Redacted`. If the check still finds something after that, the body is left out (`withheld`).
//! - kb: as Beads (the fact is in the base; the server gets the marker).
//! - registry: as kb (see the `registry` module for why it is a stream of its own).
//! - incidents: not scanned; an incident cannot hold the secret.

mod audit;
mod beads;
mod cursor;
mod error;
mod feeder;
mod guard;
mod incidents;
mod kb;
mod registry;
mod remote;

pub use audit::AuditSource;
pub use error::{Error, Result, SecretAction, Warning};
pub use feeder::{Config, Feeder, Report, Source, SourceReport, Sources, Stop};
pub use guard::{check_index, ITEM_LIMIT};
pub use incidents::QueueSink;
pub use registry::registry_item;
pub use remote::{
    attach_described, attach_host, catalog_of, download_system, lookup_host, refresh_system, refresh_workspaces, AttachError, AttachReport, Candidate, CandidateHost, Lookup, RefreshReport, MAX_FACT_PAGES, MAX_NOTE_PAGES,
    REMOTE_TIMEOUT,
};

/// The knowledge base and the registry crates, for callers (the window) that link them through this crate.
pub use partnerit_kb;
pub use partnerit_systems;
