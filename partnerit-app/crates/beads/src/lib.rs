//! `partnerit-beads`: the application's integration with its bundled issue tracker `bd` (Beads) 1.3.4.
//!
//! The library, and the MCP tool `bd` on top of it ([`tool`]). The window panel and the upload to the server are not
//! here.
//!
//! # What this library guarantees
//!
//! The bundled `bd` 1.3.4 has an older database schema than the owner's installed `bd`; opening, migrating or
//! writing a database of the owner (the project's own `.beads`, anything below `~/Projekty` or `~/.beads`) would
//! damage it. `bd` finds a database from the current directory upwards and through environment variables, so
//! the library never lets it choose:
//!
//! - every run has `BEADS_DIR=<database directory>/.beads` (this wins over the directory walk, checked on
//!   1.3.4), the current directory inside that database directory, and an environment built from an allow list
//!   (no inherited `BEADS_*`/`BD_*`; `HOME` points at `<data root>/.bd-home`);
//! - before every run the database directory is resolved and must lie inside the data root without a symbolic
//!   link on the way ([`guard`]); otherwise the run is refused;
//! - the generic entry accepts only an allow list of subcommands and flags ([`allow`]).
//!
//! # How `bd` 1.3.4 behaves (checked on the executable)
//!
//! - Storage is an embedded Dolt database inside `.beads/embeddeddolt`; there is no daemon, no server process
//!   and no git hook with `--skip-hooks`. Concurrent processes are serialised by `bd` itself.
//! - `bd init` runs `git init` and tries to commit when it is not given `BEADS_DIR`; with `BEADS_DIR` it does
//!   neither. The library also sets `no-git-ops`.
//! - `bd` sends anonymous usage metrics (command names) to a public address unless switched off; the library
//!   writes the switch into its own home directory before the first run.
//! - Auto-export to JSONL and auto-push are off by default; `--sandbox` (always passed) disables auto-push.
//! - The event journal is switched on with the setting `events-journal` (and `BD_EVENTS_JOURNAL=1`).

pub mod allow;
mod conventions;
mod db;
mod error;
mod exec;
pub mod guard;
mod issue;
mod journal;
mod locate;
mod moves;
pub mod place;
pub mod queue;
mod target;
pub mod tool;

pub use conventions::ISSUE_CONVENTIONS;
pub use db::{Beads, ChangeHook, Config, Database, RunOutput};
pub use error::{Captured, Error, Result};
pub use issue::{Filter, Issue, IssueUpdate, NewIssue};
pub use journal::{FullExport, JournalBreak, JournalEvent, JournalPrune, JournalRead, Position};
pub use moves::{Former, MoveOutcome, MovePlan, MoveStep, MoveSteps, Resolved};
pub use queue::{Busy, WriteQueue};
pub use locate::{host_triple, VerifiedBd};
pub use target::{validate_prefix, Target};
