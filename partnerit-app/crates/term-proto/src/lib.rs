//! `partnerit-term-proto`: running commands in a live terminal that a human watches. Port of the shell driver
//! `skills/tmux/tmux.sh` of `harness` onto the application's own terminal layer (`partnerit-core-client`). The original is
//! the specification; deliberate differences are stated next to the code that has them.
//!
//! * [`screen::ScreenModel`]: the terminal's state from its attach stream (what tmux provided to the original).
//! * [`detect`]: free prompt versus a program waiting for input (`pane_awaiting_input`).
//! * [`protocol`]: the marker protocol (`pane_exec`).
//! * [`session::TermSession`]: one terminal: `run`, `capture`, `keys`, `send_raw`, the dirty mark, shell
//!   detection; [`jobs`]: background jobs with ownership by conversation.
//! * [`error`]: refusals with the original's exit codes, and the extension points for the layer above (the
//!   pre-send check for the guards, the observer for the audit log).
//!
//! Not here (the layer above): SSH, `su`, the password window, leases, the guards themselves, MCP and the UI.

pub mod detect;
mod drawing;
pub mod error;
pub mod jobs;
pub mod keys;
pub mod prompts;
pub mod protocol;
pub mod screen;
pub mod view;
pub mod session;
pub mod shell;
pub mod typed;

pub use detect::{classify, classify_screen, ForegroundInfo, PaneReport, PaneState, PromptPatterns};
pub use error::{exit_code, AllowAll, NoObserver, Observer, PreSendCheck, SendKind, SendRequest, SessionEvent, TermError};
pub use jobs::{new_job_id, starts_job, FollowEnd, JobEntry, JobList, JobLog, JobState};
pub use prompts::{reads_like_a_question, PromptForm};
pub use screen::{ModelStatus, ScreenModel, ScreenOptions};
pub use session::{refuse_control_characters, Baseline, Proof, DirtyClear, Exclusive, InputHold, InputOutput, RunOptions, RunOutput, SessionConfig, TermSession};
pub use view::{Highlight, ScreenRow, ScreenView};
pub use shell::{ShellInfo, ShellKind};
pub use typed::{Before, LineUnknown, MenuKey, MenuLine, Reading, TypedInput};
