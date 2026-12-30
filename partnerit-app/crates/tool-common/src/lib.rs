//! `partnerit-tool-common`: what every tool family with sessions shares (job-yd4.9 (2), job-jmb).
//!
//! The SSH tools (`partnerit-ssh`, work package 6.2) had the redaction shield and the lease bookkeeping first; the RDP
//! tools copied both (work package 2.2), the desktop tools took the RDP copy over for RDP and VNC (work package 3.2) and
//! the web tools copied that again (work package 8.2). The pieces live here once, generic over the small traits each
//! family's session context implements, so every family keeps its own context, error type and texts for the agent:
//!
//! - [`shield`]: the tool call being served ([`shield::CALL`]), the replaceable incident sink ([`shield::SinkSlot`]),
//!   the redaction of one tool result with its incidents ([`shield::Shield`], over [`shield::ShieldCtx`] and
//!   [`shield::ToolFail`]) and the cut of a redacted text ([`shield::cut_redacted`]).
//! - [`command`]: the one incident of a command with a secret, and the note for the agent ([`command::SecretCommand`]).
//! - [`lease`]: the lease bookkeeping with concurrent calls of one conversation ([`lease::LeaseBook`], over
//!   [`lease::LeaseCtx`]), including the hand-over of a person session ([`lease::LeaseBook::hand_over`]).
//! - [`person`]: what the hand-over tool `session_request` asks of each family ([`person::PersonSessions`], design
//!   job-w646.1 7.2).
//! - [`recent`]: the bounded memory of what a session reported ([`recent::Recent`]).
//! - [`limits`]: the sentences of a refused argument and of a cut result: value, limit, reason, advice.
//! - [`workspace`]: the question before an agent of a workspace works on a host of another one
//!   ([`workspace::WorkspaceGate`]).
//!
//! What stays with a family: its audit record kinds and texts (`ssh_…`, `rdp_…`, `vnc_…`, `web_…`), its exit codes,
//! the message of a refused lease and of a takeover, and the SSH tools' terminal-specific cuts (`cut_tail`, `screen`,
//! `job_log`).

pub mod lease;
pub mod limits;
pub mod menu;
pub mod attempt;
pub mod command;
pub mod person;
pub mod recent;
pub mod screenshot;
pub mod shield;
pub mod workspace;
