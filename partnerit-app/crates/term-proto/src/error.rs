//! Refusals and failures, with the exit codes of the original driver (`tmux.sh:83-93`).
//!
//! The messages are for the agent (English) and keep the original's guidance: what happened, why nothing was
//! typed, and how to recover. Leases (code 10 for a session held by another conversation) and the SSH checks of
//! `require_ready` belong to the layer above; the codes are defined here so every layer uses the same numbers.

use crate::detect::{PaneReport, PaneState};
use crate::typed::{LineUnknown, TypedInput};

/// Exit codes of `tmux.sh`, with the same meanings.
pub mod exit_code {
    /// Success; for `run` and `wait` the command's own exit code is returned instead.
    pub const OK: i32 = 0;
    /// A background job could not be started (`cmd_start` exited with 1).
    pub const JOB_START_FAILED: i32 = 1;
    /// The terminal does not exist (any more).
    pub const NO_TERMINAL: i32 = 3;
    /// The terminal is not ready: busy with a prompt, a full-screen program, in an unknown ("dirty") state, or an
    /// unsupported shell. Ask the user to act.
    pub const NOT_READY: i32 = 4;
    /// Timed out.
    pub const TIMEOUT: i32 = 5;
    /// Blocked by a guard (the pre-send check).
    pub const BLOCKED: i32 = 6;
    /// Usage error.
    pub const USAGE: i32 = 7;
    /// The marker protocol broke: the output is not trustworthy.
    pub const PROTOCOL: i32 = 8;
    /// The terminal's lock could not be taken (another operation holds it).
    pub const LOCKED: i32 = 9;
    /// Held by another conversation, or the background job belongs to another conversation. Nothing was sent.
    pub const NOT_OWNER: i32 = 10;
}

/// Everything that stops an operation. [`TermError::exit_code`] gives the original's code.
#[derive(Debug, thiserror::Error)]
pub enum TermError {
    #[error("STATE: the terminal does not exist any more ({reason}). Nothing was sent; the session is over, so connect again (ask the user first if it ended on its own).")]
    TerminalGone { reason: String },

    #[error("{}", not_ready_message(.report))]
    NotReady { report: PaneReport },

    #[error("{}", dirty_message(.reason))]
    Dirty { reason: String },

    #[error("STATE: the terminal's screen is not known yet (waiting for a repaint after the stream fell behind). Nothing was sent; try again.")]
    ScreenUnknown,

    #[error("ERROR: the shell did not answer the protocol probe. Supported are bash, zsh, POSIX sh, and csh and tcsh through a /bin/sh inside them. fish does not understand the driver's syntax: ask the user to switch to bash (for example the command: bash). The terminal is blocked; check it: capture, then keys C-c.")]
    UnsupportedShell,

    /// [`crate::TermSession::prove_prompt`] did not find a shell.
    #[error("REFUSED: {}.", .reason.trim_end_matches('.'))]
    PromptNotProven { reason: String },

    #[error("{}", timeout_message(.what, *.blocked))]
    Timeout {
        what: String,
        /// The terminal was marked dirty (a command did not return to the prompt) and nothing is typed until it is
        /// checked. False for a wait on a background job, which leaves the terminal as it was.
        blocked: bool,
    },

    #[error("BLOCKED: {reason}")]
    Blocked { reason: String },

    #[error("USAGE: {0}")]
    Usage(String),

    #[error("{}", protocol_message(.reason))]
    Protocol { reason: String },

    #[error("ERROR: could not take the terminal's lock within {secs} s: another operation on this terminal (for example a follow or a long command) holds it, and only one operation at a time may type into a terminal. Nothing was sent. Check the jobs, wait a moment and call again.")]
    Locked { secs: u64 },

    /// `keys` or `send-raw` while the layer above holds the terminal for a credential the person types
    /// ([`crate::TermSession::hold_input`]).
    #[error("REFUSED: this terminal is held while the user answers a password question in the application, so nothing else may be typed into it. NOTHING was sent. The user can answer or cancel the question; when the call that asked for the password has returned, call again. Reading the screen (capture, status) still works.")]
    InputHeld,

    /// The call began while its caller had the terminal; the person has had it since ([`crate::TermSession::in_turn`]).
    #[error("REFUSED: the user took this terminal over while the call was waiting. NOTHING was sent.")]
    TurnOver,

    /// `keys` or `send-raw` would end a line the application cannot tell ([`crate::typed`]).
    #[error("{}", line_unknown_message(*.why))]
    LineUnknown { why: LineUnknown },

    #[error("Job {job} does not belong to this conversation (or does not exist); refusing. Jobs of other conversations are invisible to this one: their results must not reach its context. Nothing was done; list your own jobs with tmux_ssh_jobs.")]
    NotOwner { job: String },

    #[error("ERROR: the background job could not be started (code {rc}):\n{output}")]
    JobStartFailed { rc: i32, output: String },
}

impl TermError {
    pub fn exit_code(&self) -> i32 {
        use exit_code::*;
        match self {
            TermError::TerminalGone { .. } => NO_TERMINAL,
            TermError::NotReady { .. } | TermError::Dirty { .. } | TermError::ScreenUnknown | TermError::UnsupportedShell | TermError::PromptNotProven { .. } | TermError::LineUnknown { .. } => NOT_READY,
            TermError::Timeout { .. } => TIMEOUT,
            TermError::Blocked { .. } => BLOCKED,
            TermError::Usage(_) => USAGE,
            TermError::Protocol { .. } => PROTOCOL,
            TermError::Locked { .. } | TermError::InputHeld => LOCKED,
            TermError::TurnOver => NOT_OWNER,
            TermError::NotOwner { .. } => NOT_OWNER,
            TermError::JobStartFailed { .. } => JOB_START_FAILED,
        }
    }
}

fn not_ready_message(r: &PaneReport) -> String {
    if r.state == PaneState::NotAtPrompt {
        return format!(
            "REFUSED: the last line is not a shell prompt the application knows: a program is still running in the foreground, or this shell has an unusual prompt.\nLast line of the terminal: {}\nNothing was sent, because the command could land in that program.\nIf a program runs: wait, or stop it with keys C-c. If you see on the screen (capture) that the shell waits for a command there, call tmux_ssh_prompt with that line: it finds out with a harmless test.",
            r.last_line
        );
    }
    let what = match r.state {
        PaneState::AlternateScreen => "a full-screen program (less, vim, top) is active",
        PaneState::InteractivePrompt => "the terminal is waiting for an interactive answer, not for a new command",
        PaneState::NotAtPrompt => "the last line is not a shell prompt: a program is still running in the foreground",
        PaneState::Free => "the terminal is free",
    };
    format!(
        "REFUSED: {what}.\nLast line of the terminal: {}\nSending a command now would type it into that prompt (for example into a password field).\nIf it is a password or MFA prompt, ask the USER to answer it in their terminal.\nIf it is a pager or something left by an earlier command: keys q / keys C-c",
        r.last_line
    )
}

fn dirty_message(reason: &str) -> String {
    format!(
        "REFUSED: the terminal is in an UNKNOWN STATE after an earlier failure.\nReason: {reason}\nThe earlier command did not return to the prompt, so something may still be waiting for an answer; sending another command now would type it into someone else's input field (that is how commands land in login and password prompts).\n\n1) Look at the screen: capture\n2a) If it is a credentials prompt, ASK THE USER to answer it themselves.\n2b) If it is a pager or a hung command: keys q or keys C-c (they lift the block once the terminal is back at a shell prompt)."
    )
}

fn timeout_message(what: &str, blocked: bool) -> String {
    if !blocked {
        // A wait on a background job that outlived the wait: the job goes on and the terminal is untouched.
        return format!("TIMEOUT: {what}\nThe job was not stopped and the terminal is as it was; it keeps running in the background.\nWait again with a longer timeout, or read its output so far with tmux_ssh_log.");
    }
    format!(
        "TIMEOUT: {what}\nThe command may still be running in the terminal, and nothing more is typed until the terminal is checked: typing now would land in that command. THE TERMINAL IS BLOCKED until it is checked.\nCauses: an interactive command or pager, an unclosed quote, a long operation.\nLook at the terminal: capture\nInterrupt: keys C-c (a pager: keys q)\nRun long work in the background: start, then follow."
    )
}

fn line_unknown_message(why: LineUnknown) -> String {
    let (what, next) = match why {
        LineUnknown::SameCall => (
            "this call has Enter after an editing key (an arrow, Tab, Escape, C-r, C-w, ...). Such a key can put text on the line that nobody typed (an earlier command, a completion), so the line has to be seen before Enter runs it",
            "Send the keys without Enter, look at the returned screen, then send Enter in a call of its own.",
        ),
        LineUnknown::NotShown => (
            "earlier editing keys changed the line, and the terminal does not show the result, so it is not known what Enter would run",
            "Look at the screen with capture; send Enter again when the line is there. Or clear the line with keys C-c and type the text itself.",
        ),
    };
    format!("REFUSED: {what}. NOTHING was sent.\n{next}")
}

fn protocol_message(reason: &str) -> String {
    format!(
        "PROTOCOL ERROR: {reason} The output is not trustworthy; do not trust the result.\nUsually there were stray characters in the terminal's input buffer. Check the terminal (capture), clear it (keys C-c) and repeat."
    )
}

/// What is about to be typed, for the pre-send check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendKind {
    /// `run`: an interactive command in the terminal's shell.
    Run,
    /// `start`: a background job (its own bash, detached).
    Start,
    /// `keys`: named keys.
    Keys,
    /// `send-raw`: text and Enter without markers.
    Raw,
}

/// The text the agent asked to send. Internal protocol commands (probes, job templates) are not checked.
#[derive(Debug, Clone, Copy)]
pub struct SendRequest<'a> {
    pub kind: SendKind,
    /// The command; for `keys` and `send-raw` [`TypedInput::shown`].
    pub text: &'a str,
    /// `keys` and `send-raw`: what the terminal will receive, with the line it continues.
    pub typed: Option<&'a TypedInput>,
    /// The agent asked to override the destructive-operation block (`--force`).
    pub force: bool,
}

/// The hook for the guards of the layer above (destructive operations, secrets, ending the login shell, the
/// approval gate): called before anything is typed. `Err(reason)` refuses with [`TermError::Blocked`] (code 6).
pub trait PreSendCheck: Send + Sync {
    fn check(&self, req: &SendRequest<'_>) -> Result<(), String>;
}

/// Lets everything through (no guards).
pub struct AllowAll;

impl PreSendCheck for AllowAll {
    fn check(&self, _req: &SendRequest<'_>) -> Result<(), String> {
        Ok(())
    }
}

/// Events the original wrote to its audit log (`log_event`), for the audit layer above. Contents are the agent's
/// own texts; the layer above decides what is recorded (secrets are its concern).
#[derive(Debug, Clone)]
pub enum SessionEvent<'a> {
    /// About to type: a command, keys or raw text (`RUN`, `KEYS`, `RAW`, `JOB-START`, ...).
    /// `line`: the whole unfinished line, when `keys` or raw text continue one ([`TypedInput::continued`]).
    /// `typed`: `keys` and raw text as the terminal receives them.
    Sent { kind: SendKind, text: &'a str, line: Option<&'a str>, typed: Option<&'a TypedInput> },
    /// A command finished (`RESULT rc=<n> lines=<n>`).
    Result { exit_code: i32, lines: usize },
    /// Refused before sending (`REFUSED`).
    Refused { reason: &'a str },
    /// The terminal was marked dirty (`PANEL-DIRTY`).
    Dirty { reason: &'a str },
    /// The dirty mark was lifted (`PANEL-CLEAN`).
    Clean,
    /// The shell was detected, or changed during the session (`SHELL`).
    Shell { message: &'a str },
}

/// Receives [`SessionEvent`]s. The default does nothing.
pub trait Observer: Send + Sync {
    fn event(&self, _ev: &SessionEvent<'_>) {}
}

/// Ignores every event.
pub struct NoObserver;

impl Observer for NoObserver {}
