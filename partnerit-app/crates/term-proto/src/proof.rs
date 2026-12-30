//! Prompts that are known only by a proof, and shells that need a POSIX shell inside them (job-8wgj).
//!
//! # The proof
//!
//! The list of prompts known on sight can never be complete. For every other prompt the caller says that the last line is a
//! shell's, and [`TermSession::prove_prompt`] finds out:
//!
//! 1. On the screen: the cursor stands directly after the line, on the main screen, with nothing below; the line does not read
//!    like a question ([`crate::prompts::reads_like_a_question`]). Nothing is typed otherwise.
//! 2. `##` is typed without Enter. It must appear directly after the line, and `C-u` must take it away again. A field for a
//!    password shows nothing, so it is found out here, and what was typed into it is gone with the `C-u`.
//! 3. A harmless line of `echo` and `pwd` with random markers. Only a shell prints the markers on lines of their own.
//!
//! What stays possible: a program that echoes what is typed and asks without a word of a question gets one harmless line as its
//! answer. That is why the proof is never started by the application on its own: `read` of bash and a shell's line editor
//! look the same from here, so somebody has to have looked at the screen.
//!
//! After it the session knows the prompt again by its [`PromptForm`]. When the prompt has too little of its own for that, or
//! changes in ways a form does not cover, a plain `/bin/sh` with a prompt of its own is started inside the shell.
//!
//! # csh and tcsh
//!
//! The marker protocol is POSIX syntax. The original refused these shells ("ask the user to switch to bash"). Deliberate
//! difference: firewalls and other FreeBSD systems have tcsh for root, often without bash, and an agent could not work there at
//! all. So a plain `/bin/sh` is started inside, on a line that the person sees. Not with `exec`: the outer shell stays, and with
//! it the way back (on an appliance, to the menu that started it). `exit` leaves the inner shell; the next command starts one
//! again. Never in a session that the person opened: its shell is theirs.

use super::{ExecFail, Locked, TermSession, State};
use crate::error::{SessionEvent, TermError};
use crate::prompts::{reads_like_a_question, PromptForm};
use crate::protocol::new_id;
use crate::screen::ScreenModel;
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;

/// Starts the inner shell: no start-up file (`ENV`), no history file, a prompt this crate knows. Understood by every shell.
pub const PLAIN_SHELL: &str = "env ENV= HISTFILE= PS1='(sh) $ ' /bin/sh";
const PLAIN_PROMPT: &str = "(sh) $";

/// Typed to see whether the terminal echoes: a comment in every shell, should it ever be run.
const ECHO_TEST: &str = "##";

/// The most forms remembered for one session.
const MAX_FORMS: usize = 8;

const ECHO_WAIT: Duration = Duration::from_secs(2);
const ANSWER_WAIT: Duration = Duration::from_secs(8);
const STILL: Duration = Duration::from_millis(200);

/// What csh and tcsh say to the first line of the protocol.
static CSH_REFUSES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(Badly placed \(\)'s\.|Too many \('s\.|Too many \)'s\.|Missing '?\}'?\.|Illegal variable name\.|Bad : modifier in \$.*)$").expect("csh errors"));

pub(super) fn csh_refuses(line: &str) -> bool {
    CSH_REFUSES.is_match(line.trim_end())
}

/// What a session has learned about its prompts.
#[derive(Default)]
pub(super) struct Learned {
    /// With the identity (`<uid>:<user>@<host>`) of the shell that showed them, once it is known.
    forms: Vec<(PromptForm, Option<String>)>,
    /// The prompt of a csh or tcsh, whichever way it is recognised: the shell inside is started from there.
    csh: Option<(PromptForm, &'static str)>,
    /// Why the plain shell was started inside the session's own, while its prompt is the one shown.
    inner: Option<String>,
}

/// The result of [`TermSession::prove_prompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The line that was proven.
    pub line: String,
    /// The shell that runs the commands now.
    pub shell: String,
    /// Remarks for the agent: an inner shell and how to leave it, the shell's name.
    pub notes: Vec<String>,
}

struct Answer {
    csh: Option<&'static str>,
    dir: String,
    home: String,
}

fn refused(reason: impl Into<String>) -> TermError {
    TermError::PromptNotProven { reason: reason.into() }
}

/// The line that may be tried as a prompt, or why not. `Err` without anything typed.
fn provable(m: &ScreenModel) -> Result<String, TermError> {
    if m.alternate_screen() {
        return Err(refused("a full-screen program is on the screen, so there is no shell prompt. Nothing was typed. Leave the program first (often q, or F10), then look again."));
    }
    let Some(line) = m.waiting_line().filter(|l| !l.trim().is_empty()) else {
        return Err(refused("the cursor does not stand directly after the last line, so nothing waits for a command there (output is still coming, or text stands below or right of the cursor). Nothing was typed. Look at the screen again."));
    };
    if reads_like_a_question(&line) {
        return Err(refused("the last line reads like a question or a menu's request, not like a shell prompt. Nothing was typed. Answer the program with tmux_ssh_send_raw or tmux_ssh_keys, or leave it, and prove the prompt when the shell shows it."));
    }
    Ok(line)
}

impl TermSession {
    pub(super) fn learned(&self) -> std::sync::MutexGuard<'_, Learned> {
        self.learned.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the screen shows a prompt this session has proven. `question`: its line also matches the question patterns.
    pub(super) fn shows_learned(&self, m: &ScreenModel, question: bool) -> bool {
        self.learned().forms.iter().any(|(f, _)| (f.is_strong() || !question) && f.is_shown(m))
    }

    /// The name of the csh whose prompt is on the screen.
    pub fn at_csh_prompt(&self) -> Option<&'static str> {
        self.with_model(|m| self.learned().csh.as_ref().filter(|(f, _)| f.is_shown(m)).map(|(_, n)| *n))
    }

    /// Why a plain `/bin/sh` runs inside the session's own shell, when it does.
    pub fn inner_shell(&self) -> Option<String> {
        self.with_model(|m| self.learned().inner.clone().filter(|_| m.waiting_line().is_some_and(|l| l.trim_end() == PLAIN_PROMPT)))
    }

    fn remember(&self, form: PromptForm) {
        let mut l = self.learned();
        l.forms.push((form, None));
        let over = l.forms.len().saturating_sub(MAX_FORMS);
        l.forms.drain(..over);
    }

    /// The shell that has just run a command: the forms of another one are forgotten, except the one on the screen, which that
    /// command has proven for this shell. `changed`: another shell of the same account.
    pub(super) fn keep_forms_of(&self, identity: &str, changed: bool) {
        if identity.is_empty() {
            return;
        }
        let shown = self.with_model(|m| m.waiting_line());
        self.learned().forms.retain_mut(|(f, of)| {
            let here = shown.as_ref().is_some_and(|l| f.matches(l));
            let own = !changed && of.as_deref().is_none_or(|i| i == identity);
            if here || own {
                *of = Some(identity.to_string());
            }
            here || own
        });
    }

    /// The prompt that stood on the screen before the shell detection, if it is one that the original's expression does not know:
    /// its form holds for other directories too.
    pub(super) fn learn(&self, line: Option<String>, dir: &str, home: &str) {
        let Some(line) = line.filter(|l| !self.patterns.is_prompt(l)) else { return };
        if self.learned().forms.iter().any(|(f, _)| f.matches(&line)) {
            return;
        }
        if let Some(f) = PromptForm::of(&line, dir, home) {
            self.remember(f);
        }
    }

    /// Whether the prompt on the screen is a shell's, for a caller that saw a password question or a command line go (`su`): the
    /// original's rule for the line, or anything this session takes for a free prompt.
    pub fn shows_prompt(&self, m: &ScreenModel) -> bool {
        self.patterns.is_prompt(&m.prompt_line()) || self.is_free(m)
    }

    /// Types a line or keys of the application's own.
    fn type_own(&self, bytes: &[u8]) -> Result<(), TermError> {
        let mut gate = self.input();
        self.refuse_turn_over(&gate)?;
        gate.line = Default::default();
        gate.edit = None;
        self.attached.send_input(bytes).map_err(|e| TermError::TerminalGone { reason: e.to_string() })
    }

    /// Waits until the terminal has written nothing for `quiet`, at most `limit`; whether it became still.
    pub async fn still(&self, quiet: Duration, limit: Duration) -> bool {
        let mut rx = self.shared.changed.subscribe();
        let deadline = tokio::time::Instant::now() + limit;
        while tokio::time::Instant::now() < deadline {
            if !matches!(tokio::time::timeout(quiet, rx.changed()).await, Ok(Ok(()))) {
                return true;
            }
        }
        false
    }

    /// Finds out whether the last line is a shell's prompt (module documentation) and makes the session ready for commands. The
    /// caller has made sure that nobody is asked for a password and that the login is over. A success also lifts the dirty mark: a
    /// shell has answered.
    pub async fn prove_prompt(&self) -> Result<Proof, TermError> {
        let lock = self.lock().await?;
        let _hold = self.hold_input();
        self.require_live().await?;
        self.refuse_after_turn()?;
        let line = self.with_model(provable)?;
        self.cfg.observer.event(&SessionEvent::Shell { message: &format!("proof of the prompt {line:?} started") });
        self.echo_test(&line).await?;
        let answer = match self.ask_shell(&lock).await {
            Ok(a) => a,
            Err(ExecFail::TurnOver) => return Err(TermError::TurnOver),
            Err(ExecFail::Gone(reason)) => return Err(TermError::TerminalGone { reason }),
            Err(_) => {
                self.mark_dirty("the proof of the prompt: no shell answered the test line");
                return Err(refused(format!(
                    "a harmless test line was typed ({:?} with random marks), and no shell answered it within {} s: the last line is not the prompt of a shell the application can use (fish is one that it cannot), or the shell is busy. The terminal is blocked until it is checked: look at it with tmux_ssh_capture, then tmux_ssh_keys C-c",
                    "echo; pwd", ANSWER_WAIT.as_secs()
                )));
            }
        };
        {
            let mut st = self.state.lock().unwrap();
            st.dirty = None;
            st.pending_raw = None;
        }
        let mut notes = self.settle_in(&lock, &line, &answer).await?;
        self.forget_shell();
        notes.extend(self.require_shell(&lock).await?);
        let shell = self.cached_shell().map(|s| s.label()).unwrap_or_default();
        self.cfg.observer.event(&SessionEvent::Shell { message: &format!("the prompt {line:?} is proven; commands run in {shell}") });
        Ok(Proof { line, shell, notes })
    }

    async fn echo_test(&self, line: &str) -> Result<(), TermError> {
        let bare = line.trim_end().to_string();
        let after = |m: &ScreenModel| m.waiting_line().and_then(|l| l.strip_prefix(bare.as_str()).map(|r| r.trim().to_string()));
        self.type_own(b"\x15")?;
        self.still(STILL, ECHO_WAIT).await;
        if self.with_model(|m| after(m).is_none_or(|r| !r.is_empty())) {
            return Err(refused("the last line changed while it was looked at. Only C-u was sent. Look at the screen again."));
        }
        self.type_own(ECHO_TEST.as_bytes())?;
        let echoed = self.wait_model(ECHO_WAIT, |m| after(m).filter(|r| r == ECHO_TEST)).await.is_some();
        self.type_own(b"\x15")?;
        let gone = self.wait_model(ECHO_WAIT, |m| after(m).filter(String::is_empty)).await.is_some();
        if echoed && gone {
            return Ok(());
        }
        Err(refused(if echoed {
            "the terminal showed typed text but C-u did not take it back, as a shell's command line does. No line was sent. It is probably a program's own prompt"
        } else {
            "the terminal did not show typed text, as a shell's command line does: it may be a question for a password. No line was sent, and what was typed was taken back. If it is a password question, ask the user to answer it in the session's terminal"
        }))
    }

    /// One line that bash, zsh, POSIX sh, csh and tcsh understand alike, and what the shell printed. `$?shell` is 1 in csh and
    /// tcsh (is the variable set), and the exit code followed by the word in the others.
    async fn ask_shell(&self, _lock: &Locked<'_>) -> Result<Answer, ExecFail> {
        let id = new_id();
        let (generation, base) = self.with_model(|m| (m.generation(), m.line_now()));
        self.type_own(format!("echo __AIQ_\"{id}\"_$?shell\"_\"$?tcsh; pwd; echo ~; echo __AIQ_\"{id}\"_E\r").as_bytes()).map_err(|e| match e {
            TermError::TurnOver => ExecFail::TurnOver,
            e => ExecFail::Gone(e.to_string()),
        })?;
        let first = Regex::new(&format!("^__AIQ_{id}_([0-9]+)(shell)?_([0-9]+)(tcsh)?$")).expect("answer");
        let end = format!("__AIQ_{id}_E");
        let read = |m: &ScreenModel| {
            if m.generation() != generation || !m.is_live() {
                return Some(Err(ExecFail::Proto("the screen was repainted during the proof.".into())));
            }
            let (lines, at) = m.lines_from(base);
            let e = lines.iter().position(|l| l.trim_end() == end).filter(|e| at + (*e as u64) < m.line_now())?;
            let b = lines[..e].iter().rposition(|l| first.is_match(l.trim_end()))?;
            let c = first.captures(lines[b].trim_end())?;
            let csh = match (c.get(2), c.get(4)) {
                (Some(_), Some(_)) => None,
                _ if &c[3] == "1" => Some("tcsh"),
                _ => Some("csh"),
            };
            let line = |i: usize| lines[..e].get(i).map(|l| l.trim_end().to_string()).unwrap_or_default();
            Some(Ok(Answer { csh, dir: line(b + 1), home: line(b + 2) }))
        };
        let a = self.wait_model(ANSWER_WAIT, read).await.unwrap_or(Err(ExecFail::Timeout))?;
        // The prompt after it, whole.
        self.wait_model(self.cfg.prompt_wait, |m| m.waiting_line()).await;
        self.still(STILL, self.cfg.prompt_wait).await;
        Ok(a)
    }

    /// Makes the shell that answered usable: its prompt is remembered, or the plain shell is started inside it. `line`: its prompt
    /// before the test line.
    async fn settle_in(&self, lock: &Locked<'_>, line: &str, a: &Answer) -> Result<Vec<String>, TermError> {
        let now = self.with_model(|m| m.waiting_line()).unwrap_or_default();
        if !self.with_model(|m| self.is_free(m)) {
            if let Some(f) = PromptForm::of(line, &a.dir, &a.home).filter(|f| f.matches(&now)) {
                self.remember(f);
            }
        }
        if let Some(name) = a.csh {
            self.learned().csh = PromptForm::same_as(&now, &a.dir, &a.home).map(|f| (f, name));
            return self.plain_shell(lock, &format!("The session's own shell is {name}, whose syntax the application cannot use for commands")).await;
        }
        if self.with_model(|m| self.is_free(m)) {
            return Ok(Vec::new());
        }
        self.plain_shell(lock, "The session's own prompt cannot be told from other text by its form").await
    }

    /// Starts [`PLAIN_SHELL`] inside the shell on the screen.
    pub(super) async fn plain_shell(&self, _lock: &Locked<'_>, why: &str) -> Result<Vec<String>, TermError> {
        if self.is_person_origin() {
            return Err(refused(format!("{why}, and the shell of a session that the person opened is not changed. Ask the user to start bash or /bin/sh in it")));
        }
        self.cfg.observer.event(&SessionEvent::Shell { message: "started /bin/sh inside the session's shell" });
        self.type_own(format!("\x15{PLAIN_SHELL}\r").as_bytes())?;
        if self.wait_model(ANSWER_WAIT, |m| m.waiting_line().filter(|l| l.trim_end() == PLAIN_PROMPT)).await.is_none() {
            self.mark_dirty("/bin/sh was started inside the session's shell and did not show its prompt");
            return Err(TermError::UnsupportedShell);
        }
        self.forget_shell();
        let note = format!(
            "{why}, so /bin/sh was started inside it (prompt \"{PLAIN_PROMPT}\") and commands run there. To go back to the outer shell send `exit` with tmux_ssh_send_raw; the next tmux_ssh_run starts /bin/sh again. To leave the outer shell too (for example back to the menu it was started from), send `exit` a second time."
        );
        self.learned().inner = Some(note.clone());
        Ok(vec![note])
    }

    /// At the prompt of a known csh: the plain shell inside it first. Called with a free prompt on the screen.
    pub(super) async fn enter_from_csh(&self, lock: &Locked<'_>) -> Result<Vec<String>, TermError> {
        let Some(name) = self.at_csh_prompt() else { return Ok(Vec::new()) };
        self.plain_shell(lock, &format!("The session's own shell is {name}, whose syntax the application cannot use for commands")).await
    }

    /// The shell refused the protocol's syntax with a csh's words: `Some` with the notes when it is one and the plain shell runs
    /// in it now.
    pub(super) async fn after_csh_refusal(&self, lock: &Locked<'_>) -> Result<Option<Vec<String>>, TermError> {
        self.still(STILL, ECHO_WAIT).await;
        if !self.with_model(|m| self.is_free(m)) {
            return Ok(None);
        }
        if self.is_person_origin() {
            // It refused the line and stands at its prompt again: nothing to block the terminal for.
            return Err(refused("The shell on the screen does not take the syntax of the application's commands (csh or tcsh), and the shell of a session that the person opened is not changed. With their agreement start /bin/sh in it (tmux_ssh_send_raw), and leave it with `exit` at the end"));
        }
        let Some(line) = self.with_model(|m| m.waiting_line()) else { return Ok(None) };
        match self.ask_shell(lock).await {
            Ok(a) if a.csh.is_some() => self.settle_in(lock, &line, &a).await.map(Some),
            Err(ExecFail::TurnOver) => Err(TermError::TurnOver),
            _ => Ok(None),
        }
    }
}

impl State {
    pub(super) fn has_shell(&self, key: &str) -> bool {
        matches!(&self.shell, Some((k, _)) if k == key)
    }
}
