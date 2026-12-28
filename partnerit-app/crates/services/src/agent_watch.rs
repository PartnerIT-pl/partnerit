//! What the core sees of a running agent besides its hook events (job-5ur7): how its program draws in the terminal, and, for the
//! programs that send no event for them, the interruptions and the answers in the program's own session log. Both go to the
//! host, which keeps the state of the agent (`partnerit_mcp::activity`).
//!
//! The terminal: every program draws an animation while it works and nothing after it finished or was interrupted. Counted are the
//! pieces of output with something visible in them, by second. Runs of 2026-12-28: 7 to 23 a second while Claude Code, Copilot CLI
//! and Antigravity CLI work, 2 to 5 for Codex CLI; none, or one, while a question waits. Text that a control sequence carries does
//! not count: Claude Code and Codex CLI animate the title of the terminal also while they ask.
//!
//! Two programs show a question to the person in a form of their own, which is looked for (runs of 2026-12-28):
//! - Codex CLI 0.180.0 in the title of its terminal ([`Title`]), read from the output as it passes;
//! - Antigravity CLI 1.6.4, which sends no event for its permissions, on its screen ([`shows_question`]). The screen is the one that the
//!   terminal's core keeps for every terminal; it is read at most once a second and only after the program has written something.
//!
//! The titles of the other programs are not read: that of Claude Code goes on with its animation while it asks. No text of a title or
//! a screen is kept or passed on, only whether it is a question.

use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, Host, Sign};
use serde::Deserialize;
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How often [`AgentWatch::tick`] is to be called.
pub const TICK: Duration = Duration::from_secs(1);

/// Ticks of drawing in a row that count as work, and of stillness that end it.
const DRAWS: usize = 5;
const STOPS: usize = 3;

/// How long an interruption in Antigravity CLI's log waits for the terminal to become still.
const HINT: Duration = Duration::from_secs(5);

/// The most of a log that is read at once.
const LOG_MAX: u64 = 4 * 1024 * 1024;

/// How long after its last change the title of Codex CLI counts as blinking. It changes every second while it asks.
const BLINK: Duration = Duration::from_secs(3);

/// The bytes of an operating system command that are looked at: more than the title of a question needs.
const TITLE_MAX: usize = 32;

/// The title of Codex CLI while it asks: `[ ! ] Action Required` in turn with `[ . ] Action Required`, alone or before ` | ` and the
/// other parts of the title, whatever their order in the person's settings. Without animations only the first form comes. With the
/// part for the state left out of the settings, or no title at all, nothing of it comes.
///
/// The first prompt of a conversation becomes a part of the title, so a title that only looks like it does not count by itself
/// ([`Sign::Perhaps`]); one that changes between the two forms does.
#[derive(Default)]
struct Title {
    /// The sign between the brackets.
    form: Option<u8>,
    blinked: Option<Instant>,
}

impl Title {
    /// `command`: the start of an operating system command. True when the title begins or ends to be that of a question, or blinks.
    fn set(&mut self, command: &[u8], now: Instant) -> bool {
        let Some(title) = command.strip_prefix(b"0;").or_else(|| command.strip_prefix(b"2;")) else { return false };
        let form = match title {
            [b'[', b' ', sign @ (b'!' | b'.'), rest @ ..] => {
                rest.strip_prefix(b" ] Action Required").filter(|r| r.is_empty() || r.starts_with(b" | ")).map(|_| *sign)
            }
            _ => None,
        };
        if form == self.form {
            return false;
        }
        self.blinked = (form.is_some() && self.form.is_some()).then_some(now);
        self.form = form;
        true
    }

    fn sign(&self, now: Instant) -> Sign {
        match self.form {
            None => Sign::Clear,
            Some(_) if self.blinked.is_some_and(|b| now.duration_since(b) < BLINK) => Sign::Asks,
            Some(_) => Sign::Perhaps,
        }
    }
}

/// Whether the screen of Antigravity CLI asks the person something. Its last row is always its status row, below the box for the prompt
/// or below the dialog that takes the place of the box, so nothing that the agent prints or the person types comes there. In 1.6.4:
/// - the status row ends with `⚑ 1 needs you · alt+[ agents` as long as something waits: a permission for a command or a file, its
///   change before it is given, a question of the agent, a request of a sub-agent. A narrow terminal cuts it off on the right;
/// - the dialog for a command ends with the row `↑/↓ Navigate · tab Amend · …` right above `esc to cancel`;
/// - the question at the start whether the folder is trusted has a status row without either.
///
/// The menus that the person opens (`/`, `/model`) have rows of the same kind and are no question of the program.
fn shows_question(screen: &str) -> bool {
    let mut rows = screen.lines().rev().filter(|r| !r.trim().is_empty());
    let (Some(status), Some(hints)) = (rows.next(), rows.next()) else { return false };
    let waiting = status.rsplit_once("⚑ ").is_some_and(|(_, waiting)| {
        const REST: &str = " needs you · alt+[ agents";
        let rest = waiting.trim_start_matches(|c: char| c.is_ascii_digit());
        let count = &waiting[..waiting.len() - rest.len()];
        !matches!(count, "" | "0") && rest.len() > 1 && REST.starts_with(rest)
    });
    if waiting || (status.starts_with("esc to cancel") && hints.starts_with("  ↑/↓ Navigate · tab Amend")) {
        return true;
    }
    let mut answer = || rows.next().map(|r| r.strip_prefix("> ").or_else(|| r.strip_prefix("  ")).unwrap_or(r));
    hints.starts_with("  ↑/↓ Navigate · enter Conf") && answer() == Some("No, exit") && answer() == Some("Yes, I trust this folder")
}

/// The last reads of a screen. Only what two of them in a row say counts: the program may have been in the middle of drawing.
#[derive(Default)]
struct Reads {
    /// Something was written since the last read.
    due: bool,
    last: bool,
    sure: bool,
}

impl Reads {
    fn read(&mut self, question: bool) {
        // Read again without new output, until two say the same.
        self.due = question != self.last;
        if question == self.last {
            self.sure = question;
        }
        self.last = question;
    }
}

/// Where the last piece of output ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Text,
    Escape,
    /// `ESC [` up to its final byte.
    Csi,
    /// A command with a text of its own (OSC, DCS, APC, PM, SOS), up to BEL or `ESC \`.
    Command,
}

/// Counts the pieces of output that show something.
struct Screen {
    at: At,
    visible: u32,
    /// The counts of the last ticks, the latest last.
    ticks: VecDeque<u32>,
    /// The last tick with more than a clock or a blinking sign.
    moved: Instant,
    drawing: bool,
    /// Pieces in one tick that count as drawing.
    draws: u32,
    /// The start of the command that is being read, only for a program whose title is looked at.
    command: Vec<u8>,
    /// `Some` for such a program.
    title: Option<Title>,
}

impl Screen {
    fn new(cli: CliKind, now: Instant) -> Screen {
        let codex = cli == CliKind::Codex;
        Screen {
            at: At::Text,
            visible: 0,
            ticks: VecDeque::new(),
            moved: now,
            drawing: false,
            draws: if codex { 2 } else { 5 },
            command: Vec::new(),
            title: codex.then(Title::default),
        }
    }

    /// True when the title says something else about a question than before.
    fn output(&mut self, bytes: &[u8], now: Instant) -> bool {
        let mut visible = false;
        let mut changed = false;
        for &b in bytes {
            if let Some(title) = self.title.as_mut() {
                match (self.at, b) {
                    (At::Escape, b']') => self.command.clear(),
                    (At::Command, 0x07 | 0x1B) => {
                        changed |= title.set(&self.command, now);
                        self.command.clear();
                    }
                    (At::Command, _) if self.command.len() < TITLE_MAX => self.command.push(b),
                    _ => {}
                }
            }
            self.at = match (self.at, b) {
                (_, 0x1B) => At::Escape,
                (At::Text, _) => {
                    visible |= b > 0x20 && b != 0x7F;
                    At::Text
                }
                (At::Escape, b'[') => At::Csi,
                (At::Escape, b']' | b'P' | b'X' | b'^' | b'_') => At::Command,
                // The bytes between the ESC and the final one of a short sequence (`ESC ( B`).
                (At::Escape, 0x20..=0x2F) => At::Escape,
                (At::Escape, _) => At::Text,
                (At::Csi, 0x40..=0x7E) => At::Text,
                (At::Csi, _) => At::Csi,
                (At::Command, 0x07) => At::Text,
                (At::Command, _) => At::Command,
            };
        }
        self.visible += u32::from(visible);
        changed
    }

    fn tick(&mut self, now: Instant) {
        let n = std::mem::take(&mut self.visible);
        if n > 1 {
            self.moved = now;
        }
        self.ticks.push_back(n);
        if self.ticks.len() > DRAWS {
            self.ticks.pop_front();
        }
        if self.ticks.len() == DRAWS && self.ticks.iter().all(|n| *n >= self.draws) {
            self.drawing = true;
        } else if self.still(STOPS) {
            self.drawing = false;
        }
    }

    /// Nothing was drawn in the last `n` ticks.
    fn still(&self, n: usize) -> bool {
        self.ticks.iter().rev().take(n).all(|c| *c < self.draws)
    }
}

/// What a line of a session log tells.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Interrupted,
    /// The person answered the question about this call.
    Answered(String),
}

/// The fields of a line that are looked at. The rest, with the text of the conversation, is skipped while it is read.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Line {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "agentId")]
    agent: Option<String>,
    data: Option<Data>,
    status: String,
    error: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Data {
    #[serde(rename = "toolCallId")]
    call: Option<String>,
}

fn told(cli: CliKind, line: &[u8]) -> Option<Told> {
    let l: Line = serde_json::from_slice(line).ok()?;
    match (cli, l.kind.as_str()) {
        (CliKind::Copilot, "abort") if l.agent.is_none() => Some(Told::Interrupted),
        (CliKind::Copilot, "permission.completed") => l.data?.call.map(Told::Answered),
        // Each step of the conversation, once it has ended.
        (CliKind::Antigravity, _) => (l.status == "CANCELED" || l.error.as_deref() == Some("context canceled by user")).then_some(Told::Interrupted),
        _ => None,
    }
}

/// The lines added to a program's session log.
#[derive(Default)]
struct Log {
    path: Option<PathBuf>,
    read: u64,
    rest: Vec<u8>,
}

impl Log {
    fn added(&mut self, path: &Path, cli: CliKind) -> Vec<Told> {
        let Ok(len) = std::fs::metadata(path).map(|m| m.len()) else { return Vec::new() };
        if self.path.as_deref() != Some(path) || len < self.read {
            // What an earlier turn wrote is over.
            *self = Log { path: Some(path.to_path_buf()), read: len, rest: Vec::new() };
        }
        if len == self.read {
            return Vec::new();
        }
        let mut new = Vec::new();
        let read = std::fs::File::open(path).and_then(|mut f| {
            f.seek(SeekFrom::Start(self.read))?;
            f.take(LOG_MAX).read_to_end(&mut new)
        });
        let Ok(n) = read else { return Vec::new() };
        self.read += n as u64;
        self.rest.append(&mut new);
        let Some(end) = self.rest.iter().rposition(|b| *b == b'\n') else {
            // One line longer than everything that is read at once: nothing of it is looked at.
            if self.rest.len() as u64 > LOG_MAX {
                self.rest.clear();
            }
            return Vec::new();
        };
        let tail = self.rest.split_off(end + 1);
        let lines = std::mem::replace(&mut self.rest, tail);
        lines.split(|b| *b == b'\n').filter_map(|l| told(cli, l)).collect()
    }
}

/// The watch over one launch.
pub struct AgentWatch {
    cli: CliKind,
    launch_dir: PathBuf,
    screen: Screen,
    log: Log,
    hint: Option<Instant>,
    /// Of a program whose screen is looked at.
    reads: Option<Reads>,
    /// Output was withheld ([`AgentWatch::lagged`]).
    blind: bool,
}

impl AgentWatch {
    pub fn new(cli: CliKind, launch_dir: PathBuf) -> AgentWatch {
        AgentWatch { cli, launch_dir, screen: Screen::new(cli, Instant::now()), log: Log::default(), hint: None, reads: (cli == CliKind::Antigravity).then(Reads::default), blind: false }
    }

    /// The program wrote this. A question that its title tells is passed on at once.
    pub fn output(&mut self, bytes: &[u8], host: &Host, conversation: &ConversationId) {
        let now = Instant::now();
        if self.screen.output(bytes, now) {
            self.note_title(now, host, conversation);
        }
        if let Some(r) = &mut self.reads {
            r.due = true;
        }
    }

    fn note_title(&self, now: Instant, host: &Host, conversation: &ConversationId) {
        if let Some(t) = &self.screen.title {
            host.note_sign(conversation, if self.blind { Sign::Unknown } else { t.sign(now) });
        }
    }

    /// The screen is to be read for the next [`AgentWatch::tick`].
    pub fn wants_screen(&self) -> bool {
        // Without the output nobody knows whether it changed.
        self.reads.as_ref().is_some_and(|r| r.due || self.blind)
    }

    /// The text of the screen, without its history.
    pub fn screen(&mut self, text: &str, host: &Host, conversation: &ConversationId) {
        if let Some(r) = &mut self.reads {
            r.read(shows_question(text));
            // Not `Clear`: what the events of this program tell of a question they also end, and in a terminal of a few rows its dialog
            // may be drawn beyond recognition.
            host.note_sign(conversation, if r.sure { Sign::Asks } else { Sign::Unknown });
        }
    }

    /// The watch fell behind and gets no more output: the terminal says nothing any more. It is not asked for a repaint, because one
    /// that fails closes the subscription, which the caller takes for the end of the program. The state may then change late.
    pub fn lagged(&mut self) {
        self.blind = true;
    }

    /// Once every [`TICK`].
    pub fn tick(&mut self, host: &Host, conversation: &ConversationId) {
        let now = Instant::now();
        self.screen.tick(now);
        let path = match self.cli {
            CliKind::Copilot => partnerit_agents::copilot_session_log(&self.launch_dir),
            CliKind::Antigravity => host.transcript(conversation),
            _ => None,
        };
        for t in path.map(|p| self.log.added(&p, self.cli)).unwrap_or_default() {
            match t {
                Told::Interrupted => self.hint = Some(now),
                Told::Answered(call) => host.note_answered(conversation, &call),
            }
        }
        // Only with a still terminal: a prompt that waited may have begun the next turn already, and Antigravity CLI also writes that
        // it cancelled a command which the agent itself ended.
        if let Some(at) = self.hint {
            // Copilot CLI's line is exact also without the terminal.
            let still = if self.blind { self.cli == CliKind::Copilot } else { self.screen.still(2) };
            if still {
                host.note_interrupted(conversation);
                self.hint = None;
            } else if now.duration_since(at) > HINT {
                self.hint = None;
            }
        }
        if !self.blind {
            host.note_terminal(conversation, now.duration_since(self.screen.moved), self.screen.drawing);
        }
        self.note_title(now, host, conversation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn seconds(s: &mut Screen, begin: Instant, from: u64, n: u64, piece: &[u8], times: usize) {
        for i in from..from + n {
            (0..times).for_each(|_| _ = s.output(piece, begin + Duration::from_secs(i)));
            s.tick(begin + Duration::from_secs(i));
        }
    }

    #[test]
    fn an_animation_draws_and_a_title_or_a_clock_does_not() {
        let t0 = Instant::now();
        let mut s = Screen::new(CliKind::Claude, t0);
        // Claude Code's animation, with a colour and moves of the cursor.
        seconds(&mut s, t0, 1, 4, "\x1b[?2026h\x1b[3A\x1b[38;5;174m✻\x1b[39m\x1b[3B\x1b[?2026l".as_bytes(), 10);
        assert!(!s.drawing);
        seconds(&mut s, t0, 5, 1, "✻".as_bytes(), 10);
        assert!(s.drawing);
        // A question: the title goes on, a clock of a sub-agent ticks.
        seconds(&mut s, t0, 6, 3, "\x1b[?2026h\x1b]0;◐ Claude Code\x07\x1b[?2026l".as_bytes(), 10);
        assert!(!s.drawing);
        seconds(&mut s, t0, 9, 60, b"\x1b[4;2H12s", 1);
        assert!(!s.drawing && s.still(2));
        assert_eq!(s.moved, t0 + Duration::from_secs(5));
        let mut s = Screen::new(CliKind::Codex, t0);
        seconds(&mut s, t0, 1, 5, b"\x1b[2;1H7s", 2);
        assert!(s.drawing);
    }

    /// The last rows of the screens of Antigravity CLI 1.6.4, as the core's terminal gave them.
    #[test]
    fn the_dialogs_of_antigravity_are_questions_in_every_width() {
        for screen in [
            // A command, in 100, 34 and 18 columns.
            "Run this command?\n> 1. Yes, run command\n  4. No, cancel\n\n  ↑/↓ Navigate · tab Amend · ctrl+g edit/expand command\nesc to cancel                                    Gemini 4 Neon · high · ⚑ 1 needs you · alt+[ agents",
            "  4. No, cancel\n\n  ↑/↓ Navigate · tab Amend · ctrl+\nesc   ⚑ 1 needs you · alt+[ agents",
            "  4. No, cancel\n\n  ↑/↓ Navigate · t\n⚑ 1 needs you · al",
            // The same with a word about the command, and in its editor.
            "> 1. Yes, and tell Antigravity CLI what to do next\n    > use make\n  4. No, cancel\n\n  enter Submit\nesc to cancel                 Gemini 4 Neon · high · ⚑ 1 needs you · alt+[ agents",
            "  > make\n\n  enter confirm · esc back · pgup/pgdown scroll Full Command\nesc to cancel        Gemini 4 Neon · high · ⚑ 1 needs you · alt+[ agents",
            // A file outside the workspace.
            "> 1. Yes, allow access\n  3. No, deny access\n\n  ↑/↓ Navigate\nesc to cancel               Gemini 4 Neon · high · ⚑ 1 needs you · alt+[ agents",
            // The agent's own question.
            "> 1. [ ] A\n  3. Write-in...\n\n  ↑/↓ Navigate · ← Back · space Toggle · enter Submit All · esc Skip\nesc to cancel     Gemini 4 Neon · high · ⚑ 1 needs you · alt+[ agents",
            // A sub-agent asks while the box for the prompt is free.
            "────────\n>\n────────\n  ● Agent(self: Tester) · Gemini 4 Neon  Blocked · Bash · 1s\n────────\n? for shortcuts     Gemini 4 Neon · high · 1 subagent · /agents · ⚑ 1 needs you · alt+[ agents",
            // Without the count in the status row.
            "  4. No, cancel\n\n  ↑/↓ Navigate · tab Amend · ctrl+g edit/expand command\nesc to cancel                  Gemini 4 Neon · high",
            // The folder at the start, with either answer chosen, and in 30 columns.
            "Do you trust the contents of this project?\n\n> Yes, I trust this folder\n  No, exit\n\n  ↑/↓ Navigate · enter Confirm\n                    Gemini 4 Neon · high",
            "  Yes, I trust this folder\n> No, exit\n\n  ↑/↓ Navigate · enter Confir\n          Gemini 4 Neon · high",
        ] {
            assert!(shows_question(screen), "{screen}");
        }
    }

    #[test]
    fn menus_and_imitating_text_are_no_questions_of_antigravity() {
        const DIALOG: &str = "  Run this command?\n  4. No, cancel\n  ↑/↓ Navigate · tab Amend · ctrl+g edit/expand command\n  esc to cancel   ⚑ 1 needs you · alt+[ agents";
        const IDLE: &str = "? for shortcuts                                      Gemini 4 Neon · high";
        for screen in [
            String::new(),
            IDLE.into(),
            // The menus for `/` and `/model`.
            "> /\n────────\n> /add-dir             Add a directory to the workspace\n   ↓ 40 more\n\n  ↑/↓ Navigate · enter Select · tab Complete\nesc to cancel                 Gemini 4 Neon · high".into(),
            "Switch Model\n> Gemini 4 Neon     (current · 512K)\nKeyboard: ↑/↓ Navigate  ←/→ Effort  enter Select  esc Go Back\n                 Gemini 4 Neon · high".into(),
            // Printed by the agent (this is how 1.6.4 showed such an answer), and typed by the person.
            format!("> XLOOK\n{DIALOG}\n────────\n>\n────────\n{IDLE}"),
            format!("{DIALOG}\n────────\n>\n────────\nesc to cancel                 Gemini 4 Neon · high"),
            format!("────────\n> {DIALOG}\n────────\n{IDLE}"),
            // It works.
            "⣾ Working\n────────\n>\n────────\nesc to cancel                 Gemini 4 Neon · high".into(),
            "────────\n? for shortcuts      Gemini 4 Neon · high · ⚑ 0 needs you · alt+[ agents".into(),
            "────────\n? for shortcuts      Gemini 4 Neon · high · ⚑ 1 file".into(),
        ] {
            assert!(!shows_question(&screen), "{screen}");
        }
    }

    #[test]
    fn a_half_drawn_screen_changes_nothing() {
        let mut r = Reads { due: true, ..Reads::default() };
        r.read(false);
        assert!(!r.sure && !r.due);
        // Seen once: read again although nothing was written.
        r.read(true);
        assert!(!r.sure && r.due);
        r.read(true);
        assert!(r.sure && !r.due);
        for half in [false, true, false, true, true] {
            r.read(half);
            assert!(r.sure);
        }
        r.read(false);
        r.read(false);
        assert!(!r.sure && !r.due);
    }

    /// The titles of Codex CLI 0.180.0.
    #[test]
    fn the_title_of_codex_tells_its_questions() {
        let t0 = Instant::now();
        let at = |s: f32| t0 + Duration::from_secs_f32(s);
        let title = |s: &mut Screen, t: &str, now: f32| {
            s.output(format!("\x1b]0;{t}\x07").as_bytes(), at(now));
            s.title.as_ref().unwrap().sign(at(now))
        };
        let mut s = Screen::new(CliKind::Codex, t0);
        assert_eq!(title(&mut s, "⠋ FAKE | project", 0.0), Sign::Clear);
        assert_eq!(title(&mut s, "[ . ] Action Required | FAKE | project", 1.0), Sign::Perhaps);
        assert_eq!(title(&mut s, "[ ! ] Action Required | FAKE | project", 2.0), Sign::Asks);
        assert_eq!(title(&mut s, "⠋ FAKE | project", 2.5), Sign::Clear);
        // Split between two pieces, with the other end of the command, and nothing but the question in the title.
        assert!(!s.output(b"\x1b]2;[ ! ] Action Req", at(3.0)));
        assert!(s.output(b"uired\x1b", at(3.0)));
        s.output(b"\\", at(3.0));
        assert_eq!(s.title.as_ref().unwrap().sign(at(3.0)), Sign::Perhaps);
        // A conversation that began with such a prompt: working, and finished.
        assert_eq!(title(&mut s, "⠋ [ ! ] Action Required | project", 4.0), Sign::Clear);
        assert_eq!(title(&mut s, "[ ! ] Action Required | project", 5.0), Sign::Perhaps);
        // It asked there and was interrupted: the title does not blink any more.
        assert_eq!(title(&mut s, "[ . ] Action Required | [ ! ] Action Required | project", 6.0), Sign::Asks);
        assert_eq!(title(&mut s, "[ ! ] Action Required | project", 7.0), Sign::Asks);
        assert_eq!(s.title.as_ref().unwrap().sign(at(10.5)), Sign::Perhaps);
        for other in ["[ ! ] Action Required FAKE | project", "Action Required | project", "FAKE | [ ! ] Action Required", "[ x ] Action Required", ""] {
            assert_eq!(title(&mut s, other, 11.0), Sign::Clear, "{other}");
        }
        // The titles of the others are not looked at.
        let mut s = Screen::new(CliKind::Claude, t0);
        assert!(!s.output(b"\x1b]0;[ ! ] Action Required\x07", t0) && s.title.is_none() && s.command.is_empty());
    }

    #[test]
    fn a_sequence_split_between_two_pieces_shows_nothing() {
        let t0 = Instant::now();
        for (a, b) in [("\x1b]0;tit", "le\x07"), ("\x1b]0;title\x1b", "\\"), ("\x1b", "[31m"), ("\x1b[3", "1m"), ("\x1b(", "B"), ("\x1bPq", "data\x1b\\")] {
            let mut s = Screen::new(CliKind::Pi, t0);
            s.output(a.as_bytes(), t0);
            s.output(b.as_bytes(), t0);
            assert_eq!((s.visible, s.at), (0, At::Text), "{a:?}");
            s.output(b"x", t0);
            assert_eq!(s.visible, 1);
        }
    }

    /// Lines as Copilot CLI 1.0.129 and Antigravity CLI 1.6.4 wrote them, shortened.
    #[test]
    fn logs_tell_interruptions_and_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let add = |t: &str| std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap().write_all(t.as_bytes()).unwrap();
        let abort = "{\"type\":\"abort\",\"data\":{\"reason\":\"user_initiated\"},\"id\":\"1\",\"timestamp\":\"2026-12-28T15:40:47.780Z\"}\n";
        add(abort);
        let mut log = Log::default();
        assert_eq!(log.added(&path, CliKind::Copilot), [], "of an earlier turn");
        add("{\"type\":\"tool.execution_start\",\"data\":{\"toolCallId\":\"c1\",\"arguments\":{\"command\":\"FAKE\"}}}\n{\"type\":\"permission.comp");
        assert_eq!(log.added(&path, CliKind::Copilot), []);
        add("leted\",\"data\":{\"requestId\":\"r\",\"toolCallId\":\"c1\",\"result\":{\"kind\":\"approved\"}}}\n");
        assert_eq!(log.added(&path, CliKind::Copilot), [Told::Answered("c1".into())]);
        add(&abort.replace("\"id\"", "\"agentId\":\"3cf\",\"id\""));
        add("no JSON\n");
        add(abort);
        assert_eq!(log.added(&path, CliKind::Copilot), [Told::Interrupted], "that of a sub-agent does not count");
        assert_eq!(log.added(&path, CliKind::Copilot), []);

        let step = |rest: &str| told(CliKind::Antigravity, format!("{{\"step_index\":8,\"source\":\"MODEL\",{rest}}}").as_bytes());
        assert_eq!(step("\"type\":\"GENERIC\",\"status\":\"CANCELED\",\"content\":\"FAKE\""), Some(Told::Interrupted));
        assert_eq!(step("\"type\":\"PLANNER_RESPONSE\",\"status\":\"ERROR\",\"error\":\"context canceled by user\""), Some(Told::Interrupted));
        assert_eq!(step("\"type\":\"GENERIC\",\"status\":\"INVALID\",\"error\":\"invalid arguments\""), None);
        assert_eq!(step("\"type\":\"GENERIC\",\"status\":\"DONE\""), None);
    }
}
