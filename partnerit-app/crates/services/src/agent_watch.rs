//! What the core sees of a running agent besides its hook events (job-5ur7): how its program draws in the terminal, and, for the
//! programs that send no event for them, the interruptions and the answers in the program's own session log. Both go to the
//! host, which keeps the state of the agent (`partnerit_mcp::activity`).
//!
//! The terminal: every program draws an animation while it works and nothing after it finished or was interrupted. Counted are the
//! pieces of output with something visible in them, by second. Runs of 2026-12-28: 7 to 23 a second while Claude Code, Copilot CLI
//! and Antigravity CLI work, 2 to 5 for Codex CLI; none, or one, while a question waits. Text that a control sequence carries does
//! not count: Claude Code and Codex CLI animate the title of the terminal also while they ask.
//!
//! The title itself is not read. Its signs change with the versions of the programs, and it is made from the person's prompt.

use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, Host};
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
}

impl Screen {
    fn new(cli: CliKind, now: Instant) -> Screen {
        Screen { at: At::Text, visible: 0, ticks: VecDeque::new(), moved: now, drawing: false, draws: if cli == CliKind::Codex { 2 } else { 5 } }
    }

    fn output(&mut self, bytes: &[u8]) {
        let mut visible = false;
        for &b in bytes {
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
    /// Output was withheld ([`AgentWatch::lagged`]).
    blind: bool,
}

impl AgentWatch {
    pub fn new(cli: CliKind, launch_dir: PathBuf) -> AgentWatch {
        AgentWatch { cli, launch_dir, screen: Screen::new(cli, Instant::now()), log: Log::default(), hint: None, blind: false }
    }

    /// The program wrote this.
    pub fn output(&mut self, bytes: &[u8]) {
        self.screen.output(bytes);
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn seconds(s: &mut Screen, begin: Instant, from: u64, n: u64, piece: &[u8], times: usize) {
        for i in from..from + n {
            (0..times).for_each(|_| s.output(piece));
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

    #[test]
    fn a_sequence_split_between_two_pieces_shows_nothing() {
        let t0 = Instant::now();
        for (a, b) in [("\x1b]0;tit", "le\x07"), ("\x1b]0;title\x1b", "\\"), ("\x1b", "[31m"), ("\x1b[3", "1m"), ("\x1b(", "B"), ("\x1bPq", "data\x1b\\")] {
            let mut s = Screen::new(CliKind::Pi, t0);
            s.output(a.as_bytes());
            s.output(b.as_bytes());
            assert_eq!((s.visible, s.at), (0, At::Text), "{a:?}");
            s.output(b"x");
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
