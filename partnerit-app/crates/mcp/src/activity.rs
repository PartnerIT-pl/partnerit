//! What the agent of a launch is doing (job-5ur7): it works on an answer, its own program asks the person something, or it has
//! finished and waits for the next prompt. The state comes from the hook events of the launch. What the core sees of its terminal
//! and of the program's own session log ([`crate::Host::note_terminal`], [`crate::Host::note_sign`],
//! [`crate::Host::note_interrupted`], [`crate::Host::note_answered`]) fills in what the hooks do not tell.
//!
//! What each CLI sends was read from runs of the installed programs against a scripted local model (2026-12-28: Claude Code 2.1.358,
//! Copilot CLI 1.0.129, Codex CLI 0.180.0, OpenCode 2.6.7, Pi, Antigravity CLI 1.6.4; Grok Build was not at hand):
//! - every one sends a prompt and a stop;
//! - after an interruption Claude Code and Codex CLI send `Interrupt`, OpenCode and Pi a stop. Copilot CLI and Antigravity CLI send
//!   nothing, but write it into their session logs. For what no program tells there is the terminal: all of them draw several times a
//!   second while they work and stop when they are interrupted ([`QUIET`]);
//! - a permission that the person gave has no event of its own in Claude Code, Codex CLI and Copilot CLI: the program begins to draw
//!   again while its tool runs. Codex CLI also says in the title of its terminal that it asks;
//! - Antigravity CLI has no event for its question for a permission, only its dialog on the screen ([`Sign`]);
//! - an API error ends the turn of Claude Code with `StopFailure`.
//!
//! No text of an event is kept here: only identifiers, names of tools, and the path of a log.

use crate::hooks::{lenient_json, Decision, HookEventKind};
use crate::launch::CliKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a terminal must be still until a turn without a running tool counts as interrupted. Long, because an agent shown as done
/// while it thinks is worse than one shown as working a little longer.
pub const QUIET: Duration = Duration::from_secs(60);

/// The same after a stop that came while another prompt was waiting: the program either goes on with that prompt, and draws, or it had
/// taken the prompt into the turn that has just ended.
const QUIET_AFTER_STOP: Duration = Duration::from_secs(5);

/// The same for a sub-agent whose main agent has finished: nothing on the screen has to move for it.
const QUIET_SUB_AGENT: Duration = Duration::from_secs(600);

/// How old a question must be before the drawing of its program counts as a sign that it was answered: what was drawn before
/// the question is out of the reading then.
const QUESTION_AGE: Duration = Duration::from_secs(6);

/// Tools that are a question to the person.
const ASKING_TOOLS: &[&str] = &["AskUserQuestion", "ExitPlanMode", "ask_user", "ask_question", "request_user_input", "question"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    /// It got a prompt and has not finished its answer. Also while a command of it waits in PartnerIT's approvals.
    Working,
    /// Its own program asks the person something in the terminal.
    NeedsPerson,
    /// The answer is finished; it waits for the next prompt.
    Done,
    /// No prompt yet, the launch has ended, or the program gives no signal.
    #[default]
    None,
}

/// What the program shows in its terminal about a question to the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    /// It cannot be told.
    Unknown,
    /// No question.
    Clear,
    /// It looks like one, but a text of the person's could look the same: it counts only while an event has told of a question.
    Perhaps,
    /// A question.
    Asks,
}

/// What the agent of a launch is doing, and since when (milliseconds since the epoch; 0 for a launch that is not known).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Activity {
    pub state: ActivityState,
    pub since: u64,
}

/// The fields of a hook event that are looked at. Everything else is skipped while it is read.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Seen {
    agent_id: Option<String>,
    #[serde(rename = "agentId")]
    agent_id_camel: Option<String>,
    #[serde(rename = "conversationId")]
    conversation: Option<String>,
    #[serde(rename = "rootConversationId")]
    root: Option<String>,
    tool_name: Option<String>,
    #[serde(rename = "toolName")]
    tool_name_camel: Option<String>,
    tool_use_id: Option<String>,
    #[serde(rename = "toolCallId")]
    tool_call_id: Option<String>,
    #[serde(rename = "toolCall")]
    call: Option<Call>,
    source: Option<String>,
    notification_type: Option<String>,
    background_tasks: Option<Vec<Task>>,
    #[serde(rename = "transcriptPath")]
    transcript: Option<PathBuf>,
}

/// Antigravity CLI's form of a call.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Call {
    id: Option<String>,
    name: Option<String>,
}

/// Work in the background, as Claude Code's `Stop` lists it.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Task {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    status: String,
}

impl Seen {
    pub fn read(payload: &[u8]) -> Seen {
        serde_json::from_slice(payload).ok().or_else(|| lenient_json(payload).and_then(|v: Value| serde_json::from_value(v).ok())).unwrap_or_default()
    }

    /// The result of a call that was too large to be passed on.
    pub fn result_of(tool: &str, call_id: Option<&str>) -> Seen {
        Seen { tool_name: Some(tool.into()), tool_use_id: call_id.map(str::to_string), ..Seen::default() }
    }

    /// The sub-agent the event is of; `None`: the agent the person writes to.
    pub(crate) fn agent(&self) -> Option<&str> {
        let own = self.agent_id.as_deref().or(self.agent_id_camel.as_deref());
        own.or_else(|| self.conversation.as_deref().filter(|c| self.root.as_deref().is_some_and(|r| r != *c))).filter(|a| !a.is_empty())
    }

    fn tool(&self) -> Tool {
        let call = self.call.as_ref();
        Tool {
            agent: self.agent().map(str::to_string),
            id: self.tool_use_id.clone().or_else(|| self.tool_call_id.clone()).or_else(|| call.and_then(|c| c.id.clone())),
            name: self.tool_name.clone().or_else(|| self.tool_name_camel.clone()).or_else(|| call.and_then(|c| c.name.clone())).unwrap_or_default(),
        }
    }
}

/// A tool call that has begun and not ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tool {
    agent: Option<String>,
    id: Option<String>,
    name: String,
}

impl Tool {
    fn is(&self, other: &Tool) -> bool {
        match (&self.id, &other.id) {
            (Some(a), Some(b)) => a == b,
            _ => self.agent == other.agent && self.name == other.name,
        }
    }
}

/// A question of the program that has no answer yet.
#[derive(Debug)]
struct Question {
    agent: Option<String>,
    /// The call it is about, when the events tell it.
    tool: Option<Tool>,
    at: Instant,
}

/// The state of one launch.
#[derive(Debug)]
pub(crate) struct Tracker {
    cli: CliKind,
    shown: Activity,
    /// A prompt came in this conversation.
    prompted: bool,
    /// The main agent has work: a prompt, or whatever woke it, and no end of the turn since.
    turn: bool,
    /// Another prompt came while it worked.
    queued: bool,
    /// The turn ended with a prompt still waiting, see [`QUIET_AFTER_STOP`].
    unsure: bool,
    tools: Vec<Tool>,
    questions: Vec<Question>,
    /// Sub-agents that work and whose end an event will tell.
    sub_agents: BTreeSet<String>,
    /// The program draws as it does while it works, although a question has no answer yet.
    drawing: bool,
    /// The terminal shows a question ([`Sign::Asks`]).
    asks: bool,
    /// The terminal has shown the present question, so it will also show its end.
    seen: bool,
    /// The question that the terminal showed is gone from it: those in `questions` are answered. They are kept, because another one may
    /// have come with them that is shown next.
    answered: bool,
    last_event: Instant,
    transcript: Option<PathBuf>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl Tracker {
    pub fn new(cli: CliKind) -> Tracker {
        Tracker {
            cli,
            shown: Activity { state: ActivityState::None, since: now_ms() },
            prompted: false,
            turn: false,
            queued: false,
            unsure: false,
            tools: Vec::new(),
            questions: Vec::new(),
            sub_agents: BTreeSet::new(),
            drawing: false,
            asks: false,
            seen: false,
            answered: false,
            last_event: Instant::now(),
            transcript: None,
        }
    }

    pub fn shown(&self) -> Activity {
        self.shown
    }

    /// Antigravity CLI's log of this conversation, which its events name.
    pub fn transcript(&self) -> Option<&Path> {
        self.transcript.as_deref()
    }

    /// The person is asked. A program that shows its question also shows its end, so its drawing says nothing then: the person may type.
    fn waits(&self) -> bool {
        self.asks || (!self.questions.is_empty() && !self.answered && (self.seen || !self.drawing))
    }

    fn state(&self) -> ActivityState {
        if self.waits() {
            ActivityState::NeedsPerson
        } else if self.turn || !self.sub_agents.is_empty() {
            ActivityState::Working
        } else if self.prompted {
            ActivityState::Done
        } else {
            ActivityState::None
        }
    }

    /// The new state, when it is another one than the last.
    pub fn changed(&mut self) -> Option<Activity> {
        let state = self.state();
        if state == self.shown.state {
            return None;
        }
        self.shown = Activity { state, since: now_ms() };
        Some(self.shown)
    }

    /// The events of these CLIs tell the beginning and the end of each sub-agent. Claude Code lists the working ones when the main
    /// agent stops. Codex CLI and Grok Build tell only the calls, so a sub-agent of theirs that outlives the turn is not known.
    fn tells_sub_agents(&self) -> bool {
        matches!(self.cli, CliKind::Copilot | CliKind::OpenCode | CliKind::Antigravity)
    }

    /// An event has come and is not decided yet. A tool counts as running from here, so also while it waits in the approvals.
    pub fn arrived(&mut self, kind: HookEventKind, seen: &Seen, now: Instant) {
        self.last_event = now;
        let agent = seen.agent();
        match kind {
            HookEventKind::PreTool => {
                self.answered_before(agent);
                let tool = seen.tool();
                if ASKING_TOOLS.contains(&tool.name.as_str()) {
                    self.ask(agent, Some(tool.clone()), now);
                }
                if !self.tools.iter().any(|t| t.is(&tool)) {
                    self.tools.push(tool);
                }
                self.works(agent);
            }
            HookEventKind::PostTool | HookEventKind::PostToolFailure => {
                self.answered_before(agent);
                self.tool_ended(&seen.tool());
            }
            // Its foreground calls are over when the model is asked again; one in the background reports its end much later.
            HookEventKind::PreInvocation => {
                self.forget_calls(agent);
                if let Some(t) = seen.transcript.as_ref().filter(|_| agent.is_none()) {
                    self.transcript = Some(t.clone());
                }
            }
            HookEventKind::Stop => self.stopped(agent, seen),
            HookEventKind::Interrupt => self.interrupted(),
            // Copilot CLI sends this one before every call, also when nobody is asked; its notification tells the question.
            HookEventKind::PermissionRequest if self.cli != CliKind::Copilot => {
                let tool = self.tool_without_question(agent, Some(&seen.tool().name));
                self.ask(agent, tool, now);
            }
            HookEventKind::Notification => self.notified(seen, now),
            // The program ends, or the person began another conversation in it. The start of one is not used: it may come after the
            // first prompt, and it also comes in the middle of a turn, when the conversation is compacted.
            HookEventKind::SessionEnd if agent.is_none() => self.reset(),
            _ => {}
        }
        if kind == HookEventKind::SessionStart && agent.is_none() && matches!(seen.source.as_deref(), Some("clear" | "resume")) {
            self.reset();
        }
    }

    /// The event is decided.
    pub fn decided(&mut self, kind: HookEventKind, seen: &Seen, decision: &Decision) {
        let goes_on = matches!(decision, Decision::Allow | Decision::AllowNoted { .. });
        let agent = seen.agent();
        match kind {
            HookEventKind::Prompt if goes_on && agent.is_none() => {
                self.questions.retain(|q| q.agent.is_some());
                if self.turn {
                    self.queued = true;
                } else {
                    self.forget_calls(None);
                }
                self.works(None);
            }
            HookEventKind::Prompt if goes_on => self.works(agent),
            HookEventKind::PreTool if !goes_on => self.tool_ended(&seen.tool()),
            HookEventKind::PreInvocation if goes_on => self.works(agent),
            // The turn is stopped here, and no stop comes.
            HookEventKind::PreInvocation => self.stopped(agent, seen),
            _ => {}
        }
    }

    fn works(&mut self, agent: Option<&str>) {
        match agent {
            None => {
                self.prompted = true;
                self.turn = true;
                self.unsure = false;
            }
            Some(a) if self.tells_sub_agents() => {
                self.sub_agents.insert(a.to_string());
            }
            Some(_) => {}
        }
    }

    fn stopped(&mut self, agent: Option<&str>, seen: &Seen) {
        self.forget_calls(agent);
        self.questions.retain(|q| q.agent.as_deref() != agent);
        if let Some(a) = agent {
            self.sub_agents.remove(a);
            return;
        }
        if let Some(tasks) = &seen.background_tasks {
            // Not a shell or a monitor: a server that the agent left running is no work on an answer.
            let working = |t: &&Task| matches!(t.kind.as_str(), "subagent" | "workflow") && t.status == "running";
            self.sub_agents = tasks.iter().filter(working).map(|t| t.id.clone()).collect();
        }
        self.unsure = std::mem::take(&mut self.queued);
        self.turn = self.unsure;
    }

    /// The person stopped the turn.
    pub fn interrupted(&mut self) {
        self.turn = false;
        self.queued = false;
        self.unsure = false;
        self.tools.clear();
        self.questions.clear();
        // Those of Claude Code go on, and the main agent hears of their end. Another CLI's comes back with its next event.
        if self.cli != CliKind::Claude {
            self.sub_agents.clear();
        }
    }

    fn reset(&mut self) {
        self.interrupted();
        self.sub_agents.clear();
        self.prompted = false;
    }

    fn notified(&mut self, seen: &Seen, now: Instant) {
        let agent = seen.agent();
        match seen.notification_type.as_deref().unwrap_or_default() {
            "permission_prompt" | "elicitation_dialog" | "elicitation_url_dialog" | "ui_prompt" => {
                // Claude Code sends it some seconds after the event of the same question.
                if self.questions.is_empty() || self.cli != CliKind::Claude {
                    let tool = match seen.tool() {
                        t if t.id.is_some() => Some(t),
                        _ => self.tool_without_question(agent, None),
                    };
                    self.ask(agent, tool, now);
                }
            }
            // Also sent for another session of the person's, which is no matter of this one.
            "agent_needs_input" if self.turn && self.questions.is_empty() => self.ask(agent, None, now),
            // PartnerIT's own plugins for OpenCode and Pi.
            "permission_replied" | "ui_prompt_end" | "elicitation_response" | "elicitation_complete" => {
                let tool = seen.tool().id;
                self.answered(agent, tool.as_deref());
            }
            "turn_started" => self.works(agent),
            // It finished a minute ago, and nothing runs in the background.
            "idle_prompt" => {
                self.interrupted();
                self.sub_agents.clear();
            }
            _ => {}
        }
    }

    fn ask(&mut self, agent: Option<&str>, tool: Option<Tool>, now: Instant) {
        let known = tool.as_ref().is_some_and(|t| self.questions.iter().any(|q| q.tool.as_ref().is_some_and(|k| k.is(t))));
        if !known {
            self.questions.push(Question { agent: agent.map(str::to_string), tool, at: now });
            self.drawing = false;
            self.answered = false;
        }
    }

    /// The latest call of `agent` that no question is about yet.
    fn tool_without_question(&self, agent: Option<&str>, name: Option<&str>) -> Option<Tool> {
        let asked = |t: &Tool| self.questions.iter().any(|q| q.tool.as_ref().is_some_and(|k| k.is(t)));
        self.tools.iter().rev().find(|t| t.agent.as_deref() == agent && name.is_none_or(|n| n == t.name) && !asked(t)).cloned()
    }

    /// The person answered: the question about the call `id`, or the oldest one of `agent`.
    pub fn answered(&mut self, agent: Option<&str>, id: Option<&str>) {
        let of_call = |q: &Question| id.is_some() && q.tool.as_ref().is_some_and(|t| t.id.as_deref() == id);
        let of_agent = |q: &Question| q.agent.as_deref() == agent && (id.is_none() || q.tool.as_ref().is_none_or(|t| t.id.is_none()));
        if let Some(i) = self.questions.iter().position(of_call).or_else(|| self.questions.iter().position(of_agent)) {
            self.questions.remove(i);
        }
    }

    /// `agent` goes on, so its questions about no known call are answered. One about a known call may still wait beside other calls,
    /// unless the program draws already: a call that the person refused with a word for the agent never reports its end.
    fn answered_before(&mut self, agent: Option<&str>) {
        let drawing = self.drawing;
        self.questions.retain(|q| (q.tool.is_some() && !drawing) || q.agent.as_deref() != agent);
    }

    fn tool_ended(&mut self, tool: &Tool) {
        self.tools.retain(|t| !t.is(tool));
        self.questions.retain(|q| !q.tool.as_ref().is_some_and(|t| t.is(tool)));
    }

    fn forget_calls(&mut self, agent: Option<&str>) {
        self.tools.retain(|t| t.agent.as_deref() != agent);
    }

    /// What the terminal shows about a question. After an event has told of one, a program may need a moment to show it (Codex CLI: a
    /// second), so [`Sign::Clear`] means an answer only after the question was seen.
    pub fn sign(&mut self, sign: Sign) {
        match sign {
            Sign::Unknown => self.seen = false,
            Sign::Clear => {
                self.answered |= self.seen;
                self.seen = false;
            }
            Sign::Perhaps if self.questions.is_empty() => self.seen = false,
            Sign::Perhaps | Sign::Asks => {
                self.seen = true;
                self.answered = false;
            }
        }
        self.asks = sign == Sign::Asks;
    }

    /// What the terminal shows: how long it has been still, and whether the program draws as it does while it works. A tool that
    /// runs means work however still the terminal is.
    pub fn terminal(&mut self, quiet: Duration, drawing: bool, now: Instant) {
        self.drawing = drawing && self.questions.iter().all(|q| now.saturating_duration_since(q.at) >= QUESTION_AGE);
        let quiet = quiet.min(now.saturating_duration_since(self.last_event));
        if self.waits() || !self.tools.is_empty() {
            return;
        }
        if self.turn && quiet >= if self.unsure { QUIET_AFTER_STOP } else { QUIET } {
            self.turn = false;
            self.queued = false;
            self.unsure = false;
        }
        if !self.turn && quiet >= QUIET_SUB_AGENT {
            self.sub_agents.clear();
        }
    }
}

#[cfg(test)]
#[path = "activity_tests.rs"]
mod tests;
