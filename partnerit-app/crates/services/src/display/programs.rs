//! The programs of a display session and who decides about them when its agent ends (job-jqvx).
//!
//! # What counts as a program
//!
//! - every live terminal of `tmux_display_run` ([`DisplaySession::note_program`]);
//! - every process with a window on the display, as the X server tells it (`partnerit_display::RunningDisplay::look`),
//!   unless it belongs to one of those terminals. However it was started and whatever session it moved to, it is found
//!   by its window.
//!
//! A process without a window is none, also when it inherited `DISPLAY` (a tmux server, a long copy started from the
//! agent's shell): it is never counted and never ended for the display. Nothing here reads the environment in `/proc`.
//! Windows has only the terminals: its source cannot tell whose a window is.
//!
//! A program is named by the file name of its executable, never by a window's title or its arguments.
//!
//! # States
//!
//! [`Tenure`] says whose a display session is:
//!
//! | State | Whose | Who reaches it |
//! |---|---|---|
//! | `Person` | the person's terminals on a link that is not local | the person |
//! | `Agent(conversation)` | a running agent's | its conversation's tools, the person |
//! | `Settling` | its agent has just ended; what is left is being looked at | the person |
//! | `Asked` | programs are left and the person has not answered | the person |
//! | `Kept` | the person kept the programs: it is the person's | the person |
//!
//! Beside them `ending` is set while a session ends: it has left the list, nobody reaches it, and its name stays taken
//! until its directory is gone.
//!
//! Transitions:
//! - `Agent` → ending: the agent's own tool closes it; its agent ended and nothing is left; the person ended the agent
//!   with the answer "end".
//! - `Agent` → `Kept`: the person ended the agent with the answer "keep".
//! - `Agent` → `Settling`: the agent ended without an answer (by itself, or from a page that did not ask) and a program
//!   is there or was a moment ago.
//! - `Settling` → `Asked`: two looks in a row found a program (one look may still see what the end of the agent's
//!   terminal has just killed).
//! - `Settling`, `Asked`, `Kept` → ending: nothing left for [`EMPTY_GRACE`], the time a program may take to replace its
//!   window (a splash, a restart).
//! - `Asked` → `Kept` or ending, `Kept` → ending: the person's answer ([`display_programs_decide`]). There is no time
//!   limit on the question.
//! - any → ending: "end all", the end of the login, the stop of the core (an upgrade's restart too), and a display
//!   server that ended by itself. The window closing or detaching changes nothing.
//!
//! From `Settling` on no conversation reaches the session: the tools find a session by its conversation and only in the
//! state `Agent`, a conversation that ended gets no display any more, and a later conversation whose name would be the
//! same gets another one (`display-<id8>-2`), with a directory and a cookie of its own.
//!
//! The person's own session (`Person`) does not end when their last terminal does. A program without a window that
//! outlives that terminal (a tmux or screen server, the usual way to work on another computer) keeps `DISPLAY` and
//! `XAUTHORITY` for everything started in it later, so ending the display would break the next program with a window the
//! person starts there; and such a program is exactly what cannot be told (see above). An idle Xvnc costs less.
//!
//! # The end
//!
//! [`DisplayLayer::finish`], once per session: the terminals of `tmux_display_run` (hangup, terminate, kill, then what is
//! left in their sessions), then the processes with a window (SIGTERM, up to [`CLIENT_GRACE`], SIGKILL), then the
//! core's VNC client and the server. When the server ended by itself only the terminals end: nobody decided about a
//! process that goes on without its window. A signal goes only to the very process that was seen with a window (pid and start
//! time, `partnerit_pty::pty::Ident`), only when it is this account's, and never to the core, the display's server or a
//! running agent: the program of a live agent terminal is left alone, and so is everything in the session of an agent
//! that is not this display's. They lose the display like every other client.

use super::{lock, no_session, DisplayLayer, DisplayProgram, DisplaySession, Verdict};
use crate::error::ApiError;
use crate::pty_host::{Manager, Terminals};
use crate::services::Services;
use partnerit_audit::{Context, Event, Writer};
use partnerit_core_client::Terminal;
use partnerit_display::{Client, WindowsLook};
use partnerit_identity::ConversationId;
use partnerit_pty::pty::{Ident, Stop};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a display without an agent may have no program before it ends by itself.
pub(super) const EMPTY_GRACE: Duration = Duration::from_secs(5);
/// How long the programs get after SIGTERM before SIGKILL.
const CLIENT_GRACE: Duration = Duration::from_secs(3);
/// The label and its value of an agent launch's terminal (`agents.rs`).
const AGENT_LABEL: (&str, &str) = ("kind", "agent");

/// The audit record of programs that go on after their agent ended.
pub const LEFT_KIND: &str = "display_programs_left";
/// The audit record of programs that ended with their display session.
pub const ENDED_KIND: &str = "display_programs_ended";

/// The person's answer about the programs of an agent that ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    End,
    Keep,
}

/// Why a display session ends, for the audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The person's answer.
    Answer,
    /// The person's "end all".
    EndAll,
    /// The agent's own tool (`tmux_display_close`).
    Tool,
    /// The end of the login or of the core.
    Stop,
    /// Its agent did not start, or ended before the display had started.
    StartFailed,
    /// Its last program ended, its agent left none, or its server ended by itself: no process is signalled for it.
    Itself,
}

impl Why {
    fn decided_by(self) -> &'static str {
        match self {
            Why::Answer | Why::EndAll => "person",
            Why::Tool => "agent",
            Why::Stop | Why::StartFailed | Why::Itself => "core",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Why::Answer => "answer",
            Why::EndAll => "end_all",
            Why::Tool => "tool",
            Why::Stop => "core_stop",
            Why::StartFailed => "start_failed",
            Why::Itself => "display_ended",
        }
    }
}

/// The agent a display session comes from, after that agent ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerAgent {
    pub cli: &'static str,
    pub conversation: ConversationId,
    pub ended_ms: u64,
}

/// Whose a display session is (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tenure {
    Person,
    Agent(ConversationId),
    Settling(FormerAgent),
    Asked(FormerAgent),
    Kept(FormerAgent),
}

impl Tenure {
    pub fn former(&self) -> Option<&FormerAgent> {
        match self {
            Tenure::Settling(f) | Tenure::Asked(f) | Tenure::Kept(f) => Some(f),
            Tenure::Person | Tenure::Agent(_) => None,
        }
    }

    fn conversation(&self) -> Option<&ConversationId> {
        match self {
            Tenure::Agent(c) => Some(c),
            other => other.former().map(|f| &f.conversation),
        }
    }
}

/// A program that runs on a display session now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunningProgram {
    /// The file name of its executable; empty when it is not known.
    pub program: String,
    /// The terminal it runs in, for a program of `tmux_display_run`.
    pub terminal: Option<String>,
}

/// The display session whose agent has ended, as the page sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeftView {
    /// The CLI of the agent that ended.
    pub cli: &'static str,
    pub conversation: String,
    pub ended_ms: u64,
    /// The person kept the programs; false while the question is open.
    pub kept: bool,
}

/// The answer of [`agent_programs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentPrograms {
    pub display: Option<String>,
    pub programs: Vec<RunningProgram>,
}

/// What "end all" ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndedDisplays {
    pub displays: usize,
    pub programs: usize,
}

/// What the layer needs of the services beside its own parts, given once ([`DisplayLayer::wire`]). Without it (tests of the
/// layer alone) no terminal is known and nothing is recorded.
pub struct Wiring {
    pub manager: Arc<Manager>,
    pub audit: Arc<Writer>,
    pub user: Option<String>,
    /// The terminal of the running launch of a conversation.
    pub agent_terminal: Box<dyn Fn(&ConversationId) -> Option<String> + Send + Sync>,
}

/// One look at what runs on a display.
pub(super) struct Found {
    pub windows: WindowsLook,
    pub programs: Vec<RunningProgram>,
    /// The processes with a window, those of the terminals included.
    clients: Vec<Client>,
    /// The look could tell; false when the server did not answer (`programs` then holds what was known before).
    certain: bool,
}

impl Found {
    fn nothing(&self) -> bool {
        self.certain && self.programs.is_empty()
    }
}

/// What the once-a-second look keeps between two ticks about a session without an agent.
#[derive(Default)]
pub(super) struct Settled {
    empty_since: Option<Instant>,
    found_in_a_row: u8,
}

impl DisplaySession {
    pub(super) fn tenure(&self) -> Tenure {
        lock(&self.tenure).clone()
    }

    /// The session of the running agent `who`.
    pub(super) fn is_of_agent(&self, who: &ConversationId) -> bool {
        matches!(&*lock(&self.tenure), Tenure::Agent(c) if c == who)
    }

    /// Some running agent's session.
    pub(super) fn is_agents(&self) -> bool {
        matches!(&*lock(&self.tenure), Tenure::Agent(_))
    }

    /// Adds a program of `tmux_display_run`. False when the session is ending: its programs have been collected already.
    fn note_program(&self, program: DisplayProgram) -> bool {
        let mut all = lock(&self.programs);
        if self.ending.load(Ordering::SeqCst) {
            return false;
        }
        all.push(program);
        true
    }

    pub(super) fn left_view(&self) -> Option<LeftView> {
        let (f, kept) = match &*lock(&self.tenure) {
            Tenure::Asked(f) => (f.clone(), false),
            Tenure::Kept(f) => (f.clone(), true),
            _ => return None,
        };
        Some(LeftView { cli: f.cli, conversation: f.conversation.as_str().to_string(), ended_ms: f.ended_ms, kept })
    }
}

impl DisplayLayer {
    /// The parts of the services the programs need (set once; later calls are ignored).
    pub fn wire(&self, wiring: Wiring) {
        let _ = self.wiring.set(wiring);
    }

    fn terminals(&self) -> Option<Arc<Terminals>> {
        self.wiring.get().and_then(|w| w.manager.core_now().ok())
    }

    /// A program of `tmux_display_run` runs in `terminal` for the display session `name`: the list the page reads
    /// names it (by the executable's file name of `command`), so the person can open that terminal. False when the
    /// session has ended meanwhile: the caller then ends the terminal.
    pub fn note_program(&self, name: &str, terminal: &str, command: &str) -> bool {
        let Some(s) = lock(&self.sessions).get(name).cloned() else { return false };
        let noted = s.note_program(DisplayProgram { terminal: terminal.to_string(), program: super::program_name(command) });
        if noted {
            self.emit();
        }
        noted
    }

    /// Looks at what runs on the display of `s` now.
    pub(super) async fn look(&self, s: &Arc<DisplaySession>) -> Found {
        let probe = s.clone();
        let look = crate::rt::spawn_blocking(move || probe.display.look()).await.unwrap_or_else(|_| partnerit_display::Look::unknown());
        let certain = !s.display.can_look() || look.windows != WindowsLook::Unknown;
        let clients = {
            let mut last = lock(&s.clients);
            if certain {
                *last = look.programs;
            } else {
                // What was there before, as far as it still runs.
                last.retain(|c| c.process.is_some_and(|p| p.alive()));
            }
            last.clone()
        };
        let noted = lock(&s.programs).clone();
        let mut programs = Vec::new();
        let mut leaders = Vec::new();
        if let (false, Some(core)) = (noted.is_empty(), self.terminals()) {
            for p in noted {
                if let Some(t) = core.client.get(&p.terminal).await.ok().filter(Terminal::is_live) {
                    leaders.extend(leader(&t));
                    programs.push(RunningProgram { program: p.program, terminal: Some(p.terminal) });
                }
            }
        }
        for c in &clients {
            let of_terminal = c.process.and_then(|p| p.session()).is_some_and(|sid| leaders.contains(&sid));
            if !of_terminal {
                programs.push(RunningProgram { program: c.name.clone(), terminal: None });
            }
        }
        Found { windows: look.windows, programs, clients, certain }
    }

    /// Takes a look into the list the page reads; true when the list changed. A program that replaces its window is not
    /// gone for the page before [`super::DisplayView::windows`] says so.
    pub(super) fn publish(&self, s: &DisplaySession, found: &Found) -> bool {
        let mut shown = lock(&s.running);
        let between_windows = found.programs.is_empty() && s.display.can_look() && lock(&s.windows).shown == Verdict::Some;
        if between_windows || *shown == found.programs {
            return false;
        }
        *shown = found.programs.clone();
        true
    }

    /// One tick of the once-a-second look for a session whose agent has ended. True when the session ended.
    pub(super) async fn settle(&self, s: &Arc<DisplaySession>, found: &Found, seen: &mut Settled) -> bool {
        let tenure = s.tenure();
        let Some(former) = tenure.former() else {
            *seen = Settled::default();
            return false;
        };
        if found.nothing() {
            seen.found_in_a_row = 0;
            if seen.empty_since.get_or_insert_with(Instant::now).elapsed() < EMPTY_GRACE {
                return false;
            }
            self.finish(s, Why::Itself).await;
            return true;
        }
        seen.empty_since = None;
        seen.found_in_a_row = seen.found_in_a_row.saturating_add(1);
        if seen.found_in_a_row >= 2 && s.change_tenure(Tenure::Asked(former.clone()), |t| matches!(t, Tenure::Settling(_))) {
            eprintln!("[PartnerIT] display session {} goes on without its agent: {} program(s), waiting for the person's answer", s.name, found.programs.len());
            self.record(s, LEFT_KIND, json!({ "programs": found.programs.len(), "decided_by": "nobody" }));
            self.emit();
        }
        false
    }

    /// The agent of `conversation` ended, after its terminal did: what runs on its display is looked at and the person's
    /// decision carried out (see the states in the module documentation). Without a decision the programs go on and the
    /// person is asked; the display of an agent that left nothing ends now.
    pub async fn agent_ended(&self, conversation: &ConversationId, cli: &'static str, decision: Option<Decision>) {
        lock(&self.gone).insert(conversation.clone());
        let Some(s) = self.agents_session(conversation) else { return };
        let former = FormerAgent { cli, conversation: conversation.clone(), ended_ms: super::now_ms() };
        // From here on no conversation reaches it.
        if !s.change_tenure(Tenure::Settling(former.clone()), |t| matches!(t, Tenure::Agent(_))) {
            return;
        }
        s.display.leave_conversation();
        if decision == Some(Decision::End) {
            self.finish(&s, Why::Answer).await;
            return;
        }
        let found = self.look(&s).await;
        if found.nothing() && lock(&s.windows).shown != Verdict::Some {
            self.finish(&s, Why::Itself).await;
            return;
        }
        if decision == Some(Decision::Keep) {
            self.keep(&s, &former, &found);
        }
    }

    /// The person keeps the programs of `s`: it is the person's now.
    fn keep(&self, s: &Arc<DisplaySession>, former: &FormerAgent, found: &Found) {
        if !s.change_tenure(Tenure::Kept(former.clone()), |t| matches!(t, Tenure::Settling(_) | Tenure::Asked(_))) {
            return;
        }
        self.publish(s, found);
        eprintln!("[PartnerIT] display session {} is the person's now: {} program(s) kept", s.name, found.programs.len());
        self.record(s, LEFT_KIND, json!({ "programs": found.programs.len(), "decided_by": "person" }));
        self.emit();
    }

    /// The person's answer for the session `name`, whose agent has ended. Returns how many programs it was about.
    pub async fn decide(&self, name: &str, decision: Decision) -> Result<usize, ApiError> {
        let s = self.session(name).ok_or_else(|| no_session(name))?;
        let Some(former) = s.tenure().former().cloned() else {
            return Err(ApiError::with("display_not_left", json!({ "name": name })));
        };
        match decision {
            Decision::End => Ok(self.finish(&s, Why::Answer).await),
            Decision::Keep => {
                let found = self.look(&s).await;
                self.keep(&s, &former, &found);
                Ok(found.programs.len())
            }
        }
    }

    /// What runs on the display of the running agent `conversation`, looked at now.
    pub async fn programs_of(&self, conversation: &ConversationId) -> AgentPrograms {
        let Some(s) = self.agents_session(conversation) else { return AgentPrograms { display: None, programs: Vec::new() } };
        let found = self.look(&s).await;
        if self.publish(&s, &found) {
            self.emit();
        }
        let programs = lock(&s.running).clone();
        AgentPrograms { display: Some(s.name.clone()), programs }
    }

    /// Ends the session `s` with its programs, once: a second caller waits for the first. Returns how many programs ran.
    /// A caller that stops waiting (a window that detached) does not stop the end.
    pub(super) async fn finish(&self, s: &Arc<DisplaySession>, why: Why) -> usize {
        {
            // Under the lock of the programs, so a program noted before this is ended and a later one is refused.
            let _programs = lock(&s.programs);
            s.ending.store(true, Ordering::SeqCst);
        }
        self.emit();
        let Some(me) = self.me.upgrade() else { return 0 };
        let s = s.clone();
        let ended = crate::rt::spawn(async move {
            let n = *s.ended.get_or_init(|| me.end_now(&s, why)).await;
            let mut map = lock(&me.sessions);
            if map.get(&s.name).is_some_and(|x| Arc::ptr_eq(x, &s)) {
                map.remove(&s.name);
            }
            n
        });
        ended.await.unwrap_or(0)
    }

    async fn end_now(&self, s: &Arc<DisplaySession>, why: Why) -> usize {
        let n = self.end_programs(s, why).await;
        let _ = s.vnc.disconnect().await;
        let me = s.clone();
        let _ = crate::rt::spawn_blocking(move || me.display.stop()).await;
        if n > 0 {
            self.record(s, ENDED_KIND, json!({ "programs": n, "decided_by": why.decided_by(), "why": why.as_str() }));
        }
        eprintln!("[PartnerIT] display session {} ended ({}), {n} program(s) with it", s.name, why.as_str());
        n
    }

    async fn end_programs(&self, s: &Arc<DisplaySession>, why: Why) -> usize {
        let mut found = self.look(s).await;
        if why == Why::Itself {
            // Nothing is left, or the server went by itself: the programs with a window have lost it already, and
            // nobody decided to end one that can live without it.
            found.programs.retain(|p| p.terminal.is_some());
            found.clients.clear();
        }
        let count = found.programs.len();
        let terminals = lock(&s.programs).clone();
        if let Some(core) = self.terminals() {
            let mut set = tokio::task::JoinSet::new();
            for p in terminals {
                let core = core.clone();
                set.spawn(async move { end_terminal(&core, &p.terminal).await });
            }
            while set.join_next().await.is_some() {}
        }
        if why == Why::Itself {
            return count;
        }
        let agents = self.running_agents(s).await;
        let spared = |p: &Ident| agents.iter().any(|a| p.pid() == a.leader || (!a.own && p.session() == Some(a.leader)));
        let deadline = Instant::now() + CLIENT_GRACE;
        let (mut clients, mut told) = (found.clients, Vec::<Ident>::new());
        loop {
            for p in clients.iter().filter_map(|c| c.process) {
                if !told.contains(&p) && !spared(&p) {
                    p.signal(Stop::Terminate);
                    told.push(p);
                }
            }
            if !told.iter().any(Ident::alive) {
                break;
            }
            if Instant::now() >= deadline {
                for p in told.iter().filter(|p| p.alive()) {
                    eprintln!("[PartnerIT] a program of display session {} did not end in time and is killed (pid {})", s.name, p.pid());
                    p.signal(Stop::Kill);
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            // A program may have started another one meanwhile.
            clients = self.look(s).await.clients;
        }
        count
    }

    /// The running agents, whose processes are never signalled.
    async fn running_agents(&self, s: &DisplaySession) -> Vec<AgentProcess> {
        let (Some(core), Some(wiring)) = (self.terminals(), self.wiring.get()) else { return Vec::new() };
        let own = match &s.tenure() {
            Tenure::Agent(c) => (wiring.agent_terminal)(c),
            _ => None,
        };
        let live = match core.client.list_owned(false).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[PartnerIT] the agents' terminals could not be listed: {e}");
                Vec::new()
            }
        };
        live.iter()
            .filter(|t| t.labels.get(AGENT_LABEL.0).map(String::as_str) == Some(AGENT_LABEL.1))
            .filter_map(|t| Some(AgentProcess { leader: leader(t)?, own: Some(&t.address) == own.as_ref() }))
            .collect()
    }

    fn record(&self, s: &DisplaySession, kind: &str, mut data: serde_json::Value) {
        let Some(w) = self.wiring.get() else { return };
        let tenure = s.tenure();
        data["session"] = json!(s.name);
        if let Some(f) = tenure.former() {
            data["cli"] = json!(f.cli);
        }
        let ctx = Context { user_id: w.user.clone(), conversation: tenure.conversation().cloned(), ..Context::default() };
        if let Err(e) = w.audit.append(&ctx, Event::Unknown { kind: kind.into(), data }) {
            eprintln!("[PartnerIT] the {kind} record could not be written: {e}");
        }
    }
}

impl DisplaySession {
    /// Moves to `to` when `allowed` accepts the present state, in one step.
    fn change_tenure(&self, to: Tenure, allowed: impl Fn(&Tenure) -> bool) -> bool {
        let mut now = lock(&self.tenure);
        let ok = allowed(&now);
        if ok {
            *now = to;
        }
        ok
    }
}

struct AgentProcess {
    /// The pid of its terminal's program, which is also the id of that program's session.
    leader: i32,
    /// The agent this display belongs to: its program is spared, what it started is not.
    own: bool,
}

fn leader(t: &Terminal) -> Option<i32> {
    t.pid.and_then(|p| i32::try_from(p).ok())
}

/// Ends the terminal of a program: its program first (hangup, terminate, kill), then what is left in the program's
/// session, such as a child that ignored the hangup its shell ended with.
async fn end_terminal(core: &Arc<Terminals>, address: &str) {
    let live = || async { core.client.get(address).await.ok().filter(Terminal::is_live).and_then(|t| leader(&t)) };
    let mut session = None;
    if let Some(pid) = live().await {
        let members = partnerit_pty::pty::session_members(pid);
        // Still live after the members were noted: the session was the program's all along (see `kill_session`).
        if live().await == Some(pid) {
            session = Some((pid, members));
        }
    }
    core.remove(address);
    crate::terminals::discard(core, address).await;
    if let Some((pid, members)) = session {
        partnerit_pty::pty::kill_session(pid, &members);
    }
}

// ---- commands of the page

/// The programs on the display of the agent whose tab is `terminal`, looked at now: what the page asks about before it
/// ends the agent. No display and no programs for a terminal that is no running agent's.
pub async fn agent_programs(services: &Arc<Services>, terminal: &str) -> Result<AgentPrograms, ApiError> {
    let r = services.require()?;
    match r.agents.conversation_of_terminal(terminal) {
        Some(c) => Ok(r.display.programs_of(&c).await),
        None => Ok(AgentPrograms { display: None, programs: Vec::new() }),
    }
}

/// The person's answer about the programs an agent left on the display session `name`; a kept session's programs can be
/// ended the same way at any time. Returns how many programs it was about.
pub async fn display_programs_decide(services: &Arc<Services>, name: &str, decision: Decision) -> Result<usize, ApiError> {
    services.require()?.display.decide(name, decision).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::{CurrentLink, DisplayView, GraphicalEnv, Owner, ToolBackend, EVENT};
    use super::*;
    use partnerit_audit::{SystemClock, WriterConfig};
    use partnerit_core_client::RunSpec;
    use partnerit_display::test_program;
    use partnerit_display_tools::{DisplayManager, DisplaySettings};
    use std::collections::BTreeMap;
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Child;
    use std::sync::Mutex;

    const MODULE: &str = "display::programs::tests";

    /// The X program of these tests: this binary run again (`partnerit_display::test_program`).
    #[test]
    fn the_x_program_helper() {
        test_program::run_if_asked();
    }

    /// A program started outside the core's terminals, ended with the test whatever happens.
    struct Program {
        child: Child,
        id: Ident,
    }

    impl Program {
        /// Ended, also when this test has not reaped it yet.
        fn ended(&mut self) -> bool {
            self.child.try_wait().unwrap().is_some()
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    struct Fixture {
        layer: Arc<DisplayLayer>,
        tools: Arc<DisplayManager>,
        manager: Arc<Manager>,
        agents: Arc<Mutex<BTreeMap<String, String>>>,
        dir: tempfile::TempDir,
    }

    fn fixture() -> Option<Fixture> {
        let Some(xvnc) = partnerit_display::find_xvnc(std::env::var_os("PATH").as_deref()) else {
            println!("SKIP: Xvnc (TigerVNC) is not installed on this computer");
            return None;
        };
        let dir = tempfile::tempdir().unwrap();
        let link = Arc::new(CurrentLink::default());
        link.attach_remote(1, Vec::new());
        let source = partnerit_display::XvncSource::with_program(xvnc);
        let layer = DisplayLayer::new(Arc::new(crate::ui::NoUi), link, Some(Arc::new(source)), dir.path().join("display"));
        let manager = Arc::new(Manager::new(Vec::new(), PathBuf::from("/")));
        let audit = Arc::new(Writer::open(&dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test-programs".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let agents: Arc<Mutex<BTreeMap<String, String>>> = Arc::default();
        let known = agents.clone();
        layer.wire(Wiring {
            manager: manager.clone(),
            audit: audit.clone(),
            user: Some("user-test".into()),
            agent_terminal: Box::new(move |c| known.lock().unwrap().get(c.as_str()).cloned()),
        });
        let backend = Arc::new(ToolBackend::new(layer.clone(), manager.clone(), crate::gate::Gate::new(true)));
        let tools = DisplayManager::new(audit, backend, DisplaySettings { user_id: Some("user-test".into()), ..DisplaySettings::default() });
        crate::rt::block_on(manager.start()).unwrap();
        Some(Fixture { layer, tools, manager, agents, dir })
    }

    impl Fixture {
        async fn display(&self, c: &ConversationId) -> Arc<DisplaySession> {
            self.layer.open(&Owner::Conversation(c.clone())).await.unwrap()
        }

        /// The X program on the display of `s`, in a session of its own, as a program that left its terminal.
        async fn program(&self, s: &DisplaySession, what: &str) -> Program {
            let file = self.dir.path().join(format!("{}-{}.pid", s.name, super::super::now_ms()));
            let mut c = test_program::command(MODULE, what, &s.child_env(), &file);
            // SAFETY: only `setsid` runs between fork and exec.
            unsafe { c.pre_exec(|| { libc::setsid(); Ok(()) }) };
            let child = c.spawn().unwrap();
            let pid = crate::rt::spawn_blocking(move || test_program::wait_pid(&file)).await.unwrap();
            assert_eq!(pid, child.id() as i32);
            Program { child, id: Ident::of(pid).unwrap() }
        }

        fn view(&self, name: &str) -> Option<DisplayView> {
            self.layer.list().into_iter().find(|v| v.name == name)
        }

        async fn wait(&self, what: &str, limit_s: u64, good: impl Fn(&[DisplayView]) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(limit_s);
            while !good(&self.layer.list()) {
                assert!(Instant::now() < deadline, "{what}: {:?}", self.layer.list());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        async fn wait_asked(&self, name: &str) {
            self.wait("the person is not asked", 10, |l| l.iter().any(|v| v.name == name && v.left.as_ref().is_some_and(|f| !f.kept))).await;
        }

        /// The records of `kind`: how many programs, who decided.
        fn records(&self, kind: &str) -> Vec<(u64, String)> {
            let log = std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap();
            let all = log.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap());
            all.filter(|v| v.to_string().contains(&format!("\"kind\":\"{kind}\"")))
                .map(|v| {
                    let d = find(&v, "programs").unwrap();
                    (d["programs"].as_u64().unwrap(), d["decided_by"].as_str().unwrap().to_string())
                })
                .collect()
        }

        async fn end(self) {
            self.layer.end().await;
            self.manager.shutdown().await;
            let left = std::fs::read_dir(self.dir.path().join("display")).map(|d| d.count()).unwrap_or(0);
            assert_eq!(left, 0, "a display's directory is left");
        }
    }

    /// The object inside `v` that has the key `key`.
    fn find(v: &serde_json::Value, key: &str) -> Option<serde_json::Value> {
        let m = v.as_object()?;
        if m.contains_key(key) {
            return Some(v.clone());
        }
        m.values().find_map(|x| find(x, key))
    }

    fn conversation(id: &str) -> ConversationId {
        ConversationId::native(id).unwrap()
    }

    #[test]
    fn an_agent_without_programs_takes_its_display_with_it_and_a_process_without_a_window_lives() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let c = conversation("11111111-none");
            let s = f.display(&c).await;
            let mut quiet = std::process::Command::new("sleep");
            quiet.arg("60").envs(s.child_env());
            // SAFETY: only `setsid` runs between fork and exec.
            unsafe { quiet.pre_exec(|| { libc::setsid(); Ok(()) }) };
            let child = quiet.spawn().unwrap();
            let mut quiet = Program { id: Ident::of(child.id() as i32).unwrap(), child };
            assert_eq!(f.layer.programs_of(&c).await, AgentPrograms { display: Some(s.name.clone()), programs: vec![] });
            f.layer.agent_ended(&c, "claude", None).await;
            assert!(f.layer.list().is_empty(), "nothing to ask about: the display ended with the agent");
            assert!(!quiet.ended(), "a process that only inherited the display is not ended");
            assert!(f.layer.open(&Owner::Conversation(c.clone())).await.is_err(), "an agent that ended gets no display");
            assert!(f.records(LEFT_KIND).is_empty() && f.records(ENDED_KIND).is_empty());
            f.end().await;
        });
    }

    #[test]
    fn an_agent_that_ends_by_itself_leaves_its_programs_until_the_person_decides() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let c = conversation("22222222-asked");
            let s = f.display(&c).await;
            // Ignores SIGTERM and the loss of its display, in a session of its own.
            let mut program = f.program(&s, "window,stubborn").await;
            let running = f.layer.programs_of(&c).await;
            assert_eq!(running.programs.len(), 1, "{running:?}");
            assert!(!running.programs[0].program.is_empty() && running.programs[0].terminal.is_none());
            assert_eq!(f.layer.decide(&s.name, Decision::End).await.unwrap_err().code, "display_not_left", "its agent runs");

            f.layer.agent_ended(&c, "claude", None).await;
            f.wait_asked(&s.name).await;
            let v = f.view(&s.name).unwrap();
            let left = v.left.clone().unwrap();
            assert_eq!((left.cli, left.conversation.as_str(), left.kept), ("claude", c.as_str(), false));
            assert_eq!((v.owner, v.running.len()), ("conversation", 1));
            assert_eq!(f.records(LEFT_KIND), vec![(1, "nobody".to_string())]);
            // No time limit, and more than the grace of an empty display.
            tokio::time::sleep(EMPTY_GRACE + Duration::from_secs(2)).await;
            assert!(program.id.alive() && f.view(&s.name).is_some());

            assert_eq!(f.layer.decide(&s.name, Decision::End).await.unwrap(), 1);
            assert!(program.ended(), "a program that ignores SIGTERM is killed");
            assert!(f.layer.list().is_empty() && !s.display.alive());
            assert_eq!(f.records(ENDED_KIND), vec![(1, "person".to_string())]);
            assert_eq!(f.layer.decide(&s.name, Decision::End).await.unwrap_err().data["kind"], "no_session");
            f.end().await;
        });
    }

    #[test]
    fn kept_programs_are_the_persons_out_of_reach_for_a_later_conversation_and_the_display_ends_with_the_last() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let c = conversation("33333333-first");
            f.tools.open(&c).await.unwrap();
            let s = f.display(&c).await;
            let mut program = f.program(&s, "window").await;
            f.layer.agent_ended(&c, "copilot", Some(Decision::Keep)).await;
            let v = f.view(&s.name).unwrap();
            assert_eq!((v.owner, v.conversation.clone(), v.running.len()), ("person", None, 1), "kept at once: {v:?}");
            assert!(v.left.unwrap().kept);
            assert_eq!(f.records(LEFT_KIND), vec![(1, "person".to_string())]);

            // Out of reach for the agent that ended, also through the session its tools still hold.
            let e = f.tools.run(&c, "true", None).await.expect_err("the display is the person's");
            println!("the former conversation: {} {}", e.kind, e.message);
            assert!(f.tools.screenshot(&c, None, true).await.is_err());
            f.tools.release(&c, "the agent ended");
            assert!(f.tools.open(&c).await.is_err());

            // A later conversation whose name would be the same gets a display of its own.
            let later = conversation("33333333-later");
            let GraphicalEnv::Display { name, vars } = f.layer.graphical_env(&Owner::Conversation(later.clone()), None).await else { panic!("no display") };
            assert_eq!(name, format!("{}-2", s.name));
            assert!(vars.iter().all(|v| !s.child_env().contains(v)), "neither the display nor the cookie file is shared");
            let cookie = |s: &DisplaySession| std::fs::read(s.child_env().into_iter().find(|(k, _)| k == "XAUTHORITY").unwrap().1).unwrap();
            assert_ne!(cookie(&s), cookie(&f.layer.session(&name).unwrap()));
            f.tools.open(&later).await.unwrap();
            f.tools.run(&later, "sleep 30", None).await.unwrap();
            f.tools.close(&later).await.unwrap();
            assert!(program.id.alive() && f.view(&s.name).is_some_and(|v| v.programs.is_empty()), "the later conversation's end leaves the kept program");

            // The last program ends: the display closes by itself, after its grace.
            program.child.kill().unwrap();
            program.child.wait().unwrap();
            f.wait("the display outlives its last program", 12, |l| l.is_empty()).await;
            assert!(f.records(ENDED_KIND).iter().all(|(_, by)| by == "agent"), "nothing was ended for the kept display");
            f.end().await;
        });
    }

    #[test]
    fn a_kept_program_may_replace_its_window_and_can_be_ended_later() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let c = conversation("44444444-splash");
            let s = f.display(&c).await;
            let mut program = f.program(&s, "splash").await;
            f.layer.agent_ended(&c, "claude", Some(Decision::Keep)).await;
            // The splash goes after 1 s, the main window comes 1.5 s later: the page never sees an empty display in between.
            let until = Instant::now() + Duration::from_secs(4);
            while Instant::now() < until {
                let v = f.view(&s.name).expect("the display goes on between the windows");
                assert!(v.left.is_some());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(f.view(&s.name).unwrap().running.len(), 1);
            assert_eq!(f.layer.decide(&s.name, Decision::End).await.unwrap(), 1);
            assert!(program.ended() && f.layer.list().is_empty());
            f.end().await;
        });
    }

    #[test]
    fn programs_of_the_display_tools_end_with_the_session_and_a_running_agent_is_never_signalled() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let c = conversation("55555555-tools");
            let s = f.display(&c).await;
            let core = f.manager.core_now().unwrap();
            let agent = |what: &str, file: PathBuf| {
                let mut env: BTreeMap<String, String> = std::env::vars().collect();
                env.extend(s.child_env());
                env.extend([(test_program::WHAT.to_string(), what.to_string()), (test_program::PID.to_string(), file.display().to_string())]);
                let mut argv = vec![std::env::current_exe().unwrap().display().to_string()];
                argv.extend(test_program::helper_args(MODULE));
                let labels = BTreeMap::from([(AGENT_LABEL.0.to_string(), AGENT_LABEL.1.to_string())]);
                let core = core.clone();
                async move {
                    let t = core.client.run(RunSpec { argv, cwd: None, env, labels, size: Some((80, 24)), name: None }).await.unwrap();
                    let pid = crate::rt::spawn_blocking(move || test_program::wait_pid(&file)).await.unwrap();
                    (t.address, Ident::of(pid).unwrap())
                }
            };
            // This display's agent and another one, both with a window on this display.
            let (own, own_process) = agent("window,stubborn", f.dir.path().join("own.pid")).await;
            let (_, other_process) = agent("window,stubborn", f.dir.path().join("other.pid")).await;
            f.agents.lock().unwrap().insert(c.as_str().to_string(), own);
            // A program of the tool that ignores the hangup, SIGTERM and the loss of its display.
            let file = f.dir.path().join("tool.pid");
            let v = f.tools.run(&c, &test_program::shell_command(MODULE, "window,stubborn", &file), None).await.unwrap();
            assert!(v.get("exit_code").is_none(), "{v}");
            let program = Ident::of(crate::rt::spawn_blocking(move || test_program::wait_pid(&file)).await.unwrap()).unwrap();
            let mut left = f.program(&s, "window").await;
            let running = f.layer.programs_of(&c).await.programs;
            assert_eq!(running.iter().filter(|p| p.terminal.is_some()).count(), 1, "the tool's program is listed once, by its terminal: {running:?}");
            assert_eq!(running.len(), 4, "{running:?}");

            let v = f.tools.close(&c).await.unwrap();
            assert_eq!(v["state"], "CLOSED", "{v}");
            assert!(!program.alive(), "the program of tmux_display_run");
            assert!(left.ended(), "the program that left every terminal");
            assert!(own_process.alive() && other_process.alive(), "an agent was signalled");
            assert!(f.layer.list().is_empty());
            assert_eq!(f.records(ENDED_KIND).iter().map(|r| r.1.as_str()).collect::<Vec<_>>(), ["agent"]);
            f.end().await;
            assert!(!own_process.alive() && !other_process.alive());
        });
    }

    #[test]
    fn end_all_ends_every_display_with_its_programs() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let (kept, asked, live) = (conversation("66666666-kept"), conversation("77777777-asked"), conversation("88888888-live"));
            let mut programs = Vec::new();
            for c in [&kept, &asked, &live] {
                let s = f.display(c).await;
                programs.push(f.program(&s, "window").await);
            }
            let person = f.layer.open(&Owner::Person).await.unwrap();
            programs.push(f.program(&person, "window").await);
            f.layer.agent_ended(&kept, "claude", Some(Decision::Keep)).await;
            f.layer.agent_ended(&asked, "claude", None).await;
            assert_eq!(f.layer.end_sessions().await, EndedDisplays { displays: 4, programs: 4 });
            assert!(programs.iter_mut().all(Program::ended), "a program is left behind");
            assert!(f.layer.list().is_empty());
            assert_eq!(f.records(ENDED_KIND), vec![(1, "person".to_string()); 4]);
            f.end().await;
        });
    }

    #[test]
    fn a_display_server_that_ends_by_itself_signals_no_program() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            let c = conversation("99999999-server");
            let s = f.display(&c).await;
            let program = f.program(&s, "window,stubborn").await;
            let pid = std::fs::read_to_string(f.dir.path().join("display").join(&s.name).join("pid")).unwrap();
            let server = Ident::of(pid.split_whitespace().next().unwrap().parse().unwrap()).unwrap();
            assert!(server.signal(Stop::Kill));
            f.wait("the session outlives its server", 10, |l| l.is_empty()).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(program.id.alive(), "nobody decided to end it");
            // The agent runs on and can have a new one.
            assert!(f.layer.open(&Owner::Conversation(c.clone())).await.is_ok());
            f.end().await;
        });
    }

    #[test]
    fn a_display_that_starts_while_its_agent_ends_is_not_left_behind() {
        let Some(f) = fixture() else { return };
        crate::rt::block_on(async {
            // The agent ends at different moments of the start.
            for n in 0..6u64 {
                let c = conversation(&format!("aaaaaaa{n}-race"));
                let owner = Owner::Conversation(c.clone());
                let ends = async {
                    tokio::time::sleep(Duration::from_millis(n * 15)).await;
                    f.layer.agent_ended(&c, "claude", None).await;
                };
                let _ = tokio::join!(f.layer.open(&owner), ends);
                assert!(f.layer.list().is_empty(), "{:?}", f.layer.list());
            }
            f.end().await;
        });
    }

    #[test]
    fn what_the_page_reads_of_a_session_its_agent_left() {
        let left = LeftView { cli: "claude", conversation: "c-1".into(), ended_ms: 5, kept: false };
        assert_eq!(serde_json::to_value(left).unwrap(), json!({ "cli": "claude", "conversation": "c-1", "ended_ms": 5, "kept": false }));
        let p = AgentPrograms { display: Some("display-x".into()), programs: vec![RunningProgram { program: "gimp".into(), terminal: None }] };
        assert_eq!(serde_json::to_value(p).unwrap(), json!({ "display": "display-x", "programs": [{ "program": "gimp", "terminal": null }] }));
        assert_eq!(serde_json::from_str::<Decision>("\"keep\"").unwrap(), Decision::Keep);
        assert!(serde_json::from_str::<Decision>("\"later\"").is_err());
        assert_eq!(EVENT, "display_sessions");
    }
}
