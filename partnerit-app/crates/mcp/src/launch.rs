//! The register of agent launches: the credentials of each launch and its guard state.
//!
//! Each launch has two credentials, both random 256-bit values written as hex:
//! - the **MCP token**, presented by `partnerit-core mcp-bridge` when the CLI starts its MCP server. It works for one
//!   connection: the first connection that presents it consumes it, every later one is refused. The CLIs start their
//!   MCP server once per launch (seen in every run of the hooks spike), except Grok Build, whose token works for as long as
//!   its launch ([`CliKind::starts_mcp_server_again`]);
//! - the **hook key**, presented by `partnerit-core hook-bridge` on every hook event of the launch. Hooks run as a new process
//!   per event, so this key is valid for the whole launch and stops working when the launch ends.
//!
//! Only SHA-256 digests of the credentials are kept here. The values themselves are handed once to the caller of
//! [`LaunchTable::register`], which writes them into the launch directory (mode 0600 in a 0700 directory); they are
//! never written to the audit log or printed.

use partnerit_identity::ConversationId;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Which agent CLI a launch runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CliKind {
    /// Claude Code (`claude`).
    Claude,
    /// GitHub Copilot CLI (`copilot`).
    Copilot,
    /// OpenAI Codex CLI (`codex`).
    Codex,
    /// OpenCode (`opencode`), guarded by a server plugin that calls the hook bridge (design `agent-clis-opencode.md`).
    OpenCode,
    /// Pi (`pi`, earendil-works/pi-coding-agent).
    Pi,
    /// Grok Build (`grok`), formerly Cursor's CLI (design `agent-clis-grok.md`).
    Grok,
    /// Antigravity CLI (`agy`, Google; design `agent-clis-antigravity.md`).
    Antigravity,
}

impl CliKind {
    /// Every kind, in the order the page lists them (the CLIs whose state the core reads).
    pub const ALL: [CliKind; 7] =
        [CliKind::Claude, CliKind::Copilot, CliKind::Codex, CliKind::OpenCode, CliKind::Pi, CliKind::Grok, CliKind::Antigravity];

    /// `claude`, `copilot`, `codex`, `opencode`, `pi`, `grok` or `antigravity`.
    pub fn as_str(self) -> &'static str {
        match self {
            CliKind::Claude => "claude",
            CliKind::Copilot => "copilot",
            CliKind::Codex => "codex",
            CliKind::OpenCode => "opencode",
            CliKind::Pi => "pi",
            CliKind::Grok => "grok",
            CliKind::Antigravity => "antigravity",
        }
    }

    /// Whether the CLI itself starts its MCP servers more than once in a launch, so that each start needs the tools (job-aut9).
    ///
    /// Grok Build does (read in the host program of grok 2.0.25, the restart also run): it restarts a server that died at the next call of one of
    /// its tools, any number of times; when it reloads one it starts the new process first and closes the old one after it; and with a Cursor account
    /// it loaded every server twice within 1.5 s of the start. The second start got no tools while the token worked once.
    ///
    /// What the longer life gives away: the token stays in the launch directory (0700, the file 0600) until the launch ends, next to the
    /// hook key, which always did. A program of the same account that reads it can call the same tools as the agent, in its conversation, with
    /// the same gate and the same records. The other CLIs do not need it, so their token stays single-use.
    pub(crate) fn starts_mcp_server_again(self) -> bool {
        self == CliKind::Grok
    }

    /// Parses the names of [`CliKind::as_str`].
    pub fn parse(s: &str) -> Option<CliKind> {
        match s {
            "claude" => Some(CliKind::Claude),
            "copilot" => Some(CliKind::Copilot),
            "codex" => Some(CliKind::Codex),
            "opencode" => Some(CliKind::OpenCode),
            "pi" => Some(CliKind::Pi),
            "grok" => Some(CliKind::Grok),
            "antigravity" => Some(CliKind::Antigravity),
            _ => None,
        }
    }
}

impl fmt::Display for CliKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The credentials of one launch. `Debug` does not show them.
pub struct LaunchSecrets {
    mcp_token: String,
    hook_key: String,
}

impl LaunchSecrets {
    /// The MCP token (hex; for one connection, except for Grok Build). Write it only into the launch directory.
    pub fn mcp_token(&self) -> &str {
        &self.mcp_token
    }

    /// The hook key (hex). Write it only into the launch directory.
    pub fn hook_key(&self) -> &str {
        &self.hook_key
    }
}

impl fmt::Debug for LaunchSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LaunchSecrets { .. }")
    }
}

/// Whether a launch is guarded: the session-start hook reported in with this launch's hook key, and the MCP
/// `initialize` arrived on a connection that presented this launch's token. Antigravity CLI has its prompt hook in a plugin, which can be
/// missing while the other hooks run, so there that one must have reported too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GuardState {
    /// The session-start hook of this launch reached the application.
    pub session_start: bool,
    /// An MCP `initialize` arrived on the connection bound to this launch.
    pub mcp_initialized: bool,
    /// The prompt hook reported, or the CLI has it in the same place as its other hooks ([`GuardState::of`]).
    pub prompt_hook: bool,
    /// The agent had its connection to the application's tools and cannot get another: the last one ended, and a new one was refused
    /// because the token works once ([`LaunchTable::claim_token`]). `mcp_initialized` is false then, for good.
    pub tools_lost: bool,
}

impl GuardState {
    /// The state of a launch of `cli` that has not reported anything.
    pub fn of(cli: CliKind) -> GuardState {
        GuardState { prompt_hook: cli != CliKind::Antigravity, ..GuardState::default() }
    }

    /// All checks passed.
    pub fn guarded(&self) -> bool {
        self.session_start && self.mcp_initialized && self.prompt_hook
    }

    /// Why the launch is not guarded (empty when it is), in English.
    pub fn missing(&self) -> Vec<&'static str> {
        self.lacks().into_iter().map(|(_, text)| text).collect()
    }

    /// The same as codes, for the page, which says them in its own language (job-y6ir): `no_session_start`, `tools_lost`, `tools_not_connected`,
    /// `prompts_not_checked`.
    pub fn missing_codes(&self) -> Vec<&'static str> {
        self.lacks().into_iter().map(|(code, _)| code).collect()
    }

    fn lacks(&self) -> Vec<(&'static str, &'static str)> {
        let mut v = Vec::new();
        if !self.session_start {
            v.push(("no_session_start", "the session-start hook did not report to the application"));
        }
        if self.tools_lost {
            v.push(("tools_lost", "the agent's connection to the application's MCP server ended, and a new one was refused because this launch's token works once"));
        } else if !self.mcp_initialized {
            v.push(("tools_not_connected", "the MCP server of the application was not initialised with this launch's token"));
        }
        if !self.prompt_hook {
            v.push(("prompts_not_checked", "the prompt hook did not report before the agent's first model call"));
        }
        v
    }
}

/// Why a presented credential was refused. The presented value is never part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No active launch has this credential.
    Unknown,
    /// The MCP token was already used by an earlier connection.
    AlreadyUsed,
    /// The launch has [`MAX_CONNECTIONS`] open connections.
    TooMany,
    /// A shell started the bridge, not the CLI.
    FromShell,
}

/// A refused connection. Only a token that an active launch has names a conversation; whoever presents another one learns nothing and
/// changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refused {
    pub refusal: Refusal,
    pub conversation: Option<ConversationId>,
    /// With this refusal the launch lost its tools ([`GuardState::tools_lost`]).
    pub tools_lost: bool,
}

/// Most MCP connections one launch has open at once, for a CLI that starts its server again
/// ([`CliKind::starts_mcp_server_again`]). Not a limit on their number over time: a long session may restart its server often,
/// and a connection that ended makes room. Far above what was seen (two), because each sub-agent may bring its own.
pub const MAX_CONNECTIONS: usize = 16;

impl Refusal {
    /// Message for the peer and the audit log (English).
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Unknown => "unknown launch token",
            Refusal::AlreadyUsed => "the launch token was already used",
            Refusal::TooMany => "this launch has as many open connections to the application's tools as it may have",
            Refusal::FromShell => "a shell command started the MCP bridge, and only the agent's program may",
        }
    }
}

/// Why a launch could not be registered.
#[derive(Debug)]
pub enum RegisterError {
    /// This conversation already has an active launch.
    AlreadyActive,
    /// The operating system's random source failed.
    Random(getrandom::Error),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegisterError::AlreadyActive => f.write_str("this conversation already has an active launch"),
            RegisterError::Random(e) => write!(f, "random source failed: {e}"),
        }
    }
}

impl std::error::Error for RegisterError {}

/// What a launch may see and reach: its workspace and the hosts the person allowed it to connect to. The host reads it from
/// the launch's row at each tool call and each hook event; the agent cannot name it. The default is a launch without a
/// workspace, which sees everything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LaunchScope {
    /// The workspace the person started the launch in (its identifier). It never changes while the launch runs.
    pub workspace: Option<String>,
    /// Hosts of other workspaces the person allowed, by identifier, sorted. Without a workspace nothing is asked, so it is
    /// empty.
    pub granted: Vec<String>,
}

type Digest32 = [u8; 32];

struct Launch {
    cli: CliKind,
    token: Digest32,
    key: Digest32,
    token_used: bool,
    /// The first connection's bridge was itself started by a shell, so that says nothing about the later ones.
    shell_starts_it: bool,
    /// A connection was refused because the token had been used. While the first one is open the agent still has its tools.
    refused_again: bool,
    /// One clone in each open connection ([`Claim`]), so the count is the number of them and this one.
    open: Arc<()>,
    guard: GuardState,
    /// `AgentLaunched` was written.
    launched_recorded: bool,
    /// The CLI's working directory as last known: the start directory the window gave
    /// ([`LaunchTable::set_directory`]), then the `cwd` of the latest hook event (job-gpf: a CLI may change it, for
    /// example Copilot CLI's `/cd`).
    directory: Option<String>,
    /// The workspace, fixed at the registration.
    workspace: Option<String>,
    /// The hosts outside the workspace the person allowed. They end with the launch.
    granted: BTreeSet<String>,
    /// Lives as long as the launch: what waits on its other side ([`Alive`]) sees the end.
    alive: watch::Sender<()>,
}

impl Launch {
    /// Clears the tools flag when a connection was refused for good and none is open. `true` when that changed something.
    fn lose_tools(&mut self) -> bool {
        // The one reference left is the launch's own.
        let lost = self.refused_again && !self.guard.tools_lost && Arc::strong_count(&self.open) == 1;
        if lost {
            self.guard.tools_lost = true;
            self.guard.mcp_initialized = false;
        }
        lost
    }
}

/// Tells whether the launch that claimed a token still runs. A later launch of the same conversation is another one.
#[derive(Debug, Clone)]
pub(crate) struct Alive(watch::Receiver<()>);

impl Alive {
    pub fn ended(&self) -> bool {
        self.0.has_changed().is_err()
    }

    /// Waits until the launch ends.
    pub async fn end(mut self) {
        while self.0.changed().await.is_ok() {}
    }
}

/// An accepted MCP connection. It counts as open until this is dropped.
#[derive(Debug)]
pub(crate) struct Claim {
    pub conversation: ConversationId,
    pub cli: CliKind,
    pub launch: Alive,
    _open: Arc<()>,
}

/// Active launches, by conversation.
#[derive(Default)]
pub struct LaunchTable {
    inner: Mutex<HashMap<ConversationId, Launch>>,
    /// The workspace of each launch that had one and ended. A call that is still on its way when its launch ends must not
    /// be taken for one of a launch without a workspace, which sees everything. One short entry per launch, for as long as
    /// the core runs.
    ended: Mutex<HashMap<ConversationId, String>>,
}

fn digest(s: &str) -> Digest32 {
    Sha256::digest(s.as_bytes()).into()
}

/// Comparison whose time does not depend on where the inputs differ.
fn same(a: &Digest32, b: &Digest32) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_hex() -> Result<String, getrandom::Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// What a state change did to the guard state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Transition {
    pub cli: CliKind,
    pub state: GuardState,
    /// The launch became guarded with this change, and `AgentLaunched` has not been written yet.
    pub became_guarded: bool,
}

impl LaunchTable {
    /// Registers a launch without a workspace and returns its credentials.
    pub fn register(&self, conversation: &ConversationId, cli: CliKind) -> Result<LaunchSecrets, RegisterError> {
        self.register_in(conversation, cli, None)
    }

    /// Registers a launch in a workspace (`None`: in none) and returns its credentials. There is no way to change the
    /// workspace afterwards: what the agent has read cannot be taken back, so the person starts another agent.
    pub fn register_in(&self, conversation: &ConversationId, cli: CliKind, workspace: Option<String>) -> Result<LaunchSecrets, RegisterError> {
        let mut map = self.lock();
        if map.contains_key(conversation) {
            return Err(RegisterError::AlreadyActive);
        }
        let secrets =
            LaunchSecrets { mcp_token: random_hex().map_err(RegisterError::Random)?, hook_key: random_hex().map_err(RegisterError::Random)? };
        map.insert(
            conversation.clone(),
            Launch {
                cli,
                token: digest(&secrets.mcp_token),
                key: digest(&secrets.hook_key),
                token_used: false,
                shell_starts_it: false,
                refused_again: false,
                open: Arc::new(()),
                guard: GuardState::of(cli),
                launched_recorded: false,
                directory: None,
                workspace,
                granted: BTreeSet::new(),
                alive: watch::Sender::new(()),
            },
        );
        Ok(secrets)
    }

    /// What the launch may see and reach. A launch that ended keeps its workspace and loses what was allowed. A
    /// conversation without a launch (only the test driver has one) has no workspace.
    pub fn scope(&self, conversation: &ConversationId) -> LaunchScope {
        let map = self.lock();
        if let Some(l) = map.get(conversation) {
            return LaunchScope { workspace: l.workspace.clone(), granted: l.granted.iter().cloned().collect() };
        }
        let ended = self.ended.lock().unwrap_or_else(|p| p.into_inner());
        LaunchScope { workspace: ended.get(conversation).cloned(), granted: Vec::new() }
    }

    /// The person allowed the launch to connect to these hosts, until it ends. `false` when it has ended, or has no
    /// workspace and needs no permission: nothing is kept then.
    pub fn grant(&self, conversation: &ConversationId, hosts: &[String]) -> bool {
        match self.lock().get_mut(conversation) {
            Some(l) if l.workspace.is_some() => {
                l.granted.extend(hosts.iter().cloned());
                true
            }
            _ => false,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ConversationId, Launch>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The guard state of an active launch.
    pub fn guard_state(&self, conversation: &ConversationId) -> Option<GuardState> {
        self.lock().get(conversation).map(|l| l.guard)
    }

    /// The CLI of an active launch.
    pub fn cli(&self, conversation: &ConversationId) -> Option<CliKind> {
        self.lock().get(conversation).map(|l| l.cli)
    }

    /// The working directory of an active launch as last known (`None`: no launch, or none known yet).
    pub fn directory(&self, conversation: &ConversationId) -> Option<String> {
        self.lock().get(conversation).and_then(|l| l.directory.clone())
    }

    /// Sets the working directory of an active launch. Returns the previous value when it changed (`Some(None)` for
    /// the first value), `None` when it is the same or there is no such launch.
    pub(crate) fn set_directory(&self, conversation: &ConversationId, directory: &str) -> Option<Option<String>> {
        let mut map = self.lock();
        let l = map.get_mut(conversation)?;
        if l.directory.as_deref() == Some(directory) {
            return None;
        }
        Some(l.directory.replace(directory.to_string()))
    }

    /// Accepts a connection that presented an MCP token; except for Grok Build that consumes the token. What it opens ends with
    /// the launch. `from_shell`: a shell started the peer.
    ///
    /// The refusal of a used token takes the launch's tools flag away once no connection of the launch is open (job-mip5): at once, or
    /// when the open one ends ([`LaunchTable::connection_ended`]), because a CLI that reconnects may start the new
    /// bridge first. A Grok Build launch keeps its flag whatever is refused: it starts its server again at the next call.
    pub(crate) fn claim_token(&self, token: &str, from_shell: bool) -> Result<Claim, Refused> {
        let d = digest(token);
        let mut map = self.lock();
        for (conv, l) in map.iter_mut() {
            if same(&l.token, &d) {
                let refused = |refusal, tools_lost| Err(Refused { refusal, conversation: Some(conv.clone()), tools_lost });
                if !l.token_used {
                    l.token_used = true;
                    l.shell_starts_it = from_shell;
                } else if !l.cli.starts_mcp_server_again() {
                    l.refused_again = true;
                    return refused(Refusal::AlreadyUsed, l.lose_tools());
                } else if from_shell && !l.shell_starts_it {
                    return refused(Refusal::FromShell, false);
                } else if Arc::strong_count(&l.open) > MAX_CONNECTIONS {
                    return refused(Refusal::TooMany, false);
                }
                return Ok(Claim { conversation: conv.clone(), cli: l.cli, launch: Alive(l.alive.subscribe()), _open: l.open.clone() });
            }
        }
        Err(Refused { refusal: Refusal::Unknown, conversation: None, tools_lost: false })
    }

    /// A connection of the launch ended; its [`Claim`] is dropped. Whether the launch lost its tools with it.
    pub(crate) fn connection_ended(&self, conversation: &ConversationId) -> bool {
        self.lock().get_mut(conversation).is_some_and(Launch::lose_tools)
    }

    /// Finds the launch of an MCP token, without using the token.
    pub(crate) fn by_token(&self, token: &str) -> Option<ConversationId> {
        let d = digest(token);
        self.lock().iter().find(|(_, l)| same(&l.token, &d)).map(|(c, _)| c.clone())
    }

    /// Finds the launch of a hook key.
    pub(crate) fn by_hook_key(&self, key: &str) -> Option<(ConversationId, CliKind)> {
        let d = digest(key);
        self.lock().iter().find(|(_, l)| same(&l.key, &d)).map(|(c, l)| (c.clone(), l.cli))
    }

    fn update(&self, conversation: &ConversationId, f: impl FnOnce(&mut GuardState)) -> Option<Transition> {
        let mut map = self.lock();
        let l = map.get_mut(conversation)?;
        f(&mut l.guard);
        let became = l.guard.guarded() && !l.launched_recorded;
        if became {
            l.launched_recorded = true;
        }
        Some(Transition { cli: l.cli, state: l.guard, became_guarded: became })
    }

    pub(crate) fn mark_session_start(&self, conversation: &ConversationId) -> Option<Transition> {
        self.update(conversation, |g| g.session_start = true)
    }

    pub(crate) fn mark_prompt(&self, conversation: &ConversationId) -> Option<Transition> {
        self.update(conversation, |g| g.prompt_hook = true)
    }

    pub(crate) fn mark_initialized(&self, conversation: &ConversationId) -> Option<Transition> {
        self.update(conversation, |g| g.mcp_initialized = !g.tools_lost)
    }

    /// Marks that `AgentLaunched` is written now as not guarded. `None` when it was already written (or no launch).
    pub(crate) fn record_unguarded(&self, conversation: &ConversationId) -> Option<(CliKind, GuardState)> {
        let mut map = self.lock();
        let l = map.get_mut(conversation)?;
        if l.launched_recorded {
            return None;
        }
        l.launched_recorded = true;
        Some((l.cli, l.guard))
    }

    /// Removes a launch; its credentials stop working. Returns the CLI, the final state and whether `AgentLaunched`
    /// was already written.
    pub(crate) fn remove(&self, conversation: &ConversationId) -> Option<(CliKind, GuardState, bool)> {
        let mut map = self.lock();
        let l = map.remove(conversation)?;
        // Under the lock of the table: no call sees the launch in neither place.
        let mut ended = self.ended.lock().unwrap_or_else(|p| p.into_inner());
        match l.workspace {
            Some(w) => ended.insert(conversation.clone(), w),
            None => ended.remove(conversation),
        };
        Some((l.cli, l.guard, l.launched_recorded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_one_time_and_key_is_reusable() {
        let t = LaunchTable::default();
        let c = ConversationId::native("conv-test-1").unwrap();
        let s = t.register(&c, CliKind::Claude).unwrap();
        assert_eq!(s.mcp_token().len(), 64);
        assert_ne!(s.mcp_token(), s.hook_key());
        assert!(format!("{s:?}").find(s.mcp_token()).is_none());
        assert_eq!(t.claim_token("0".repeat(64).as_str(), false).unwrap_err().refusal, Refusal::Unknown);
        let first = t.claim_token(s.mcp_token(), false).unwrap();
        assert_eq!((first.conversation.clone(), first.cli, first.launch.ended()), (c.clone(), CliKind::Claude, false));
        assert_eq!(t.claim_token(s.mcp_token(), false).unwrap_err().refusal, Refusal::AlreadyUsed);
        drop(first);
        assert_eq!(t.claim_token(s.mcp_token(), false).unwrap_err().refusal, Refusal::AlreadyUsed, "also when the connection has ended");
        assert_eq!(t.by_hook_key(s.hook_key()), Some((c.clone(), CliKind::Claude)));
        assert_eq!(t.by_hook_key(s.hook_key()), Some((c.clone(), CliKind::Claude)));
        assert!(t.by_hook_key(s.mcp_token()).is_none());
        assert!(matches!(t.register(&c, CliKind::Claude), Err(RegisterError::AlreadyActive)));
        t.remove(&c);
        assert!(t.by_hook_key(s.hook_key()).is_none());
    }

    /// job-aut9: only Grok Build starts its server again. The bound counts open connections, and nothing outlives the launch.
    #[test]
    fn only_the_token_of_grok_opens_more_connections() {
        for cli in CliKind::ALL {
            let t = LaunchTable::default();
            let c = ConversationId::native("conv-test-again").unwrap();
            let s = t.register(&c, cli).unwrap();
            let claim = |from_shell| t.claim_token(s.mcp_token(), from_shell);
            let mut open = vec![claim(false).unwrap()];
            if cli != CliKind::Grok {
                assert_eq!(claim(false).unwrap_err().refusal, Refusal::AlreadyUsed, "{cli}");
                continue;
            }
            assert_eq!(claim(true).unwrap_err().refusal, Refusal::FromShell);
            open.extend((1..MAX_CONNECTIONS).map(|_| claim(false).unwrap()));
            assert_eq!(claim(false).unwrap_err().refusal, Refusal::TooMany);
            open.pop();
            open.push(claim(false).unwrap());
            assert!(open.iter().all(|o| o.conversation == c && !o.launch.ended()));
            t.remove(&c);
            assert!(open.iter().all(|o| o.launch.ended()));
            assert_eq!(claim(false).unwrap_err().refusal, Refusal::Unknown);
            // A CLI that starts its servers through a shell keeps them.
            let s = t.register(&c, cli).unwrap();
            let _first = t.claim_token(s.mcp_token(), true).unwrap();
            assert!(t.claim_token(s.mcp_token(), true).is_ok());
        }
    }

    /// job-mip5: what takes the tools flag away, and what does not.
    #[test]
    fn only_a_refusal_that_proves_the_launch_and_leaves_it_without_a_connection_takes_its_tools() {
        let t = LaunchTable::default();
        let guarded = |name: &str, cli| {
            let c = ConversationId::native(name).unwrap();
            let s = t.register(&c, cli).unwrap();
            let claim = t.claim_token(s.mcp_token(), false).unwrap();
            t.mark_session_start(&c);
            t.mark_prompt(&c);
            t.mark_initialized(&c);
            (c, s, claim)
        };
        let ok = |c: &ConversationId| t.guard_state(c).unwrap().guarded();
        let (other, ..) = guarded("conv-test-other", CliKind::Claude);
        for cli in CliKind::ALL.into_iter().filter(|c| *c != CliKind::Grok) {
            let (c, s, claim) = guarded(&format!("conv-test-lost-{cli}"), cli);
            // A connection that ends does nothing by itself, nor does a token that no launch has, the hook key in its place included.
            assert!(!t.connection_ended(&c));
            for wrong in ["0".repeat(64).as_str(), "", s.hook_key(), &s.mcp_token()[..63]] {
                assert_eq!(t.claim_token(wrong, false).unwrap_err(), Refused { refusal: Refusal::Unknown, conversation: None, tools_lost: false });
            }
            assert!(ok(&c), "{cli}");
            // The launch's own token, while its first connection still serves the agent.
            let refused = Refused { refusal: Refusal::AlreadyUsed, conversation: Some(c.clone()), tools_lost: false };
            assert_eq!(t.claim_token(s.mcp_token(), false).unwrap_err(), refused);
            assert!(ok(&c), "{cli}");
            drop(claim);
            assert!(t.connection_ended(&c), "{cli}");
            let g = t.guard_state(&c).unwrap();
            assert!(!g.guarded() && !g.mcp_initialized && g.tools_lost && g.session_start, "{g:?}");
            assert!(g.missing().len() == 1 && g.missing()[0].contains("a new one was refused"), "{:?}", g.missing());
            // Told once, and a late request does not bring them back.
            assert!(!t.connection_ended(&c));
            assert_eq!(t.claim_token(s.mcp_token(), false).unwrap_err(), refused);
            t.mark_initialized(&c);
            assert!(!ok(&c));
        }
        // The other order: the connection ended first.
        let (c, s, claim) = guarded("conv-test-closed-first", CliKind::Claude);
        drop(claim);
        assert!(!t.connection_ended(&c) && ok(&c));
        assert!(t.claim_token(s.mcp_token(), false).unwrap_err().tools_lost);
        assert!(!ok(&c));
        // Grok Build starts its server again, so no refusal and no closed connection says that its tools are gone.
        let (c, s, claim) = guarded("conv-test-grok", CliKind::Grok);
        let shell = Refused { refusal: Refusal::FromShell, conversation: Some(c.clone()), tools_lost: false };
        assert_eq!(t.claim_token(s.mcp_token(), true).unwrap_err(), shell);
        drop(claim);
        assert_eq!(t.claim_token(s.mcp_token(), true).unwrap_err(), shell);
        assert!(!t.connection_ended(&c) && ok(&c));
        assert!(ok(&other), "the launches beside it kept theirs");
    }

    #[test]
    fn guarded_needs_both_signals_and_is_reported_once() {
        let t = LaunchTable::default();
        let c = ConversationId::native("conv-test-2").unwrap();
        t.register(&c, CliKind::Copilot).unwrap();
        let a = t.mark_session_start(&c).unwrap();
        assert!(!a.state.guarded() && !a.became_guarded);
        assert_eq!(a.state.missing().len(), 1);
        let b = t.mark_initialized(&c).unwrap();
        assert!(b.state.guarded() && b.became_guarded);
        assert!(!t.mark_initialized(&c).unwrap().became_guarded);
        assert!(t.record_unguarded(&c).is_none());
    }

    /// Its prompt hook can be missing alone, so the other two signals are not enough.
    #[test]
    fn antigravity_is_guarded_only_with_its_prompt_hook() {
        let t = LaunchTable::default();
        let c = ConversationId::native("conv-test-agy").unwrap();
        t.register(&c, CliKind::Antigravity).unwrap();
        t.mark_session_start(&c);
        let a = t.mark_initialized(&c).unwrap();
        assert!(!a.state.guarded() && !a.became_guarded);
        assert_eq!(a.state.missing(), ["the prompt hook did not report before the agent's first model call"]);
        assert_eq!(a.state.missing_codes(), ["prompts_not_checked"]);
        assert_eq!(GuardState::of(CliKind::Claude).missing_codes(), ["no_session_start", "tools_not_connected"]);
        assert_eq!(GuardState { session_start: true, tools_lost: true, ..GuardState::of(CliKind::Claude) }.missing_codes(), ["tools_lost"]);
        assert!(t.mark_prompt(&c).unwrap().became_guarded);
        for cli in CliKind::ALL {
            assert_eq!((CliKind::parse(cli.as_str()), GuardState::of(cli).prompt_hook), (Some(cli), cli != CliKind::Antigravity));
        }
    }

    #[test]
    fn a_launch_keeps_its_workspace_and_its_permissions_end_with_it() {
        let t = LaunchTable::default();
        let (a, b) = (ConversationId::native("conv-test-scoped").unwrap(), ConversationId::native("conv-test-free").unwrap());
        t.register_in(&a, CliKind::Claude, Some("ws-a".into())).unwrap();
        t.register(&b, CliKind::Claude).unwrap();
        assert_eq!(t.scope(&a), LaunchScope { workspace: Some("ws-a".into()), granted: vec![] });
        assert!(t.grant(&a, &["h2".into(), "h1".into()]) && t.grant(&a, &["h2".into()]));
        assert_eq!(t.scope(&a).granted, ["h1", "h2"]);
        assert!(!t.grant(&b, &["h1".into()]), "nothing is asked without a workspace");
        assert_eq!(t.scope(&b), LaunchScope::default());
        t.remove(&a);
        t.remove(&b);
        assert_eq!(t.scope(&a), LaunchScope { workspace: Some("ws-a".into()), granted: vec![] }, "a late call sees no more than before");
        assert!(!t.grant(&a, &["h1".into()]));
        assert_eq!(t.scope(&b), LaunchScope::default());
        // The conversation is resumed in another workspace: the row decides.
        t.register_in(&a, CliKind::Claude, Some("ws-b".into())).unwrap();
        assert_eq!(t.scope(&a).workspace.as_deref(), Some("ws-b"));
    }

    #[test]
    fn the_directory_is_reported_only_when_it_changes() {
        let t = LaunchTable::default();
        let c = ConversationId::native("conv-test-dir").unwrap();
        assert_eq!(t.set_directory(&c, "/w"), None, "no launch");
        t.register(&c, CliKind::Copilot).unwrap();
        assert_eq!(t.directory(&c), None);
        assert_eq!(t.set_directory(&c, "/w"), Some(None));
        assert_eq!(t.set_directory(&c, "/w"), None, "the same directory is no change");
        assert_eq!(t.set_directory(&c, "/w/other"), Some(Some("/w".to_string())));
        assert_eq!(t.directory(&c).as_deref(), Some("/w/other"));
        t.remove(&c);
        assert_eq!(t.directory(&c), None);
    }
}
