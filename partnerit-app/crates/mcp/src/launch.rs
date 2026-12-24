//! The register of agent launches: the credentials of each launch and its guard state.
//!
//! Each launch has two credentials, both random 256-bit values written as hex:
//! - the **MCP token**, presented by `partnerit-core mcp-bridge` when the CLI starts its MCP server. It works for one
//!   connection: the first connection that presents it consumes it, every later one is refused. Each CLI starts its
//!   MCP server once per launch (seen in every run of the hooks spike);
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
use std::sync::Mutex;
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
    /// The one-time MCP token (hex). Write it only into the launch directory.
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
        let mut v = Vec::new();
        if !self.session_start {
            v.push("the session-start hook did not report to the application");
        }
        if !self.mcp_initialized {
            v.push("the MCP server of the application was not initialised with this launch's token");
        }
        if !self.prompt_hook {
            v.push("the prompt hook did not report before the agent's first model call");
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
}

impl Refusal {
    /// Message for the peer and the audit log (English).
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Unknown => "unknown launch token",
            Refusal::AlreadyUsed => "the launch token was already used",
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

    /// Consumes an MCP token. What it opens ends with the launch.
    pub(crate) fn claim_token(&self, token: &str) -> Result<(ConversationId, CliKind, Alive), Refusal> {
        let d = digest(token);
        let mut map = self.lock();
        for (conv, l) in map.iter_mut() {
            if same(&l.token, &d) {
                if l.token_used {
                    return Err(Refusal::AlreadyUsed);
                }
                l.token_used = true;
                return Ok((conv.clone(), l.cli, Alive(l.alive.subscribe())));
            }
        }
        Err(Refusal::Unknown)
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
        self.update(conversation, |g| g.mcp_initialized = true)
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
        assert_eq!(t.claim_token("0".repeat(64).as_str()).unwrap_err(), Refusal::Unknown);
        let (conversation, cli, alive) = t.claim_token(s.mcp_token()).unwrap();
        assert_eq!((conversation, cli, alive.ended()), (c.clone(), CliKind::Claude, false));
        assert_eq!(t.claim_token(s.mcp_token()).unwrap_err(), Refusal::AlreadyUsed);
        assert_eq!(t.by_hook_key(s.hook_key()), Some((c.clone(), CliKind::Claude)));
        assert_eq!(t.by_hook_key(s.hook_key()), Some((c.clone(), CliKind::Claude)));
        assert!(t.by_hook_key(s.mcp_token()).is_none());
        assert!(matches!(t.register(&c, CliKind::Claude), Err(RegisterError::AlreadyActive)));
        t.remove(&c);
        assert!(t.by_hook_key(s.hook_key()).is_none());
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
