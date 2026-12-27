//! The application socket: one Unix socket for both helpers.
//!
//! Wire format. The helper opens a connection and sends one preamble line (JSON, at most [`MAX_PREAMBLE`] bytes):
//!
//! - `partnerit-core mcp-bridge`: `{"v":1,"role":"mcp","token":"<hex>"}`. The server answers `{"ok":true}` and the rest of the
//!   connection is the MCP stream (newline-delimited JSON-RPC, as on stdio), bound to the launch of the token; or it
//!   answers `{"ok":false,"error":"..."}` and closes. A token works for one connection, except that of a Grok Build launch, which works for
//!   several, also at once, until the launch ends ([`crate::launch`]).
//! - `partnerit-core hook-bridge`: `{"v":1,"role":"hook","key":"<hex>","cli":"claude","event":"PreToolUse","len":N}` followed by
//!   exactly `N` bytes of the event JSON. The server answers one line `{"v":1,"decision":"allow|deny|block|replace|stop",
//!   "reason":"...","output":...}` and closes; `output` only with `replace` (a post-tool event whose output is
//!   replaced, work package 6.2). `stop` (hook protocol 6) ends the turn before a request to the model. The preamble also has
//!   `"launch_dir":"<path>"`, the directory with the files of its launch. With `"oversized":true` in the preamble (hook protocol 3, job-5d5.6) the `N` bytes
//!   are the bridge's notice about a post-tool event over [`MAX_HOOK_EVENT`] that it withheld itself, never the event;
//!   the server answers `allow` after recording it ([`Host::handle_oversized`]).
//!
//! Before reading anything the server checks the peer with `SO_PEERCRED`: it must run as the same user as the
//! application. Optionally the peer's executable must be the expected helper (`/proc/<pid>/exe`); that is a
//! hindrance against a confused agent, not a security boundary (plan, "Protection limits").
//!
//! The socket lives in a directory with mode 0700 and has mode 0600.
//!
//! Windows: a named pipe with a random name instead of the socket, which only this user can open and whose clients
//! must run as this user (`partnerit_pipe`, the counterpart of `SO_PEERCRED`); the peer's executable comes from its
//! process (`QueryFullProcessImageNameW`). The wire format is the same.

use crate::host::Host;
use crate::launch::{Alive, CliKind};
use crate::order::{Ordered, Turn};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, DiscoverResult, Implementation, InitializeRequestParams,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, ServiceExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::task::JoinSet;

/// Longest preamble line.
pub const MAX_PREAMBLE: usize = 4096;
/// Largest hook event accepted. The hook bridge's `MAX_EVENT` is this constant; a larger post-tool event is withheld by the bridge
/// and announced with a notice (preamble `"oversized": true`, [`crate::Host::handle_oversized`]).
pub const MAX_HOOK_EVENT: usize = 4 * 1024 * 1024;
/// Version of the hook protocol between `partnerit-core hook-bridge` and the application: the set of messages each side sends and
/// understands. The `v` field of the wire lines stays 1 (the line format is unchanged); this number grows whenever a
/// message is added, and a launch refuses a bridge that reports another one (`partnerit_agents::prepare`), because an
/// older bridge fails closed on an answer it does not know and every tool call of the agent would be refused.
///
/// 1: `allow`, `deny`, `block` (work package 1.3). 2: `replace` answers (6.2). 3: the oversized post-tool notice
/// (job-5d5.6). 4: the CLI kinds of job-oltp, one bump for all three: `codex` (`--cli codex` and its preamble value,
/// work package C1), `opencode` (its output format: an explicit `allow` line, `deny`, `block`, `replace` with
/// `decision` keys) and `pi` (`deny`, `block`, `replace` with `decision` keys, nothing for an allow); an older bridge
/// rejects the new `--cli` values, which a launch would only show as every call refused. 5: the CLI kind `grok` (job-zbln: Claude Code's forms, with a replaced output as text), for the same
/// reason. 6: the CLI kind `antigravity` (job-d4c0: answers of its own, the preamble's `launch_dir`) and the answer `stop`. The bridge is a module of this crate ([`crate::bridge::hook`]) and prints this very constant.
pub const HOOK_PROTOCOL: u32 = 6;
/// Time a peer has to send its preamble and hook event.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Name of the socket file in the socket directory.
pub const SOCKET_NAME: &str = "app.sock";

/// What the server checks about a peer besides its user id.
#[derive(Debug, Clone, Default)]
pub struct PeerCheck {
    /// When set, an MCP peer and a hook peer must run this executable: the program's own, whose subcommands
    /// `mcp-bridge` and `hook-bridge` ([`crate::bridge`]) the launch files name.
    pub program: Option<PathBuf>,
}

/// What the server knows of a connected peer before it reads anything.
struct Peer {
    /// The peer runs as the user of the application.
    same_user: bool,
    pid: Option<i32>,
}

/// A running server. Dropping it stops accepting connections and removes the socket file.
pub struct ServerHandle {
    socket: PathBuf,
    accept: tokio::task::JoinHandle<()>,
}

impl ServerHandle {
    /// Path of the socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        // Aborting the accept task drops its `JoinSet`, which aborts every open connection.
        self.accept.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Creates `dir` with mode 0700 (checking an existing one is owned by this user and not open to others) and starts
/// listening on `dir/app.sock`.
#[cfg(unix)]
pub fn serve(host: Arc<Host>, dir: &Path, check: PeerCheck) -> io::Result<ServerHandle> {
    prepare_dir(dir)?;
    let socket = dir.join(SOCKET_NAME);
    match std::fs::remove_file(&socket) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let check = Arc::new(check);
    let accept = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                r = listener.accept() => {
                    let Ok((stream, _)) = r else { continue };
                    let Ok(cred) = stream.peer_cred() else { continue };
                    // SAFETY: geteuid has no preconditions and cannot fail.
                    let peer = Peer { same_user: same_user(cred.uid(), unsafe { libc::geteuid() }), pid: cred.pid() };
                    let (read, write) = stream.into_split();
                    let host = host.clone();
                    let check = check.clone();
                    conns.spawn(async move { connection(host, read, write, peer, &check).await });
                }
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    });
    Ok(ServerHandle { socket, accept })
}

/// Windows: makes `dir` (the launches' private directory) and listens on a named pipe with a new random name, which
/// [`ServerHandle::socket_path`] gives (see the module).
#[cfg(windows)]
pub fn serve(host: Arc<Host>, dir: &Path, check: PeerCheck) -> io::Result<ServerHandle> {
    std::fs::create_dir_all(dir)?;
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the socket directory is not a directory"));
    }
    let name = partnerit_pipe::random_name("partnerit-agents");
    let mut listener = partnerit_pipe::Listener::bind(&name)?;
    let check = Arc::new(check);
    let accept = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                r = listener.accept() => {
                    // The listener admits only clients that run as this user.
                    let Ok((pipe, pid)) = r else { continue };
                    let peer = Peer { same_user: true, pid: i32::try_from(pid).ok() };
                    let (read, write) = tokio::io::split(pipe);
                    let host = host.clone();
                    let check = check.clone();
                    conns.spawn(async move { connection(host, read, write, peer, &check).await });
                }
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    });
    Ok(ServerHandle { socket: PathBuf::from(name), accept })
}

#[cfg(unix)]
fn prepare_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(dir)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if !m.is_dir() || m.uid() != me {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the socket directory is not a directory owned by this user"));
    }
    if m.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preamble {
    v: u32,
    role: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    cli: Option<String>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    len: Option<usize>,
    /// Hook role only (hook protocol 3): the payload is the bridge's notice about a post-tool event too large to
    /// forward, not the event.
    #[serde(default)]
    oversized: bool,
    /// Hook role (hook protocol 6): the directory with the files of the launch. Without it the event of Antigravity CLI is refused.
    #[serde(default)]
    launch_dir: Option<String>,
}

async fn reply(w: &mut (impl AsyncWriteExt + Unpin), v: Value) {
    let mut line = v.to_string();
    line.push('\n');
    let _ = w.write_all(line.as_bytes()).await;
    let _ = w.flush().await;
}

#[cfg(all(unix, not(target_os = "macos")))]
fn peer_exe(pid: Option<i32>) -> Option<PathBuf> {
    let pid = pid?;
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// macOS has no `/proc`: `proc_pidpath` returns the executable of a process (a deliberate difference from the Linux path).
#[cfg(target_os = "macos")]
fn peer_exe(pid: Option<i32>) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let pid = pid?;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is valid for the stated size; the call writes at most that many bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(PathBuf::from(std::ffi::OsString::from_vec(buf)))
}

/// Windows: the executable of the peer's process.
#[cfg(windows)]
fn peer_exe(pid: Option<i32>) -> Option<PathBuf> {
    partnerit_pipe::process_image(u32::try_from(pid?).ok()?).ok()
}

/// The peer must run as the user of the application.
#[cfg(unix)]
fn same_user(peer_uid: u32, me: u32) -> bool {
    peer_uid == me
}

/// Command shells, as the names of their programs.
#[cfg(target_os = "linux")]
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "fish", "busybox"];

/// Whether a shell is the parent of the process `pid`. It tells a bridge that a command of the agent started, for example in a script
/// the pre-tool hook cannot look into, from one that the agent's program started: grok 2.0.25 starts its MCP servers directly from its
/// `node` host, and a command from a `bash` of its own that stays (both measured, job-aut9). Only the parent says so: that
/// host itself has a shell among its ancestors, and it is an ancestor of the agent's commands too. So the opposite rule, "the parent
/// must be the program that started the first bridge", would be stricter and was not chosen: not every way in which grok starts a server was seen,
/// and a refusal by mistake leaves the agent without tools. A program that is no shell gets past; this is a hindrance like the
/// check of the executable, not a security boundary.
#[cfg(target_os = "linux")]
fn started_by_shell(pid: Option<i32>) -> bool {
    let stat = pid.and_then(|p| std::fs::read_to_string(format!("/proc/{p}/stat")).ok());
    // `<pid> (<name>) <state> <parent> …`; the name may hold anything, also `)`.
    let parent = stat.as_deref().and_then(|s| s.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok());
    peer_exe(parent).is_some_and(|exe| exe.file_name().and_then(|n| n.to_str()).is_some_and(|n| SHELLS.contains(&n)))
}

/// Not known on the other systems, where no launch of Grok Build was run yet; nothing is refused for it.
#[cfg(not(target_os = "linux"))]
fn started_by_shell(_pid: Option<i32>) -> bool {
    false
}

fn exe_matches(expected: &Option<PathBuf>, pid: Option<i32>) -> bool {
    let Some(expected) = expected else { return true };
    runs_executable(expected, pid)
}

/// Whether the process `pid` runs the executable `expected` (both paths canonicalised; `false` when the process's
/// executable cannot be read). The peer check of this server, shared with the askpass endpoint of `partnerit-ssh`,
/// whose requester must run the endpoint's own program. A hindrance against a confused agent, not a security
/// boundary (plan, "Protection limits").
pub fn runs_executable(expected: &Path, pid: Option<i32>) -> bool {
    peer_exe(pid).is_some_and(|actual| same_executable(expected, &actual))
}

/// The executable of the process `pid`, `None` when it cannot be read: most often because the process has already
/// ended (an unreaped zombie has no `/proc/<pid>/exe`).
pub fn peer_executable(pid: Option<i32>) -> Option<PathBuf> {
    peer_exe(pid)
}

/// Whether the two paths name the same file (both canonicalised).
pub fn same_executable(expected: &Path, actual: &Path) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon(actual) == canon(expected)
}

async fn connection<R, W>(host: Arc<Host>, read: R, mut write: W, peer: Peer, check: &PeerCheck)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    if !peer.same_user {
        host.record_refused("unknown", "the peer runs as another user", None);
        reply(&mut write, json!({"ok": false, "error": "refused: the peer runs as another user"})).await;
        return;
    }
    let mut reader = BufReader::new(read);
    let mut line = Vec::new();
    let read_line = async {
        let mut limited = (&mut reader).take(MAX_PREAMBLE as u64 + 1);
        limited.read_until(b'\n', &mut line).await
    };
    match tokio::time::timeout(READ_TIMEOUT, read_line).await {
        Ok(Ok(n)) if n > 0 && n <= MAX_PREAMBLE && line.ends_with(b"\n") => {}
        _ => {
            host.record_refused("unknown", "no valid preamble", None);
            reply(&mut write, json!({"ok": false, "error": "refused: no valid preamble"})).await;
            return;
        }
    }
    let Ok(pre) = serde_json::from_slice::<Preamble>(&line) else {
        host.record_refused("unknown", "malformed preamble", None);
        reply(&mut write, json!({"ok": false, "error": "refused: malformed preamble"})).await;
        return;
    };
    if pre.v != 1 {
        reply(&mut write, json!({"ok": false, "error": "refused: unsupported preamble version"})).await;
        return;
    }
    match pre.role.as_str() {
        "mcp" => {
            if !exe_matches(&check.program, peer.pid) {
                let known = pre.token.as_deref().and_then(|t| host.launches().by_token(t));
                host.record_refused("mcp", "the peer is not the expected MCP bridge executable", known.as_ref());
                reply(&mut write, json!({"ok": false, "error": "refused: unexpected peer executable"})).await;
                return;
            }
            let Some(token) = pre.token else {
                host.record_refused("mcp", "no launch token", None);
                reply(&mut write, json!({"ok": false, "error": "refused: no launch token"})).await;
                return;
            };
            match host.launches().claim_token(&token, started_by_shell(peer.pid)) {
                Err(refused) => {
                    let refusal = refused.refusal;
                    host.record_refused("mcp", refusal.message(), refused.conversation.as_ref());
                    if let Some(c) = refused.conversation.filter(|_| refused.tools_lost) {
                        host.tools_lost(c);
                    }
                    // `reconnect` tells the bridge to stay up and answer the CLI's requests with a JSON-RPC error that
                    // asks the user to restart the agent (a `/mcp` reconnect restarts the bridge with a used token).
                    let mut answer = json!({"ok": false, "error": format!("refused: {}", refusal.message())});
                    if refusal == crate::launch::Refusal::AlreadyUsed {
                        answer["reconnect"] = json!(true);
                    }
                    reply(&mut write, answer).await;
                }
                // `claim` lives until the connection ends; leases, holds and jobs belong to the conversation, so its end releases none of them.
                Ok(claim) => {
                    reply(&mut write, json!({"ok": true})).await;
                    let launch = claim.launch.clone();
                    let handler = McpConnection { host: host.clone(), conversation: claim.conversation.clone(), cli: claim.cli, launch: launch.clone() };
                    let serve = async {
                        if let Ok(running) = handler.serve(Ordered::new(AsyncRwTransport::new_server(reader, write))).await {
                            let _ = running.waiting().await;
                        }
                    };
                    // The program or its bridge can outlive the launch. Dropping the service closes the connection; a call that runs already goes on to its end.
                    tokio::select! {
                        _ = serve => {}
                        _ = launch.end() => {}
                    }
                    let conversation = claim.conversation.clone();
                    drop(claim);
                    if host.launches().connection_ended(&conversation) {
                        host.tools_lost(conversation);
                    }
                }
            }
        }
        "hook" => {
            let decision = hook(host.clone(), &mut reader, pre, check, peer.pid).await;
            let answer = match decision {
                crate::hooks::Decision::Allow => json!({"v": 1, "decision": "allow", "reason": null}),
                // The bridge reads the note in the field it has had since protocol 1.
                crate::hooks::Decision::AllowNoted { note } => json!({"v": 1, "decision": "allow", "reason": note}),
                crate::hooks::Decision::Deny { reason } => json!({"v": 1, "decision": "deny", "reason": reason}),
                crate::hooks::Decision::Block { reason } => json!({"v": 1, "decision": "block", "reason": reason}),
                crate::hooks::Decision::Stop { reason } => json!({"v": 1, "decision": "stop", "reason": reason}),
                // The replacement output in the CLI's shape; the bridge wraps it (work package 6.2).
                crate::hooks::Decision::Replace { output } => json!({"v": 1, "decision": "replace", "reason": null, "output": output}),
            };
            reply(&mut write, answer).await;
        }
        _ => {
            host.record_refused("unknown", "unknown role", None);
            reply(&mut write, json!({"ok": false, "error": "refused: unknown role"})).await;
        }
    }
}

async fn hook<R: AsyncRead + Unpin>(
    host: Arc<Host>,
    reader: &mut BufReader<R>,
    pre: Preamble,
    check: &PeerCheck,
    pid: Option<i32>,
) -> crate::hooks::Decision {
    use crate::hooks::{Decision, HookEventKind};
    let kind = HookEventKind::from_name(pre.event.as_deref().unwrap_or(""));
    // The refusal of a post-tool event makes the bridge withhold the result.
    let refuse = |why: &str| {
        if kind.fails_closed() || matches!(kind, HookEventKind::PostTool | HookEventKind::PostToolFailure) {
            Decision::refuse(kind, format!("Denied by the PartnerIT application: {why}."))
        } else {
            Decision::Allow
        }
    };
    // For the record of a refusal; the key proves the launch, as it does for an event.
    let known = pre.key.as_deref().and_then(|k| host.launches().by_hook_key(k)).map(|(c, _)| c);
    if !exe_matches(&check.program, pid) {
        host.record_refused("hook", "the peer is not the expected hook bridge executable", known.as_ref());
        return refuse("the hook was not delivered by the application's hook bridge");
    }
    let (Some(key), Some(cli), Some(event), Some(len)) = (pre.key, pre.cli.as_deref().and_then(CliKind::parse), pre.event, pre.len)
    else {
        host.record_refused("hook", "incomplete hook preamble", known.as_ref());
        return refuse("the hook event was incomplete");
    };
    // Its tools must not touch the files of the launch, so without their directory a call cannot be judged.
    let launch_dir = pre.launch_dir.map(PathBuf::from).filter(|d| d.is_absolute());
    if cli == CliKind::Antigravity && launch_dir.is_none() {
        host.record_refused("hook", "no launch directory in the hook preamble", known.as_ref());
        return refuse("the hook event was incomplete");
    }
    if len > MAX_HOOK_EVENT {
        host.record_refused("hook", "hook event too large", known.as_ref());
        return refuse("the hook event was too large");
    }
    let mut payload = vec![0u8; len];
    match tokio::time::timeout(READ_TIMEOUT, reader.read_exact(&mut payload)).await {
        Ok(Ok(_)) => {}
        _ => {
            host.record_refused("hook", "hook event not received", known.as_ref());
            return refuse("the hook event was not received");
        }
    }
    if pre.oversized {
        return host.handle_oversized(&key, cli, &event, &payload);
    }
    host.refresh_clusters(&event).await;
    // A large result takes seconds to check: not in a thread that the other connections need.
    let decided = tokio::task::spawn_blocking(move || host.handle_hook_in(&key, cli, &event, &payload, launch_dir.as_deref())).await;
    // It ends without a decision only when it panicked: the event is refused, a result withheld.
    decided.unwrap_or_else(|_| refuse("the application could not check this event"))
}

/// One MCP connection, bound to a launch.
///
/// "The MCP session of the launch started" (half of the guarded-launch check) is recorded on `initialize` and also
/// on `discover`, `tools/list` and `tools/call`. Deliberate widening of the brief's "the MCP `initialize` arrived":
/// Claude Code 2.1.337 speaks the 2026-07-28 MCP lifecycle, which has no `initialize`; the first request carries the
/// protocol version inline (seen in the first end-to-end run: the tool call worked, `initialize` never came). What
/// matters is unchanged: the request arrived on a connection that presented this launch's token and was accepted.
///
/// A launch of Grok Build may have several, one after another or at once. Each is a session of its own (its request ids, its calls in
/// flight) on the same conversation, so an approval asked for on one can be waited for on another, and the audit records name the same conversation.
struct McpConnection {
    host: Arc<Host>,
    conversation: partnerit_identity::ConversationId,
    cli: CliKind,
    launch: Alive,
}

impl McpConnection {
    /// A request came on this connection. An error when its launch has ended: neither a tool nor the state of a later launch of the same conversation is
    /// for it.
    fn arrived(&self) -> Result<(), McpError> {
        if self.launch.ended() {
            return Err(McpError::invalid_request("PartnerIT: this agent's launch has ended, so its tools no longer work and nothing was done. Ask the user to start the agent again from the application.", None));
        }
        self.host.on_initialized(&self.conversation);
        Ok(())
    }
}

impl ServerHandler for McpConnection {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(Implementation::new(
            "partnerit",
            self.host_version(),
        ))
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        context.peer.set_peer_info(request.clone());
        let result = self.negotiate_initialize(&request)?;
        self.arrived()?;
        Ok(result)
    }

    async fn discover(&self, _context: RequestContext<RoleServer>) -> Result<DiscoverResult, McpError> {
        self.arrived()?;
        Ok(DiscoverResult::from_server_info(self.supported_protocol_versions().into_owned(), self.get_info()))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        self.arrived()?;
        let tools = self
            .host
            .registry()
            .specs()
            .into_iter()
            .map(|s| {
                let schema = s.input_schema.as_object().cloned().unwrap_or_default();
                Tool::new(s.name, s.description, Arc::new(schema))
            })
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        self.arrived()?;
        // An input call waits for the earlier ones of its session, and ends for the later ones when `turn` is dropped.
        let turn = context.extensions.get::<Arc<Turn>>().cloned();
        if let Some(turn) = &turn {
            turn.come().await;
            self.arrived()?;
        }
        // Images a handler attached go after the text block of a successful result (work package 2.2, crate::images).
        let ((text, is_error), images) =
            crate::images::collect_images(self.host.call_tool(&self.conversation, self.cli, &request.name, request.arguments)).await;
        let mut content = vec![ContentBlock::text(text)];
        if !is_error {
            content.extend(images.into_iter().map(|i| ContentBlock::image(crate::images::base64(&i.data), i.mime_type)));
        }
        Ok(if is_error { CallToolResult::error(content) } else { CallToolResult::success(content) }.into())
    }
}

impl McpConnection {
    fn host_version(&self) -> String {
        self.host.app_version().to_string()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::same_user;

    /// A peer of another user cannot be made without root, so the decision is tested with fake user ids.
    #[test]
    fn only_the_applications_own_user_is_accepted() {
        assert!(same_user(1000, 1000));
        assert!(!same_user(1001, 1000));
        assert!(!same_user(0, 1000));
        assert!(!same_user(1000, 0));
    }
}
