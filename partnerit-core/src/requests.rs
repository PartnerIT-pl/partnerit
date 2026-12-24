//! The requests of one window's link: commands, terminals and desktop views.
//!
//! - `ui.call {command, args}` runs the command by name ([`partnerit_services::dispatch`]).
//! - `terminal.attach {terminal, history?}` opens a terminal of the core (the address `terminal_open` or `session_view`
//!   answered) as a byte stream: one paint first, then the bytes from the moment of the paint on. With `history` (rows,
//!   at most [`MAX_HISTORY`]) the paint, and every repaint after the window fell behind, starts with up to that many
//!   rows of the terminal's history, so a window that attaches again (after its link broke, or a reload of its page)
//!   gets back what scrolled off the screen. Typed input and the
//!   size go through the same rules as `terminal_input` and `terminal_resize` (the view of an SSH session takes input
//!   only while the person has paused the session, and keeps its size). When the window falls behind, the link drops
//!   what waits and the stream gets a fresh paint once the window returns credit.
//! - `view.open {session, kind?}` opens the desktop view of an RDP, VNC, web or display session (`kind` `rdp`, `vnc`,
//!   `web` or `display`; without it the session is looked up in that order) as a frame stream. The window's TEXT messages are input
//!   events (one event or an array of them), its ACK releases binary messages.
//! - The commands of the core itself, also by `ui.call`: `core_end_all` ends every session and agent launch of the core
//!   and cancels its held approvals while the login and the services stay (`core_ended_all`); `core_refused_steps`
//!   lists the steps refused while no window was attached (`{operator_window, steps: [{kind, session, conversation,
//!   at_ms, summary, reason?}]}`, oldest first, no secret in them; `reason` only on `relay_refused`; kinds of the local-browser mode: `web_window_detached`, `web_files_local`, `relay_refused`) and `core_refused_steps_clear` empties that list once the
//!   person has seen it (`{cleared}`).
//! - `core_web_local_set {core, web_local}`: the window's switch for the local-browser mode of this core, sent on every
//!   link and when the person changes it (`PROTOCOL.md` section 5.9). It replaces the core's own `web_local` setting,
//!   which holds only until a window has linked; a change is audited (`web_local_set`, `{core, web_local}`) while the
//!   services run. Answers `{web_local, changed}`. It is not in the services' command table: an agent cannot reach it.
//! - `core_end_all_and_stop` does what `core_end_all` does, answers `{ended, stopping: true}` and then stops the core
//!   (its terminals' programs end with it, and every window is told `core_stopping`). Refused with `not_current_window`
//!   unless the caller's link is the core's current one. It is not in the services' command table: an agent's call
//!   cannot stop the core.
//! - `core_install_info` and `core_update_record`: the core's version and installation, and the window's update records
//!   ([`crate::install_info`]).
//! - `core_window_unpair` revokes the key of the window on this link: the window removes this core from its list of
//!   cores. The key leaves `authorized_windows`, the change is journalled and audited (`window_key_revoked`, `by`
//!   `window`) and the link closes at the next sweep; a next link with the key must pair again (`{revoked}`).
//! - `core_work_mode` and `core_work_mode_set`, the work mode as the window sees and changes it
//!   ([`crate::work_mode`]); after a change has been answered the core stops.
//! - `ui.call` of an `auth.*` command goes to the core's login ([`crate::login::call`]), never to the services'
//!   commands: the services' command table has no such name, so an agent's MCP call cannot reach them.
//! - `files.put {session, name, size}` receives a file of the window's computer for a web session's file chooser,
//!   `files.get {session, id}` sends a download the person kept in a web session to the window: byte streams of
//!   `partnerit_link::files`, with an audit record per file (`partnerit_services::files`). The core ends each stream with
//!   a CLOSE that carries its verdict (`{ok, ...}`); a request that is refused (a file above the limit, a bad name, no
//!   such session or download) is answered with its error and no stream.
//! - `relay.open {target: "server"}` opens a TCP connection to the configured server's host and port (the window's
//!   login view talks TLS to the server through it; the core sees ciphertext only). Any other parameter is refused with
//!   `relay_refused`, and so is this relay on a core in the standalone mode.
//! - `relay.open {target: "cdp", ...}` and `{target: "web", ...}` are the streams of a web session whose browser runs on
//!   the window's computer, in both modes (`partnerit_services::web_relay`). Every other target is refused with
//!   `relay_refused`.

use crate::login::{self, Login};
use partnerit_client::{AttachOptions, Output};
use partnerit_link::files::{receive_file, send_file};
use partnerit_link::{ByteSender, CoreView, FrameSender, OpenStream, OpenView, PushError, Request, Requests, StreamItem, ViewEvent, ViewMessage};
use partnerit_services::dispatch::Commands;
use partnerit_services::error::ApiError;
use partnerit_services::ui::{Frame, FrameSink, SinkClosed};
use partnerit_services::{display, files, rdp_view, rt, vnc_view, web_view};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// The most rows of history a terminal's paint carries: the history the core's terminals keep, and the window's
/// scrollback.
pub const MAX_HISTORY: u32 = 10_000;

/// The command that ends every session and launch of the core.
pub const END_ALL: &str = "core_end_all";
/// The command that ends every session and launch like [`END_ALL`] and then stops the core.
pub const END_ALL_AND_STOP: &str = "core_end_all_and_stop";
/// The command that lists the refused steps.
pub const REFUSED_STEPS: &str = "core_refused_steps";
/// The command that empties the list of refused steps.
pub const REFUSED_STEPS_CLEAR: &str = "core_refused_steps_clear";

/// The command that takes the window's switch for the local-browser mode.
pub const WEB_LOCAL_SET: &str = "core_web_local_set";

/// The command by which a window revokes its own key.
pub const WINDOW_UNPAIR: &str = "core_window_unpair";

/// The link's methods [`serve`] answers besides `ui.call` (`partnerit_link::Request`).
const LINK_METHODS: &[&str] = &["terminal.attach", "view.open", "files.put", "files.get", "relay.open"];

/// What this core can do, for its welcome (`partnerit_link::CoreInfo::capabilities`, job-q38c): every command [`serve`]
/// answers by `ui.call` (the services' table, the core's own commands and the login's) and the link's methods. A window
/// newer than the core marks a feature whose command is missing here as needing a newer core. The test driver's
/// commands are left out: they are no feature of the window. Keep this list in step with [`serve`] when a command is
/// added (the test below checks the core's own constants).
pub fn capabilities() -> Vec<String> {
    let own = [END_ALL, END_ALL_AND_STOP, REFUSED_STEPS, REFUSED_STEPS_CLEAR, WEB_LOCAL_SET, WINDOW_UNPAIR, crate::install_info::COMMAND, crate::install_info::RECORD, crate::work_mode::STATUS, crate::work_mode::SET];
    let mut all: Vec<String> = partnerit_services::dispatch::COMMANDS.iter().chain(own.iter()).chain(login::COMMANDS.iter()).chain(LINK_METHODS.iter()).map(|c| c.to_string()).collect();
    let mut seen = std::collections::BTreeSet::new();
    all.retain(|c| seen.insert(c.clone()));
    all
}

/// Revokes the key of the link's window; `Ok(false)` when the key was no longer accepted.
pub type Unpair = Arc<dyn Fn() -> Result<bool, ApiError> + Send + Sync>;

/// The work mode of the core and the way to stop it after a change ([`crate::work_mode`]).
pub struct Mode {
    pub config: crate::work_mode::WorkModeConfig,
    pub stop: Arc<tokio::sync::Notify>,
    /// The window sessions: [`END_ALL_AND_STOP`] is served only for the current link.
    pub sessions: Arc<crate::window_session::WindowSessions>,
}

/// Serves the requests of one link until it ends. `login` is `None` in the standalone mode; `window` names the window
/// of the link (its key and transport) in the records of the core's own commands; `unpair` revokes that window's key;
/// `generation` is the link's generation, which the commands that start a program for the person are told of.
pub async fn serve(commands: Commands, login: Option<Arc<Login>>, mode: Arc<Mode>, mut requests: Requests, window: Value, unpair: Unpair, generation: u64) {
    while let Some(req) = requests.recv().await {
        let (commands, login, window, mode, unpair) = (commands.clone(), login.clone(), window.clone(), mode.clone(), unpair.clone());
        rt::spawn(async move {
            match req {
                Request::Call(call) if call.command == WINDOW_UNPAIR => match rt::spawn_blocking(move || unpair()).await.map_err(|e| ApiError::with("core_error", json!({ "detail": e.to_string() }))).and_then(|r| r) {
                    Ok(revoked) => call.reply.ok(&serde_json::value::to_raw_value(&json!({ "revoked": revoked })).expect("serialises")),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                Request::Call(call) if call.command == WEB_LOCAL_SET => match web_local_set(&commands, &call.args) {
                    Ok(result) => call.reply.ok(&serde_json::value::to_raw_value(&result).expect("serialises")),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                Request::Call(call) if call.command == crate::install_info::COMMAND => match rt::spawn_blocking(crate::install_info::info).await {
                    Ok(info) => call.reply.ok(&serde_json::value::to_raw_value(&info).expect("serialises")),
                    Err(e) => call.reply.err("core_error", json!({ "detail": e.to_string() })),
                },
                Request::Call(call) if call.command == crate::install_info::RECORD => match crate::install_info::record(&commands.services, call.args.get()) {
                    Ok(result) => call.reply.ok(&serde_json::value::to_raw_value(&result).expect("serialises")),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                Request::Call(call) if call.command == crate::work_mode::STATUS => call.reply.ok(&serde_json::value::to_raw_value(&mode.config.status()).expect("serialises")),
                Request::Call(call) if call.command == crate::work_mode::SET => {
                    let changed = serde_json::from_str::<crate::work_mode::Change>(call.args.get())
                        .map_err(invalid)
                        .and_then(|change| crate::work_mode::apply(&mode.config, &commands.services, change));
                    match changed {
                        Ok(changed) => {
                            call.reply.ok(&serde_json::value::to_raw_value(&json!({ "changed": changed })).expect("serialises"));
                            if changed {
                                // The answer is queued first; stopping ends everything the core runs.
                                mode.stop.notify_one();
                            }
                        }
                        Err(e) => call.reply.err(e.code, e.data),
                    }
                }
                #[cfg(feature = "test-driver")]
                Request::Call(call) if call.command == crate::test_driver::COMMAND => match crate::test_driver::call(&commands, &call.args).await {
                    Ok(result) => call.reply.ok(&result),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                #[cfg(feature = "test-driver")]
                Request::Call(call) if call.command == crate::test_driver::AGENT_START => match crate::test_driver::agent_start(&commands, &call.args).await {
                    Ok(r) => call.reply.ok(&r),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                #[cfg(feature = "test-driver")]
                Request::Call(call) if call.command == crate::test_driver::AGENT_STATE => call.reply.ok(&crate::test_driver::agent_state(&commands)),
                #[cfg(feature = "test-driver")]
                Request::Call(call) if call.command == crate::test_driver::OBSERVE_HOST => match crate::test_driver::observe_host(&commands, &call.args) {
                    Ok(r) => call.reply.ok(&r),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                #[cfg(feature = "test-driver")]
                Request::Call(call) if call.command == crate::test_driver::SSH_STATE => call.reply.ok(&crate::test_driver::ssh_state(&commands)),
                Request::Call(call) if call.command == END_ALL_AND_STOP => {
                    if mode.sessions.current_generation() != Some(generation) {
                        call.reply.err("not_current_window", json!({ "detail": "only the window the core is linked to now may stop it" }));
                    } else {
                        match commands.services.end_all_work(window).await {
                            Ok(ended) => {
                                call.reply.ok(&serde_json::value::to_raw_value(&json!({ "ended": ended, "stopping": true })).expect("serialises"));
                                // The answer is queued first; stopping tells every window (`core_stopping`) and ends the
                                // terminals' programs and the services.
                                mode.stop.notify_one();
                            }
                            Err(e) => call.reply.err(e.code, e.data),
                        }
                    }
                }
                Request::Call(call) if [END_ALL, REFUSED_STEPS, REFUSED_STEPS_CLEAR].contains(&call.command.as_str()) => {
                    match core_command(&commands, &call.command, window).await {
                        Ok(result) => call.reply.ok(&result),
                        Err(e) => call.reply.err(e.code, e.data),
                    }
                }
                Request::Call(call) if login::is_login_command(&call.command) => match login::call(login.as_ref(), &call.command, &call.args).await {
                    Ok(result) => call.reply.ok(&result),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                Request::Call(call) => match commands.call_from(Some(generation), &call.command, &call.args).await {
                    Ok(result) => call.reply.ok(&result),
                    Err(e) => call.reply.err(e.code, e.data),
                },
                Request::Attach(open) => attach(&commands, open).await,
                Request::View(open) => view(&commands, open).await,
                Request::Relay(open) => match partnerit_services::web_relay::is_local_target(&open.params).as_deref() {
                    Some("cdp") => partnerit_services::web_relay::cdp(&commands.services, open).await,
                    Some("web") => partnerit_services::web_relay::web(&commands.services, open).await,
                    _ => relay(login.as_deref().map(Login::server_address), open).await,
                },
                Request::Put(open) => put(&commands, open).await,
                Request::Get(open) => get(&commands, open).await,
            }
        });
    }
}

/// `core_web_local_set`: applies the window's switch and audits a change. `core` is the window's name for this core, only
/// for the audit record.
fn web_local_set(commands: &Commands, args: &serde_json::value::RawValue) -> Result<Value, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Args {
        core: String,
        web_local: bool,
    }
    let Args { core, web_local } = serde_json::from_str(args.get()).map_err(invalid)?;
    if core.is_empty() || core.len() > 512 || core.chars().any(char::is_control) {
        return Err(ApiError::with("invalid_arguments", json!({ "detail": "core: a name of at most 512 characters without control characters" })));
    }
    let services = &commands.services;
    let changed = services.web_local() != web_local;
    services.set_web_local(web_local);
    if changed {
        if let Some(running) = services.running() {
            let data = json!({ "core": core, "web_local": web_local });
            if let Err(e) = running.audit().append(&partnerit_audit::Context::default(), partnerit_audit::Event::Unknown { kind: "web_local_set".into(), data }) {
                eprintln!("[PartnerIT] the web_local_set record could not be written: {e}");
            }
        }
    }
    Ok(json!({ "web_local": web_local, "changed": changed }))
}

/// The commands of the core itself (see the module documentation).
async fn core_command(commands: &Commands, command: &str, window: Value) -> Result<Box<serde_json::value::RawValue>, ApiError> {
    let operator = commands.services.operator();
    let result = match command {
        END_ALL => commands.services.end_all_work(window).await,
        REFUSED_STEPS => Ok(json!({
            "operator_window": operator.window().as_str(),
            "steps": operator.refused_steps().iter().map(|s| s.to_json()).collect::<Vec<_>>(),
        })),
        _ => Ok(json!({ "cleared": operator.clear_refused() })),
    }?;
    Ok(serde_json::value::to_raw_value(&result).expect("serialises"))
}

// ---- the relay to the server

/// How long the core waits for the server's TCP connection.
const RELAY_CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// The size of one read from the server.
const RELAY_CHUNK: usize = 16 * 1024;

async fn relay(server: Option<Option<(String, u16)>>, open: OpenStream) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Params {
        target: String,
    }
    let refuse = |open: OpenStream, detail: &str| {
        eprintln!("[PartnerIT] a relay was refused: {detail}");
        open.refuse("relay_refused", json!({ "detail": detail }));
    };
    match serde_json::from_str::<Params>(open.params.get()) {
        Ok(p) if p.target == "server" => {}
        _ => return refuse(open, "the relay targets are server, cdp and web"),
    }
    let (host, port) = match server {
        Some(Some(address)) => address,
        Some(None) => return refuse(open, "the server's address has no host or needs https"),
        None => return refuse(open, "this core works in the standalone mode: it has no server"),
    };
    let tcp = match tokio::time::timeout(RELAY_CONNECT_LIMIT, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => return open.refuse("relay_failed", json!({ "detail": format!("the server could not be reached: {}", e.kind()) })),
        Err(_) => return open.refuse("relay_failed", json!({ "detail": "the server did not answer in time" })),
    };
    let _ = tcp.set_nodelay(true);
    let stream = open.accept(&serde_json::value::to_raw_value(&json!({ "target": "server" })).expect("serialises"));
    let (sender, mut receiver) = (stream.sender, stream.receiver);
    let (mut from_server, mut to_server) = tcp.into_split();

    // The window's bytes to the server; its CLOSE ends the server's direction.
    let writing = rt::spawn(async move {
        while let Some(item) = receiver.recv().await {
            match item {
                StreamItem::Data(b) => {
                    if to_server.write_all(&b).await.is_err() {
                        break;
                    }
                }
                StreamItem::Closed(_) => break,
                _ => {}
            }
        }
        let _ = to_server.shutdown().await;
    });
    // The server's bytes to the window, nothing dropped: a slow window slows the server's side.
    let mut buffer = vec![0u8; RELAY_CHUNK];
    loop {
        match from_server.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if sender.write(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    sender.close(None);
    let _ = writing.await;
}

// ---- files

fn verdict(value: Value) -> Box<serde_json::value::RawValue> {
    serde_json::value::to_raw_value(&value).expect("serialises")
}

/// `files.put {session, name, size}`: the window sends a file for the web session `session`. The reply carries the
/// upload's `id`; the window then sends exactly `size` bytes; the stream ends with CLOSE `{ok: true, id, name, size}`,
/// or `{ok: false, error}` when the transfer did not finish (no file is left then). The id answers the session's file
/// chooser (`web_files_answer`).
async fn put(commands: &Commands, open: OpenStream) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Params {
        session: String,
        name: String,
        size: u64,
    }
    let p: Params = match serde_json::from_str(open.params.get()) {
        Ok(p) => p,
        Err(e) => {
            let e = invalid(e);
            return open.refuse(e.code, e.data);
        }
    };
    let services = &commands.services;
    let plan = match files::begin_put(services, &p.session, &p.name, p.size) {
        Ok(plan) => plan,
        Err(e) => return open.refuse(e.code, e.data),
    };
    let mut stream = open.accept(&verdict(json!({ "id": plan.id })));
    match receive_file(&mut stream.receiver, &plan.path, p.size, &mut |_| {}).await {
        Ok(()) => {
            files::finish_put(services, &p.session, &plan.id, &p.name, p.size);
            stream.sender.close(Some(&json!({ "ok": true, "id": plan.id, "name": p.name, "size": p.size })));
        }
        Err(e) => {
            files::abort_put(services, &p.session, &plan.id, &p.name, p.size, e.code());
            stream.sender.close(Some(&json!({ "ok": false, "error": e.code() })));
        }
    }
}

/// `files.get {session, id}`: the window fetches a download the person kept in the web session `session` (`web_downloads`
/// lists them). The reply carries `{name, size}`; the core then sends exactly `size` bytes and ends the stream with CLOSE
/// `{ok: true}`, or `{ok: false, error}` when the file could not be read to its end.
async fn get(commands: &Commands, open: OpenStream) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Params {
        session: String,
        id: String,
    }
    let p: Params = match serde_json::from_str(open.params.get()) {
        Ok(p) => p,
        Err(e) => {
            let e = invalid(e);
            return open.refuse(e.code, e.data);
        }
    };
    let services = &commands.services;
    let plan = match files::begin_get(services, &p.session, &p.id) {
        Ok(plan) => plan,
        Err(e) => return open.refuse(e.code, e.data),
    };
    let stream = open.accept(&verdict(json!({ "name": plan.name, "size": plan.size })));
    match send_file(&stream.sender, &plan.path, plan.size, &mut |_| {}).await {
        Ok(()) => {
            files::finish_get(services, &p.session, &plan, Ok(()));
            stream.sender.close(Some(&json!({ "ok": true })));
        }
        Err(e) => {
            files::finish_get(services, &p.session, &plan, Err(e.code()));
            stream.sender.close(Some(&json!({ "ok": false, "error": e.code() })));
        }
    }
}

fn invalid(e: serde_json::Error) -> ApiError {
    ApiError::with("invalid_arguments", json!({ "detail": e.to_string() }))
}

// ---- terminals

async fn attach(commands: &Commands, open: OpenStream) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Params {
        terminal: String,
        #[serde(default)]
        history: u32,
    }
    let opened = async {
        let p: Params = serde_json::from_str(open.params.get()).map_err(invalid)?;
        let terminals = commands.manager.core_now()?;
        let term = terminals.term(&p.terminal)?;
        // With history: an attach of the window's own that only watches (the terminal's size stays the one its typing
        // claims) and paints the history first; it ends when this stream does.
        let (watcher, sub) = if p.history > 0 {
            let (cols, rows) = term.attached().size();
            let mut opts = AttachOptions::new(cols, rows);
            opts.history = p.history.min(MAX_HISTORY);
            opts.observe = true;
            let (watcher, sub) = terminals.client.attach(&p.terminal, opts).await?;
            (Some(watcher), sub)
        } else {
            (None, term.stream_subscription().await?)
        };
        Ok::<_, ApiError>((p.terminal, term, watcher, sub))
    }
    .await;
    let (address, term, _watcher, mut sub) = match opened {
        Ok(o) => o,
        Err(e) => return open.refuse(e.code, e.data),
    };
    let stream = open.accept(&serde_json::value::to_raw_value(&json!({ "terminal": address })).expect("serialises"));
    let (sender, mut receiver) = (stream.sender, stream.receiver);

    // The window's side: typed input, its size.
    let services = commands.services.clone();
    let input_term = term.clone();
    rt::spawn(async move {
        while let Some(item) = receiver.recv().await {
            let refused = match item {
                StreamItem::Data(b) | StreamItem::AutomaticInput(b) => input_term.input(&services, &b).err(),
                StreamItem::Resize { cols, rows } => input_term.resize_from_window(cols, rows).err(),
                StreamItem::Focus(_) => None,
                StreamItem::Closed(_) => break,
            };
            // Input refused (a session view that is not paused) is dropped, as `terminal_input` refuses it.
            let _ = refused;
        }
    });

    // The terminal's side: the paint, then the bytes.
    let mut skipping = false;
    loop {
        match sub.recv().await {
            Some(Output::Repaint(b)) => {
                sender.paint(&b);
                skipping = false;
            }
            Some(Output::Data(b)) if !skipping => match sender.push(&b) {
                Ok(()) => {}
                Err(PushError::Overflowed) => {
                    skipping = true;
                    if !repaint_when_credited(&sender, &sub).await {
                        break;
                    }
                }
                Err(PushError::Closed) => break,
            },
            Some(Output::Data(_)) => {}
            Some(Output::Lagged) => {
                skipping = true;
                if sub.repaint().await.is_err() {
                    break;
                }
            }
            Some(Output::Closed(reason)) => {
                let r = if reason.raw.is_object() {
                    reason.raw.clone()
                } else {
                    json!({ "reason": reason.reason, "exit_code": reason.exit_code, "signal": reason.signal })
                };
                sender.close(Some(&r));
                return;
            }
            None => break,
        }
    }
    // The window left, or the link ended: the terminal stays.
    sender.close(None);
}

/// Waits until the window has returned credit after an overflow, then asks for a fresh paint.
async fn repaint_when_credited(sender: &ByteSender, sub: &partnerit_client::Subscription) -> bool {
    sender.wait_for_paint().await && sub.repaint().await.is_ok()
}

// ---- desktop views

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Rdp,
    Vnc,
    Web,
    Display,
}

impl Kind {
    fn parse(s: &str) -> Option<Kind> {
        match s {
            "rdp" => Some(Kind::Rdp),
            "vnc" => Some(Kind::Vnc),
            "web" => Some(Kind::Web),
            "display" => Some(Kind::Display),
            _ => None,
        }
    }
}

/// Frames the services send before the view's channel is open wait here; the sink closes when the window leaves. The
/// view's levels go to the link's frame stream, which chooses the level from what the link carries; levels set before
/// the channel is open are kept until it is.
struct QueueSink {
    frames: mpsc::UnboundedSender<Frame>,
    link: Arc<Mutex<ViewLink>>,
}

#[derive(Default)]
struct ViewLink {
    sender: Option<FrameSender>,
    levels: Option<(Vec<f64>, usize)>,
}

impl ViewLink {
    fn open(&mut self, sender: FrameSender) {
        if let Some((sizes, start)) = self.levels.take() {
            sender.adapt(sizes, start);
        }
        self.sender = Some(sender);
    }
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl FrameSink for QueueSink {
    fn send(&self, frame: Frame) -> Result<(), SinkClosed> {
        self.frames.send(frame).map_err(|_| SinkClosed)
    }

    fn adapt(&self, sizes: Vec<f64>, start: usize) {
        let mut l = locked(&self.link);
        match &l.sender {
            Some(s) => s.adapt(sizes, start),
            None => l.levels = Some((sizes, start)),
        }
    }

    fn level_sizes(&self, sizes: Vec<f64>) {
        let mut l = locked(&self.link);
        match &l.sender {
            Some(s) => s.level_sizes(sizes),
            None => {
                if let Some((_, start)) = l.levels.take() {
                    l.levels = Some((sizes, start));
                }
            }
        }
    }

    fn level(&self) -> Option<usize> {
        locked(&self.link).sender.as_ref().and_then(FrameSender::level)
    }
}

fn no_session(e: &ApiError) -> bool {
    e.code == "session_failed" && e.data.get("kind").and_then(Value::as_str) == Some("no_session")
}

async fn open_kind(commands: &Commands, kind: Kind, name: &str, sink: Arc<dyn FrameSink>) -> Result<partnerit_services::desktop_view::ViewOpened, ApiError> {
    let s = &commands.services;
    match kind {
        Kind::Rdp => rdp_view::rdp_view_open(s, name.to_string(), sink).await,
        Kind::Vnc => vnc_view::vnc_view_open(s, name.to_string(), sink).await,
        Kind::Web => web_view::web_view_open(s, name.to_string(), sink).await,
        Kind::Display => display::display_view_open(s, name.to_string(), sink).await,
    }
}

async fn view(commands: &Commands, open: OpenView) {
    #[derive(Deserialize)]
    struct Params {
        session: String,
        #[serde(default)]
        kind: Option<String>,
    }
    let (tx, mut frames) = mpsc::unbounded_channel();
    let link: Arc<Mutex<ViewLink>> = Default::default();
    let sink: Arc<dyn FrameSink> = Arc::new(QueueSink { frames: tx, link: link.clone() });
    let opened = async {
        let p: Params = serde_json::from_str(open.params.get()).map_err(invalid)?;
        let kinds = match p.kind.as_deref() {
            Some(k) => vec![Kind::parse(k).ok_or_else(|| ApiError::with("invalid_arguments", json!({ "detail": "kind" })))?],
            None => vec![Kind::Rdp, Kind::Vnc, Kind::Web, Kind::Display],
        };
        let mut last = None;
        for kind in kinds {
            match open_kind(commands, kind, &p.session, sink.clone()).await {
                Ok(v) => return Ok((kind, p.session, v)),
                Err(e) if no_session(&e) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| ApiError::new("session_failed")))
    }
    .await;
    drop(sink);
    let (kind, name, opened) = match opened {
        Ok(o) => o,
        Err(e) => return open.refuse(e.code, e.data),
    };
    let id = opened.view;
    let CoreView { sender, mut events } = open.accept(&serde_json::value::to_raw_value(&opened).expect("serialises"));
    locked(&link).open(sender.clone());

    // The window's side: input events, released messages, leaving.
    let services = commands.services.clone();
    rt::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                // The page asks for a key picture whoever has control (`PROTOCOL.md` 5.4): it lost messages.
                ViewEvent::Input(text) if is_refresh(&text) => {
                    let _ = match kind {
                        Kind::Rdp => rdp_view::rdp_view_refresh(&services, id).await,
                        Kind::Vnc => vnc_view::vnc_view_refresh(&services, id).await,
                        Kind::Web => web_view::web_view_refresh(&services, id).await,
                        Kind::Display => display::display_view_refresh(&services, id).await,
                    };
                }
                // Input that does not parse, or that the session refuses (not paused), is dropped, as the commands
                // `*_view_input` refuse it.
                ViewEvent::Input(text) => match kind {
                    Kind::Rdp => {
                        if let Some(ev) = events_of(&text) {
                            let _ = rdp_view::rdp_view_input(&services, name.clone(), ev).await;
                        }
                    }
                    Kind::Vnc => {
                        if let Some(ev) = events_of(&text) {
                            let _ = vnc_view::vnc_view_input(&services, name.clone(), ev).await;
                        }
                    }
                    Kind::Web => {
                        if let Some(ev) = events_of(&text) {
                            let _ = web_view::web_view_input(&services, name.clone(), ev).await;
                        }
                    }
                    Kind::Display => {
                        if let Some(ev) = events_of(&text) {
                            let _ = display::display_view_input(&services, name.clone(), ev).await;
                        }
                    }
                },
                // `n` updates drawn or replaced (the link counts the window of three by update).
                ViewEvent::Released(n) => {
                    let _ = match kind {
                        Kind::Rdp => rdp_view::rdp_view_ack(&services, id, n).await,
                        Kind::Vnc => vnc_view::vnc_view_ack(&services, id, n).await,
                        Kind::Web => web_view::web_view_ack(&services, id, n).await,
                        Kind::Display => display::display_view_ack(&services, id, n).await,
                    };
                }
                ViewEvent::Closed(_) => break,
            }
        }
        let _ = match kind {
            Kind::Rdp => rdp_view::rdp_view_close(&services, id).await,
            Kind::Vnc => vnc_view::vnc_view_close(&services, id).await,
            Kind::Web => web_view::web_view_close(&services, id).await,
            Kind::Display => display::display_view_close(&services, id).await,
        };
    });

    // The services' side: their messages unchanged, until the view ends.
    while let Some(frame) = frames.recv().await {
        let msg = match frame {
            Frame::Json(t) => ViewMessage::Text(t),
            Frame::Raw(b) => ViewMessage::Binary(b),
        };
        if sender.send(msg).is_err() {
            return;
        }
    }
    sender.close(&json!({ "reason": "view_closed" }));
}

/// Whether a view's input message is the page's request for a key picture: `{"type":"refresh"}`, alone or as the only
/// event of a list.
fn is_refresh(text: &str) -> bool {
    let refresh = |v: &Value| v.get("type").and_then(Value::as_str) == Some("refresh");
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(a)) => a.len() == 1 && refresh(&a[0]),
        Ok(v) => refresh(&v),
        Err(_) => false,
    }
}

/// The input events of one TEXT message: one event or an array of them.
fn events_of<T: serde::de::DeserializeOwned>(text: &str) -> Option<Vec<T>> {
    match serde_json::from_str::<Value>(text).ok()? {
        Value::Array(a) => a.into_iter().map(serde_json::from_value).collect::<Result<Vec<T>, _>>().ok(),
        v => serde_json::from_value(v).ok().map(|e| vec![e]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The welcome lists every command the core answers, each once, and fits a handshake message with room to spare.
    #[test]
    fn the_capabilities_name_every_command_and_method_once() {
        let caps = capabilities();
        for name in ["core_ready", "issues_list", "workspaces_list", END_ALL, END_ALL_AND_STOP, WEB_LOCAL_SET, WINDOW_UNPAIR, crate::install_info::COMMAND, crate::work_mode::SET, "auth.status", "auth.refresh_token", "terminal.attach", "view.open", "relay.open"] {
            assert!(caps.iter().any(|c| c == name), "{name}");
        }
        for name in partnerit_services::dispatch::COMMANDS {
            assert!(caps.iter().any(|c| c == name), "{name}");
        }
        assert!(!caps.iter().any(|c| c.starts_with("test_")), "no test driver command");
        let unique: std::collections::BTreeSet<&String> = caps.iter().collect();
        assert_eq!(unique.len(), caps.len());
        assert!(caps.iter().all(|c| !c.is_empty() && c.len() <= 128));
        assert!(caps.len() <= partnerit_link::MAX_CAPABILITIES);
        let size = serde_json::to_vec(&caps).unwrap().len();
        assert!(size < partnerit_link::MAX_HANDSHAKE_MESSAGE / 4, "{size} bytes");
    }

    /// Every login command the list names is one `login::call` answers.
    #[test]
    fn the_login_commands_listed_are_the_ones_served() {
        let source = include_str!("login.rs");
        for name in login::COMMANDS {
            assert!(source.contains(&format!("        \"{name}\" =>")), "{name}");
        }
        assert_eq!(source.matches("        \"auth.").count(), login::COMMANDS.len(), "an auth.* arm missing from login::COMMANDS");
    }
}
