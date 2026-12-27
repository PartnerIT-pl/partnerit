//! The consoles of devices in the window: Telnet and the serial ports of the computer this core runs on. The counterpart of
//! `vnc.rs` for `partnerit-console`: one [`ConsoleLayer`] per login with the manager and the window's password question
//! (`console_prompts.rs`). Unlike a desktop, a console is a terminal of the core, so the page uses the terminal commands and
//! there is no view of its own.
//!
//! # Contract with the page
//!
//! Rows of the event `sessions`: `kind` `console`; `target` is `host:port` or the serial port's stable name; `host` the
//! server or the last part of the port's name; `state` `READY`, `PAUSED` or `ENDED`; `console` `{interface: "telnet" |
//! "serial", device, line, encrypted}` (`device`: the device file behind a serial port's name; `line`: `9600 8N1`);
//! `person` as for the other kinds. `session_take_back` takes the kind `console`.
//!
//! - `user_console_open({interface, hostId?, entry?, shown?, address?, port?, account?, serialPort?, line?, label?, cols,
//!   rows, attempt?})` -> `{session, terminal, cols, rows, interface, target, line, encrypted}`: the person's own console.
//!   Returns when the connection or the port is open; the person logs in by typing in the tab, a password too.
//!   - `interface` `telnet`: `address` (else the entry's, else the host's newest recorded one), `port` (else the entry's,
//!     else 23). `account` is only shown and recorded; the person types it at the device's question.
//!   - `interface` `serial`: `serialPort` (a `port` of [`serial_ports`], else the entry's) and `line` `{baud, dataBits,
//!     parity: "none"|"odd"|"even", stopBits, flow: "none"|"rtscts"|"xonxoff", readyLines}`, each with its default (9600 8N1,
//!     no flow control, ready lines on); without `line` the entry's settings.
//!   - `entry` and `shown` as for `user_ssh_open` (`person_entry.rs`; `shown` also has `core`, `serialPort`, `line`).
//!   - `attempt` and `user_open_cancel` as for the other kinds (`attempts.rs`, protocol `console`).
//!   - Errors: `user_console_open_failed` with `{kind, detail}`, and with them `group` (`serial_port_denied`: the Unix group
//!     that may open the port, when known), `program` (`serial_port_busy`: who has it, when known), `core` (`other_core`:
//!     the label of the core whose computer has the port); `kind`: `usage`, `not_a_host`, `no_address`, `no_port`,
//!     `other_core` (the entry's port is on another core's computer), `no_entry`, `entry_changed`, `needs_confirmation`,
//!     `cancelled`, `already_connected` (a serial port that is open here), `connect_failed`, `connect_timed_out`,
//!     `serial_port_missing`, `serial_not_a_port`, `serial_port_denied`, `serial_port_busy`, `serial_settings_refused`,
//!     `serial_open_failed`, `terminal_failed`, `too_many_sessions`. `detail` is English and says what the person can do.
//! - `serial_ports()` -> `{core, ports: [{port, device, usb: {vendor_id, product_id, vendor, product, serial} | null, allowed,
//!   group}], speeds}`: the ports now, read again at every call; an adapter that appears or disappears raises no event, so the
//!   page asks again while its list is open. `allowed` false: the core's account may not open it (`group`: the Unix group that
//!   may). `speeds`: the usual ones; any from 50 to 12000000 is taken.
//! - The end of a console: the terminal's `closed` message (`terminal_subscribe`) has as `reason` one of
//!   `client_disconnected` (the person), `agent_disconnected`, `connection_closed` (the device), `network_lost`, `port_gone`
//!   (the serial adapter is gone), `login_ended`, `core_stopped`, `ended_all`, `host_refused`, `failed`; `killed` or `exited`
//!   when no reason is known. The audit record `console_ended` has the same `code`.
//! - `console_session_view({name})` -> `{terminal, cols, rows}`: the terminal of a console for a tab, as `session_view` does for
//!   SSH; then `terminal_subscribe`, `terminal_input`, `terminal_resize`. Input reaches an agent's console only while the person
//!   has paused it (`session_not_paused`), the person's own while they hold it (`session_handing_over`, `session_handed_over`).
//! - `console_session_pause`, `console_session_resume`, `console_session_disconnect` `({name})`, `console_session_takeover({name,
//!   conversation})`: as the VNC ones. A pause closes an open password question.
//! - `console_session_break({name})`: a BREAK, for example to reach a boot loader's or a password recovery's menu. Only while the
//!   person may type. Errors: `session_failed` with `{kind, detail}`; `kind` `no_session`, `session_not_paused`,
//!   `session_handed_over`, `session_handing_over`, `session_ended`, `break_failed`.
//! - Questions: `console_prompts_pending`, `console_prompt_answer`, event `console-prompts` (`console_prompts.rs`).
//! - A held command (`approvals`) has `origin` `{kind: "console", session, target}` and one section whose note is
//!   `console_unmeasured`: nothing can be tried on a device.

use crate::console_prompts::{ConsoleChoice, ConsolePromptsView, Password, WindowConsolePrompts};
use crate::error::ApiError;
use crate::person_entry::Shown;
use crate::pty_host::Manager;
use crate::services::Services;
use crate::terminals::{clamp_size, Term};
use partnerit_audit::Writer;
use partnerit_console::serial::{Line, LineRequest, PortInfo, COMMON_BAUD};
use partnerit_console::{ConsoleManager, ConsoleSettings, Destination, PersonOpen};
use partnerit_desktop_tools::Fail;
use partnerit_core_client::Client;
use partnerit_feed::partnerit_kb::AccessEntry;
use partnerit_lease::Consent;
use partnerit_pty::server::Core as PtyCore;
use partnerit_systems::Host;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

/// The consoles of one login.
pub struct ConsoleLayer {
    pub mgr: Arc<ConsoleManager>,
    pub prompts: Arc<WindowConsolePrompts>,
}

pub fn settings(user: Option<String>) -> ConsoleSettings {
    ConsoleSettings { user_id: user, ..ConsoleSettings::default() }
}

impl ConsoleLayer {
    /// `notify` gets the question queue after every change (the window sends it as `console-prompts`).
    pub fn new(pty: Arc<PtyCore>, client: Client, audit: Arc<Writer>, settings: ConsoleSettings, notify: impl Fn(ConsolePromptsView) + Send + Sync + 'static) -> ConsoleLayer {
        let prompts = WindowConsolePrompts::new(notify);
        let mgr = ConsoleManager::new(pty, client, audit, prompts.clone(), settings);
        ConsoleLayer { mgr, prompts }
    }

    /// The end of the login or of the window. Returns the number of consoles that were open.
    pub async fn end(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_all();
        self.mgr.end_all(code, reason).await
    }

    /// "End all": every console ends while the layer stays usable.
    pub async fn end_sessions(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_open();
        self.mgr.end_all(code, reason).await
    }
}

const CODE: &str = "user_console_open_failed";

fn failed(f: Fail) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": f.kind, "detail": f.message }))
}

fn no_session(name: &str) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no console '{name}'.") }))
}

fn refused(kind: &str, detail: impl Into<String>) -> ApiError {
    ApiError::with(CODE, json!({ "kind": kind, "detail": detail.into() }))
}

fn emit_rows(services: &Services) {
    if let Some(r) = services.running() {
        crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    }
}

// ---- the question

pub fn console_prompts_pending(services: &Arc<Services>) -> ConsolePromptsView {
    services.running().map(|r| r.console.prompts.view()).unwrap_or_default()
}

pub fn console_prompt_answer(services: &Arc<Services>, id: u64, choice: ConsoleChoice, value: Option<Password>) -> Result<(), ApiError> {
    services.require()?.console.prompts.answer(id, choice, value).map_err(|e| ApiError::new(e.code()))
}

// ---- the ports

/// The result of [`serial_ports`].
#[derive(Debug, Clone, Serialize)]
pub struct SerialPorts {
    /// This core, as the knowledge base names it in `access.serial[..].core`.
    pub core: String,
    pub ports: Vec<PortInfo>,
    pub speeds: &'static [u32],
}

pub async fn serial_ports(services: &Arc<Services>) -> Result<SerialPorts, ApiError> {
    services.require_login()?;
    let ports = crate::rt::spawn_blocking(partnerit_console::serial::list).await.unwrap_or_default();
    Ok(SerialPorts { core: crate::access_probe::core_label(services.core()), ports, speeds: &COMMON_BAUD })
}

// ---- the sessions panel and the tab

pub fn console_session_view(services: &Arc<Services>, manager: &Manager, name: String) -> Result<crate::sessions::Opened, ApiError> {
    let r = services.require()?;
    let s = r.console.mgr.session(&name).ok_or_else(|| no_session(&name))?;
    let attached = r.console.mgr.terminal_handle(&name).ok_or_else(|| no_session(&name))?;
    let (cols, rows) = attached.size();
    let core = manager.core_now()?;
    if core.term(&s.address).is_err() {
        core.insert(s.address.clone(), Arc::new(Term::console_view(attached, s.id(), &r.console.mgr)));
    }
    Ok(crate::sessions::Opened { terminal: s.address.clone(), cols, rows })
}

pub fn console_session_pause(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.console.mgr.session(&name).is_none() {
        return Err(no_session(&name));
    }
    r.console.mgr.pause_by_user(&name, &services.user_label());
    emit_rows(services);
    Ok(())
}

pub fn console_session_resume(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.console.mgr.session(&name).is_none() {
        return Err(no_session(&name));
    }
    r.console.mgr.resume_by_user(&name);
    emit_rows(services);
    Ok(())
}

pub fn console_session_takeover(services: &Arc<Services>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    let r = services.require()?;
    if r.console.mgr.session(&name).is_none() {
        return Err(no_session(&name));
    }
    let who = r.agents.conversation_id(&conversation).ok_or_else(|| ApiError::with("session_failed", json!({ "kind": "unknown_conversation", "detail": "The conversation is not an agent of this window." })))?;
    let previous = r.console.mgr.takeover(&name, &who, Consent::Granted).map_err(|e| ApiError::with("session_failed", json!({ "kind": "takeover_refused", "detail": format!("{e:?}") })))?;
    emit_rows(services);
    Ok(previous.map(|p| p.id8().to_string()))
}

pub async fn console_session_disconnect(services: &Arc<Services>, manager: &Manager, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let address = r.console.mgr.session(&name).map(|s| s.address.clone()).ok_or_else(|| no_session(&name))?;
    if !r.console.mgr.disconnect_by_user(&name, &services.user_label()).await {
        return Err(no_session(&name));
    }
    if let Ok(core) = manager.core_now() {
        core.remove(&address);
    }
    emit_rows(services);
    Ok(())
}

pub async fn console_session_break(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    services.require()?.console.mgr.break_by_user(&name).await.map_err(failed)
}

// ---- the person's own console

/// The arguments of `user_console_open`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserConsoleOpen {
    /// `telnet` or `serial`.
    pub interface: String,
    pub host_id: Option<String>,
    /// The id of an access entry of `interface` on that host.
    pub entry: Option<String>,
    /// The entry as the dialog showed it (`person_entry.rs`).
    pub shown: Option<Shown>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub account: Option<String>,
    pub serial_port: Option<String>,
    pub line: Option<LineRequest>,
    pub label: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub attempt: Option<String>,
}

/// The result of `user_console_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserConsoleOpened {
    pub session: String,
    pub terminal: String,
    pub cols: u16,
    pub rows: u16,
    pub interface: &'static str,
    pub target: String,
    pub line: Option<String>,
    pub encrypted: bool,
}

fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// The instance of a core's label, `account@computer (instance)`: the rest of it can change.
pub(crate) fn instance(label: &str) -> &str {
    label.rsplit_once(" (").map_or(label, |(_, i)| i.trim_end_matches(')')).trim()
}

/// What to open, from the arguments, the entry and the host (see the module). `core` is this core's label.
fn destination(a: &UserConsoleOpen, host: Option<&Host>, entry: Option<&AccessEntry>, core: &str) -> Result<Destination, ApiError> {
    let to = match a.interface.as_str() {
        "telnet" => {
            let address = given(&a.address)
                .map(str::to_string)
                .or_else(|| entry.and_then(|e| e.address.clone()))
                .or_else(|| {
                    // The recorded port is SSH's.
                    let newest = host?.addresses.iter().max_by(|x, y| x.last_seen.cmp(&y.last_seen))?;
                    partnerit_kb_tools::sources::host_part(&newest.address)
                })
                .ok_or_else(|| refused("no_address", "No address: name one, or choose an access entry that has one."))?;
            Destination::telnet(&address, a.port.map(i64::from).or_else(|| entry.and_then(|e| e.port)))
        }
        "serial" => {
            let named = given(&a.serial_port);
            if let (None, Some(theirs)) = (named, entry.and_then(|e| e.core.as_deref())) {
                if instance(theirs) != instance(core) {
                    let mut e = refused("other_core", format!("The port of this entry is on the computer of the core {theirs}, and this core is {core}: connect from that core, or choose a port of this one."));
                    e.data["core"] = json!(theirs);
                    return Err(e);
                }
            }
            let port = named.or_else(|| entry.and_then(|e| e.serial_port.as_deref())).ok_or_else(|| refused("no_port", "No serial port: choose one of this computer's ports, or an access entry that has one."))?;
            // Without `line` the entry's settings, its "ready" lines too (absent means on).
            let recorded = entry.filter(|_| a.line.is_none());
            Destination::serial(port, &a.line.clone().unwrap_or_default()).map(|d| match (d, recorded) {
                (Destination::Serial { port, line }, Some(e)) => {
                    let mut line = e.line.as_deref().and_then(Line::parse).unwrap_or(line);
                    line.ready_lines = e.ready_lines.unwrap_or(true);
                    Destination::Serial { port, line }
                }
                (d, _) => d,
            })
        }
        other => return Err(refused("usage", format!("`interface` is '{other}': it has to be 'telnet' or 'serial'."))),
    };
    to.map_err(|f| refused(f.kind, f.message))
}

/// `user_console_open`: see the module.
pub async fn user_console_open(services: &Arc<Services>, manager: &Manager, a: UserConsoleOpen) -> Result<UserConsoleOpened, ApiError> {
    // The gate first, as for an agent's connect: without a valid login nothing new starts.
    let r = services.require_login()?;
    let host = match (&a.host_id, &r.systems) {
        (Some(id), Some(reg)) => reg.host(&id.trim().to_ascii_lowercase()),
        _ => None,
    };
    if let Some(Err(why)) = host.as_ref().map(crate::registry::host_only) {
        return Err(refused("not_a_host", format!("{why}: no console is opened to it.")));
    }
    let entry = match &a.entry {
        None => None,
        Some(id) => Some(crate::person_entry::read(CODE, &a.interface, host.as_ref(), r.kb.as_deref(), id, a.shown.as_ref())?),
    };
    let to = destination(&a, host.as_ref(), entry.as_ref(), &crate::access_probe::core_label(services.core()))?;
    // Typed, not chosen from the registry: the host at this address is recorded as for a panel (`person_record.rs`). Only for the
    // device's own Telnet: another port may be a console server's, whose address is not the device's.
    let typed = match &to {
        Destination::Telnet { host: h, port: 23 } if host.is_none() && !partnerit_kb_tools::sources::is_loopback(h) => Some(h.clone()),
        _ => None,
    };
    let started = crate::attempts::begin(services, a.attempt.as_deref(), "console", CODE)?;
    let size = clamp_size(a.cols, a.rows);
    let label = given(&a.label).map(str::to_string).or_else(|| host.as_ref().and_then(|h| h.shown_name().map(str::to_string)));
    let account = given(&a.account).map(str::to_string).or_else(|| entry.and_then(|e| e.account));
    let open = PersonOpen { to, by: services.user_label(), account, host_id: host.map(|h| h.id), label, size, attempt: started.attempt.clone() };
    let opened = r.console.mgr.open_person(open).await.map_err(|f| open_failed(&started, &f))?;
    started.keep(None);
    let view = console_session_view(services, manager, opened.session.clone())?;
    emit_rows(services);
    record(services, opened.interface, &opened.session, typed);
    Ok(UserConsoleOpened { session: opened.session, terminal: view.terminal, cols: view.cols, rows: view.rows, interface: opened.interface, target: opened.target, line: opened.line, encrypted: opened.encrypted })
}

/// The error of a console that did not open, with what the window names in its own sentence as fields of its own.
fn open_failed(started: &crate::attempts::Started, f: &Fail) -> ApiError {
    let mut e = crate::attempts::open_failed(started, CODE, f.kind, &f.message);
    if e.data["kind"] == f.kind {
        for key in ["group", "program"] {
            if let Some(v) = f.data.get(key) {
                e.data[key] = v.clone();
            }
        }
    }
    e
}

/// The knowledge layer records the way in, off the command's task.
fn record(services: &Arc<Services>, way: &'static str, session: &str, typed: Option<String>) {
    let (services, session) = (services.clone(), session.to_string());
    crate::rt::spawn_blocking(move || {
        let Some(layer) = services.running().and_then(|r| r.knowledge.clone()) else { return };
        match typed.and_then(|t| Some((t, layer.connection_of(way, &session)?))) {
            Some((address, connection)) => crate::person_record::record_by_address(&services, way, &address, &connection),
            None => layer.record_session_connection(way, &session),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(interface: &str) -> UserConsoleOpen {
        UserConsoleOpen { interface: interface.into(), cols: 100, rows: 30, ..Default::default() }
    }

    fn entry(v: serde_json::Value) -> AccessEntry {
        let mut whole = json!({"protocol": v["protocol"], "id": "main"});
        whole.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        for (k, v) in [("reached_from", json!([])), ("retired", json!(false)), ("sources", json!([])), ("conflict", json!(false)), ("differs", json!([])), ("needs_confirmation", json!(false)), ("updated", json!(""))] {
            whole[k] = v;
        }
        serde_json::from_value(whole).unwrap()
    }

    const CORE: &str = "account-fake@host-fake (core-fake-test)";

    #[test]
    fn the_telnet_target_comes_from_the_arguments_and_the_entry() {
        let a = UserConsoleOpen { address: Some("sw01.example.test".into()), ..open("telnet") };
        assert_eq!(destination(&a, None, None, CORE).unwrap().label(), "sw01.example.test:23");
        assert_eq!(destination(&open("telnet"), None, None, CORE).unwrap_err().data["kind"], "no_address");
        let e = entry(json!({"protocol": "telnet", "address": "consoles.example.test", "port": 2004}));
        assert_eq!(destination(&open("telnet"), None, Some(&e), CORE).unwrap().label(), "consoles.example.test:2004");
        let a = UserConsoleOpen { port: Some(2005), ..open("telnet") };
        assert_eq!(destination(&a, None, Some(&e), CORE).unwrap().label(), "consoles.example.test:2005", "the person's port wins");
        assert_eq!(destination(&UserConsoleOpen { address: Some("-x".into()), ..open("telnet") }, None, None, CORE).unwrap_err().data["kind"], "usage");
        assert_eq!(destination(&open("ssh"), None, None, CORE).unwrap_err().data["kind"], "usage");
    }

    #[test]
    fn the_serial_port_of_an_entry_is_opened_only_on_its_own_core() {
        let port = "/dev/serial/by-id/usb-Fake_Adapter_FAKE0001-if00-port0";
        let e = entry(json!({"protocol": "serial", "core": "other-name@renamed (core-fake-test)", "serial_port": port, "line": "115200 7E1 rtscts"}));
        let Destination::Serial { port: p, line } = destination(&open("serial"), None, Some(&e), CORE).unwrap() else { panic!() };
        assert_eq!((p.as_str(), line.to_string().as_str()), (port, "115200 7E1 rtscts"));
        let a = UserConsoleOpen { line: Some(serde_json::from_value(json!({"baud": 57600, "readyLines": false})).unwrap()), ..open("serial") };
        let Destination::Serial { line, .. } = destination(&a, None, Some(&e), CORE).unwrap() else { panic!() };
        assert_eq!((line.to_string().as_str(), line.ready_lines), ("57600 8N1", false), "the person's settings are taken whole");
        let theirs = AccessEntry { core: Some("a@b (core-of-another)".into()), ..e.clone() };
        let refused = destination(&open("serial"), None, Some(&theirs), CORE).unwrap_err();
        assert_eq!((&refused.data["kind"], &refused.data["core"]), (&json!("other_core"), &json!("a@b (core-of-another)")));
        let a = UserConsoleOpen { serial_port: Some("/dev/ttyUSB0".into()), ..open("serial") };
        assert!(destination(&a, None, Some(&theirs), CORE).is_ok(), "a port the person chose is one of this core");
        let quiet = AccessEntry { line: None, ready_lines: Some(false), ..e.clone() };
        let Destination::Serial { line, .. } = destination(&open("serial"), None, Some(&quiet), CORE).unwrap() else { panic!() };
        assert_eq!((line.to_string().as_str(), line.ready_lines), ("9600 8N1", false), "a recorded board that restarts on the signals");
        assert_eq!(destination(&open("serial"), None, None, CORE).unwrap_err().data["kind"], "no_port");
        let a = UserConsoleOpen { line: Some(LineRequest { baud: Some(1), ..Default::default() }), ..open("serial") };
        assert_eq!(destination(&a, None, Some(&e), CORE).unwrap_err().data["kind"], "usage");
    }

    /// A device that shows a prompt, echoes, and keeps what it got. It asks for a password after `enable`.
    fn device() -> (u16, Arc<std::sync::Mutex<Vec<u8>>>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let keep = got.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let keep = keep.clone();
                std::thread::spawn(move || {
                    c.write_all(b"\r\nsw-fake>").unwrap();
                    let (mut b, mut line, mut hidden) = ([0u8], Vec::new(), false);
                    while matches!(c.read(&mut b), Ok(1)) {
                        keep.lock().unwrap().push(b[0]);
                        if b[0] != b'\r' {
                            line.push(b[0]);
                            if !hidden && c.write_all(&b).is_err() {
                                return;
                            }
                            continue;
                        }
                        let answer: &[u8] = if line == b"enable" { b"\r\nPassword: " } else { b"\r\nsw-fake>" };
                        hidden = line == b"enable";
                        line.clear();
                        if c.write_all(answer).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, got)
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("{what}");
    }

    #[cfg(unix)]
    #[test]
    fn the_window_works_with_its_own_console_and_answers_an_agents_password_question() {
        use partnerit_identity::ConversationId;
        let (port, got) = device();
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), partnerit_audit::WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(partnerit_audit::SystemClock)).unwrap());
        let manager = Manager::new(Vec::new(), "/".into());
        crate::rt::block_on(async {
            let core = manager.start().await.unwrap();
            let layer = ConsoleLayer::new(core.pty.clone(), core.client.clone(), audit, settings(Some("user-test".into())), |_| {});
            let holder = |c: &ConversationId| crate::sessions::HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None };
            let to = || Destination::telnet("127.0.0.1", Some(i64::from(port))).unwrap();

            let o = layer.mgr.open_person(PersonOpen { to: to(), account: None, by: "alice.example".into(), host_id: None, label: None, size: (100, 30), attempt: Default::default() }).await.unwrap();
            let rows = crate::sessions::console_rows_with(&layer.mgr, holder);
            let v = serde_json::to_value(&rows[0]).unwrap();
            assert_eq!((&v["kind"], &v["host"], &v["state"], &v["person"]["custody"]), (&json!("console"), &json!("127.0.0.1"), &json!("READY"), &json!("yours")));
            assert_eq!(v["console"], json!({"interface": "telnet", "device": null, "line": null, "encrypted": false}));
            // The tab: the size follows it, and what is typed goes to the device.
            let view = Term::console_view(layer.mgr.terminal_handle(&o.session).unwrap(), o.id, &layer.mgr);
            view.resize_from_window(90, 20).unwrap();
            assert_eq!(view.attached().size(), (90, 20));
            layer.mgr.window_input_allowed(o.id).unwrap();
            layer.mgr.window_input(o.id, b"show clock\r", 4).unwrap();
            until("the typed line", || String::from_utf8_lossy(&got.lock().unwrap()).contains("show clock\r")).await;
            assert!(layer.mgr.disconnect_by_user(&o.session, "alice.example").await && layer.mgr.list().is_empty());

            // An agent's console: the window answers the device's question; the agent gets the outcome and no value.
            got.lock().unwrap().clear();
            let who = ConversationId::native("test-console-conversation").unwrap();
            layer.mgr.connect(&who, to(), None, None, Default::default()).await.unwrap();
            let id = layer.mgr.list()[0].id;
            assert_eq!(layer.mgr.window_input_allowed(id).unwrap_err().code(), "session_not_paused");
            let answers = async {
                until("the question", || !layer.prompts.view().questions.is_empty()).await;
                let q = layer.prompts.view().questions[0].clone();
                assert_eq!((q.prompt.as_str(), q.unencrypted, q.opened_by), ("Password:", true, Some("agent")));
                layer.prompts.answer(q.id, ConsoleChoice::Text, Some(serde_json::from_value(json!("fake-enable-password")).unwrap())).unwrap();
            };
            let (r, ()) = tokio::join!(layer.mgr.send(&who, None, "enable", None, Default::default()), answers);
            let r = r.unwrap();
            assert_eq!((&r["password"], &r["ended_by"]), (&json!("provided"), &json!("prompt")), "{r:#}");
            assert!(!r.to_string().contains("fake-enable") && String::from_utf8_lossy(&got.lock().unwrap()).contains("fake-enable-password\r"));
            assert_eq!(layer.end("login_ended", "the login ended").await, 1);
            assert!(layer.mgr.list().is_empty());
            manager.shutdown().await;
        });
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(!log.contains("fake-enable-password"));
        // Each end says who or what ended it, in the order of the ends.
        let code = |l: &str| ["client_disconnected", "login_ended"].into_iter().find(|c| l.contains(&format!("\"code\":\"{c}\"")));
        assert_eq!(log.lines().filter(|l| l.contains("\"console_ended\"")).map(code).collect::<Vec<_>>(), [Some("client_disconnected"), Some("login_ended")], "{log}");
    }
}
