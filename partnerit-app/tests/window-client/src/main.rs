//! `partnerit-test-window`: a PartnerIT window without a display, for the end-to-end tests (`tests/e2e-jumphost.sh`).
//!
//! It is the window side of `partnerit-link` driven by its command line: the window key (kept in a file, made at first
//! use), one link to a core over the local transport (attach-or-start and pairing by itself) or over WSS (pairing with
//! a typed code, then linking with the pinned authority), and then the steps in the order given: commands, events,
//! terminals, desktop views, with scripted answers to the core's questions. It prints one JSON object with what
//! happened and exits 0 when the link opened and every step succeeded, 1 otherwise, 2 on a usage error.
//!
//! Test-only: built only with the `test-driver` feature; the release check fails when this crate is in the release
//! graph of the window or of the core. The window key file holds a secret half in clear text, which is acceptable only
//! for a test key made in a test container.

use partnerit_web::local::host::WindowHost;
use partnerit_web::local::LocalOptions;
use partnerit_link::process::{self, Remote, Ssh, X11Mode};
use partnerit_link::wss::{self, Target};
use partnerit_link::{
    link_local, CallError, CloseReason, EventItem, HandshakeError, Options, PairingCode, QuestionEvent, Questions, Secret, StreamItem, ViewItem, ViewMessage, Welcomed, WindowEnd,
    WindowHello, WindowKeyPair, WindowKeyStore,
};
use serde_json::value::{to_raw_value, RawValue};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const USAGE: &str = "\
partnerit-test-window: a headless PartnerIT window for the end-to-end tests

Usage: partnerit-test-window --key <file> [--id <window id>] <link> [steps]

Links:
  local [--core <partnerit-core>] [--no-pairing]
        The core of this account on this computer: attach to it or start it (`partnerit-core serve`, default: the
        partnerit-core on PATH), link over its socket, pair by itself when the core does not accept the key yet
        (--no-pairing: never pair, as a window links after a break).
  wss-pair --host <jumphost> [--port <port>] --account <account> --code <code> --pin <file>
        Pair over WSS with the typed code through the front at <jumphost> (server name <account>.<jumphost>), and
        write the authority the window pins (DER) to <file>.
  wss --host <jumphost> [--port <port>] --account <account> --pin <file>
        Link over WSS trusting only the authority pinned in <file>.
  Both WSS links take --connect <address>: connect to that address (an IP) instead of <jumphost>, which then names
  only the server name, for a jumphost without a DNS name.
  ssh --destination <[user@]host> [--option <Key=Value>]... [--forward-agent] [--x11 off|untrusted|trusted] [--no-pairing]
      [--askpass [--askpass-answer <kind>:<variable>]...]
        Link over the system `ssh`: `ssh -T <options> <destination> partnerit-core stdio`, where the core of the
        account attaches or starts. The first link of a key the core does not accept pairs in the same SSH login
        (`partnerit-core stdio --pair-for <key>` sends the code); --no-pairing links as the window does after a
        break. --x11 asks `ssh` to forward the X11 display of this program's environment (DISPLAY, XAUTHORITY) as
        the window's setting of the core does: untrusted (`-X` with the explicit trust options) or trusted (`-Y`); the
        report says whether a display arrived at the core (`link.x11`). Without --askpass the login is by key: pass IdentityFile, BatchMode and the host-key options with
        --option; its questions are never answered, so a login that needs one fails. With --askpass `ssh` asks its
        questions through this program in askpass mode and an askpass endpoint of this program, as the core does;
        every question is reported (`askpass`: its kind and public text, never an answer). --askpass-answer
        answers every question of <kind> (password, passphrase, …) with the value of the environment variable
        <variable> (never from the command line); for a host key (host_key_unknown, host_key_retry) or a confirmation
        the value yes answers Yes and any other No. A question without an answer is cancelled.

Steps, in the order given, once the link is open:
  --run <shell command>        A terminal of the core runs it (`sh -c`, or `cmd.exe /d /c` with --shell cmd); its
                               output and exit code are reported.
  --shell sh|cmd               The command interpreter of the core's computer for --run. The welcome does not name the
                               core's platform, so it is given: default `sh`, except on the `local` link of a Windows
                               window, where the core runs on the same Windows computer and the default is `cmd`.
  --call <command> <json>      A command of the services; its result or its error.
  --events <n>                 Subscribe to the core's events and wait for <n> of them (at most 10 s).
  --attach <terminal> [--history <rows>] [--wait <seconds>]
                               Attach to a terminal of the core that already runs (the address `terminal_open` or an
                               agent's start answered), with <rows> of history in the first paint when given, and
                               report what the stream carried in <seconds> (default 3) as `output`.
  --view <json> --frames <n> [--save <dir>]
                               Open a desktop view, count <n> binary messages (at most 20 s), save each to <dir>.
  --hold <seconds>             Keep the link open.
  --web-local <dir>            Run the browsers of the core's local web sessions here (headless, no sandbox).
Single sign-on (the link is the signed-in source core; the target is named with --target-ssh):
  --sso-begin <file>           `auth.begin` on the link's core; the authorization URL with the window's key added as
                               `window_key` is written to <file> (the person's browser steps run outside this
                               program).
  --sso-complete <file>        Waits (at most 120 s) for the redirect the person's browser step wrote to <file>,
                               deletes the file and runs `auth.complete`; reports the login's status.
  --sso-delegate               Signs the target core in by delegation: `auth.challenge` to the target, the window's
                               signature, `auth.delegate` to the link's core, `auth.complete_delegated` to the target;
                               reports the target's status and whether its services started. No code or token is
                               reported.
  --target-ssh <[user@]host> [--target-option <Key=Value>]...
                               The target of --sso-delegate: a link over the system `ssh` (by key, as `ssh` does
                               without --askpass) with the same window key; pairs in its SSH login when needed.
Answers to the core's questions, for the whole run:
  --answer <kind>=<choice>[:<variable>]
                               Answer every question of <kind> with <choice>; the value, when one is needed, is
                               read from the environment variable <variable> (never from the command line).
";

/// The window key in a file: the 32 secret bytes in URL-safe base64, mode 0600.
struct FileStore(PathBuf);

impl WindowKeyStore for FileStore {
    fn load(&self) -> io::Result<Option<Secret>> {
        match std::fs::read_to_string(&self.0) {
            Ok(text) => Ok(Some(Secret::new(text.trim().to_string()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn save(&self, secret: &Secret) -> io::Result<()> {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        // Windows: the file keeps the access list of its directory, a test directory of the account.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&self.0)?;
        f.write_all(secret.expose().as_bytes())
    }
}

enum Link {
    Local { core: PathBuf, pairing: bool },
    WssPair { target: Target, code: String, pin: PathBuf },
    Wss { target: Target, pin: PathBuf },
    Ssh { ssh: Ssh, pairing: bool, askpass: Option<Askpass> },
}

/// The askpass endpoint of an SSH link: the scripted answers (kind, environment variable). `ssh` runs this program
/// itself in askpass mode (`main`).
struct Askpass {
    answers: Vec<(String, String)>,
}

/// The questions `ssh` asked through the endpoint, as reported: their kinds and public texts.
static ASKED: Mutex<Vec<Value>> = Mutex::new(Vec::new());

fn asked() -> Vec<Value> {
    ASKED.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Answers `ssh`'s questions from the environment, as the script says.
struct ScriptedAskpass {
    answers: Vec<(String, String)>,
}

impl partnerit_ssh::PromptResponder for ScriptedAskpass {
    fn ask(&self, req: partnerit_ssh::PromptRequest) -> partnerit_ssh::askpass::PromptFuture {
        let kind = req.kind.as_str();
        ASKED.lock().unwrap_or_else(|p| p.into_inner()).push(json!({"kind": kind, "text": req.text}));
        let answer = self
            .answers
            .iter()
            .find(|(k, _)| k == kind)
            .and_then(|(_, variable)| std::env::var(variable).ok())
            .map(|v| match req.kind.is_host_key() || req.kind == partnerit_ssh::PromptKind::Confirm {
                // A host key or a confirmation is answered Yes or No, as the window's dialog does; typed text is No.
                true if v == "yes" => partnerit_ssh::PromptAnswer::Yes,
                true => partnerit_ssh::PromptAnswer::No,
                false => partnerit_ssh::PromptAnswer::Text(partnerit_ssh::Secret::new(v)),
            })
            .unwrap_or(partnerit_ssh::PromptAnswer::Cancel);
        Box::pin(async move { answer })
    }
}

/// The endpoint's private directory: short, for the socket's path.
fn askpass_dir() -> PathBuf {
    std::env::temp_dir().join(format!("pit-ap-{}", std::process::id()))
}

enum Step {
    Run(String),
    Call(String, String),
    Events(usize),
    Attach { terminal: String, history: Option<u32>, wait: u64 },
    View { params: String, frames: usize, save: Option<PathBuf> },
    Hold(u64),
    SsoBegin(PathBuf),
    SsoComplete(PathBuf),
    SsoDelegate,
}

struct Rule {
    kind: String,
    choice: String,
    variable: Option<String>,
}

/// The command interpreter of the core's computer, for `--run`.
#[derive(Clone, Copy)]
enum Shell {
    Sh,
    Cmd,
}

struct Script {
    key: PathBuf,
    id: String,
    link: Link,
    steps: Vec<Step>,
    shell: Shell,
    rules: Vec<Rule>,
    /// The target of `--sso-delegate`.
    target: Option<Ssh>,
    /// `--web-local <dir>`: host the browsers of the core's local web sessions (question `web_browser`).
    web_local: Option<PathBuf>,
}

fn parse(args: Vec<String>) -> Result<Script, String> {
    let mut it = args.into_iter().peekable();
    let (mut key, mut id) = (None, "partnerit-test-window".to_string());
    let mut link_name = None;
    let (mut core, mut host, mut port, mut account, mut code, mut pin) = (None, None, wss::PORT, None, None, None);
    let (mut destination, mut options, mut forward_agent, mut pairing) = (None, Vec::new(), false, true);
    let mut x11 = X11Mode::Off;
    let mut shell = None;
    let (mut askpass, mut askpass_answers) = (false, Vec::new());
    let (mut steps, mut rules) = (Vec::new(), Vec::new());
    let (mut target_destination, mut target_options) = (None, Vec::new());
    let mut web_local = None;
    let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>, flag: &str| it.next().ok_or(format!("{flag} needs a value"));
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key = Some(PathBuf::from(value(&mut it, &a)?)),
            "--id" => id = value(&mut it, &a)?,
            "local" | "wss-pair" | "wss" | "ssh" if link_name.is_none() => link_name = Some(a),
            "--destination" => destination = Some(value(&mut it, &a)?),
            "--option" => options.push(value(&mut it, &a)?),
            "--forward-agent" => forward_agent = true,
            "--x11" => {
                x11 = match value(&mut it, &a)?.as_str() {
                    "off" => X11Mode::Off,
                    "untrusted" => X11Mode::Untrusted,
                    "trusted" => X11Mode::Trusted,
                    other => return Err(format!("--x11 takes off, untrusted or trusted, not {other:?}")),
                }
            }
            "--no-pairing" => pairing = false,
            "--askpass" => askpass = true,
            "--askpass-answer" => {
                let v = value(&mut it, &a)?;
                let (kind, variable) = v.split_once(':').ok_or("--askpass-answer needs <kind>:<variable>")?;
                askpass_answers.push((kind.to_string(), variable.to_string()));
            }
            "--core" => core = Some(PathBuf::from(value(&mut it, &a)?)),
            "--host" => host = Some(value(&mut it, &a)?),
            "--port" => port = value(&mut it, &a)?.parse().map_err(|_| "--port needs a number".to_string())?,
            "--account" => account = Some(value(&mut it, &a)?),
            "--code" => code = Some(value(&mut it, &a)?),
            "--pin" => pin = Some(PathBuf::from(value(&mut it, &a)?)),
            "--connect" => {
                let _ = CONNECT.set(value(&mut it, &a)?);
            }
            "--shell" => {
                shell = Some(match value(&mut it, &a)?.as_str() {
                    "sh" => Shell::Sh,
                    "cmd" => Shell::Cmd,
                    other => return Err(format!("--shell takes sh or cmd, not {other:?}")),
                })
            }
            "--run" => steps.push(Step::Run(value(&mut it, &a)?)),
            "--call" => {
                let command = value(&mut it, &a)?;
                steps.push(Step::Call(command, value(&mut it, &a)?));
            }
            "--events" => steps.push(Step::Events(value(&mut it, &a)?.parse().map_err(|_| "--events needs a number".to_string())?)),
            "--view" => steps.push(Step::View { params: value(&mut it, &a)?, frames: 1, save: None }),
            "--attach" => steps.push(Step::Attach { terminal: value(&mut it, &a)?, history: None, wait: 3 }),
            "--history" | "--wait" => {
                let v = value(&mut it, &a)?;
                let Some(Step::Attach { history, wait, .. }) = steps.last_mut() else { return Err(format!("{a} follows --attach")) };
                let n: u64 = v.parse().map_err(|_| format!("{a} needs a number"))?;
                if a == "--history" {
                    *history = Some(n as u32);
                } else {
                    *wait = n;
                }
            }
            "--frames" | "--save" => {
                let v = value(&mut it, &a)?;
                let Some(Step::View { frames, save, .. }) = steps.last_mut() else { return Err(format!("{a} follows --view")) };
                if a == "--frames" {
                    *frames = v.parse().map_err(|_| "--frames needs a number".to_string())?;
                } else {
                    *save = Some(PathBuf::from(v));
                }
            }
            "--sso-begin" => steps.push(Step::SsoBegin(PathBuf::from(value(&mut it, &a)?))),
            "--sso-complete" => steps.push(Step::SsoComplete(PathBuf::from(value(&mut it, &a)?))),
            "--sso-delegate" => steps.push(Step::SsoDelegate),
            "--target-ssh" => target_destination = Some(value(&mut it, &a)?),
            "--target-option" => target_options.push(value(&mut it, &a)?),
            "--hold" => steps.push(Step::Hold(value(&mut it, &a)?.parse().map_err(|_| "--hold needs seconds".to_string())?)),
            "--answer" => {
                let v = value(&mut it, &a)?;
                let (kind, rest) = v.split_once('=').ok_or("--answer needs <kind>=<choice>[:<variable>]")?;
                let (choice, variable) = match rest.split_once(':') {
                    Some((c, var)) => (c.to_string(), Some(var.to_string())),
                    None => (rest.to_string(), None),
                };
                rules.push(Rule { kind: kind.into(), choice, variable });
            }
            "--web-local" => web_local = Some(PathBuf::from(value(&mut it, &a)?)),
            "--help" | "-h" => return Err(String::new()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let key = key.ok_or("--key is required")?;
    let target = |host: Option<String>, account: Option<String>| -> Result<Target, String> {
        let mut t = Target::new(&host.ok_or("--host is required")?, &account.ok_or("--account is required")?);
        t.port = port;
        Ok(t)
    };
    let link = match link_name.as_deref() {
        Some("local") => Link::Local { core: core.unwrap_or_else(|| PathBuf::from("partnerit-core")), pairing },
        Some("wss-pair") => Link::WssPair { target: target(host, account)?, code: code.ok_or("--code is required")?, pin: pin.ok_or("--pin is required")? },
        Some("wss") => Link::Wss { target: target(host, account)?, pin: pin.ok_or("--pin is required")? },
        Some("ssh") => {
            let askpass = askpass.then_some(Askpass { answers: askpass_answers });
            Link::Ssh { ssh: Ssh { destination: destination.ok_or("--destination is required")?, options, forward_agent, x11 }, pairing, askpass }
        }
        _ => return Err("name the link: local, wss-pair, wss or ssh".into()),
    };
    let target = target_destination.map(|destination| Ssh { destination, options: target_options, forward_agent: false, x11: X11Mode::Off });
    if steps.iter().any(|s| matches!(s, Step::SsoDelegate)) && target.is_none() {
        return Err("--sso-delegate needs --target-ssh".into());
    }
    // The welcome does not name the core's platform. A local core runs on this computer, so it has this platform's
    // interpreter; any other link says it with --shell.
    let shell = shell.unwrap_or(if cfg!(windows) && matches!(link, Link::Local { .. }) { Shell::Cmd } else { Shell::Sh });
    Ok(Script { key, id, link, steps, shell, rules, target, web_local })
}

/// A program named without a directory is looked up on PATH, as a window finds its core.
fn on_path(program: &Path) -> PathBuf {
    if program.components().count() > 1 {
        return program.to_path_buf();
    }
    std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join(program)).find(|c| c.is_file()))
        .unwrap_or_else(|| program.to_path_buf())
}

/// `--connect`: the address WSS links connect to, when it is not the jumphost's name.
static CONNECT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// A TCP connection to `--connect` (port of the target) when given.
async fn connect_to(target: &Target) -> Result<Option<tokio::net::TcpStream>, HandshakeError> {
    match CONNECT.get() {
        None => Ok(None),
        Some(address) => tokio::net::TcpStream::connect((address.as_str(), target.port)).await.map(Some).map_err(HandshakeError::Io),
    }
}

fn refusal(e: &HandshakeError) -> Value {
    json!({"code": e.code(), "message": e.to_string()})
}

fn call_error(e: &CallError) -> Value {
    match e {
        CallError::Api { code, data } => json!({"code": code, "data": data}),
        CallError::Refused { kind, message } => json!({"code": kind, "message": message}),
        CallError::Lost => json!({"code": "link_lost"}),
    }
}

fn raw(v: &Value) -> Box<RawValue> {
    to_raw_value(v).expect("a value serialises")
}

/// The scripted answers: every question is recorded, and one whose kind has a rule is answered at once.
fn answer_questions(window: WindowEnd, mut questions: Questions, rules: Vec<Rule>, seen: Arc<Mutex<Vec<Value>>>, web: Option<Arc<WindowHost>>) {
    tokio::spawn(async move {
        while let Some(event) = questions.recv().await {
            let record = match event {
                QuestionEvent::Asked(q) if web.as_ref().is_some_and(|w| w.on_question(&window, &q)) => json!({"id": q.id, "kind": q.kind, "answered": "by the web host"}),
                QuestionEvent::Asked(q) => match rules.iter().find(|r| r.kind == q.kind) {
                    Some(rule) => {
                        let value = rule.variable.as_deref().and_then(|v| std::env::var(v).ok()).map(Secret::new);
                        let sent = window.answer(&q.id, &rule.choice, value.as_ref()).is_ok();
                        json!({"id": q.id, "kind": q.kind, "answered": rule.choice, "sent": sent})
                    }
                    None => json!({"id": q.id, "kind": q.kind, "answered": null}),
                },
                QuestionEvent::Withdrawn { id } => json!({"id": id, "withdrawn": true}),
            };
            seen.lock().unwrap_or_else(|p| p.into_inner()).push(record);
        }
    });
}

async fn run_in_terminal(window: &WindowEnd, shell: Shell, command: &str) -> Result<Value, Value> {
    // The program waits for a line, so all its output comes after the attach.
    let argv = match shell {
        Shell::Sh => json!(["sh", "-c", format!("read go; {command}")]),
        // The command line of `cmd.exe`.
        Shell::Cmd => json!(["cmd.exe", "/d", "/c", format!("set /p go= & {command}")]),
    };
    let opened = window.call("terminal_open", &raw(&json!({"request": {"argv": argv, "cols": 200, "rows": 50}}))).await.map_err(|e| call_error(&e))?;
    let opened: Value = serde_json::from_str(opened.get()).unwrap_or(Value::Null);
    let id = opened["id"].as_str().ok_or_else(|| json!({"code": "no_terminal_id", "opened": opened}))?.to_string();
    let (_, stream) = window.attach(&raw(&json!({"terminal": id}))).await.map_err(|e| call_error(&e))?;
    // A Windows pseudo-console ends a line at a carriage return.
    let line: &[u8] = match shell {
        Shell::Cmd => b"go\r",
        Shell::Sh => b"go\n",
    };
    stream.sender.write(line).await.map_err(|_| json!({"code": "link_lost"}))?;
    let mut receiver = stream.receiver;
    let mut out = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match receiver.recv().await {
                Some(StreamItem::Data(b)) => out.extend_from_slice(&b),
                Some(StreamItem::Closed(CloseReason::Closed(reason))) => return Ok(reason.unwrap_or(Value::Null)),
                Some(StreamItem::Closed(CloseReason::Lost)) | None => return Err(json!({"code": "link_lost"})),
                Some(_) => {}
            }
        }
    })
    .await;
    let output = String::from_utf8_lossy(&out).into_owned();
    match ended {
        Ok(Ok(reason)) => Ok(json!({"terminal": id, "output": output, "exit_code": reason["exit_code"]})),
        Ok(Err(e)) => Err(json!({"error": e, "output": output})),
        Err(_) => Err(json!({"code": "timeout", "output": output})),
    }
}

/// Attaches to a terminal that already runs and reports what its stream carries for `wait` seconds: the paint first
/// (with `history` rows of history when asked), then what the program prints.
async fn attach(window: &WindowEnd, terminal: &str, history: Option<u32>, wait: u64) -> Result<Value, Value> {
    let mut params = json!({"terminal": terminal});
    if let Some(rows) = history {
        params["history"] = json!(rows);
    }
    let (_, stream) = window.attach(&raw(&params)).await.map_err(|e| call_error(&e))?;
    let mut receiver = stream.receiver;
    let mut out = Vec::new();
    let mut closed = Value::Null;
    let _ = tokio::time::timeout(Duration::from_secs(wait), async {
        loop {
            match receiver.recv().await {
                Some(StreamItem::Data(b)) => out.extend_from_slice(&b),
                Some(StreamItem::Closed(CloseReason::Closed(reason))) => {
                    closed = reason.unwrap_or(Value::Null);
                    return;
                }
                Some(StreamItem::Closed(CloseReason::Lost)) | None => return,
                Some(_) => {}
            }
        }
    })
    .await;
    Ok(json!({"terminal": terminal, "output": String::from_utf8_lossy(&out), "closed": closed}))
}

async fn events(window: &WindowEnd, n: usize) -> Result<Value, Value> {
    let mut rx = window.subscribe().await.map_err(|e| call_error(&e))?;
    let mut names = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while names.len() < n {
            match rx.recv().await {
                Some(EventItem::Event { name, .. }) => names.push(Value::String(name)),
                Some(EventItem::Missed { seq }) => names.push(json!({"missed": seq})),
                Some(EventItem::Closed(_)) | None => return,
            }
        }
    })
    .await;
    let got = names.len();
    rx.close();
    if got >= n {
        Ok(json!({"events": names}))
    } else {
        Err(json!({"code": "too_few_events", "events": names}))
    }
}

async fn view(window: &WindowEnd, params: &str, frames: usize, save: Option<&Path>) -> Result<Value, Value> {
    let params: Value = serde_json::from_str(params).map_err(|e| json!({"code": "bad_view_params", "message": e.to_string()}))?;
    let (result, mut v) = window.view(&raw(&params)).await.map_err(|e| call_error(&e))?;
    if let Some(dir) = save {
        std::fs::create_dir_all(dir).map_err(|e| json!({"code": "save_failed", "message": e.to_string()}))?;
    }
    let (mut binary, mut bytes, mut texts, mut closed) = (0usize, 0usize, Vec::new(), Value::Null);
    let _ = tokio::time::timeout(Duration::from_secs(20), async {
        while binary < frames {
            match v.recv().await {
                Some(ViewItem::Message(ViewMessage::Binary(b))) => {
                    binary += 1;
                    bytes += b.len();
                    if let Some(dir) = save {
                        let _ = std::fs::write(dir.join(format!("frame-{binary:04}.bin")), &b);
                    }
                    v.ack(1);
                }
                Some(ViewItem::Message(ViewMessage::Text(t))) => {
                    if texts.len() < 16 {
                        texts.push(serde_json::from_str::<Value>(&t).unwrap_or(Value::String(t)));
                    }
                }
                Some(ViewItem::Closed(r)) => {
                    closed = json!(format!("{r:?}"));
                    return;
                }
                None => return,
            }
        }
    })
    .await;
    v.close();
    let result: Value = serde_json::from_str(result.get()).unwrap_or(Value::Null);
    let report = json!({"result": result, "frames": binary, "bytes": bytes, "texts": texts, "closed": closed});
    if binary >= frames {
        Ok(report)
    } else {
        Err(report)
    }
}

async fn open(script: &Script, key: &WindowKeyPair) -> Result<(Value, WindowEnd, Questions), Value> {
    let hello = WindowHello { id: &script.id, key, resume: None, desktop: None };
    let describe = |w: &Welcomed, extra: Value| {
        let mut v = json!({
            "transport": w.transport.as_str(),
            "paired": w.paired,
            "core": {"instance": w.core.instance, "host": w.core.host, "account": w.core.account, "version": w.core.version},
            "window_session": w.window_session,
            "outlives_logout": w.outlives_logout,
            "interactive_session": w.interactive_session,
            "x11": w.x11,
        });
        if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
            m.extend(e);
        }
        v
    };
    match &script.link {
        Link::Local { core, pairing } => {
            let program = on_path(core);
            let places = partnerit_link::Places::Account;
            let attached = partnerit_link::attach_or_start(&program, &places, &[], partnerit_link::start::START_TIME_LIMIT)
                .await
                .map_err(|e| json!({"code": "core_not_started", "message": e.to_string()}))?;
            let linked = if *pairing { link_local(&attached.socket, &attached.pairing_dir, &hello, Options::default()).await } else { partnerit_link::link_local_paired_only(&attached.socket, &hello, Options::default()).await };
            let (w, end, q) = linked.map_err(|e| refusal(&e))?;
            Ok((describe(&w, json!({"started": attached.started, "pid": attached.pid})), end, q))
        }
        Link::WssPair { target, code, pin } => {
            let code = PairingCode::parse(code).ok_or_else(|| json!({"code": "bad_code_format"}))?;
            let paired = match connect_to(target).await.map_err(|e| refusal(&e))? {
                Some(stream) => wss::pair_over(stream, target, &code, &hello, Duration::from_secs(120), Options::default()).await,
                None => wss::pair(target, &code, &hello, Options::default()).await,
            };
            let (w, end, q) = paired.map_err(|e| refusal(&e))?;
            let authority = w.authority.clone().ok_or_else(|| json!({"code": "no_authority"}))?;
            std::fs::write(pin, &authority).map_err(|e| json!({"code": "pin_not_written", "message": e.to_string()}))?;
            Ok((describe(&w, json!({"server_name": target.server_name(), "pinned_bytes": authority.len()})), end, q))
        }
        Link::Ssh { ssh, pairing, askpass } => {
            let env = match askpass {
                None => Default::default(),
                Some(a) => {
                    let program = partnerit_ssh::askpass_mode::own_exe().ok_or_else(|| json!({"code": "askpass_unavailable", "message": "this program's executable is unknown"}))?;
                    let cfg = partnerit_ssh::AskpassConfig { dir: askpass_dir(), program: program.to_path_buf(), ask_timeout: Duration::from_secs(60) };
                    let responder = Arc::new(ScriptedAskpass { answers: a.answers.clone() });
                    let service = partnerit_ssh::AskpassService::start(cfg, responder, Arc::new(partnerit_ssh::askpass::NoAskpassObserver))
                        .map_err(|e| json!({"code": "askpass_unavailable", "message": e.to_string()}))?;
                    let launch = service.register("ssh-link", &format!("ssh {}", ssh.destination));
                    let env = launch.env();
                    // The endpoint and the launch serve until the program exits.
                    std::mem::forget(launch);
                    std::mem::forget(service);
                    env
                }
            };
            let spawn = |remote: Remote| {
                let mut c = ssh.command(std::ffi::OsStr::new("ssh"), remote);
                c.envs(&env);
                c
            };
            let x11 = ssh.x11.forwards();
            let linked = if *pairing { process::link(&spawn, &hello, x11, Options::default()).await } else { process::link_paired_only(&spawn, &hello, x11, Options::default()).await };
            let (w, end, q) = linked.map_err(|e| refusal(&e))?;
            Ok((describe(&w, json!({"destination": ssh.destination, "forward_agent": ssh.forward_agent})), end, q))
        }
        Link::Wss { target, pin } => {
            let authority = std::fs::read(pin).map_err(|e| json!({"code": "no_pin", "message": e.to_string()}))?;
            let linked = match connect_to(target).await.map_err(|e| refusal(&e))? {
                Some(stream) => wss::connect_over(stream, target, &authority, &hello, Duration::from_secs(30), Options::default()).await,
                None => wss::connect(target, &authority, &hello, Options::default()).await,
            };
            let (w, end, q) = linked.map_err(|e| refusal(&e))?;
            Ok((describe(&w, json!({"server_name": target.server_name()})), end, q))
        }
    }
}

/// `auth.begin` with the window's key added to the authorization request, as the login view adds it; the URL goes to
/// `file` (mode 0600).
async fn sso_begin(window: &WindowEnd, key: &WindowKeyPair, file: &Path) -> Result<Value, Value> {
    let begun = call_value(window, "auth.begin", json!({})).await?;
    let mut url = url::Url::parse(begun["url"].as_str().unwrap_or_default()).map_err(|e| json!({"code": "bad_authorization_url", "message": e.to_string()}))?;
    let kept: Vec<(String, String)> = url.query_pairs().filter(|(k, _)| k != "window_key").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    url.query_pairs_mut().clear().extend_pairs(kept).append_pair("window_key", &key.public().to_text());
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    // Windows: the file keeps the access list of its directory, a test directory of the account (as `FileStore`).
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let written = o.open(file).and_then(|mut f| io::Write::write_all(&mut f, url.as_str().as_bytes()));
    written.map_err(|e| json!({"code": "file_not_written", "message": e.to_string()}))?;
    Ok(json!({"written": file.display().to_string()}))
}

/// Waits for the redirect the person's browser step left in `file`, completes the login with it and reports the
/// status (it holds no token).
async fn sso_complete(window: &WindowEnd, file: &Path) -> Result<Value, Value> {
    let mut callback = None;
    for _ in 0..240 {
        match std::fs::read_to_string(file) {
            Ok(text) if !text.trim().is_empty() => {
                callback = Some(text.trim().to_string());
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
    let callback = callback.ok_or_else(|| json!({"code": "no_redirect"}))?;
    let _ = std::fs::remove_file(file);
    call_value(window, "auth.complete", json!({ "callback": callback })).await
}

async fn call_value(window: &WindowEnd, command: &str, args: Value) -> Result<Value, Value> {
    let r = window.call(command, &raw(&args)).await.map_err(|e| call_error(&e))?;
    Ok(serde_json::from_str(r.get()).unwrap_or(Value::Null))
}

/// Single sign-on: the link's core is signed in; the target core (a second link, the same window key) is signed in by
/// delegation. Nothing but states is reported; the one-time code stays in this function.
async fn sso_delegate(source: &WindowEnd, key: &WindowKeyPair, script: &Script) -> Result<Value, Value> {
    let ssh = script.target.clone().ok_or_else(|| json!({"code": "no_target"}))?;
    let second = Script { key: script.key.clone(), id: script.id.clone(), link: Link::Ssh { ssh, pairing: true, askpass: None }, steps: Vec::new(), shell: script.shell, rules: Vec::new(), target: None, web_local: None };
    let (_, target, target_questions) = open(&second, key).await.map_err(|e| json!({"code": "target_link_failed", "error": e}))?;
    answer_questions(target.clone(), target_questions, Vec::new(), Arc::new(Mutex::new(Vec::new())), None);
    let result = async {
        let source_device = call_value(source, "auth.status", json!({})).await?["device_id"].as_str().unwrap_or_default().to_string();
        let challenge = call_value(&target, "auth.challenge", json!({})).await?;
        let (target_device, code_challenge) = (challenge["device_id"].as_str().unwrap_or_default().to_string(), challenge["code_challenge"].as_str().unwrap_or_default().to_string());
        if source_device.is_empty() || target_device.is_empty() || code_challenge.is_empty() {
            return Err(json!({"code": "no_device_or_challenge"}));
        }
        let signed_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let signed = key.sign_delegation(&source_device, &target_device, &code_challenge, signed_at);
        let request = json!({ "client_id": target_device, "code_challenge": code_challenge, "window_key": signed.window_key, "signed_at": signed.signed_at, "signature": signed.signature });
        let delegated = call_value(source, "auth.delegate", request).await?;
        let status = call_value(&target, "auth.complete_delegated", json!({ "code": delegated["code"] })).await?;
        // The login record is written when the target's services start.
        let mut ready = false;
        for _ in 0..120 {
            if call_value(&target, "tools_status", Value::Null).await.is_ok_and(|s| s["state"] == "ready") {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let target_status = call_value(&target, "auth.status", json!({})).await?;
        Ok(json!({
            "source_device": source_device,
            "target_device": target_device,
            "target_state": status["state"],
            "target_owner": target_status["owner"],
            "target_services_ready": ready,
        }))
    }
    .await;
    target.close();
    result
}

async fn run(mut script: Script) -> (bool, Value) {
    let rules = std::mem::take(&mut script.rules);
    let key = match WindowKeyPair::load_or_create(&FileStore(script.key.clone())) {
        Ok(k) => k,
        Err(e) => return (false, json!({"ok": false, "error": {"code": "window_key", "message": e.to_string()}})),
    };
    let (link, window, questions) = match open(&script, &key).await {
        Ok(x) => x,
        Err(e) => return (false, json!({"ok": false, "key": key.public().to_text(), "error": e, "askpass": asked()})),
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let web = script.web_local.as_ref().map(|root| {
        let mut o = LocalOptions::new(root);
        o.headless = true;
        o.extra_switches = vec!["--no-sandbox".into()];
        WindowHost::new(o)
    });
    if let Some(w) = &web {
        w.link_up(window.clone());
    }
    answer_questions(window.clone(), questions, rules, seen.clone(), web.clone());
    let mut ok = true;
    let mut steps = Vec::new();
    for step in &script.steps {
        let (name, r) = match step {
            Step::Run(command) => ("run", run_in_terminal(&window, script.shell, command).await),
            Step::Call(command, args) => {
                let args: Value = serde_json::from_str(args).unwrap_or(Value::Null);
                let r = window.call(command, &raw(&args)).await.map(|r| serde_json::from_str::<Value>(r.get()).unwrap_or(Value::Null)).map_err(|e| call_error(&e));
                ("call", r.map(|result| json!({"command": command, "result": result})))
            }
            Step::Events(n) => ("events", events(&window, *n).await),
            Step::Attach { terminal, history, wait } => ("attach", attach(&window, terminal, *history, *wait).await),
            Step::View { params, frames, save } => ("view", view(&window, params, *frames, save.as_deref()).await),
            Step::SsoBegin(file) => ("sso-begin", sso_begin(&window, &key, file).await),
            Step::SsoComplete(file) => ("sso-complete", sso_complete(&window, file).await),
            Step::SsoDelegate => ("sso-delegate", sso_delegate(&window, &key, &script).await),
            Step::Hold(seconds) => {
                tokio::time::sleep(Duration::from_secs(*seconds)).await;
                ("hold", if window.is_closed() { Err(json!({"code": "link_lost"})) } else { Ok(json!({"seconds": seconds})) })
            }
        };
        match r {
            Ok(v) => steps.push(json!({"step": name, "ok": true, "result": v})),
            Err(e) => {
                ok = false;
                steps.push(json!({"step": name, "ok": false, "error": e}));
                break;
            }
        }
    }
    window.close();
    if let Some(w) = &web {
        w.close_all();
    }
    let questions = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    (ok, json!({"ok": ok, "key": key.public().to_text(), "link": link, "steps": steps, "questions": questions, "askpass": asked()}))
}

fn main() {
    // First: `ssh` runs this program as its `SSH_ASKPASS` (`--askpass`), with the askpass selector in the environment,
    // as the core runs itself. With the selector this never returns.
    partnerit_ssh::askpass_mode::run_if_selected();
    let _ = partnerit_ssh::askpass_mode::own_exe();
    let script = match parse(std::env::args().skip(1).collect()) {
        Ok(s) => s,
        Err(e) if e.is_empty() => {
            print!("{USAGE}");
            return;
        }
        Err(e) => {
            eprintln!("partnerit-test-window: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime");
    let (ok, report) = rt.block_on(run(script));
    let _ = std::fs::remove_dir_all(askpass_dir());
    println!("{report}");
    std::process::exit(if ok { 0 } else { 1 });
}
