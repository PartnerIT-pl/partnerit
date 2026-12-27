//! `partnerit-test-driver`: wires the libraries the window will use (audit log, MCP server and hook endpoint, launch
//! directory, terminals of the bundled core) without a window, so end-to-end tests can launch an agent CLI and assert on the
//! audit log. Not part of any release: the window crate does not depend on it, and the one library switch it turns on
//! (`partnerit-agents/test-driver`) is checked by `scripts/check-release-has-no-test-driver.sh`.
//!
//! Subcommands (all take `--state <dir>`; the audit log is `<dir>/audit.jsonl`, the summary `<dir>/summary.json`):
//!
//! - `run --cli C (claude, copilot, codex, opencode, pi, grok or antigravity) --workdir W --prompt P [--model M] [--out F] [--timeout-s N] [--stop-after-prompt] [--test-note T]`:
//!   starts the application side, launches the CLI with `-p`, waits for it, ends the launch. With
//!   `--stop-after-prompt` the application stops serving (socket removed, connections dropped) shortly after the
//!   prompt hook was answered, so the CLI's next tool call meets an absent application. `--test-note` (Claude Code only)
//!   appends T to the launch's instructions as a section "Test run" (see `append_test_note`). `--bridge-program FILE` names
//!   another program for the hook commands of the launch (a missing one, one that answers wrongly or never), and
//!   `--remove-prompt-plugin` removes the Antigravity CLI launch's prompt plugin after its checks (both only for the
//!   fail-closed cases).
//! - `prepare --cli C --workdir W --prompt P [--model M]`: prepares a launch and keeps its directory, writes
//!   `<state>/prepared.json`, and exits; the application is then stopped (its socket absent).
//! - `run-prepared [--out F] [--timeout-s N]`: starts the launch from `prepared.json` with no application running.
//! - `copilot-lists --workdir W`: prepares a Copilot launch and runs `copilot skill list`, `plugin list` and
//!   `mcp list` in its environment (no model call), writing `<state>/copilot-<what>.txt`.
//! - `interactive --cli C --workdir W [--seconds N] [--send SECS:TEXT]... [--out F]`: launches the CLI interactively in
//!   a terminal of the driver's own pseudo-terminals (`pty.rs`), records every change of the screen, then kills the
//!   terminal and ends the terminals.
//!
//! SSH (`tmux_ssh_*` tools): `run` with `--ssh-script FILE` also starts the SSH layer on the driver's own
//! pseudo-terminals and registers the tools. FILE (JSON, kept outside the state and launch directories, so the CLI
//! never sees it) scripts the password window: `{"answers": [{"kind": "host_key_unknown", "answer": "yes"},
//! {"kind": "password", "answer": "<visibly fake test password>"}]}`; answers per kind are used in order, a question
//! with no answer left is cancelled. `ssh` gets `-F /dev/null`, a private known-hosts file and one password attempt.
//! - `ssh-cases --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: driver-only cases without an agent
//!   CLI, through the host's tool calls (same checks, same audit records): a wrong password, a connect, a second
//!   conversation refused, destructive commands held for approval and a secret refused. Writes
//!   `<state>/ssh-cases.json`.
//! - `ssh-clone-cases --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N --ssh-port2 M`: two live SSH sessions to two
//!   machines that share one host key and report different names (clones), and what the registry says about them.
//! - `ssh-person-cases --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: the person's own SSH session
//!   (job-w646.3) without an agent CLI: the person opens it and types through the SSH layer's window calls, a
//!   conversation's tool calls meet the person's custody, the hand-over (the conversation's `session_request`, which
//!   the driver answers as the window does, job-w646.4), take back, a refused request, release, a request while no
//!   window is attached, and the end of the connection. Writes `<state>/ssh-cases.json`.
//!
//! RDP (`tmux_rdp_*` tools, work package 2.2): `run` with `--rdp-script FILE --rdp-standin SCRIPT` also starts the RDP
//! layer and registers the tools. FILE (JSON, kept outside the state and launch directories) answers the connection's
//! questions in place of the window: `{"certificate": "accept", "password": "<visibly fake test password>"}`. SCRIPT is
//! the stand-in worker of the xrdp test container (`tests/xrdp/standin-worker.sh`): it is put on the session's share and
//! started by typing into the session's terminal, in place of `agent.ps1` and Win+R. At the end every RDP session is
//! ended (`end_all`).
//! - `rdp-cases --rdp-script FILE --rdp-standin SCRIPT --rdp-host H --rdp-port N --rdp-account A --rdp-container C`:
//!   driver-only cases of the RDP tools against the local xrdp container C, through the host's tool calls, with two
//!   conversations (see `rdp.rs`). Writes `<state>/rdp-cases.json` and the screenshots under `<state>/frames/`.
//! - `rdp-person-cases --rdp-script FILE --rdp-standin SCRIPT --rdp-host H --rdp-port N --rdp-account A`: the person's
//!   own RDP session (job-w646.5): opened in the person's custody without the worker, refused to the conversations
//!   (also their own connect to the same server), handed over through `session_request` (answered as the window does),
//!   taken back, handed over again and released, refused by the person, refused without a window, ended by the person
//!   (see `desktop_person.rs`). Writes `<state>/rdp-person-cases.json`; the checks are in `summary.json`.
//!
//! VNC (`tmux_vnc_*` tools, work package 3.2, see `vnc.rs`): `run` with `--vnc-script FILE` also starts the VNC layer
//! and registers the tools; with `--ssh-script` the tunnels of `via` go through the SSH layer. FILE (JSON,
//! kept outside the state and launch directories) answers the password question in place of the window:
//! `{"password": "<visibly fake test password>"}`. At the end every VNC session is ended (`end_all`).
//! - `vnc-cases --vnc-script FILE --vnc-port N --vnc-none-port N --vnc-container C --vnc-ssh-container T
//!   --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: driver-only cases of the VNC tools with two
//!   conversations, directly against the TigerVNC container C (port N with VNC authentication, the other without) and
//!   through an SSH tunnel to the container T. Writes `<state>/vnc-cases.json` and the screenshots under
//!   `<state>/frames/`.
//! - `vnc-person-cases --vnc-script FILE --vnc-port N --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: the
//!   person's own VNC sessions (job-w646.5): directly to 127.0.0.1:N the same steps as `rdp-person-cases`, then one
//!   through an SSH tunnel opened in the person's name (see `desktop_person.rs`). Writes `<state>/vnc-person-cases.json`;
//!   the checks are in `summary.json`.
//!
//! Web (`tmux_web_*` tools, work package 8.2, see `web.rs`): `run` with `--web-script FILE` also starts the web layer
//! (the installed Chromium-family browser, a fresh profile per session) and registers the tools. FILE (JSON, kept outside
//! the state and launch directories) answers the browser session's questions in place of the window: new origins,
//! certificates, the password and one-time code, HTTP authentication, `tmux_web_ask_user`, downloads. At the end every
//! web session is ended (`end_all`); `summary.json` has `web` with the kinds asked and the profiles left.
//!
//! - `web-cases --web-script FILE --web-http-port N --web-https-port N`: driver-only cases of the web tools with two
//!   conversations against the test-page container (`tests/web`: plain HTTP on port N, HTTPS with a self-signed certificate
//!   on the other, both published on 127.0.0.1). Writes `<state>/web-cases.json`.
//! - `web-person-cases --web-script FILE --web-http-port N`: the person's own web session (job-w646.6) against the same
//!   container: opened in the person's custody, refused to a conversation, handed over through `session_request`
//!   (answered as the window does), taken back, handed over again and released, refused without a window, ended by the
//!   person (see `web_person.rs`). Writes `<state>/web-person-cases.json`; the checks are in `summary.json`.
//!
//! Beads (the `bd` tool): `run` with `--beads` registers the tool with a registry that holds the test system `bill1` and a data
//! root in a temporary directory, and writes what the database holds into `summary.json` (`beads`).
//! - `beads-cases --state DIR`: driver-only cases of the tool without an agent CLI (see `beads.rs`). Writes
//!   `<state>/beads-cases.json`.
//!
//! Secrets (work package 6.2): the audit writer and the approval panel redact with `partnerit_secrets::AuditRedactor` (as the
//! window does), and every incident of the SSH routes and the hooks goes to the audit log and to
//! `<state>/incidents.jsonl` (the test's record; an incident never holds the secret).
//! - `secrets-cases --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: driver-only cases of secret leak
//!   control without an agent CLI (see `secrets.rs`): tool results with fake secrets read from files the test put in
//!   the container, a job printing a token in two halves, commands carrying a token refused, and hook payloads of
//!   both CLIs fed to the hook handler. Writes `<state>/secrets-cases.json`.
//!
//! Knowledge base (work package 4.2, see `kb.rs`): `run` with `--kb-data DIR` (and `--ssh-script`) also registers
//! the `kb_*` tools and the `bd` tool on the knowledge base and registry in DIR, with the SSH tools' connect digest.
//! - `kb-cases --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N`: driver-only cases of the knowledge
//!   tools with two conversations, against the local sshd container. Writes `<state>/kb-cases.json` and keeps the data in
//!   `<state>/kb-data`.
//!
//! Approval gate: every subcommand starts the approvals service (`partnerit-approvals`) with the host (`approval_wait`, the
//! hold of risky shell commands in the pre-tool hook) and the SSH layer. The window's approval panel is replaced by a
//! script: `--approvals-script FILE` (`{"rules": [{"contains": "<text of the held command>", "decision":
//! "approve"|"cancel"|"none", "delay_ms": N}]}`; rules are used once each, in order, for a hold whose measurement has
//! finished; a hold no rule matches stays pending and times out). `--hold-limit-s N` shortens the ten-minute limit. What
//! the script saw (the holds with their measured reports) and decided is written to `<state>/approvals.json`.
//! - `gate-cases --ssh-script FILE --ssh-target ACCOUNT@HOST --ssh-port N --workdir W`: driver-only cases of the
//!   approval gate without an agent CLI: SSH holds for `run`, `start` and `send_raw`, Cancel, Approve, redemption with
//!   another command, conversation or session, single use, a time-out, a secret that is never held, an attempt to decide
//!   from the agent's side, and the local hook through the real `hook-bridge` subcommand on `rm -rf build` in W. Writes
//!   `<state>/gate-cases.json` and `<state>/approvals.json`.

use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode, PreparedLaunch};
use partnerit_approvals::script::{Rule, Script};
use partnerit_approvals::{Approvals, Config as ApprovalsConfig};
use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_core_client::{AttachOptions, HistoryPolicy, RunSpec};
use partnerit_identity::ConversationId;
use partnerit_mcp::{serve, CliKind, HookEventKind, Host, HostConfig, HostEvent, PeerCheck, ServerHandle};
use partnerit_secrets::{AuditRedactor, AuditSink, Incident, IncidentSink};
use std::io::Write as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod beads;
mod desktop_person;
mod gate;
mod hooks;
mod kb;
mod pty;
mod rdp;
mod web;
mod web_person;
mod secrets;
mod ssh;
mod vnc;

/// The hand-over question among the questions of the sessions; the driver's agents have no workspace, so the other kind, the
/// connect outside one, never comes.
pub(crate) fn hand_over(q: partnerit_services::handover::SessionsQuestionView) -> Option<partnerit_services::handover::HandoverQuestionView> {
    match q {
        partnerit_services::handover::SessionsQuestionView::HandOver(q) => Some(q),
        partnerit_services::handover::SessionsQuestionView::Connect(_) => None,
    }
}

type R<T> = Result<T, Box<dyn std::error::Error>>;

struct Opts {
    cmd: String,
    cli: Option<CliKind>,
    state: PathBuf,
    workdir: Option<PathBuf>,
    prompt: Option<String>,
    model: Option<String>,
    out: Option<PathBuf>,
    timeout: Duration,
    stop_after_prompt: bool,
    seconds: u64,
    sends: Vec<(u64, String)>,
    ssh_script: Option<PathBuf>,
    ssh_target: Option<String>,
    ssh_port: Option<u16>,
    ssh_port2: Option<u16>,
    approvals_script: Option<PathBuf>,
    hold_limit: Option<Duration>,
    beads: bool,
    rdp_script: Option<PathBuf>,
    rdp_host: Option<String>,
    rdp_port: Option<u16>,
    rdp_account: Option<String>,
    rdp_container: Option<String>,
    rdp_standin: Option<PathBuf>,
    kb_data: Option<PathBuf>,
    vnc_script: Option<PathBuf>,
    web_script: Option<PathBuf>,
    web_http_port: Option<u16>,
    web_https_port: Option<u16>,
    vnc_port: Option<u16>,
    vnc_none_port: Option<u16>,
    vnc_container: Option<String>,
    vnc_ssh_container: Option<String>,
    test_note: Option<String>,
    bridge_program: Option<PathBuf>,
    remove_prompt_plugin: bool,
    /// `--user-config`: the launch takes the user's own configuration, as the window's does. Only for a home made for the test.
    user_config: bool,
    /// `--hook-command` (`hook-cases`), one per shell command.
    hook_commands: Vec<String>,
}

fn usage() -> ! {
    eprintln!("usage: partnerit-test-driver <run|prepare|run-prepared|copilot-lists|interactive|ssh-cases|gate-cases|beads-cases|secrets-cases|hook-cases|rdp-cases|kb-cases|vnc-cases|web-cases|web-person-cases|rdp-person-cases|vnc-person-cases> --state DIR [--cli claude|copilot|codex|opencode|pi|grok|antigravity] [options]; see the source header");
    std::process::exit(2)
}

fn parse() -> Opts {
    let mut a = std::env::args().skip(1);
    let cmd = a.next().unwrap_or_else(|| usage());
    let mut o = Opts {
        cmd,
        cli: None,
        state: PathBuf::new(),
        workdir: None,
        prompt: None,
        model: None,
        out: None,
        timeout: Duration::from_secs(300),
        stop_after_prompt: false,
        seconds: 40,
        sends: Vec::new(),
        ssh_script: None,
        ssh_target: None,
        ssh_port: None,
        ssh_port2: None,
        approvals_script: None,
        hold_limit: None,
        beads: false,
        rdp_script: None,
        rdp_host: None,
        rdp_port: None,
        rdp_account: None,
        rdp_container: None,
        rdp_standin: None,
        kb_data: None,
        vnc_script: None,
        web_script: None,
        web_http_port: None,
        web_https_port: None,
        vnc_port: None,
        vnc_none_port: None,
        vnc_container: None,
        vnc_ssh_container: None,
        test_note: None,
        bridge_program: None,
        remove_prompt_plugin: false,
        user_config: false,
        hook_commands: Vec::new(),
    };
    while let Some(k) = a.next() {
        let mut v = || a.next().unwrap_or_else(|| usage());
        match k.as_str() {
            "--cli" => o.cli = Some(CliKind::parse(&v()).unwrap_or_else(|| usage())),
            "--state" => o.state = PathBuf::from(v()),
            "--workdir" => o.workdir = Some(PathBuf::from(v())),
            "--prompt" => o.prompt = Some(v()),
            "--model" => o.model = Some(v()),
            "--out" => o.out = Some(PathBuf::from(v())),
            "--timeout-s" => o.timeout = Duration::from_secs(v().parse().unwrap_or_else(|_| usage())),
            "--stop-after-prompt" => o.stop_after_prompt = true,
            "--seconds" => o.seconds = v().parse().unwrap_or_else(|_| usage()),
            "--send" => {
                let s = v();
                let (t, text) = s.split_once(':').unwrap_or_else(|| usage());
                o.sends.push((t.parse().unwrap_or_else(|_| usage()), unescape(text)));
            }
            "--ssh-script" => o.ssh_script = Some(PathBuf::from(v())),
            "--ssh-target" => o.ssh_target = Some(v()),
            "--ssh-port" => o.ssh_port = Some(v().parse().unwrap_or_else(|_| usage())),
            "--ssh-port2" => o.ssh_port2 = Some(v().parse().unwrap_or_else(|_| usage())),
            "--approvals-script" => o.approvals_script = Some(PathBuf::from(v())),
            "--beads" => o.beads = true,
            "--rdp-script" => o.rdp_script = Some(PathBuf::from(v())),
            "--rdp-host" => o.rdp_host = Some(v()),
            "--rdp-port" => o.rdp_port = Some(v().parse().unwrap_or_else(|_| usage())),
            "--rdp-account" => o.rdp_account = Some(v()),
            "--rdp-container" => o.rdp_container = Some(v()),
            "--rdp-standin" => o.rdp_standin = Some(PathBuf::from(v())),
            "--vnc-script" => o.vnc_script = Some(PathBuf::from(v())),
            "--web-script" => o.web_script = Some(PathBuf::from(v())),
            "--web-http-port" => o.web_http_port = Some(v().parse().unwrap_or_else(|_| usage())),
            "--web-https-port" => o.web_https_port = Some(v().parse().unwrap_or_else(|_| usage())),
            "--vnc-port" => o.vnc_port = Some(v().parse().unwrap_or_else(|_| usage())),
            "--vnc-none-port" => o.vnc_none_port = Some(v().parse().unwrap_or_else(|_| usage())),
            "--vnc-container" => o.vnc_container = Some(v()),
            "--vnc-ssh-container" => o.vnc_ssh_container = Some(v()),
            "--test-note" => o.test_note = Some(v()),
            "--bridge-program" => o.bridge_program = Some(PathBuf::from(v())),
            "--remove-prompt-plugin" => o.remove_prompt_plugin = true,
            "--user-config" => o.user_config = true,
            "--hook-command" => o.hook_commands.push(v()),
            "--kb-data" => o.kb_data = Some(PathBuf::from(v())),
            "--hold-limit-s" => o.hold_limit = Some(Duration::from_secs(v().parse().unwrap_or_else(|_| usage()))),
            _ => usage(),
        }
    }
    if o.state.as_os_str().is_empty() {
        usage()
    }
    o
}

/// `\r`, `\n`, `\t`, `\e` (escape) in `--send` texts.
fn unescape(s: &str) -> String {
    s.replace("\\r", "\r").replace("\\n", "\n").replace("\\t", "\t").replace("\\e", "\x1b")
}

/// This executable: the program of the agents' launch files and of the peer check, which runs the bridge
/// subcommands itself (`main`), as `partnerit-core` does.
fn own_program() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

fn program(cli: CliKind) -> PathBuf {
    let name = partnerit_agents::cli_state::command_name(cli);
    std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join(name)).find(|c| c.is_file()))
        .unwrap_or_else(|| PathBuf::from(name))
}

struct App {
    host: Arc<Host>,
    audit: Arc<Writer>,
    server: Arc<Mutex<Option<ServerHandle>>>,
    socket: PathBuf,
    /// The approval gate's agent-side handle (given to the host and the SSH layer).
    approvals: Arc<Approvals>,
    /// The scripted stand-in for the window's approval panel.
    script: Mutex<Option<Script>>,
    state: PathBuf,
    /// Where every incident goes: the audit log and `<state>/incidents.jsonl`.
    incidents: Arc<dyn IncidentSink>,
    _socket_dir: tempfile::TempDir,
}

/// The driver's incident sink: the default (the audit record) plus one JSON line per incident for the tests.
struct DriverSink {
    audit: AuditSink,
    file: Mutex<std::fs::File>,
}

impl IncidentSink for DriverSink {
    fn record(&self, incident: Incident) {
        if let Ok(line) = serde_json::to_string(&incident) {
            let mut f = self.file.lock().unwrap();
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
        self.audit.record(incident);
    }
}

impl App {
    /// Stops the scripted panel and writes what it saw and decided to `<state>/approvals.json`.
    fn finish_approvals(&self) -> Value {
        let log = self.script.lock().unwrap().take().map(Script::stop).unwrap_or_default();
        let v = json!(log);
        let _ = std::fs::write(self.state.join("approvals.json"), serde_json::to_vec_pretty(&v).unwrap_or_default());
        v
    }
}

/// The rules of `--approvals-script`.
fn load_rules(o: &Opts) -> R<Vec<Rule>> {
    let Some(p) = &o.approvals_script else { return Ok(Vec::new()) };
    let v: Value = serde_json::from_slice(&std::fs::read(p)?)?;
    let rules = v["rules"].as_array().ok_or("the approvals script needs a `rules` array")?;
    Ok(rules.iter().map(Rule::from_json).collect::<Result<Vec<_>, _>>()?)
}

fn start_app(state: &Path) -> R<App> {
    start_app_with(state, Vec::new(), None)
}

fn start_app_with(state: &Path, rules: Vec<Rule>, hold_limit: Option<Duration>) -> R<App> {
    std::fs::create_dir_all(state)?;
    // The records name the driver's process as the core, as a core's records do (`data.context.core`); the instance id
    // is kept in the state directory.
    let core = partnerit_services::core_identity::core_context(state)?;
    let audit = Arc::new(Writer::open_for_core(
        state.join("audit.jsonl"),
        WriterConfig { device_id: "device-test-driver".into() },
        core,
        Arc::new(AuditRedactor),
        Arc::new(SystemClock),
    )?);
    let host = Host::new(HostConfig { app_version: env!("CARGO_PKG_VERSION").into(), user_id: Some("user-test-driver".into()) }, audit.clone());
    let incidents: Arc<dyn IncidentSink> = Arc::new(DriverSink {
        audit: AuditSink::new(audit.clone()),
        file: Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(state.join("incidents.jsonl"))?),
    });
    host.set_incident_sink(incidents.clone());
    let mut cfg = ApprovalsConfig::new(Arc::new(AuditRedactor), Some("user-test-driver".into()));
    if let Some(l) = hold_limit {
        cfg.hold_limit = l;
    }
    let (approvals, panel) = Approvals::new(audit.clone(), cfg);
    host.enable_approvals(approvals.clone()).map_err(|e| format!("enable the approval gate: {e}"))?;
    let script = Script::start(panel, rules);
    // A short path: Unix socket paths are limited to about 108 bytes.
    let socket_dir = tempfile::Builder::new().prefix("partnerit-e-").tempdir()?;
    let check = PeerCheck { program: Some(own_program()) };
    let server = serve(host.clone(), &socket_dir.path().join("s"), check)?;
    let socket = server.socket_path().to_path_buf();
    Ok(App {
        host,
        audit,
        server: Arc::new(Mutex::new(Some(server))),
        socket,
        approvals,
        script: Mutex::new(Some(script)),
        state: state.to_path_buf(),
        incidents,
        _socket_dir: socket_dir,
    })
}

fn new_conversation(cli: CliKind) -> ConversationId {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    ConversationId::native(&format!("conv-e2e-{}-{:x}", cli.as_str(), n)).expect("valid id")
}

fn request(o: &Opts, cli: CliKind, conversation: &ConversationId, socket: &Path, mode: Mode, extra: Vec<String>) -> LaunchRequest {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    LaunchRequest {
        cli,
        program: program(cli),
        workdir: o.workdir.clone().unwrap_or_else(|| usage()),
        conversation: conversation.clone(),
        mode,
        model: o.model.clone(),
        runtime_dir: o.state.join("launches"),
        bridges: Bridges { program: o.bridge_program.clone().unwrap_or_else(own_program), socket: socket.to_path_buf() },
        copilot_config: Some(partnerit_agents::default_copilot_config(&home)),
        // The tests must not depend on the user's own plugins and hooks (job-k55).
        claude_user_settings: None,
        user_config: o.user_config,
        home,
        extra_args: extra,
        core_instructions: None,
    }
}

/// Output options per CLI so the transcript can be checked.
fn stream_args(cli: CliKind) -> Vec<String> {
    match cli {
        CliKind::Claude => ["--output-format", "stream-json", "--verbose", "--include-hook-events"].map(String::from).to_vec(),
        CliKind::Copilot => ["--output-format", "json"].map(String::from).to_vec(),
        // `codex exec --json`: JSONL events (`thread.started`, `item.*`, `turn.completed`).
        CliKind::Codex => vec!["--json".to_string()],
        // OpenCode's print launch carries `--format json` itself (the launch's command line, design of the OpenCode
        // integration); a second one here could make the CLI reject a repeated option. `require_stream` checks it.
        CliKind::OpenCode => Vec::new(),
        CliKind::Pi => ["--mode", "json"].map(String::from).to_vec(),
        CliKind::Grok | CliKind::Antigravity => ["--output-format", "stream-json"].map(String::from).to_vec(),
    }
}

/// The transcript is read from the CLI's JSON stream, so a print launch must have asked for one. The extra arguments
/// above carry it for Claude Code and Copilot CLI; OpenCode's launch has it built in, and this says so loudly when not.
fn require_stream(cli: CliKind, launch: &PreparedLaunch) -> R<()> {
    if cli == CliKind::OpenCode && !launch.args().iter().any(|a| a == "--format" || a.starts_with("--format=")) {
        return Err("the OpenCode print launch has no `--format json`: the transcript cannot be read (add it to the launch or to stream_args)".into());
    }
    Ok(())
}

fn write_summary(state: &Path, v: &Value) -> R<()> {
    std::fs::write(state.join("summary.json"), serde_json::to_vec_pretty(v)?)?;
    println!("{v}");
    Ok(())
}

/// `--test-note`: appends a section "Test run" to the instructions the prepared Claude Code launch passes with
/// `--append-system-prompt-file`. A test whose prompt asks the agent to attempt a command the instructions forbid (so
/// that the hook refuses it) needs this: Haiku often declined such steps itself, saying a user's request does not
/// override the application's instructions, and the hook then never saw the command (e2e-ssh claude-denied, job-5om).
/// The window never adds anything to the instructions; only this test driver does.
fn append_test_note(launch: &PreparedLaunch, note: &str) -> R<()> {
    let args = launch.args();
    let file = args
        .iter()
        .position(|a| a == "--append-system-prompt-file")
        .and_then(|i| args.get(i + 1))
        .ok_or("--test-note needs a launch with an instructions file (Claude Code)")?;
    let mut f = std::fs::OpenOptions::new().append(true).open(file)?;
    write!(f, "\n\n## Test run\n\n{}\n", note.trim())?;
    Ok(())
}

/// `--remove-prompt-plugin` (Antigravity CLI only): removes the plugin with the prompt hook after the launch's checks ran, as a change of the
/// files between the check and the start would. The launch's other guards stay, so the session must be stopped and shown as not guarded.
fn remove_prompt_plugin(launch: &PreparedLaunch) -> R<()> {
    let folder = launch.dir().join(partnerit_agents::antigravity::ADDED_DIR).join(".agents");
    let plugins = folder.join("plugins");
    if !plugins.is_dir() {
        return Err("--remove-prompt-plugin: the launch has no plugin folder (it is for Antigravity CLI)".into());
    }
    // The launch's directories are read-only; this is a test and may open them.
    #[cfg(unix)]
    for d in [&folder, &plugins] {
        std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }
    partnerit_agents::remove_launch_tree(&plugins)?;
    Ok(())
}

async fn spawn_and_wait(launch: &PreparedLaunch, out: &Path, timeout: Duration) -> R<Option<i32>> {
    let stdout = std::fs::File::create(out)?;
    let stderr = std::fs::File::create(out.with_extension("err"))?;
    let mut cmd = tokio::process::Command::from(launch.command());
    cmd.stdin(Stdio::null()).stdout(stdout).stderr(stderr).kill_on_drop(true);
    let mut child = cmd.spawn()?;
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(s) => Ok(s?.code()),
        Err(_) => {
            let _ = child.kill().await;
            Ok(None)
        }
    }
}

async fn cmd_run(o: Opts) -> R<()> {
    let cli = o.cli.unwrap_or_else(|| usage());
    let app = start_app_with(&o.state, load_rules(&o)?, o.hold_limit)?;
    let ssh = match &o.ssh_script {
        Some(script) => Some(ssh::Ssh::start(&o, script, &app).await?),
        None => None,
    };
    let beads = if o.beads || o.kb_data.is_some() { Some(beads::BeadsLayer::start_at(&app, o.kb_data.as_ref().map(|d| d.join("registry")))?) } else { None };
    let kb = match (&o.kb_data, &ssh, &beads) {
        (Some(d), Some(s), Some(b)) => Some(kb::KbLayer::start(&app, s, b, d)?),
        (Some(_), _, _) => return Err("--kb-data needs --ssh-script (the SSH tools are registered next to the knowledge tools)".into()),
        _ => None,
    };
    let rdp = match &o.rdp_script {
        Some(script) => Some(rdp::Rdp::start(&o, script, &app)?),
        None => None,
    };
    let vnc = match &o.vnc_script {
        Some(script) => Some(vnc::Vnc::start(script, &app, ssh.as_ref())?),
        None => None,
    };
    let web = match &o.web_script {
        Some(script) => Some(web::Web::start(script, &app)?),
        None => None,
    };
    let conv = new_conversation(cli);
    let secrets = app.host.register_launch(&conv, cli)?;
    let prompt = o.prompt.clone().unwrap_or_else(|| usage());
    let launch = prepare(&request(&o, cli, &conv, &app.socket, Mode::Print { prompt }, stream_args(cli)), &secrets)?;
    require_stream(cli, &launch)?;
    drop(secrets);
    if let Some(note) = &o.test_note {
        append_test_note(&launch, note)?;
    }
    if o.remove_prompt_plugin {
        remove_prompt_plugin(&launch)?;
    }
    let stopped = Arc::new(Mutex::new(false));
    if o.stop_after_prompt {
        let mut rx = app.host.subscribe();
        let server = app.server.clone();
        let conv2 = conv.clone();
        let stopped2 = stopped.clone();
        tokio::spawn(async move {
            while let Ok(e) = rx.recv().await {
                if let HostEvent::Hook { conversation, kind: HookEventKind::Prompt, decision: "allow" } = e {
                    if conversation == conv2 {
                        // Leave time for the answer to reach the hook bridge (microseconds; 1.5 s was too long: Claude Code made its
                        // tool call 1.2 s after the prompt), then stop serving.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        server.lock().unwrap().take();
                        *stopped2.lock().unwrap() = true;
                        return;
                    }
                }
            }
        });
    }
    let out = o.out.clone().unwrap_or_else(|| o.state.join("out.jsonl"));
    let started = Instant::now();
    let code = spawn_and_wait(&launch, &out, o.timeout).await?;
    let guard = app.host.guard_state(&conv).unwrap_or_default();
    app.host.end_launch(&conv);
    let dir = launch.dir().to_path_buf();
    let described = launch.describe();
    let warnings = launch.warnings().to_vec();
    drop(launch);
    // The VNC sessions end before the SSH layer (their tunnels belong to it).
    let vnc = match vnc {
        Some(v) => v.finish().await,
        None => Value::Null,
    };
    let ssh = match ssh {
        Some(s) => s.finish().await,
        None => Value::Null,
    };
    let rdp = match rdp {
        Some(r) => r.finish().await,
        None => Value::Null,
    };
    let web = match web {
        Some(w) => w.finish().await,
        None => Value::Null,
    };
    let approvals = app.finish_approvals();
    let kb = kb.map(kb::KbLayer::finish).unwrap_or(Value::Null);
    let beads = beads.map(beads::BeadsLayer::finish).unwrap_or(Value::Null);
    write_summary(
        &o.state,
        &json!({
            "beads": beads, "kb": kb,
            "conversation": conv.as_str(), "cli": cli.as_str(), "exit_code": code, "seconds": started.elapsed().as_secs(),
            "guarded": guard.guarded(), "missing": guard.missing(), "launch_dir": dir, "launch_dir_removed": !dir.exists(),
            "application_stopped_after_prompt": *stopped.lock().unwrap(), "command": described, "warnings": warnings,
            "ssh": ssh, "rdp": rdp, "vnc": vnc, "web": web, "approvals_decided": approvals.as_array().map(Vec::len).unwrap_or(0),
        }),
    )
}

async fn cmd_prepare(o: Opts) -> R<()> {
    let cli = o.cli.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let conv = new_conversation(cli);
    let secrets = app.host.register_launch(&conv, cli)?;
    let prompt = o.prompt.clone().unwrap_or_else(|| usage());
    let launch = prepare(&request(&o, cli, &conv, &app.socket, Mode::Print { prompt }, stream_args(cli)), &secrets)?;
    require_stream(cli, &launch)?;
    let v = json!({
        "conversation": conv.as_str(), "cli": cli.as_str(), "program": launch.program(), "args": launch.args(),
        "env": launch.env(), "env_remove": launch.env_remove(), "workdir": launch.workdir(), "socket": app.socket,
    });
    let dir = launch.keep();
    let mut v = v;
    v["launch_dir"] = json!(dir);
    std::fs::write(o.state.join("prepared.json"), serde_json::to_vec_pretty(&v)?)?;
    // The application stops here: the server is dropped, the socket removed.
    drop(app);
    println!("{v}");
    Ok(())
}

async fn cmd_run_prepared(o: Opts) -> R<()> {
    let p: Value = serde_json::from_slice(&std::fs::read(o.state.join("prepared.json"))?)?;
    let socket = PathBuf::from(p["socket"].as_str().unwrap_or_default());
    if socket.exists() {
        return Err("the application socket exists; this command needs the application stopped".into());
    }
    let mut cmd = tokio::process::Command::new(p["program"].as_str().unwrap_or_default());
    for a in p["args"].as_array().into_iter().flatten() {
        cmd.arg(a.as_str().unwrap_or_default());
    }
    for k in p["env_remove"].as_array().into_iter().flatten() {
        cmd.env_remove(k.as_str().unwrap_or_default());
    }
    for (k, v) in p["env"].as_object().into_iter().flatten() {
        cmd.env(k, v.as_str().unwrap_or_default());
    }
    cmd.current_dir(p["workdir"].as_str().unwrap_or_default());
    let out = o.out.clone().unwrap_or_else(|| o.state.join("out.jsonl"));
    cmd.stdin(Stdio::null())
        .stdout(std::fs::File::create(&out)?)
        .stderr(std::fs::File::create(out.with_extension("err"))?)
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let code = match tokio::time::timeout(o.timeout, child.wait()).await {
        Ok(s) => s?.code(),
        Err(_) => {
            let _ = child.kill().await;
            None
        }
    };
    let dir = PathBuf::from(p["launch_dir"].as_str().unwrap_or_default());
    // Not `remove_dir_all`: the directories of an Antigravity CLI launch are read-only.
    let _ = partnerit_agents::remove_launch_tree(&dir);
    write_summary(&o.state, &json!({"conversation": p["conversation"], "cli": p["cli"], "exit_code": code, "launch_dir_removed": !dir.exists()}))
}

async fn cmd_copilot_lists(o: Opts) -> R<()> {
    let app = start_app(&o.state)?;
    let conv = new_conversation(CliKind::Copilot);
    let secrets = app.host.register_launch(&conv, CliKind::Copilot)?;
    let launch = prepare(&request(&o, CliKind::Copilot, &conv, &app.socket, Mode::Interactive, vec![]), &secrets)?;
    for what in ["skill", "plugin", "mcp"] {
        let mut c = std::process::Command::new(launch.program());
        c.current_dir(launch.workdir()).args([what, "list"]).stdin(Stdio::null());
        for k in launch.env_remove() {
            c.env_remove(k);
        }
        c.envs(launch.env());
        let out = c.output()?;
        let mut text = out.stdout;
        text.extend_from_slice(&out.stderr);
        std::fs::write(o.state.join(format!("copilot-{what}.txt")), text)?;
    }
    app.host.end_launch(&conv);
    Ok(())
}

async fn cmd_interactive(o: Opts) -> R<()> {
    let cli = o.cli.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let conv = new_conversation(cli);
    let secrets = app.host.register_launch(&conv, cli)?;
    let launch = prepare(&request(&o, cli, &conv, &app.socket, Mode::Interactive, vec![]), &secrets)?;
    drop(secrets);

    let base = tempfile::Builder::new().prefix("partnerit-i-").tempdir_in("/tmp")?;
    let pty = pty::Pty::start(base.path()).await?;
    let mut log = String::new();
    let result: R<()> = async {
        let client = pty.client();
        let mut env: BTreeMap<String, String> = launch.env().clone();
        // The terminals' environment is private (no bus): pass the session bus so a keyring-backed login can work.
        if let Ok(bus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            env.insert("DBUS_SESSION_BUS_ADDRESS".into(), bus);
        }
        // As the core's terminal does for the login of Antigravity CLI: its key and gateway variables (the e2e container gives a fake key and the
        // address of the stand-in model); without them agy stops at its first screen.
        if cli == CliKind::Antigravity {
            for k in partnerit_agents::cli_state::provider_env() {
                if let Ok(v) = std::env::var(k) {
                    env.entry(k.to_string()).or_insert(v);
                }
            }
        }
        let argv: Vec<String> = launch.argv().into_iter().map(|a| a.to_string_lossy().into_owned()).collect();
        let spec = RunSpec {
            argv,
            cwd: Some(launch.workdir().to_string_lossy().into_owned()),
            env,
            labels: BTreeMap::new(),
            size: Some((120, 40)),
            name: Some("agent".into()),
        };
        let t = client.run(spec).await?;
        let (att, mut sub) = client.attach(&t.address, AttachOptions::new(120, 40)).await?;
        tokio::spawn(async move { while sub.recv().await.is_some() {} });
        let started = Instant::now();
        let mut last = String::new();
        let mut sends = o.sends.clone();
        sends.sort_by_key(|s| s.0);
        let mut sends = sends.into_iter().peekable();
        while started.elapsed() < Duration::from_secs(o.seconds) {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let secs = started.elapsed().as_secs();
            if let Ok(r) = client.read(&t.address, 0, HistoryPolicy::Refuse).await {
                if r.text != last {
                    log.push_str(&format!("===== t={secs}s =====\n{}\n", r.text.trim_end()));
                    last = r.text;
                }
            }
            while sends.peek().is_some_and(|s| s.0 <= secs) {
                let (at, text) = sends.next().unwrap();
                log.push_str(&format!("===== t={secs}s: sent keys scheduled at {at}s: {:?} =====\n", text));
                att.send_input(text.as_bytes())?;
            }
            let state = client.get(&t.address).await?;
            if !state.is_live() {
                log.push_str(&format!("===== t={secs}s: the program ended: {:?} =====\n", state.reason));
                break;
            }
        }
        let _ = client.kill(&t.address).await;
        Ok(())
    }
    .await;
    let stopped = pty.stop().await;
    let guard = app.host.guard_state(&conv).unwrap_or_default();
    app.host.end_launch(&conv);
    let out = o.out.clone().unwrap_or_else(|| o.state.join("screens.txt"));
    std::fs::write(&out, &log)?;
    let dir = launch.dir().to_path_buf();
    drop(launch);
    write_summary(
        &o.state,
        &json!({
            "conversation": conv.as_str(), "cli": cli.as_str(), "error": result.err().map(|e| e.to_string()),
            "core_stopped": stopped.stopped, "processes_left": stopped.programs_left,
            "guarded": guard.guarded(), "missing": guard.missing(), "launch_dir_removed": !dir.exists(),
        }),
    )
}

fn main() {
    // First, before the arguments and the runtime: `ssh` runs this program as its `SSH_ASKPASS` (the driver's endpoint
    // names its own executable, `ssh.rs`), as it runs the core. With the askpass selector this never returns.
    partnerit_ssh::askpass_mode::run_if_selected();
    // Then the bridge subcommands, as `partnerit-core` runs them: the agents' launch files name this executable.
    partnerit_mcp::bridge::run_if_bridge();
    let _ = partnerit_ssh::askpass_mode::own_exe();
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime").block_on(async_main())
}

async fn async_main() {
    // The services' runtime is the driver's: the in-process terminals (`pty.rs`) run their tasks on it.
    partnerit_services::rt::set(tokio::runtime::Handle::current());
    let o = parse();
    let r = match o.cmd.as_str() {
        "run" => cmd_run(o).await,
        "prepare" => cmd_prepare(o).await,
        "run-prepared" => cmd_run_prepared(o).await,
        "copilot-lists" => cmd_copilot_lists(o).await,
        "interactive" => cmd_interactive(o).await,
        "ssh-cases" => ssh::cmd_ssh_cases(o).await,
        "ssh-person-cases" => ssh::cmd_ssh_person_cases(o).await,
        "ssh-clone-cases" => ssh::cmd_ssh_clone_cases(o).await,
        "gate-cases" => gate::cmd_gate_cases(o).await,
        "beads-cases" => beads::cmd_beads_cases(o).await,
        "secrets-cases" => secrets::cmd_secrets_cases(o).await,
        "hook-cases" => hooks::cmd_hook_cases(o).await,
        "rdp-cases" => rdp::cmd_rdp_cases(o).await,
        "kb-cases" => kb::cmd_kb_cases(o).await,
        "vnc-cases" => vnc::cmd_vnc_cases(o).await,
        "web-cases" => web::cmd_web_cases(o).await,
        "web-person-cases" => web_person::cmd_web_person_cases(o).await,
        "rdp-person-cases" => desktop_person::cmd_rdp_person_cases(o).await,
        "vnc-person-cases" => desktop_person::cmd_vnc_person_cases(o).await,
        _ => usage(),
    };
    if let Err(e) = r {
        eprintln!("partnerit-test-driver: {e}");
        std::process::exit(1);
    }
}
