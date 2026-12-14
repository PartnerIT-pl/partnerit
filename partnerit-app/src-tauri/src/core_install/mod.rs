//! Installing `partnerit-core` on another computer from the core wizard (job-uxx7; plan, "Several cores": the core
//! registration wizard). Status: the backend; the wizard's screens are the designer's.
//!
//! 1. **Probe** ([`Installs::probe`]): which ports answer (SSH as the person's `~/.ssh/config` resolves it, RDP), then
//!    over SSH a login that asks nothing (`BatchMode`: keys, agent, config), or, when the person agrees, a login whose
//!    questions go to the page as `ssh-link-prompt` (the window's askpass endpoint, `ssh_link.rs`). The login runs a
//!    read-only script (`probe.rs`): system, architecture, package manager, glibc, the core, how root is reached and
//!    whether the computer reaches the internet. RDP: only whether the port answers.
//! 2. **Plan** ([`Installs::plan`]): the route and its visible steps with their exact commands (`plan.rs`):
//!    the project's repository (apt, dnf, pacman), the release file downloaded by the computer, the release file
//!    downloaded by the window and sent over the same SSH login, the person's own file (picked in the system's file
//!    dialog) sent the same way, or instructions only. Windows over RDP: the window's or the person's `.zip`, extracted
//!    into the per-account folder by the session's PowerShell worker. The page cannot change a command: a run takes
//!    only a plan's id.
//! 3. **Run** ([`Installs::run`]): one SSH login (or one RDP logon); the steps' output streams to the page; the sudo
//!    password is asked only when sudo asks (`core-install-sudo-prompt`), goes from the page's answer into the
//!    session's standard input at sudo's own prompt and nowhere else: not into an argument, the environment, a file,
//!    an event, a log or an audit record; nothing keeps it after the run. Cancel ends the login.
//! 4. **Outcome**: the installed version, then the wizard pairs as today (`core_register_ssh` / `core_register_rdp`
//!    with the probe's `register` values).
//!
//! Limits: cancel ends the window's `ssh`; a package manager already running on the computer may finish its
//! transaction there (stopping dpkg or rpm half-way would break the computer's package database). A login with a
//! password asks for it at the probe and again at the run (two logins).

pub mod fetch;
pub mod plan;
pub mod probe;
pub mod run;
pub mod script;
pub mod windows;

use crate::core_link::PageError;
use crate::rdp_link::{RdpLinks, RdpTarget};
use crate::ssh_link::{Emit, SshLinks};
use partnerit_link::Secret;
use plan::{Inputs, ReleaseFile, Route, Steps, Target};
use probe::{SshProbe, SshTarget, System};
use run::{Outcome, Sink};
use script::Root;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::State;
use tokio::sync::{oneshot, watch};

/// How long the sudo question waits for the person.
const SUDO_ASK_LIMIT: Duration = Duration::from_secs(120);
/// The largest checksum file the person may pick.
const SUMS_FILE_MAX: u64 = 64 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn err(code: &str) -> PageError {
    PageError::new(code)
}

fn err_with(code: &str, data: Value) -> PageError {
    PageError { code: code.into(), data }
}

/// Where the window's own log lines go (standard error; a test's list). They carry ids, routes, hosts and codes,
/// never a command's output or an answer.
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// A probe the window keeps for the plans made from it.
#[derive(Clone)]
struct Probed {
    target: SshTarget,
    system: Option<System>,
    view: Value,
}

/// The file a run sends: the person's, checked as far as they could.
#[derive(Clone, Debug)]
struct Chosen {
    path: PathBuf,
    sha256: String,
    verified: bool,
}

struct Planned {
    probe: String,
    transport: &'static str,
    /// The Windows account of an RDP plan.
    account: Option<String>,
    version: String,
    steps: Steps,
    /// The SHA-256 the release's checksum file lists, when the window fetched it.
    listed: Option<String>,
    chosen: Option<Chosen>,
    running: Option<watch::Sender<bool>>,
}

/// The installations of the window: its probes, plans, runs and the open sudo questions.
pub struct Installs {
    emit: Emit,
    log: Log,
    ssh: Arc<SshLinks>,
    rdp: Arc<RdpLinks>,
    /// The window's version: the only version a link accepts (`version_mismatch` otherwise).
    version: String,
    probes: Mutex<BTreeMap<String, Probed>>,
    plans: Mutex<BTreeMap<String, Planned>>,
    sudo: Mutex<BTreeMap<u64, oneshot::Sender<Option<Secret>>>>,
    next: AtomicU64,
}

impl Installs {
    /// `version`: the window's release version, the bundle's (`tauri::PackageInfo::version`). Not
    /// `partnerit_link::VERSION`: the release stamps its version into the bundles and packages only, so every binary up to
    /// v0.2.2 carries the workspace's `0.1.0`, and the release files are named by the bundle's version.
    pub fn new(emit: Emit, ssh: Arc<SshLinks>, rdp: Arc<RdpLinks>, version: String) -> Arc<Installs> {
        Installs::with(emit, Arc::new(|l: &str| eprintln!("[PartnerIT] core install: {l}")), ssh, rdp, version)
    }

    /// The same with another log and version (the tests install 0.2.2, the published release).
    pub fn with(emit: Emit, log: Log, ssh: Arc<SshLinks>, rdp: Arc<RdpLinks>, version: String) -> Arc<Installs> {
        Arc::new(Installs { emit, log, ssh, rdp, version, probes: Mutex::default(), plans: Mutex::default(), sudo: Mutex::default(), next: AtomicU64::new(1) })
    }

    fn id(&self, prefix: &str) -> String {
        format!("{prefix}{}", self.next.fetch_add(1, Ordering::Relaxed))
    }

    /// Probes `host`: its SSH and RDP ports, and over SSH its system. `interactive`: the login may ask the person
    /// (`ssh-link-prompt` under the session `install:<host>`); otherwise it asks nothing.
    pub async fn probe(&self, host: &str, user: Option<&str>, port: Option<u16>, rdp_port: Option<u16>, interactive: bool) -> Result<Value, PageError> {
        let host = host.trim();
        if !probe::valid_host(host) {
            return Err(err("install_host_invalid"));
        }
        let user = user.map(str::trim).filter(|u| !u.is_empty());
        if user.is_some_and(|u| !probe::valid_user(u)) {
            return Err(err("install_user_invalid"));
        }
        if port == Some(0) || rdp_port == Some(0) {
            return Err(err("install_port_invalid"));
        }
        let target = SshTarget { host: host.into(), user: user.map(str::to_string), port };
        let program = self.ssh.program().to_owned();
        let resolved = probe::resolve(&program, &target).await;
        let rdp_port = rdp_port.unwrap_or(probe::RDP_PORT);
        let ssh_open = async {
            if resolved.via_proxy {
                None
            } else {
                Some(probe::port_open(&resolved.hostname, resolved.port).await)
            }
        };
        let (ssh_open, rdp_open) = tokio::join!(ssh_open, probe::port_open(&resolved.hostname, rdp_port));
        let mut ssh = if ssh_open == Some(false) {
            SshProbe { login: "not_tried", code: Some("ssh_unreachable".into()), ..SshProbe::default() }
        } else if interactive {
            let session = format!("install:{host}");
            match self.ssh.askpass_launch(&session, &format!("PartnerIT core installation ssh {host}")).await {
                Ok(launch) => probe::login(&program, &target, Some(&launch.env())).await,
                Err(e) => SshProbe { login: "not_tried", code: Some(e.code().to_string()), ..SshProbe::default() },
            }
        } else {
            probe::login(&program, &target, None).await
        };
        ssh.resolved = resolved;
        ssh.port_open = ssh_open;
        let id = self.id("p");
        let system = ssh.system.clone();
        let core = system.as_ref().and_then(|s| s.core_version().map(str::to_string));
        let view = json!({
            "id": id,
            "host": host,
            "user": user,
            "ssh": ssh,
            "rdp": { "port": rdp_port, "port_open": rdp_open },
            "core": { "installed": core, "wanted": self.version, "matches": core.as_deref() == Some(self.version.as_str()) },
            "register": target.register(),
        });
        (self.log)(&format!("probe {id} of {host}: ssh {} {}, rdp {}", view["ssh"]["login"], view["ssh"]["code"], rdp_open));
        lock(&self.probes).insert(id, Probed { target, system, view: view.clone() });
        Ok(view)
    }

    /// The plan for the probe `probe`: over SSH (`transport` `ssh`) or for the Windows `account` over RDP (`rdp`), on
    /// the window's version (`version` replaces it in tests only), on `route` when the person chose one.
    pub async fn plan(&self, probe: &str, transport: &str, route: Option<&str>, account: Option<&str>, version: Option<&str>) -> Result<Value, PageError> {
        let probed = lock(&self.probes).get(probe).cloned().ok_or_else(|| err("install_probe_not_found"))?;
        let version = version.unwrap_or(&self.version).to_string();
        if !plan::valid_version(&version) {
            return Err(err_with("install_version_invalid", json!({ "version": version })));
        }
        let route = match route {
            Some(r) => Some(Route::parse(r).ok_or_else(|| err("install_route_invalid"))?),
            None => None,
        };
        let (transport, account) = match transport {
            "ssh" => ("ssh", None),
            "rdp" => {
                let a = account.map(str::trim).filter(|a| probe::valid_user(a)).ok_or_else(|| err("install_account_invalid"))?;
                ("rdp", Some(a.to_string()))
            }
            _ => return Err(err("install_transport_invalid")),
        };
        // The file the window would bring, and whether the window reaches the release (its checksum file).
        let file = match (transport, &probed.system) {
            ("rdp", _) => Some(ReleaseFile::windows(&version)),
            (_, Some(s)) => plan::format_of(s).and_then(|f| ReleaseFile::linux(f, &version, &s.arch)),
            _ => None,
        };
        let listed = match &file {
            Some(f) => fetch::sums(&f.sums_url).await.ok().and_then(|sums| fetch::listed(&sums, &f.name)),
            None => None,
        };
        let inputs = Inputs { route, window_online: listed.is_some(), sha256: listed.clone() };
        let steps = match (transport, &probed.system) {
            ("rdp", _) => plan::plan(Target::Windows, &version, &inputs),
            (_, Some(s)) => plan::plan(Target::Ssh(s), &version, &inputs),
            (_, None) => Steps { route: Route::Instructions, routes: vec![], steps: vec![], file: None, instructions: Some(plan::Instructions { reason: "login_needed", file: None }) },
        };
        let id = self.id("i");
        let planned = Planned { probe: probe.into(), transport, account, version, steps, listed, chosen: None, running: None };
        let view = self.plan_view(&id, &planned, &probed);
        (self.log)(&format!("plan {id} from {probe}: {transport}, route {:?}", planned.steps.route));
        lock(&self.plans).insert(id, planned);
        Ok(view)
    }

    fn plan_view(&self, id: &str, p: &Planned, probed: &Probed) -> Value {
        let root = probed.system.as_ref().map(|s| if s.privilege == "root" { "root" } else { "sudo" });
        let file = p.steps.file.as_ref().map(|f| {
            json!({
                "name": f.name, "url": f.url, "format": f.format, "sums_name": f.sums_name, "sums_url": f.sums_url,
                "sha256": p.chosen.as_ref().map(|c| c.sha256.clone()).or_else(|| p.listed.clone()),
                // What the page passes to the system's file dialog (`@tauri-apps/plugin-dialog` `open`).
                "dialog": { "default_path": f.name, "filters": [{ "name": f.name, "extensions": [f.extension] }] },
                "sums_dialog": { "default_path": f.sums_name, "filters": [{ "name": f.sums_name, "extensions": [] }] },
            })
        });
        let register = match p.transport {
            "rdp" => json!({ "host": probed.target.host, "account": p.account }),
            _ => probed.view["register"].clone(),
        };
        json!({
            "id": id,
            "probe": p.probe,
            "transport": p.transport,
            "version": p.version,
            "route": p.steps.route,
            "routes": p.steps.routes,
            "steps": p.steps.steps,
            "file": file,
            "chosen": p.chosen.as_ref().map(|c| json!({ "sha256": c.sha256, "verified": c.verified })),
            "instructions": p.steps.instructions,
            "root": if p.transport == "ssh" { root } else { None },
            "register": register,
        })
    }

    /// The person's file for the plan `plan` (route `window_file`): its name must be the release's exact name (the
    /// name carries the version), its SHA-256 is checked against the checksum file the person picked
    /// (`sums_path`) or the one the window fetched; without either it is unverified, and the run needs the person's
    /// explicit acceptance.
    pub async fn choose_file(&self, plan_id: &str, path: &str, sums_path: Option<&str>) -> Result<Value, PageError> {
        let (expected, listed, probe) = {
            let plans = lock(&self.plans);
            let p = plans.get(plan_id).ok_or_else(|| err("install_plan_not_found"))?;
            let f = p.steps.file.clone().ok_or_else(|| err("install_no_file"))?;
            (f, p.listed.clone(), p.probe.clone())
        };
        let path = PathBuf::from(path);
        let got = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if got != expected.name {
            return Err(err_with("install_file_name_mismatch", json!({ "expected": expected.name, "got": got })));
        }
        let p2 = path.clone();
        let (sha, size) = tokio::task::spawn_blocking(move || fetch::hash_file(&p2)).await.map_err(|_| err("install_file_unreadable"))?.map_err(|_| err("install_file_unreadable"))?;
        let listed = match sums_path {
            Some(sp) => {
                let sp = PathBuf::from(sp);
                if std::fs::metadata(&sp).map(|m| m.len() > SUMS_FILE_MAX).unwrap_or(true) {
                    return Err(err("install_sums_unreadable"));
                }
                let text = std::fs::read_to_string(&sp).map_err(|_| err("install_sums_unreadable"))?;
                Some(fetch::listed(&text, &expected.name).ok_or_else(|| err_with("install_file_not_in_sums", json!({ "name": expected.name })))?)
            }
            None => listed,
        };
        if let Some(l) = &listed {
            if *l != sha {
                return Err(err_with("install_file_checksum_mismatch", json!({ "expected": l, "got": sha })));
            }
        }
        let verified = listed.is_some();
        let probed = lock(&self.probes).get(&probe).cloned().ok_or_else(|| err("install_probe_not_found"))?;
        let mut plans = lock(&self.plans);
        let p = plans.get_mut(plan_id).ok_or_else(|| err("install_plan_not_found"))?;
        p.chosen = Some(Chosen { path, sha256: sha.clone(), verified });
        // The steps again, with the file's SHA-256 in the receiving step.
        let inputs = Inputs { route: Some(Route::WindowFile), window_online: p.listed.is_some(), sha256: Some(sha.clone()) };
        p.steps = match (p.transport, &probed.system) {
            ("rdp", _) => plan::plan(Target::Windows, &p.version, &inputs),
            (_, Some(s)) => plan::plan(Target::Ssh(s), &p.version, &inputs),
            _ => return Err(err("install_probe_incomplete")),
        };
        let view = self.plan_view(plan_id, p, &probed);
        Ok(json!({ "file": { "name": got, "size": size, "sha256": sha, "verified": verified }, "plan": view }))
    }

    /// Runs the plan `plan_id` and returns its outcome; the page sees its steps as events meanwhile.
    pub async fn run(self: &Arc<Self>, plan_id: &str, accept_unverified: bool) -> Result<Value, PageError> {
        let (cancel_rx, steps, transport, account, version, chosen, listed, probe) = {
            let mut plans = lock(&self.plans);
            let p = plans.get_mut(plan_id).ok_or_else(|| err("install_plan_not_found"))?;
            if p.running.is_some() {
                return Err(err("install_running"));
            }
            match p.steps.route {
                Route::Instructions => return Err(err("install_nothing_to_run")),
                Route::WindowFile if p.chosen.is_none() => return Err(err("install_file_needed")),
                Route::WindowFile if !p.chosen.as_ref().is_some_and(|c| c.verified) && !accept_unverified => return Err(err("install_file_unverified")),
                _ => {}
            }
            let (tx, rx) = watch::channel(false);
            p.running = Some(tx);
            (rx, p.steps.clone(), p.transport, p.account.clone(), p.version.clone(), p.chosen.clone(), p.listed.clone(), p.probe.clone())
        };
        let probed = lock(&self.probes).get(&probe).cloned();
        let sink: Arc<dyn Sink> = Arc::new(PageSink { installs: self.clone(), plan: plan_id.to_string(), host: probed.as_ref().map(|p| p.target.host.clone()).unwrap_or_default() });
        (self.log)(&format!("run {plan_id}: {transport}, route {:?}", steps.route));
        let outcome = match probed {
            Some(probed) => self.run_steps(&probed, &steps, transport, account, &version, chosen, listed, sink, cancel_rx).await,
            None => Outcome::failed("install_probe_not_found", None, None),
        };
        if let Some(p) = lock(&self.plans).get_mut(plan_id) {
            p.running = None;
        }
        let value = run::outcome_value(&outcome);
        (self.log)(&format!("run {plan_id} ended: {}", outcome.code()));
        (self.emit)("core-install-finished", json!({ "plan": plan_id, "outcome": value }));
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_steps(&self, probed: &Probed, steps: &Steps, transport: &str, account: Option<String>, version: &str, chosen: Option<Chosen>, listed: Option<String>, sink: Arc<dyn Sink>, cancel: watch::Receiver<bool>) -> Outcome {
        // The window's own steps first: the file the computer gets.
        let dir = match fetch::RunDir::new() {
            Ok(d) => d,
            Err(e) => return Outcome::failed("file_unreadable", None, Some(e.to_string())),
        };
        let mut file: Option<PathBuf> = None;
        for s in steps.steps.iter().filter(|s| s.place == plan::Place::Window) {
            sink.step(s.id, "running", None);
            match s.kind {
                "download" => {
                    let (Some(f), Some(sha)) = (steps.file.as_ref(), listed.as_ref()) else {
                        sink.step(s.id, "failed", None);
                        return Outcome::failed("download_failed", Some(s.id), Some("the window has no checksum for the file".into()));
                    };
                    let dest = dir.0.join(&f.name);
                    let progress_sink = sink.clone();
                    let id = s.id;
                    let progress = move |n: u64| progress_sink.output(id, &format!("{} MiB", n >> 20));
                    let mut cancel = cancel.clone();
                    let got = tokio::select! {
                        r = fetch::download(&f.url, &dest, sha, &progress) => r,
                        _ = cancel.changed() => return Outcome::Cancelled { step: Some(s.id) },
                    };
                    match got {
                        Ok(_) => {
                            sink.output(s.id, &format!("SHA-256 {sha}"));
                            file = Some(dest);
                        }
                        Err(e) => {
                            sink.step(s.id, "failed", None);
                            return Outcome::failed("download_failed", Some(s.id), Some(e));
                        }
                    }
                }
                _ => {
                    let Some(c) = chosen.as_ref() else { return Outcome::failed("install_file_needed", Some(s.id), None) };
                    sink.output(s.id, &format!("SHA-256 {}{}", c.sha256, if c.verified { "" } else { " (not verified)" }));
                    file = Some(c.path.clone());
                }
            }
            sink.step(s.id, "done", None);
        }
        match transport {
            "rdp" => {
                let Some(file) = file else { return Outcome::failed("install_file_needed", None, None) };
                let target = RdpTarget { host: probed.target.host.clone(), port: probed.view["rdp"]["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(probe::RDP_PORT), account: account.unwrap_or_default() };
                let session = format!("install:rdp:{}", probed.target.host);
                windows::run(&self.rdp, &session, &target, &steps.steps, &file, version, sink, cancel).await
            }
            _ => {
                let root = match probed.system.as_ref().map(|s| s.privilege.as_str()) {
                    Some("root") => Root::Direct,
                    _ => Root::Sudo,
                };
                let session = format!("install:{}", probed.target.host);
                // The login may ask the person (a password, the host key) through the askpass endpoint; without the
                // endpoint it asks nothing.
                let launch = self.ssh.askpass_launch(&session, &format!("PartnerIT core installation ssh {}", probed.target.host)).await.ok();
                let program = self.ssh.program().to_owned();
                let spec = run::Spec { program: &program, target: &probed.target, env: launch.as_ref().map(|l| l.env()), steps: &steps.steps, root, file, version };
                let outcome = run::run(spec, sink, cancel).await;
                drop(launch);
                outcome
            }
        }
    }

    /// Cancels the run of the plan `plan_id`.
    pub fn cancel(&self, plan_id: &str) -> Result<(), PageError> {
        let plans = lock(&self.plans);
        let p = plans.get(plan_id).ok_or_else(|| err("install_plan_not_found"))?;
        let r = p.running.as_ref().ok_or_else(|| err("install_not_running"))?;
        let _ = r.send(true);
        Ok(())
    }

    /// The person's answer to the sudo question `id`: `text` with the password, or `cancel`.
    pub fn sudo_answer(&self, id: u64, choice: &str, value: Option<Secret>) -> Result<(), PageError> {
        let answer = match (choice, value) {
            ("text", Some(v)) => Some(v),
            ("cancel", _) => None,
            _ => return Err(err("invalid_arguments")),
        };
        let tx = lock(&self.sudo).remove(&id).ok_or_else(|| err("question_not_found"))?;
        tx.send(answer).map_err(|_| err("question_not_found"))
    }
}

/// The page's side of a run: the events of its steps and the sudo question.
struct PageSink {
    installs: Arc<Installs>,
    plan: String,
    host: String,
}

/// An open sudo question: withdrawn from the page when it goes (answered, timed out or the run ended).
struct Asked {
    installs: Arc<Installs>,
    plan: String,
    id: u64,
}

impl Drop for Asked {
    fn drop(&mut self) {
        lock(&self.installs.sudo).remove(&self.id);
        (self.installs.emit)("core-install-sudo-prompt-withdrawn", json!({ "plan": self.plan, "id": self.id }));
    }
}

impl Sink for PageSink {
    fn step(&self, id: usize, state: &str, rc: Option<i32>) {
        (self.installs.emit)("core-install-step", json!({ "plan": self.plan, "step": id, "state": state, "rc": rc }));
    }

    fn output(&self, id: usize, line: &str) {
        (self.installs.emit)("core-install-output", json!({ "plan": self.plan, "step": id, "line": line }));
    }

    fn ask_sudo(&self) -> Pin<Box<dyn Future<Output = Option<Secret>> + Send>> {
        let id = self.installs.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.installs.sudo).insert(id, tx);
        let account = lock(&self.installs.probes).values().find(|p| p.target.host == self.host).and_then(|p| p.target.user.clone());
        (self.installs.emit)("core-install-sudo-prompt", json!({ "plan": self.plan, "id": id, "host": self.host, "account": account }));
        let asked = Asked { installs: self.installs.clone(), plan: self.plan.clone(), id };
        Box::pin(async move {
            let a = tokio::time::timeout(SUDO_ASK_LIMIT, rx).await;
            drop(asked);
            a.ok().and_then(Result::ok).flatten()
        })
    }
}

// ---- the page's commands

/// Probes a computer for the core wizard; see [`Installs::probe`].
#[tauri::command]
pub async fn core_install_probe(installs: State<'_, Arc<Installs>>, host: String, user: Option<String>, port: Option<u16>, rdp_port: Option<u16>, interactive: Option<bool>) -> Result<Value, PageError> {
    installs.probe(&host, user.as_deref(), port, rdp_port, interactive.unwrap_or(false)).await
}

/// The plan for a probe; see [`Installs::plan`]. The page cannot set the version: it is the window's.
#[tauri::command]
pub async fn core_install_plan(installs: State<'_, Arc<Installs>>, probe: String, transport: Option<String>, route: Option<String>, account: Option<String>) -> Result<Value, PageError> {
    installs.plan(&probe, transport.as_deref().unwrap_or("ssh"), route.as_deref(), account.as_deref(), None).await
}

/// The person's file (and checksum file) for a plan; see [`Installs::choose_file`].
#[tauri::command]
pub async fn core_install_file(installs: State<'_, Arc<Installs>>, plan: String, path: String, sums_path: Option<String>) -> Result<Value, PageError> {
    installs.choose_file(&plan, &path, sums_path.as_deref()).await
}

/// Runs a plan to its outcome; see [`Installs::run`].
#[tauri::command]
pub async fn core_install_run(installs: State<'_, Arc<Installs>>, plan: String, accept_unverified: Option<bool>) -> Result<Value, PageError> {
    installs.inner().clone().run(&plan, accept_unverified.unwrap_or(false)).await
}

/// Cancels a running plan.
#[tauri::command]
pub fn core_install_cancel(installs: State<'_, Arc<Installs>>, plan: String) -> Result<(), PageError> {
    installs.cancel(&plan)
}

/// The answer to `core-install-sudo-prompt`.
#[tauri::command]
pub fn core_install_sudo_answer(installs: State<'_, Arc<Installs>>, id: u64, choice: String, value: Option<String>) -> Result<(), PageError> {
    installs.sudo_answer(id, &choice, value.map(Secret::new))
}

#[cfg(test)]
mod tests;
