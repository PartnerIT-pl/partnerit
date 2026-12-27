//! Installing `partnerit-core` on another computer from the core wizard (job-uxx7; plan, "Several cores": the core
//! registration wizard). Status: the backend; the wizard's screens are the designer's.
//!
//! 1. **Probe** ([`Installs::probe_attempt`]): which ports answer (SSH as the person's `~/.ssh/config` resolves it, RDP), then
//!    over SSH a login that asks nothing (`BatchMode`: keys, agent, config), or, when the person agrees, a login whose
//!    questions go to the page as `ssh-link-prompt` (the window's askpass endpoint, `ssh_link.rs`). The login runs a
//!    read-only script (`probe.rs`): system, architecture, package manager, glibc, the core (found as the link finds it:
//!    the login's `PATH`, then `~/.local/bin`, `/usr/local/bin`, `/usr/bin`; its scope and recorded version), how root
//!    is reached (`admin`: yes, unknown, no) and whether the computer reaches the internet. RDP: whether the port
//!    answers; [`Installs::probe_rdp_attempt`] then logs on once with the person's account and reads whether it is an
//!    administrator, whether the session is elevated, and the cores in the per-account and all-users folders.
//! 2. **Plan** ([`Installs::plan`]): first who installs (`Install`): with the account's own rights, for the account
//!    only (`~/.local`, no root), or for the whole computer through elevated rights (sudo as the account, a second
//!    login as an administrator's account, `su -` with root's password; Windows: the UAC prompt in the account's own
//!    session (`elevated_uac`, job-1q6w), or a logon as an administrator into `%ProgramFiles%`). An account without
//!    administrator rights (Windows: a session that is not elevated) gets a question (`state: "question"`) instead of a
//!    route: the page asks the person and plans again with the answer. Then the route and its visible steps with
//!    their exact commands (`plan.rs`):
//!    the project's repository (apt, dnf, pacman), the release file downloaded by the computer, the release file
//!    downloaded by the window and sent over the same SSH login, the person's own file (picked in the system's file
//!    dialog) sent the same way, or instructions only. Windows over RDP: the window's or the person's `.zip`, extracted
//!    into the per-account or the all-users folder by the session's PowerShell worker. The page cannot change a command: a run takes
//!    only a plan's id.
//! 3. **Run** ([`Installs::run`]): one SSH login (or one RDP logon); the steps' output streams to the page; the sudo
//!    (or root's) password is asked only when sudo or su asks (`core-install-sudo-prompt`), goes from the page's
//!    answer into the session's standard input at that program's own prompt and nowhere else: not into an argument, the environment, a file,
//!    an event, a log or an audit record; nothing keeps it after the run. Cancel ends the login. A Windows run's RDP
//!    connection is offered to the page while it is open (`core-install-session`), and `elevated_uac` says when its
//!    UAC prompt is up (`core-install-uac`): the page shows the session (`core_install_view_*`, `view.rs`) and the
//!    person answers the prompt in it with their own mouse and keyboard; the window never answers it.
//! 4. **Outcome**: the installed version, then the wizard pairs as today (`core_register_ssh` / `core_register_rdp`
//!    with the probe's `register` values).
//!
//! **Signed checksums** (job-a46t): the SHA-256 of a release file comes only from a checksum file whose OpenPGP
//! signature verifies with the project's key compiled into the window, the code and the key of the updater
//! (`updates/signature.rs`). A release whose checksum file has no signature (`install_signature_missing`) or one that
//! does not verify (`install_signature_invalid`) gets no plan that installs anything, so nothing is copied. A window
//! without internet cannot check it: then the computer that downloads the release checks the same signature itself
//! (`plan.rs`, `fetch_checked`). The checksum file a person picks for their own file needs its `.asc` beside it
//! (`install_sums_signature_missing`); without a checksum file their file is unverified and needs their acceptance.
//!
//! **One RDP sign-in per wizard** (job-ds8r): the RDP probe's connection is kept for the run
//! ([`windows::KEPT_AFTER_PROBE`]), and after a run that installed the core for the account that signed in, for the
//! new core's first link ([`windows::KEPT_AFTER_RUN`]; `rdp_link::RdpLinks::link` takes it), so the person types the
//! password once. The same run starts the installed core in that session, so it runs before any link
//! ([`windows`], `start_core`). The window keeps the live connection, never the password. A kept connection is closed when its time
//! runs out, when the run fails or is cancelled, when the probe runs again, and when the page closes the wizard
//! ([`Installs::close`], `core_install_close`). A logon as an administrator's account (`elevated_login`) is its own
//! sign-in and is closed after the run.
//!
//! **Cancelling a probe** (job-37qq): the page may give a probe an `attempt` of its own, and
//! `core_install_probe_cancel` stops it: the probe's `ssh` is killed or its RDP connection closed, its open questions
//! are withdrawn and the command ends with `install_probe_cancelled`. A cancel that arrives before its probe
//! registered is remembered for a short time ([`EARLY_KEPT`]), and that probe ends as it starts.
//!
//! Limits: cancel ends the window's `ssh`; a package manager already running on the computer may finish its
//! transaction there (stopping dpkg or rpm half-way would break the computer's package database). An SSH login with a
//! password asks for it at the probe and again at the run (two logins).

pub mod fetch;
pub mod plan;
pub mod probe;
pub mod run;
pub mod script;
pub mod view;
pub mod windows;

use crate::log_file::window_log;
use crate::core_link::PageError;
use crate::rdp_link::{RdpLinks, RdpTarget};
use crate::ssh_link::{Emit, SshLinks};
use crate::updates::signature::{self, Untrusted};
use partnerit_link::Secret;
use plan::{Inputs, Install, ReleaseFile, Route, Steps, Target, WindowsFacts};
use probe::{SshProbe, SshTarget, System};
use run::{Outcome, Sink};
use view::{Message, Opened, UserInput, ViewSink, Views};
use script::{Programs, Root};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tauri::ipc::{Channel, InvokeResponseBody};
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

/// The refusal of the checksum file `sums`: `missing` when it has no signature, `install_signature_invalid` when the
/// signature is not the project's over these bytes. The data names the signature file.
fn signature_error(u: Untrusted, missing: &str, sums: &str) -> PageError {
    let file = format!("{sums}.asc");
    match u {
        Untrusted::Missing => err_with(missing, json!({ "file": file })),
        Untrusted::Invalid(detail) => err_with("install_signature_invalid", json!({ "file": file, "detail": detail })),
    }
}

/// Where the window's own log lines go (standard error; a test's list). They carry ids, routes, hosts and codes,
/// never a command's output or an answer.
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// A probe the window keeps for the plans made from it.
#[derive(Clone)]
struct Probed {
    target: SshTarget,
    system: Option<System>,
    /// What a logon to a Windows account told (`core_install_probe_rdp`), and the account.
    windows: Option<(String, WindowsFacts)>,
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
    /// The administrator's account of an `elevated_login` plan (SSH or Windows).
    admin: Option<String>,
    version: String,
    steps: Steps,
    /// The SHA-256 the release's checksum file lists, when the window fetched it.
    listed: Option<String>,
    chosen: Option<Chosen>,
    running: Option<watch::Sender<bool>>,
}

/// The probes that can be cancelled.
#[derive(Default)]
struct AttemptList {
    /// The page's `attempt` to the sender that stops it, and the number that tells an attempt from a later one of the
    /// same name.
    running: BTreeMap<String, (u64, watch::Sender<bool>)>,
    /// The cancelled names no probe had registered under, and when: the two commands of the page run on their own, so
    /// the cancel can be the first. At most [`EARLY_MAX`], each for [`EARLY_KEPT`].
    early: VecDeque<(String, Instant)>,
}

type Attempts = Mutex<AttemptList>;

/// How long, and how many, early cancels are remembered.
const EARLY_KEPT: Duration = Duration::from_secs(30);
const EARLY_MAX: usize = 32;

/// One probe's side of [`Attempts`]: its entry lives as long as the probe.
struct Attempt<'a> {
    attempts: &'a Attempts,
    /// `None`: the page gave no `attempt`, so nothing cancels this probe.
    own: Option<(String, u64)>,
    stop: watch::Receiver<bool>,
}

impl Attempt<'_> {
    /// Ends when the person cancels this attempt; never otherwise.
    fn stopped(&self) -> impl Future<Output = ()> {
        let mut stop = self.stop.clone();
        async move {
            // The sender gone without a cancel (no `attempt`, or a later probe took its name).
            if stop.wait_for(|c| *c).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// `install_probe_cancelled` when the attempt was cancelled before it began.
    fn check(&self) -> Result<(), PageError> {
        if *self.stop.borrow() {
            return Err(err(CANCELLED));
        }
        Ok(())
    }

    /// Ends the attempt: `install_probe_cancelled` when it was cancelled. Checked under the lock the cancel holds, so
    /// a cancel that answered `true` always ends its probe with that error.
    fn finish(&mut self) -> Result<(), PageError> {
        let mut attempts = lock(self.attempts);
        if *self.stop.borrow() {
            return Err(err(CANCELLED));
        }
        if let Some((name, n)) = self.own.take() {
            if attempts.running.get(&name).is_some_and(|(m, _)| *m == n) {
                attempts.running.remove(&name);
            }
        }
        Ok(())
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// The error of a probe the person cancelled.
const CANCELLED: &str = "install_probe_cancelled";

/// Where the window reads a release's signed checksum file, and the key it must be signed with.
pub struct Release {
    base: String,
    key: Arc<pgp::composed::SignedPublicKey>,
}

impl Release {
    /// The project's releases and key: what every window uses.
    fn github() -> Release {
        Release { base: plan::RELEASE_BASE.into(), key: signature::project_key() }
    }
}

/// The installations of the window: its probes, plans, runs and the open sudo questions.
pub struct Installs {
    emit: Emit,
    log: Log,
    ssh: Arc<SshLinks>,
    rdp: Arc<RdpLinks>,
    /// The window's version: the one the wizard installs. A core already there of another version is taken when its
    /// protocol is compatible with the window's (`probe::core_state`, job-q38c).
    version: String,
    release: Release,
    programs: Programs,
    probes: Mutex<BTreeMap<String, Probed>>,
    plans: Mutex<BTreeMap<String, Planned>>,
    sudo: Mutex<BTreeMap<u64, oneshot::Sender<Option<Secret>>>>,
    attempts: Attempts,
    next: AtomicU64,
    /// The RDP connection of each Windows run while it is open, which the page may show (`core_install_view_*`).
    shown: Mutex<BTreeMap<String, Shown>>,
    /// The page's views of those sessions: the same frames as a core's RDP view (`partnerit_services::desktop_view`).
    views: Views,
}

/// A Windows run's session that the page may show, and the views of it open now.
struct Shown {
    session: Arc<partnerit_rdp::Session>,
    views: BTreeSet<u64>,
}

impl Installs {
    /// `version`: the window's release version, the bundle's (`tauri::PackageInfo::version`). Not
    /// `partnerit_link::VERSION`: the release stamps its version into the bundles and packages only, so every binary up to
    /// v0.2.2 carries the workspace's `0.1.0`, and the release files are named by the bundle's version.
    pub fn new(emit: Emit, ssh: Arc<SshLinks>, rdp: Arc<RdpLinks>, version: String) -> Arc<Installs> {
        Installs::with(emit, Arc::new(|l: &str| window_log!("core install: {l}")), ssh, rdp, version)
    }

    /// The same with another log and version (the tests install 0.2.2, the published release).
    pub fn with(emit: Emit, log: Log, ssh: Arc<SshLinks>, rdp: Arc<RdpLinks>, version: String) -> Arc<Installs> {
        Installs::with_release(emit, log, ssh, rdp, version, Release::github(), Programs::system())
    }

    fn with_release(emit: Emit, log: Log, ssh: Arc<SshLinks>, rdp: Arc<RdpLinks>, version: String, release: Release, programs: Programs) -> Arc<Installs> {
        Arc::new(Installs { emit, log, ssh, rdp, version, release, programs, probes: Mutex::default(), plans: Mutex::default(), sudo: Mutex::default(), attempts: Mutex::default(), next: AtomicU64::new(1), shown: Mutex::default(), views: Views::default() })
    }

    fn id(&self, prefix: &str) -> String {
        format!("{prefix}{}", self.next.fetch_add(1, Ordering::Relaxed))
    }

    fn attempt(&self, name: Option<&str>) -> Attempt<'_> {
        let (tx, stop) = watch::channel(false);
        let own = name.and_then(|name| {
            let mut attempts = lock(&self.attempts);
            attempts.early.retain(|(_, at)| at.elapsed() < EARLY_KEPT);
            if let Some(i) = attempts.early.iter().position(|(e, _)| e == name) {
                attempts.early.remove(i);
                // Cancelled before it began: the value stays readable after the sender is gone.
                let _ = tx.send(true);
                return None;
            }
            let n = self.next.fetch_add(1, Ordering::Relaxed);
            attempts.running.insert(name.to_string(), (n, tx));
            Some((name.to_string(), n))
        });
        Attempt { attempts: &self.attempts, own, stop }
    }

    /// Cancels the probe of the page's `attempt`; `false` when none of that name is running (the name is then
    /// remembered, for a probe that has not registered yet).
    pub fn cancel_probe(&self, attempt: &str) -> bool {
        let mut attempts = lock(&self.attempts);
        if let Some((_, stop)) = attempts.running.remove(attempt) {
            return stop.send(true).is_ok();
        }
        if attempts.early.len() >= EARLY_MAX {
            attempts.early.pop_front();
        }
        attempts.early.push_back((attempt.to_string(), Instant::now()));
        false
    }

    /// [`Installs::probe_attempt`] that nothing cancels.
    #[cfg(all(test, unix))]
    pub async fn probe(&self, host: &str, user: Option<&str>, port: Option<u16>, rdp_port: Option<u16>, interactive: bool, options: &[String]) -> Result<Value, PageError> {
        self.probe_attempt(None, host, user, port, rdp_port, interactive, options).await
    }

    /// Probes `host`: its SSH and RDP ports, and over SSH its system. `interactive`: the login may ask the person
    /// (`ssh-link-prompt` under the session `install:<host>`); otherwise it asks nothing.
    ///
    /// [`Installs::cancel_probe`] stops it by the page's `attempt`.
    #[allow(clippy::too_many_arguments)]
    pub async fn probe_attempt(&self, attempt: Option<&str>, host: &str, user: Option<&str>, port: Option<u16>, rdp_port: Option<u16>, interactive: bool, options: &[String]) -> Result<Value, PageError> {
        let mut attempt = self.attempt(attempt);
        attempt.check()?;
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
        let options = crate::cores::clean_options(options)?;
        let target = SshTarget { host: host.into(), user: user.map(str::to_string), port, options };
        let program = self.ssh.program().to_owned();
        let resolved = tokio::select! {
            r = probe::resolve(&program, &target) => r,
            _ = attempt.stopped() => return Err(err(CANCELLED)),
        };
        let rdp_port = rdp_port.unwrap_or(probe::RDP_PORT);
        let ssh_open = async {
            if resolved.via_proxy {
                None
            } else {
                Some(probe::port_open(&resolved.hostname, resolved.port).await)
            }
        };
        let (ssh_open, rdp_open) = tokio::select! {
            r = async { tokio::join!(ssh_open, probe::port_open(&resolved.hostname, rdp_port)) } => r,
            _ = attempt.stopped() => return Err(err(CANCELLED)),
        };
        let mut ssh = if ssh_open == Some(false) {
            SshProbe { login: "not_tried", code: Some("ssh_unreachable".into()), ..SshProbe::default() }
        } else if interactive {
            let session = format!("install:{host}");
            match self.ssh.askpass_launch(&session, &format!("PartnerIT core installation ssh {host}")).await {
                Ok(launch) => probe::login(&program, &target, Some(&launch.env()), attempt.stopped()).await,
                Err(e) => SshProbe { login: "not_tried", code: Some(e.code().to_string()), ..SshProbe::default() },
            }
        } else {
            probe::login(&program, &target, None, attempt.stopped()).await
        };
        attempt.finish()?;
        ssh.resolved = resolved;
        ssh.port_open = ssh_open;
        let id = self.id("p");
        let system = ssh.system.clone();
        let core = system.as_ref().and_then(|s| s.core_version().map(str::to_string));
        let (installs, install) = system.as_ref().map(plan::offered).unwrap_or_default();
        let view = json!({
            "id": id,
            "host": host,
            "user": user,
            "ssh": ssh,
            "rdp": { "port": rdp_port, "port_open": rdp_open },
            "core": with_place(probe::core_state(core.as_deref(), system.as_ref().and_then(|s| s.core_protocol), &self.version), system.as_ref().and_then(|s| s.core_path.clone()), system.as_ref().and_then(|s| s.core_scope.clone())),
            // The account's rights over SSH (`yes`, `no`, `unknown`), what can be installed and what is taken without
            // asking (`null`: the plan asks; the page may ask right away).
            "admin": system.as_ref().map(System::admin),
            "installs": installs,
            "install": install,
            "register": target.register(),
        });
        (self.log)(&format!("probe {id} of {host}: ssh {} {}, rdp {}", view["ssh"]["login"], view["ssh"]["code"], rdp_open));
        lock(&self.probes).insert(id, Probed { target, system, windows: None, view: view.clone() });
        Ok(view)
    }

    /// [`Installs::probe_rdp_attempt`] that nothing cancels.
    #[cfg(all(test, unix))]
    pub async fn probe_rdp(&self, probe: &str, account: &str) -> Result<Value, PageError> {
        self.probe_rdp_attempt(None, probe, account).await
    }

    /// The RDP probe of the probe `probe` for the Windows `account`: one logon (the certificate and the password are
    /// asked in the page as for a link, under the session `install:rdp:<host>`), a read-only job: whether the account
    /// is an administrator and its session elevated, UAC, and the cores at the installation's places with their
    /// versions. The plans of this probe over RDP use it.
    ///
    /// [`Installs::cancel_probe`] stops it by the page's `attempt`.
    pub async fn probe_rdp_attempt(&self, attempt: Option<&str>, probe: &str, account: &str) -> Result<Value, PageError> {
        let mut attempt = self.attempt(attempt);
        attempt.check()?;
        let probed = lock(&self.probes).get(probe).cloned().ok_or_else(|| err("install_probe_not_found"))?;
        let account = account.trim();
        if !probe::valid_user(account) {
            return Err(err("install_account_invalid"));
        }
        let target = RdpTarget { host: probed.target.host.clone(), port: probed.view["rdp"]["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(probe::RDP_PORT), account: account.to_string() };
        let session = format!("install:rdp:{}", probed.target.host);
        // A probe again (another account, or the same once more) replaces what this wizard kept.
        self.rdp.close_kept(probe).await;
        let facts = windows::probe(&self.rdp, probe, &session, &target, attempt.stopped()).await;
        if let Err(cancelled) = attempt.finish() {
            // A cancel that came as the job ended finds the connection already kept for the run.
            self.rdp.close_kept(probe).await;
            return Err(cancelled);
        }
        let facts = facts.map_err(|(code, detail)| {
            (self.log)(&format!("rdp probe of {probe} failed: {code} ({})", detail.as_deref().unwrap_or_default()));
            err_with(&code, json!({ "detail": detail }))
        })?;
        let found = facts.found().cloned();
        let installed = found.as_ref().and_then(|c| c.version().map(str::to_string));
        let offered = plan::plan(plan::Target::Windows(Some(&facts)), &self.version, &Inputs::default());
        let (installs, install) = (offered.installs, offered.install);
        let view = json!({
            "probe": probe,
            "account": account,
            "windows": facts,
            "admin": if facts.admin { "yes" } else { "no" },
            "core": with_place(probe::core_state(installed.as_deref(), found.as_ref().and_then(|c| c.protocol), &self.version), found.as_ref().map(|c| c.path.clone()), found.as_ref().map(|c| c.scope.clone())),
            "installs": installs,
            "install": install,
        });
        (self.log)(&format!("rdp probe of {probe}: admin {}, elevated {}, {} core(s)", facts.admin, facts.elevated, facts.cores.len()));
        if let Some(p) = lock(&self.probes).get_mut(probe) {
            p.windows = Some((account.to_string(), facts));
        }
        Ok(view)
    }

    /// The plan for the probe `probe`: over SSH (`transport` `ssh`) or for the Windows `account` over RDP (`rdp`), on
    /// the window's version (`version` replaces it in tests only), on `route` when the person chose one, installed by
    /// `install` when the person chose who installs (`admin`: the administrator's account of `elevated_login`).
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_as(&self, probe: &str, transport: &str, route: Option<&str>, account: Option<&str>, install: Option<&str>, admin: Option<&str>, version: Option<&str>) -> Result<Value, PageError> {
        let probed = lock(&self.probes).get(probe).cloned().ok_or_else(|| err("install_probe_not_found"))?;
        let version = version.unwrap_or(&self.version).to_string();
        if !plan::valid_version(&version) {
            return Err(err_with("install_version_invalid", json!({ "version": version })));
        }
        let route = match route {
            Some(r) => Some(Route::parse(r).ok_or_else(|| err("install_route_invalid"))?),
            None => None,
        };
        let install = match install {
            Some(i) => Some(Install::parse(i).ok_or_else(|| err("install_install_invalid"))?),
            None => None,
        };
        let admin = match (install, admin.map(str::trim).filter(|a| !a.is_empty())) {
            (Some(Install::ElevatedLogin), Some(a)) if probe::valid_user(a) => Some(a.to_string()),
            (Some(Install::ElevatedLogin), Some(_)) => return Err(err("install_admin_invalid")),
            (Some(Install::ElevatedLogin), None) => return Err(err("install_admin_needed")),
            _ => None,
        };
        let (transport, account) = match transport {
            "ssh" => ("ssh", None),
            "rdp" => {
                let a = account.map(str::trim).filter(|a| probe::valid_user(a)).ok_or_else(|| err("install_account_invalid"))?;
                ("rdp", Some(a.to_string()))
            }
            _ => return Err(err("install_transport_invalid")),
        };
        // The RDP probe's facts count for the account it logged on as only.
        let facts = probed.windows.as_ref().filter(|(a, _)| Some(a) == account.as_ref()).map(|(_, f)| f);
        // The file the window would bring, and whether the window reaches the release (its checksum file).
        let file = match (transport, &probed.system) {
            ("rdp", _) => Some(ReleaseFile::windows(&version)),
            (_, Some(s)) => plan::format_of(s).and_then(|f| ReleaseFile::linux(f, &version, &s.arch)),
            _ => None,
        };
        let mut untrusted = None;
        let listed = match &file {
            Some(f) => match fetch::sums(&format!("{}/v{version}/{}", self.release.base, f.sums_name), &self.release.key).await {
                Ok(sums) => fetch::listed(&sums, &f.name),
                Err(fetch::NoSums::Unreachable(_)) => None,
                Err(fetch::NoSums::Untrusted(u)) => {
                    untrusted = Some(signature_error(u, "install_signature_missing", &f.sums_name));
                    None
                }
            },
            None => None,
        };
        let inputs = Inputs { route, install, window_online: listed.is_some(), sha256: listed.clone() };
        let steps = match (transport, &probed.system) {
            ("rdp", _) => plan::plan(Target::Windows(facts), &version, &inputs),
            (_, Some(s)) => plan::plan(Target::Ssh(s), &version, &inputs),
            (_, None) => Steps { route: Route::Instructions, routes: vec![], steps: vec![], file: None, instructions: Some(plan::Instructions { reason: "login_needed", file: None }), install: None, installs: vec![], question: None },
        };
        // A release whose checksum file is not the project's installs nothing, by any route.
        if let Some(e) = untrusted.filter(|_| steps.route != Route::Instructions || steps.question.is_some()) {
            (self.log)(&format!("plan from {probe} refused: {} {}", e.code, e.data));
            return Err(e);
        }
        // Who installs is the person's choice only among what is offered: never another one in its place.
        if let Some(i) = install {
            if steps.install != Some(i) && !steps.installs.is_empty() {
                return Err(err_with("install_not_offered", json!({ "install": i, "installs": steps.installs })));
            }
        }
        let id = self.id("i");
        let planned = Planned { probe: probe.into(), transport, account, admin, version, steps, listed, chosen: None, running: None };
        let view = self.plan_view(&id, &planned, &probed);
        (self.log)(&format!("plan {id} from {probe}: {transport}, install {:?}, route {:?}", planned.steps.install, planned.steps.route));
        lock(&self.plans).insert(id, planned);
        Ok(view)
    }

    /// The facts of the RDP probe for the plan's account, when it ran for it.
    fn facts<'a>(p: &Planned, probed: &'a Probed) -> Option<&'a WindowsFacts> {
        probed.windows.as_ref().filter(|(a, _)| Some(a) == p.account.as_ref()).map(|(_, f)| f)
    }

    fn plan_view(&self, id: &str, p: &Planned, probed: &Probed) -> Value {
        // How root is reached on the computer.
        let root = match (p.steps.install, &probed.system) {
            (Some(Install::System), Some(s)) => Some(if s.privilege == "root" { "root" } else { "sudo" }),
            (Some(Install::ElevatedSudo), _) => Some("sudo"),
            (Some(Install::ElevatedLogin), _) => Some("admin_login"),
            (Some(Install::ElevatedSu), _) => Some("su"),
            _ => None,
        };
        let state = if p.steps.question.is_some() {
            "question"
        } else if p.steps.route == Route::Instructions {
            "instructions"
        } else {
            "ready"
        };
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
            "state": state,
            "question": p.steps.question,
            "install": p.steps.install,
            "installs": p.steps.installs,
            "admin": p.admin,
            "route": p.steps.route,
            "routes": p.steps.routes,
            "steps": p.steps.steps,
            "file": file,
            "chosen": p.chosen.as_ref().map(|c| json!({ "sha256": c.sha256, "verified": c.verified })),
            "instructions": p.steps.instructions,
            "root": if p.transport == "ssh" { root } else { None },
            // Windows: the UAC prompt `elevated_uac` brings up (`consent`, `credentials` or `silent`: none), when the RDP probe told.
            "uac_prompt": if p.transport == "rdp" { plan::uac_prompt(Self::facts(p, probed)) } else { None },
            "register": register,
        })
    }

    /// The person's file for the plan `plan` (route `window_file`): its name must be the release's exact name (the
    /// name carries the version), its SHA-256 is checked against the checksum file the person picked
    /// (`sums_path`, with its signature `<sums_path>.asc` beside it) or the one the window fetched; without either it is unverified, and the run needs the person's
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
                let body = std::fs::read(&sp).map_err(|_| err("install_sums_unreadable"))?;
                let mut sig_path = sp.clone().into_os_string();
                sig_path.push(".asc");
                let sig = match std::fs::metadata(&sig_path) {
                    Ok(m) if m.len() <= signature::SIG_MAX as u64 => Some(std::fs::read(&sig_path).map_err(|_| err("install_sums_unreadable"))?),
                    Ok(_) => return Err(signature_error(Untrusted::Invalid("the file is too large".into()), "", &expected.sums_name)),
                    Err(_) => None,
                };
                let text = signature::signed_text(&self.release.key, &body, sig.as_deref()).map_err(|u| signature_error(u, "install_sums_signature_missing", &expected.sums_name))?;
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
        let inputs = Inputs { route: Some(Route::WindowFile), install: p.steps.install, window_online: p.listed.is_some(), sha256: Some(sha.clone()) };
        p.steps = match (p.transport, &probed.system) {
            ("rdp", _) => plan::plan(Target::Windows(Self::facts(p, &probed)), &p.version, &inputs),
            (_, Some(s)) => plan::plan(Target::Ssh(s), &p.version, &inputs),
            _ => return Err(err("install_probe_incomplete")),
        };
        let view = self.plan_view(plan_id, p, &probed);
        Ok(json!({ "file": { "name": got, "size": size, "sha256": sha, "verified": verified }, "plan": view }))
    }

    /// Runs the plan `plan_id` and returns its outcome; the page sees its steps as events meanwhile.
    pub async fn run(self: &Arc<Self>, plan_id: &str, accept_unverified: bool) -> Result<Value, PageError> {
        let (cancel_rx, steps, transport, account, admin, version, chosen, listed, probe) = {
            let mut plans = lock(&self.plans);
            let p = plans.get_mut(plan_id).ok_or_else(|| err("install_plan_not_found"))?;
            if p.running.is_some() {
                return Err(err("install_running"));
            }
            // The question is the person's to answer: a plan that still asks runs nothing (the page plans again with
            // the answer).
            if p.steps.question.is_some() || p.steps.install.is_none() && p.steps.route != Route::Instructions {
                return Err(err_with("install_choice_needed", json!({ "installs": p.steps.installs })));
            }
            match p.steps.route {
                Route::Instructions => return Err(err("install_nothing_to_run")),
                Route::WindowFile if p.chosen.is_none() => return Err(err("install_file_needed")),
                Route::WindowFile if !p.chosen.as_ref().is_some_and(|c| c.verified) && !accept_unverified => return Err(err("install_file_unverified")),
                _ => {}
            }
            let (tx, rx) = watch::channel(false);
            p.running = Some(tx);
            (rx, p.steps.clone(), p.transport, p.account.clone(), p.admin.clone(), p.version.clone(), p.chosen.clone(), p.listed.clone(), p.probe.clone())
        };
        let probed = lock(&self.probes).get(&probe).cloned();
        // Whose password sudo asks for: the account that logs in (the administrator's in a second login).
        let account_of_sudo = admin.clone().or_else(|| probed.as_ref().and_then(|p| p.target.user.clone()));
        // The UAC prompt Windows shows this account (the RDP probe's facts for it).
        let uac_prompt = plan::uac_prompt(probed.as_ref().and_then(|p| p.windows.as_ref()).filter(|(a, _)| Some(a) == account.as_ref()).map(|(_, f)| f));
        let sink: Arc<dyn Sink> = Arc::new(PageSink {
            installs: self.clone(),
            plan: plan_id.to_string(),
            host: probed.as_ref().map(|p| p.target.host.clone()).unwrap_or_default(),
            account: account_of_sudo,
            windows_account: account.clone(),
            uac_prompt,
        });
        (self.log)(&format!("run {plan_id}: {transport}, install {:?}, route {:?}", steps.install, steps.route));
        let outcome = match probed {
            Some(probed) => self.run_steps(&probe, &probed, &steps, transport, account, admin, &version, chosen, listed, sink, cancel_rx).await,
            None => Outcome::failed("install_probe_not_found", None, None),
        };
        if let Some(p) = lock(&self.plans).get_mut(plan_id) {
            p.running = None;
        }
        let value = run::outcome_value(&outcome);
        // The step's number, not the detail: a failed step's can be a command's output.
        let step = value["step"].as_u64().map(|s| format!(" at step {s}")).unwrap_or_default();
        (self.log)(&format!("run {plan_id} ended: {}{step}", outcome.code()));
        (self.emit)("core-install-finished", json!({ "plan": plan_id, "outcome": value }));
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_steps(&self, probe_id: &str, probed: &Probed, steps: &Steps, transport: &str, account: Option<String>, admin: Option<String>, version: &str, chosen: Option<Chosen>, listed: Option<String>, sink: Arc<dyn Sink>, cancel: watch::Receiver<bool>) -> Outcome {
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
        // A second login as an administrator's account (`elevated_login`) logs on as that account; the other installs
        // as the person's.
        let admin = admin.filter(|_| steps.install == Some(Install::ElevatedLogin));
        match transport {
            "rdp" => {
                let Some(file) = file else { return Outcome::failed("install_file_needed", None, None) };
                // The new core runs in the person's own session, so only the connection of the person's account serves
                // its first link; an administrator's logon is closed after the run.
                let after = if admin.is_none() { windows::After::KeepForLink } else { windows::After::Close };
                let target = RdpTarget { host: probed.target.host.clone(), port: probed.view["rdp"]["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(probe::RDP_PORT), account: admin.clone().or_else(|| account.clone()).unwrap_or_default() };
                let session = format!("install:rdp:{}", probed.target.host);
                // Under `elevated_login` the person's own connection, for what only the person's session can do.
                let person = admin.is_some().then(|| RdpTarget { account: account.clone().unwrap_or_default(), ..target.clone() });
                windows::run(&self.rdp, probe_id, &session, &target, person.as_ref(), after, &steps.steps, &file, version, sink, cancel).await
            }
            _ => {
                let root = match (steps.install, probed.system.as_ref().map(|s| s.privilege.as_str())) {
                    (Some(Install::System), Some("root")) => Root::Direct,
                    (Some(Install::ElevatedLogin), _) => Root::Auto,
                    (Some(Install::ElevatedSu), _) => Root::Su,
                    // `system` through sudo, `elevated_sudo`; `user` has no root steps.
                    _ => Root::Sudo,
                };
                let target = match &admin {
                    Some(a) => SshTarget { user: Some(a.clone()), ..probed.target.clone() },
                    None => probed.target.clone(),
                };
                let who = match &target.user {
                    Some(u) => format!("{u}@{}", target.host),
                    None => target.host.clone(),
                };
                let session = format!("install:{}", probed.target.host);
                // The login may ask the person (a password, the host key) through the askpass endpoint; without the
                // endpoint it asks nothing.
                let launch = self.ssh.askpass_launch(&session, &format!("PartnerIT core installation ssh {who}")).await.ok();
                let program = self.ssh.program().to_owned();
                let spec = run::Spec { program: &program, target: &target, env: launch.as_ref().map(|l| l.env()), steps: &steps.steps, root, programs: &self.programs, file, file_name: steps.file.as_ref().map(|f| f.name.as_str()), version };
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

    /// The wizard of the probe `probe` was closed or cancelled: its running plans are cancelled and the RDP connection
    /// it kept for its next step (job-ds8r) is closed. Idempotent; an unknown probe has nothing to close. Returns how
    /// many connections were closed.
    pub async fn close(&self, probe: &str) -> usize {
        for p in lock(&self.plans).values().filter(|p| p.probe == probe) {
            if let Some(r) = &p.running {
                let _ = r.send(true);
            }
        }
        let n = self.rdp.close_kept(probe).await;
        (self.log)(&format!("wizard of {probe} closed: {n} kept RDP connection(s) closed"));
        n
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

    /// Opens a view of the RDP session of the Windows run of `plan` (`core-install-session` `open`), its messages to
    /// `sink` (`view.rs`). The first view turns the connection's picture on.
    pub async fn view_open(&self, plan: &str, sink: ViewSink) -> Result<Opened, PageError> {
        let session = lock(&self.shown).get(plan).map(|s| s.session.clone()).ok_or_else(|| err("install_session_not_shown"))?;
        let first = lock(&self.shown).get(plan).is_some_and(|s| s.views.is_empty());
        if first {
            // Suppress Output off: the server sends the whole desktop again.
            session.suppress(false).await.map_err(|e| err_with("install_session_not_shown", json!({ "detail": e.to_string() })))?;
        }
        let opened = self.views.open(session, sink);
        match lock(&self.shown).get_mut(plan) {
            Some(s) => {
                s.views.insert(opened.view);
            }
            None => {
                // The run's connection closed meanwhile.
                self.views.close(opened.view);
                return Err(err("install_session_not_shown"));
            }
        }
        (self.log)(&format!("view {} of the session of {plan} opened", opened.view));
        Ok(opened)
    }

    /// The page drew `count` binary messages of `view`.
    pub fn view_ack(&self, view: u64, count: u32) {
        self.views.ack(view, count);
    }

    /// Closes `view` of `plan`'s session; the last view turns the picture off again. Idempotent.
    pub async fn view_close(&self, plan: &str, view: u64) {
        self.views.close(view);
        let quiet = {
            let mut shown = lock(&self.shown);
            match shown.get_mut(plan) {
                Some(s) => (s.views.remove(&view) && s.views.is_empty()).then(|| s.session.clone()),
                None => None,
            }
        };
        if let Some(s) = quiet {
            let _ = s.suppress(true).await;
        }
    }

    /// The person's input in a view of `plan`'s session: the events of a core's RDP view (`view::UserInput`), or
    /// `[{"type":"refresh"}]`, the page's request for a key picture. Returns the number of events skipped. Nothing of the
    /// input is logged: it may be an administrator's password typed into the UAC prompt.
    pub async fn view_input(&self, plan: &str, events: Value) -> Result<usize, PageError> {
        let (session, views) = lock(&self.shown).get(plan).map(|s| (s.session.clone(), s.views.clone())).ok_or_else(|| err("install_session_not_shown"))?;
        if events.as_array().is_some_and(|a| a.len() == 1 && a[0]["type"] == "refresh") {
            views.iter().for_each(|v| self.views.refresh(*v));
            return Ok(0);
        }
        let input: Vec<UserInput> = serde_json::from_value(events).map_err(|_| err_with("install_view_bad_input", json!({ "detail": "the events are not view input events" })))?;
        let (events, skipped) = view::to_events(&input, session.size()).map_err(|d| err_with("install_view_bad_input", json!({ "detail": d })))?;
        session.input_from_user(&events).await.map_err(|e| err_with("install_session_not_shown", json!({ "detail": e.to_string() })))?;
        Ok(skipped)
    }
}

/// The page's side of a run: the events of its steps and the sudo question.
struct PageSink {
    installs: Arc<Installs>,
    plan: String,
    host: String,
    /// The account that logged in (the person's, or the administrator's of a second login): sudo asks for its password.
    account: Option<String>,
    /// The Windows account of an RDP run.
    windows_account: Option<String>,
    /// The UAC prompt Windows shows that account (`consent`, `credentials` or `silent`: none), when the RDP probe told.
    uac_prompt: Option<&'static str>,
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

    fn ask_root(&self, kind: &'static str) -> Pin<Box<dyn Future<Output = Option<Secret>> + Send>> {
        let id = self.installs.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.installs.sudo).insert(id, tx);
        // `sudo` wants the logged-in account's own password, `su` root's.
        let account = if kind == "su" { Some("root".to_string()) } else { self.account.clone() };
        (self.installs.emit)("core-install-sudo-prompt", json!({ "plan": self.plan, "id": id, "host": self.host, "kind": kind, "account": account, "answerWithinMs": SUDO_ASK_LIMIT.as_millis() as u64 }));
        let asked = Asked { installs: self.installs.clone(), plan: self.plan.clone(), id };
        Box::pin(async move {
            let a = tokio::time::timeout(SUDO_ASK_LIMIT, rx).await;
            drop(asked);
            a.ok().and_then(Result::ok).flatten()
        })
    }

    fn session(&self, session: Option<Arc<partnerit_rdp::Session>>) {
        match session {
            Some(s) => {
                let (width, height) = s.size();
                lock(&self.installs.shown).insert(self.plan.clone(), Shown { session: s, views: BTreeSet::new() });
                (self.installs.emit)("core-install-session", json!({ "plan": self.plan, "state": "open", "width": width, "height": height }));
            }
            None => {
                // The views end with their last message, `closed`: by themselves when the connection closed, or here
                // when it is kept for the new core's link (job-ds8r). The page closes them with
                // `core_install_view_close`.
                if let Some(shown) = lock(&self.installs.shown).remove(&self.plan) {
                    for v in shown.views {
                        self.installs.views.end(v, "client_disconnected", "the installation's run ended");
                    }
                }
                (self.installs.emit)("core-install-session", json!({ "plan": self.plan, "state": "closed" }));
            }
        }
    }

    fn uac(&self, id: usize, state: &'static str) {
        (self.installs.log)(&format!("run {}: UAC prompt {state}", self.plan));
        (self.installs.emit)(
            "core-install-uac",
            json!({
                "plan": self.plan, "step": id, "state": state, "host": self.host, "account": self.windows_account,
                "prompt": self.uac_prompt, "limit_s": windows::UAC_WAIT.as_secs(),
            }),
        );
    }
}

// ---- the page's commands

/// Probes a computer for the core wizard; see [`Installs::probe_attempt`].
#[tauri::command]
pub async fn core_install_probe(installs: State<'_, Arc<Installs>>, host: String, user: Option<String>, port: Option<u16>, rdp_port: Option<u16>, interactive: Option<bool>, options: Option<Vec<String>>, attempt: Option<String>) -> Result<Value, PageError> {
    installs.probe_attempt(attempt.as_deref(), &host, user.as_deref(), port, rdp_port, interactive.unwrap_or(false), &options.unwrap_or_default()).await
}

/// The RDP probe of a probe for a Windows account; see [`Installs::probe_rdp_attempt`].
#[tauri::command]
pub async fn core_install_probe_rdp(installs: State<'_, Arc<Installs>>, probe: String, account: String, attempt: Option<String>) -> Result<Value, PageError> {
    installs.probe_rdp_attempt(attempt.as_deref(), &probe, &account).await
}

/// Cancels a running probe (of either kind) by the `attempt` the page gave it; see [`Installs::cancel_probe`].
#[tauri::command]
pub fn core_install_probe_cancel(installs: State<'_, Arc<Installs>>, attempt: String) -> bool {
    installs.cancel_probe(&attempt)
}

/// The found core's state with where it is (`path`, `scope`).
fn with_place(mut state: Value, path: Option<String>, scope: Option<String>) -> Value {
    state["path"] = json!(path);
    state["scope"] = json!(scope);
    state
}

/// The plan for a probe; see [`Installs::plan_as`]. The page cannot set the version: it is the window's. `install`:
/// who installs (`system`, `user`, `elevated_sudo`, `elevated_login` with `admin`, `elevated_su`), the person's answer
/// to the plan's question.
#[tauri::command]
pub async fn core_install_plan(installs: State<'_, Arc<Installs>>, probe: String, transport: Option<String>, route: Option<String>, account: Option<String>, install: Option<String>, admin: Option<String>) -> Result<Value, PageError> {
    installs.plan_as(&probe, transport.as_deref().unwrap_or("ssh"), route.as_deref(), account.as_deref(), install.as_deref(), admin.as_deref(), None).await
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

/// The wizard of a probe was closed or cancelled; see [`Installs::close`]. Answers how many kept RDP connections were
/// closed.
#[tauri::command]
pub async fn core_install_close(installs: State<'_, Arc<Installs>>, probe: String) -> Result<usize, PageError> {
    Ok(installs.close(&probe).await)
}

/// Opens the page's view of the RDP session of a Windows run (`core-install-session`); see [`Installs::view_open`].
/// The messages on `on_frame` are those of a core's RDP view.
#[tauri::command]
pub async fn core_install_view_open(installs: State<'_, Arc<Installs>>, plan: String, on_frame: Channel<InvokeResponseBody>) -> Result<Opened, PageError> {
    let sink: ViewSink = Arc::new(move |m: Message| {
        let body = match m {
            Message::Json(s) => InvokeResponseBody::Json(s),
            Message::Binary(b) => InvokeResponseBody::Raw(b),
        };
        on_frame.send(body).map_err(|_| ())
    });
    installs.view_open(&plan, sink).await
}

/// The page drew `count` binary messages of `view`.
#[tauri::command]
pub fn core_install_view_ack(installs: State<'_, Arc<Installs>>, view: u64, count: u32) {
    installs.view_ack(view, count)
}

/// Closes a view of a run's session.
#[tauri::command]
pub async fn core_install_view_close(installs: State<'_, Arc<Installs>>, plan: String, view: u64) -> Result<(), PageError> {
    installs.view_close(&plan, view).await;
    Ok(())
}

/// The person's input in the view of a run's session; see [`Installs::view_input`].
#[tauri::command]
pub async fn core_install_view_input(installs: State<'_, Arc<Installs>>, plan: String, events: Value) -> Result<usize, PageError> {
    installs.view_input(&plan, events).await
}

/// The answer to `core-install-sudo-prompt`.
#[tauri::command]
pub fn core_install_sudo_answer(installs: State<'_, Arc<Installs>>, id: u64, choice: String, value: Option<String>) -> Result<(), PageError> {
    installs.sudo_answer(id, &choice, value.map(Secret::new))
}

// The stand-ins of these tests (`ssh`, `sudo`, `partnerit-core`) are shell scripts, so they are Unix-only (job-j5cv).
#[cfg(all(test, unix))]
mod tests;
