//! partnerit-core as a library: the one program of a PartnerIT computer. [`Program::start`] composes, in one process,
//!
//! - the pseudo-terminals (`partnerit_pty`), reached by the services over an in-process stream
//!   (`partnerit_services::pty_host`);
//! - the services (`partnerit_services`): SSH, RDP, VNC and web sessions, agents, the approval gate, the audit log,
//!   the knowledge base, synchronisation;
//! - the link to a window (`partnerit_link`, `partnerit-app/crates/link/PROTOCOL.md`) on a private socket in the state
//!   directory (on Windows a named pipe only the account can open, with a new random name at every start), accepted only from a window key listed in `authorized_windows` in the data directory
//!   ([`authorized`]), or from a window that proves the one-time pairing code in the state directory
//!   (`partnerit_link::pairing`). A pairing while another window is attached must be confirmed in that window
//!   ([`link_ui::LinkUi::confirm_pairing`]); every pairing and revocation is an audit record and is listed in the
//!   welcome of the next window that attaches ([`key_changes`]). [`admin`] holds the `pair` and `windows` commands.
//!   One window is attached at a time: [`window_session`] keeps its window session (resumed by the token of the last
//!   welcome), numbers the links, hands the core to a second window and tells the first one, and writes the links'
//!   audit records.
//!
//! Every program the core starts ends with it, also when the core is killed ([`leftovers`]), and the welcome says
//! whether the core outlives the account's logout ([`logind`]). [`places`] and [`daemon`] serve `partnerit-core serve`
//! as the account's detached core.
//!
//! The services' UI port is the link ([`link_ui`]); the window's requests are served by [`requests`]. With a server
//! configured ([`Settings::login`]) the core works in the server mode: it is the OAuth client of its device, keeps and
//! renews the ticket, and its login gate lets work start only with a valid ticket ([`login`]); without one it works in
//! the standalone mode, with no server and no login, and keeps the services' data in `<data>/standalone`. The window
//! changes the mode through [`work_mode`]: the core records the change, writes its user configuration file and stops
//! ([`Program::stop_requested`]). `main.rs` runs it as `partnerit-core serve`; the tests and the
//! test driver start it in their own process.

pub mod admin;
pub mod authorized;
pub mod config;
pub mod daemon;
#[cfg(any(target_os = "linux", windows))]
pub mod front;
pub mod install_info;
pub mod key_changes;
pub mod leftovers;
pub mod link_ui;
pub mod login;
pub mod logind;
pub mod places;
#[cfg(windows)]
mod rdp;
pub mod requests;
#[cfg(unix)]
pub mod search_path;
#[cfg(any(windows, test))]
pub mod system_file;
#[cfg(feature = "test-driver")]
pub mod test_driver;
pub mod upgrade;
pub mod window_session;
pub mod work_mode;
pub mod wss;

use authorized::AuthorizedWindows;
use key_changes::KeyChanges;
use link_ui::Confirmation;
use login::{Login, LoginSettings};
use partnerit_audit::{Context, Event};
use partnerit_link::pairing::CONFIRMATION_TIME_LIMIT;
use partnerit_link::{Acceptor, AttemptLimits, Attempts, CodeFile, CoreConfig, Incoming, KeyChange, Options, Stated, WindowKey, WindowKeys, Welcome};
use partnerit_services::audit_view::FacetCache;
use partnerit_services::core_identity::{self, CoreContext};
use partnerit_services::dispatch::Commands;
use partnerit_services::gate::Gate;
use partnerit_services::pty_host::Manager;
use partnerit_services::services::{create_private_dir, Services, ServicesConfig, TestHooks};
use partnerit_services::{rt, tools_status};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// How often the core sweeps the key changes (audit records of revocations made by the command) and closes the link of
/// a window whose key was revoked.
const SWEEP_PERIOD: Duration = Duration::from_secs(2);

/// The socket's file name in the state directory.
pub const SOCKET: &str = "core.sock";

/// Where the core listens: the socket in the state directory; on Windows a named pipe with 128 random bits in its name
/// (`partnerit_pipe`), which the lock names for every starter.
fn endpoint(state_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    return state_dir.join(SOCKET);
    #[cfg(windows)]
    {
        let _ = state_dir;
        PathBuf::from(partnerit_pipe::random_name("partnerit-core"))
    }
}

/// What a core is started with.
pub struct Settings {
    /// Where the socket and the services' runtime files live (private, 0700; short enough for a socket path).
    pub state_dir: PathBuf,
    /// Where the core keeps its data: the instance id, `authorized_windows`, the audit log, the stores.
    pub data_dir: PathBuf,
    /// The core's own executable (`partnerit_ssh::askpass_mode::own_exe`): the program `ssh` runs as `SSH_ASKPASS` in
    /// askpass mode and the program the agents' launch files run as `mcp-bridge` and `hook-bridge`. The password
    /// endpoint and the agents' socket answer only requesters that run it. It replaced the helpers
    /// `partnerit-askpass`, `partnerit-mcp-bridge` and `partnerit-hook-bridge`.
    pub program: PathBuf,
    pub resource_dir: Option<PathBuf>,
    /// The environment of the programs in the core's terminals.
    pub env: Vec<(OsString, OsString)>,
    pub hooks: TestHooks,
    /// Where the Kubernetes contexts of this machine are ([`partnerit_services::services::ServicesConfig::kube`]).
    pub kube: Option<partnerit_services::KubeSetup>,
    /// The server and the login of the server mode; `None` is the standalone mode.
    pub login: Option<LoginSettings>,
    /// The transports the core accepts links over ([`config::Switches`]); a link over another is refused with the reason.
    pub switches: config::Switches,
    /// The TLS of WSS links: the certificate settings and `behind_proxy` ([`wss::WssTls`]); used only when the WSS switch
    /// is set.
    pub wss_tls: wss::WssTls,
    /// Display sessions for programs with a graphical interface: the `display` setting ([`config::Effective::display`];
    /// `partnerit_services::display`).
    pub display: bool,
    /// Web sessions run their browser on the window's computer unless `tmux_web_open` asks for `core`: the `web_local`
    /// setting ([`config::Effective::web_local`]; `partnerit_web_tools::local`).
    pub web_local: bool,
    /// The work-mode setting as the window sees and changes it ([`work_mode`]).
    pub work_mode: work_mode::WorkModeConfig,
}

/// A running core.
pub struct Program {
    services: Arc<Services>,
    manager: Arc<Manager>,
    ui: Arc<link_ui::LinkUi>,
    sessions: Arc<window_session::WindowSessions>,
    login: Option<Arc<Login>>,
    core: CoreContext,
    socket: PathBuf,
    accepting: JoinHandle<()>,
    sweeping: JoinHandle<()>,
    stop: Arc<tokio::sync::Notify>,
    wss: wss::WssLinks,
    /// For the RDP link ([`Program::serve_rdp_link`]).
    #[cfg(windows)]
    links: Links,
    _guard: partnerit_pty::socket::SocketGuard,
}

impl Program {
    /// Starts the terminals and the services, then listens. Run it on the services' runtime
    /// (`partnerit_services::rt`). A failed start of the services is an error; in the server mode the services start
    /// only with a valid ticket (restored from the cache, renewed, or from the next login), and a core without one
    /// starts and waits for the login.
    pub async fn start(settings: Settings) -> io::Result<Program> {
        let Settings { state_dir, data_dir, program, resource_dir, env, hooks, kube, login, switches, wss_tls, display, web_local, work_mode } = settings;
        #[cfg(feature = "test-driver")]
        let hooks = with_test_hooks(hooks, &data_dir);
        create_private_dir(&state_dir)?;
        create_private_dir(&data_dir)?;
        let core = core_identity::core_context(&data_dir)?;
        // What a killed core of this state directory left behind ends before anything new starts.
        leftovers::sweep(&state_dir);
        leftovers::note_scope(&state_dir);

        let manager = Arc::new(Manager::new(env, PathBuf::from("/")));
        manager.pty().record_sessions(state_dir.join(leftovers::SESSIONS));
        manager.start().await.map_err(|e| io::Error::other(format!("the terminals could not start: {}", e.code)))?;
        let ui = link_ui::LinkUi::new(&core.instance);
        let standalone = login.is_none();
        let gate = Gate::new(standalone);
        let services = Services::new(ServicesConfig {
            ui: ui.clone(),
            gate: gate.clone(),
            manager: manager.clone(),
            data_dir: work_mode::services_data_dir(&data_dir, standalone),
            runtime_dir: state_dir.join("run"),
            resource_dir,
            program,
            core: core.clone(),
            standalone,
            hooks,
            kube,
        });
        ui.set_services(&services);
        services.set_display_enabled(display);
        services.set_web_local(web_local);
        services.set_web_window(link_ui::WebWindow::new(&ui));
        let login = match login {
            Some(settings) => {
                // A revoked device, a disabled user and the logout end everything the core runs: the services' sessions
                // and agents, then the terminals. The hooks run on the thread that noticed (never a runtime worker).
                // Weak: the gate belongs to the services, and a strong reference here would keep them (and their audit
                // log's lock) alive after the core stops.
                let s = Arc::downgrade(&services);
                gate.on_end_all(move |reason| {
                    if let Some(s) = s.upgrade() {
                        s.on_end_all(reason);
                    }
                });
                let m = Arc::downgrade(&manager);
                gate.on_end_all(move |_| {
                    if let Some(m) = m.upgrade() {
                        rt::block_on(m.end_all());
                    }
                });
                let (gate, services, ui, data_dir, host, account) = (gate.clone(), services.clone(), ui.clone(), data_dir.clone(), core.host.clone(), core.account.clone());
                let started = rt::spawn_blocking(move || Login::start(settings, &data_dir, &host, &account, &gate, &services, &ui)).await;
                Some(started.map_err(io::Error::other)?.map_err(io::Error::other)?)
            }
            None => None,
        };
        services.want();
        services.start().await;
        if gate.may_start_work().is_ok() && services.running().is_none() {
            // The core still listens: a window that attaches sees why in `tools_status` and starts them again with
            // `tools_retry` (a held audit log, a missing helper), as it does for every other failure of the tools.
            let status = serde_json::to_string(&tools_status::tools_status(&services)).unwrap_or_default();
            eprintln!("[PartnerIT] the services could not start: {status}");
        }
        let commands = Commands { services: services.clone(), manager: manager.clone(), gate, facets: Arc::new(FacetCache::default()) };

        let socket = endpoint(&state_dir);
        let (listener, guard) = partnerit_pty::socket::bind_private(&socket).map_err(io::Error::other)?;
        let sessions = window_session::WindowSessions::new(ui.clone(), services.clone());
        let keys = Keys {
            authorized: AuthorizedWindows::in_data_dir(&data_dir),
            changes: KeyChanges::in_data_dir(&data_dir),
            sessions: sessions.clone(),
            services: services.clone(),
        };
        keys.sweep();
        if let Some(login) = &login {
            let keys = keys.clone();
            login.watch_keys(keys.changes.clone(), move || keys.sweep());
        }
        // The code file is in the state directory, next to the socket: the core's private runtime directory, where a
        // window on this computer reads it (`partnerit_link::link_local`).
        let mut config = CoreConfig::new(&core.instance, &core.host, &core.account);
        config.outlives_logout = logind::outlives_logout();
        // What the core serves, so that a newer window marks what this core lacks instead of calling it (job-q38c).
        config.capabilities = requests::capabilities();
        // Windows: GUI programs need the core in an interactive session of its account; the welcome says whether it is.
        #[cfg(windows)]
        {
            config.interactive_session = front::windows::core_side::interactive_session();
        }
        let acceptor = Acceptor::new(config, Arc::new(keys.authorized.clone()), Attempts::new(AttemptLimits::default())).with_pairing(CodeFile::in_dir(&state_dir));
        let sweeping = rt::spawn({
            let keys = keys.clone();
            async move {
                loop {
                    tokio::time::sleep(SWEEP_PERIOD).await;
                    keys.sweep();
                }
            }
        });
        let stop = Arc::new(tokio::sync::Notify::new());
        let mode = Arc::new(requests::Mode { config: work_mode, stop: stop.clone(), sessions: sessions.clone() });
        let links = Links {
            acceptor,
            ui: ui.clone(),
            commands,
            keys,
            login: login.clone(),
            switches,
            mode,
            sessions: sessions.clone(),
        };
        let wss = wss::WssLinks::new(switches.wss, &wss_tls, &data_dir, &core, links.clone());
        #[cfg(windows)]
        let rdp_links = links.clone();
        let accepting = rt::spawn(accept_loop(listener, links));
        Ok(Program {
            services,
            manager,
            ui,
            sessions,
            login,
            core,
            socket,
            accepting,
            sweeping,
            stop,
            wss,
            #[cfg(windows)]
            links: rdp_links,
            _guard: guard,
        })
    }

    /// Windows: serves the RDP link of this session from now on, a link at a time, for as long as the process runs
    /// (`rdp`). Only for the account's core: the session has one link channel.
    #[cfg(windows)]
    pub fn serve_rdp_link(&self) {
        rdp::spawn(self.links.clone());
    }

    /// Where the WSS connections the front listener hands over go ([`front::handoff::handed`] on Linux).
    pub fn wss(&self) -> wss::WssLinks {
        self.wss.clone()
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub fn core(&self) -> &CoreContext {
        &self.core
    }

    pub fn services(&self) -> &Arc<Services> {
        &self.services
    }

    pub fn manager(&self) -> &Arc<Manager> {
        &self.manager
    }

    /// The login of the server mode; `None` in the standalone mode.
    pub fn login(&self) -> Option<&Arc<Login>> {
        self.login.as_ref()
    }

    /// Resolves when the core must stop: a window changed the work mode ([`work_mode`]) or ended all work and stopped the
    /// core (`core_end_all_and_stop`), or a client of the terminals called `server.stop`. The program then ends through
    /// [`Program::stop_blocking`], the same way as after `partnerit-core stop`.
    pub async fn stop_requested(&self) {
        tokio::select! {
            _ = self.stop.notified() => {}
            _ = self.manager.pty().exit_requested() => {}
        }
    }

    /// Whether a window's link is attached.
    pub fn window_attached(&self) -> bool {
        self.ui.attached()
    }

    /// The generation of the attached window's link ([`window_session`]); `None` while no window is attached.
    pub fn link_generation(&self) -> Option<u64> {
        self.sessions.current_generation()
    }

    /// Stops listening, tells the linked windows the core is stopping (`closing`, reason `core_stopping`), ends the services (their sessions, agents, the last upload) and the terminals' programs, and
    /// removes the socket. Call it from a thread that is not a runtime worker.
    pub fn stop_blocking(self) {
        self.stop_with(&serde_json::json!({}));
    }

    /// As [`Program::stop_blocking`], when the package's upgrade stops the core to run the new program ([`upgrade`]):
    /// the windows are told so and link the core again by themselves.
    pub fn stop_for_upgrade_blocking(self) {
        self.stop_with(&serde_json::json!({ "restart": upgrade::RESTART }));
    }

    fn stop_with(self, closing: &serde_json::Value) {
        self.accepting.abort();
        self.sweeping.abort();
        // Every window is told first that the core is stopping, so it shows "the core stopped" instead of a lost link
        // it would link again.
        self.sessions.close_for_stop(closing);
        if let Some(login) = &self.login {
            login.stop();
        }
        self.services.end_blocking("core_stopped", "core_stopped");
        rt::block_on(self.manager.shutdown());
    }
}

/// The window keys of one core: the accepted keys, the journal of their changes, and the window sessions (the key of
/// the attached link).
#[derive(Clone)]
struct Keys {
    authorized: AuthorizedWindows,
    changes: KeyChanges,
    sessions: Arc<window_session::WindowSessions>,
    services: Arc<Services>,
}

impl Keys {
    /// Writes the audit record of a key change (`window_key_paired`, `window_key_revoked`); `false` when the audit log
    /// is not open or the write failed.
    fn audit(&self, change: &KeyChange) -> bool {
        let Some(running) = self.services.running() else { return false };
        let data = serde_json::json!({
            "key": change.key,
            "window": change.window,
            "label": change.label,
            "transport": change.transport,
            "by": change.by,
        });
        match running.audit().append(&Context::default(), Event::Unknown { kind: change.event.clone(), data }) {
            Ok(_) => true,
            Err(e) => {
                eprintln!("[PartnerIT] the {} record could not be written: {e}", change.event);
                false
            }
        }
    }

    /// Writes the audit records the journal still lacks, and closes every open link whose key is no longer
    /// accepted (revoked by `partnerit-core windows revoke`).
    fn sweep(&self) {
        if let Err(e) = self.changes.sweep(|c| self.audit(c)) {
            eprintln!("[PartnerIT] the window key changes could not be read: {e}");
        }
        for key in self.sessions.open_keys() {
            if !self.authorized.accepts(&key) {
                eprintln!("[PartnerIT] the window key {key} was revoked; its link is closed");
                self.sessions.close_revoked(&key);
            }
        }
    }

    /// The welcome that carried `taken` did not go out: the next window is shown them.
    fn give_back(&self, taken: key_changes::Taken) {
        if let Err(e) = self.changes.give_back(taken) {
            eprintln!("[PartnerIT] the window key changes could not be updated: {e}");
        }
    }

    /// Revokes the key of an attached window at its own request (`core_window_unpair`): it leaves `authorized_windows`,
    /// the change is audited (`by` `window`) and journalled, and the sweep closes the link. `Ok(false)` when the key
    /// was no longer accepted.
    fn revoke_own(&self, key: &WindowKey, window: &str, transport: partnerit_link::Transport) -> io::Result<bool> {
        let Some(entry) = self.authorized.revoke(&key.to_text())? else { return Ok(false) };
        let change = KeyChange {
            event: key_changes::REVOKED.into(),
            key: key.to_text(),
            at: key_changes::now(),
            window: Some(window.to_string()),
            label: (!entry.label.is_empty()).then(|| entry.label.clone()),
            transport: Some(transport),
            by: "window".into(),
        };
        let audited = self.audit(&change);
        self.changes.add(change, audited)?;
        Ok(true)
    }

    /// Admits a window that proved the pairing code: asks the attached window to confirm (when one is attached), adds
    /// the key to `authorized_windows`, writes `window_key_paired` and journals the change. `Err` is the refusal's
    /// code and message.
    async fn admit(&self, ui: &link_ui::LinkUi, key: &WindowKey, window: &str, transport: partnerit_link::Transport) -> Result<(), (&'static str, &'static str)> {
        // `answerWithinMs`: the time the core waits for the confirmation, for the window's countdown.
        let payload = serde_json::value::to_raw_value(&serde_json::json!({ "key": key.to_text(), "window": window, "transport": transport, "answerWithinMs": CONFIRMATION_TIME_LIMIT.as_millis() as u64 })).expect("serialises");
        let by = match ui.confirm_pairing(&payload, CONFIRMATION_TIME_LIMIT).await {
            Confirmation::NoWindow => "pairing",
            Confirmation::Confirmed => "confirmed",
            Confirmation::Declined => return Err(("pairing_declined", "the window attached to this core did not confirm the pairing")),
        };
        let label = format!("{window} (paired over {transport})");
        if let Err(e) = self.authorized.add(key, &label) {
            eprintln!("[PartnerIT] the window key could not be added to authorized_windows: {e}");
            return Err(("pairing_unavailable", "the core could not record the window key"));
        }
        let change = KeyChange {
            event: key_changes::PAIRED.into(),
            key: key.to_text(),
            at: key_changes::now(),
            window: Some(window.to_string()),
            label: Some(label),
            transport: Some(transport),
            by: by.into(),
        };
        let audited = self.audit(&change);
        if let Err(e) = self.changes.add(change, audited) {
            eprintln!("[PartnerIT] the pairing could not be journalled: {e}");
        }
        Ok(())
    }
}

/// Everything that serves one link once its connection is open: the handshake, the switches, a pairing's admission,
/// the welcome and the window's requests. The core's socket and the WSS connections handed over by the front listener
/// ([`wss::WssLinks`]) both end here.
#[derive(Clone)]
pub(crate) struct Links {
    acceptor: Acceptor,
    ui: Arc<link_ui::LinkUi>,
    commands: Commands,
    keys: Keys,
    login: Option<Arc<Login>>,
    switches: config::Switches,
    mode: Arc<requests::Mode>,
    sessions: Arc<window_session::WindowSessions>,
}

impl Links {
    /// Serves one link on an open connection until it ends.
    /// `authenticated` is called once the window has proved its key (and a pairing one was admitted).
    pub(crate) async fn serve<R, W>(self, r: R, w: W, incoming: Incoming, authenticated: impl FnOnce() + Send)
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Links { acceptor, ui, commands, keys, login, switches, mode, sessions } = self;
        let verified = match acceptor.accept(r, w, incoming).await {
            Ok(v) => v,
            // The refusal was written to the window; the attempt limits count it.
            Err(_) => return,
        };
        if !switches.allows(verified.transport()) {
            let (code, message) = config::Switches::refusal(verified.transport());
            verified.refuse(code, message).await;
            return;
        }
        let key = verified.hello().key.clone();
        let window_id = verified.hello().window_id.clone();
        // The window of this link, for the records of the core's own commands.
        let link_window = serde_json::json!({ "key": key.to_string(), "transport": verified.transport().as_str() });
        if verified.is_pairing() {
            // Outside the handshake's time limit: a person may have to confirm in the attached window.
            let (window, transport) = (verified.hello().window_id.clone(), verified.transport());
            if let Err((code, message)) = keys.admit(&ui, &key, &window, transport).await {
                verified.refuse(code, message).await;
                return;
            }
        }
        authenticated();
        // Taken out of the journal before the welcome goes out: a window that links again at once is not shown them twice.
        let shown = keys.changes.take(&key).unwrap_or_else(|e| {
            eprintln!("[PartnerIT] the window key changes could not be read: {e}");
            Default::default()
        });
        let (begun, token) = sessions.begin(&key, verified.hello().resume.as_ref());
        let welcome = Welcome { window_session: begun.session.clone(), resume_token: token, generation: begun.generation, key_changes: shown.shown.clone(), events: begun.events.clone() };
        let transport = verified.transport();
        let Ok((hello, end, requests, opening)) = verified.open(welcome, Options::default()).await else {
            keys.give_back(shown);
            return;
        };
        // The link becomes the current one before the welcome goes out, because the window acts as soon as it has read
        // it: a link that is not attached yet has no operator window (a password question of an agent was refused as if
        // nobody were there), no desktop values and no place in the events. The desktop of the programs the core starts
        // from now on is the person's own on a local link, display sessions on any other (`partnerit_services::display`);
        // a window attached before is told it was taken over.
        sessions.attach(&begun, end.clone(), window_session::LinkInfo { key: &key, window_id: &window_id, transport, desktop: hello.desktop.as_deref(), x11: &hello.x11 });
        if opening.send().await.is_err() {
            // The link has ended; the sessions saw it.
            keys.give_back(shown);
            return;
        }
        let unpair: requests::Unpair = {
            let (keys, key) = (keys.clone(), key.clone());
            // The link is not closed here: the answer goes out first, then the window closes it, or the next sweep does.
            Arc::new(move || {
                keys.revoke_own(&key, &window_id, transport).map_err(|e| {
                    eprintln!("[PartnerIT] the window key could not be revoked: {e}");
                    partnerit_services::error::ApiError::with("unpair_failed", serde_json::json!({ "detail": e.to_string() }))
                })
            })
        };
        if let Some(login) = &login {
            login.on_attach();
        }
        requests::serve(commands, login, mode, requests, link_window, unpair, begun.generation).await;
    }
}

async fn accept_loop(mut listener: partnerit_pty::socket::Listener, links: Links) {
    loop {
        let (r, w) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[PartnerIT] the core's socket failed: {e}");
                return;
            }
        };
        // A local socket: the window itself states the transport on the stream.
        let incoming = Incoming { stated: Stated::OnStream, binding: Vec::new(), source: "local".into(), authority: None };
        rt::spawn(links.clone().serve(r, w, incoming, || {}));
    }
}

/// The private directory of an installed core package, from the core's own executable: the package installs the core as
/// `<prefix>/bin/partnerit-core` and the bundled `bd` at `<prefix>/lib/partnerit-core/sidecars/bin/<target triple>/bd`,
/// so a core in a directory named `bin` finds its `bd` through that directory. The window cannot hand it over: a core
/// is started with an environment made from the account alone, and the same core also runs without a window (a
/// jumphost, `partnerit-core@.service`), where this layout is the only thing it can go by. A core anywhere else has no
/// such directory (its own `sidecars/bin` is still searched).
pub fn bundle_resource_dir(exe: &std::path::Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    if dir.file_name()? == "bin" { dir.parent().map(|prefix| prefix.join("lib").join("partnerit-core")) } else { None }
}

/// A core built with the test driver: the conversations of its tool calls are shown in the sessions panel as the
/// self-test's own (holder kind `selftest`, which the window's self-tests wait for), not as unknown holders, and its
/// `ssh` is isolated from the account's SSH configuration under `<data dir>/test-ssh-home`. A test that gives its own
/// hook keeps it.
#[cfg(feature = "test-driver")]
fn with_test_hooks(mut hooks: TestHooks, data_dir: &std::path::Path) -> TestHooks {
    if hooks.test_conversation.is_none() {
        hooks.test_conversation = Some(std::sync::Arc::new(test_driver::is_test_conversation));
    }
    if hooks.adjust_ssh.is_none() {
        hooks.adjust_ssh = Some(test_driver::isolate_ssh(data_dir.join("test-ssh-home")));
    }
    hooks
}

#[cfg(test)]
mod tests {
    use super::bundle_resource_dir;
    use std::path::Path;

    #[test]
    fn an_installed_core_has_the_private_directory_of_its_package() {
        assert_eq!(bundle_resource_dir(Path::new("/usr/bin/partnerit-core")), Some("/usr/lib/partnerit-core".into()));
        assert_eq!(bundle_resource_dir(Path::new("/usr/local/bin/partnerit-core")), Some("/usr/local/lib/partnerit-core".into()));
        assert_eq!(bundle_resource_dir(Path::new("/usr/lib/partnerit/core/partnerit-core")), None);
        assert_eq!(bundle_resource_dir(Path::new("/opt/core-tools/partnerit-core")), None);
        assert_eq!(bundle_resource_dir(Path::new("partnerit-core")), None);
    }
}
