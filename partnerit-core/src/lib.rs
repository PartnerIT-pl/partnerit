//! partnerit-core as a library: the one program of a PartnerIT computer. [`Program::start`] composes, in one process,
//!
//! - the pseudo-terminals (`partnerit_pty`), reached by the services over an in-process stream
//!   (`partnerit_services::pty_host`);
//! - the services (`partnerit_services`): SSH, RDP, VNC and web sessions, agents, the approval gate, the audit log,
//!   the knowledge base, synchronisation;
//! - the link to a window (`partnerit_link`, `partnerit-app/crates/link/PROTOCOL.md`) on a private socket in the state
//!   directory, accepted only from a window key listed in `authorized_windows` in the data directory
//!   ([`authorized`]).
//!
//! The services' UI port is the link ([`link_ui`]); the window's requests are served by [`requests`]. The core works
//! in the standalone mode: the login through the core is a later work package. `main.rs` runs it as
//! `partnerit-core serve`; the tests and the test driver start it in their own process.

pub mod authorized;
pub mod link_ui;
pub mod requests;
#[cfg(feature = "test-driver")]
pub mod test_driver;

use partnerit_link::{Acceptor, AttemptLimits, Attempts, CoreConfig, Incoming, Options, Secret, Stated, Welcome};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::task::JoinHandle;

/// The socket's file name in the state directory.
pub const SOCKET: &str = "core.sock";

/// What a core is started with.
pub struct Settings {
    /// Where the socket and the services' runtime files live (private, 0700; short enough for a socket path).
    pub state_dir: PathBuf,
    /// Where the core keeps its data: the instance id, `authorized_windows`, the audit log, the stores.
    pub data_dir: PathBuf,
    /// Where the helper programs are (`partnerit-askpass`, the MCP bridges): the program's own directory.
    pub helper_dir: PathBuf,
    pub resource_dir: Option<PathBuf>,
    /// The environment of the programs in the core's terminals.
    pub env: Vec<(OsString, OsString)>,
    pub hooks: TestHooks,
}

/// A running core.
pub struct Program {
    services: Arc<Services>,
    manager: Arc<Manager>,
    ui: Arc<link_ui::LinkUi>,
    core: CoreContext,
    socket: PathBuf,
    accepting: JoinHandle<()>,
    _guard: partnerit_pty::socket::SocketGuard,
}

impl Program {
    /// Starts the terminals and the services, then listens. Run it on the services' runtime
    /// (`partnerit_services::rt`). A failed start of the services is an error.
    pub async fn start(settings: Settings) -> io::Result<Program> {
        let Settings { state_dir, data_dir, helper_dir, resource_dir, env, hooks } = settings;
        create_private_dir(&state_dir)?;
        create_private_dir(&data_dir)?;
        let core = core_identity::core_context(&data_dir)?;

        let manager = Arc::new(Manager::new(env, PathBuf::from("/")));
        manager.start().await.map_err(|e| io::Error::other(format!("the terminals could not start: {}", e.code)))?;
        let ui = link_ui::LinkUi::new(&core.instance);
        let gate = Gate::new(true);
        let services = Services::new(ServicesConfig {
            ui: ui.clone(),
            gate: gate.clone(),
            manager: manager.clone(),
            data_dir: data_dir.clone(),
            runtime_dir: state_dir.join("run"),
            resource_dir,
            helper_dir,
            core: core.clone(),
            standalone: true,
            hooks,
        });
        ui.set_services(&services);
        services.want();
        services.start().await;
        if services.running().is_none() {
            let status = serde_json::to_string(&tools_status::tools_status(&services)).unwrap_or_default();
            manager.shutdown().await;
            return Err(io::Error::other(format!("the services could not start: {status}")));
        }
        let commands = Commands { services: services.clone(), manager: manager.clone(), gate, facets: Arc::new(FacetCache::default()) };

        let socket = state_dir.join(SOCKET);
        let (listener, guard) = partnerit_pty::socket::bind_private(&socket).map_err(io::Error::other)?;
        let acceptor = Acceptor::new(
            CoreConfig::new(&core.instance, &core.host, &core.account),
            Arc::new(authorized::AuthorizedWindows::in_data_dir(&data_dir)),
            Attempts::new(AttemptLimits::default()),
        );
        let accepting = rt::spawn(accept_loop(listener, acceptor, ui.clone(), commands));
        Ok(Program { services, manager, ui, core, socket, accepting, _guard: guard })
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

    /// Whether a window's link is attached.
    pub fn window_attached(&self) -> bool {
        self.ui.attached()
    }

    /// Stops listening, ends the services (their sessions, agents, the last upload) and the terminals' programs, and
    /// removes the socket. Call it from a thread that is not a runtime worker.
    pub fn stop_blocking(self) {
        self.accepting.abort();
        self.services.end_blocking("core_stopped", "core_stopped");
        rt::block_on(self.manager.shutdown());
    }
}

/// The window session of this core: one per process (resuming a session across links is a later work package).
fn new_token() -> Secret {
    let mut b = [0u8; 32];
    let _ = getrandom::fill(&mut b);
    Secret::new(b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

async fn accept_loop(mut listener: partnerit_pty::socket::Listener, acceptor: Acceptor, ui: Arc<link_ui::LinkUi>, commands: Commands) {
    let session = format!("ws-{}", &new_token().expose()[..16]);
    let generation = Arc::new(AtomicU64::new(0));
    loop {
        let (r, w) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[PartnerIT] the core's socket failed: {e}");
                return;
            }
        };
        let (acceptor, ui, commands, session, generation) = (acceptor.clone(), ui.clone(), commands.clone(), session.clone(), generation.clone());
        rt::spawn(async move {
            // A local socket: the window itself states the transport on the stream.
            let incoming = Incoming { stated: Stated::OnStream, binding: Vec::new(), source: "local".into() };
            let verified = match acceptor.accept(r, w, incoming).await {
                Ok(v) => v,
                // The refusal was written to the window; the attempt limits count it.
                Err(_) => return,
            };
            let welcome = Welcome { window_session: session, resume_token: new_token(), generation: generation.fetch_add(1, Ordering::SeqCst) + 1 };
            let Ok((_hello, end, requests)) = verified.welcome(welcome, Options::default()).await else { return };
            ui.attach(end);
            requests::serve(commands, requests).await;
        });
    }
}
