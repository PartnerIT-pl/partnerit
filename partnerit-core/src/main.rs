//! partnerit-core: the PartnerIT core.
//!
//! `partnerit-core serve` runs the whole core: the pseudo-terminals, the services and the link to a window (see
//! `src/lib.rs`). Without directories it is the account's core, one per account: it holds a lock under the account's
//! home that names its socket (`partnerit_link::start`, `src/places.rs`). `--state-dir` and `--data-dir` name the
//! directories of a test or development core instead. It runs until a signal (TERM, INT, HUP), then ends the services
//! and every program of its terminals and removes the socket. `partnerit-core start` attaches to the running core or
//! starts it detached; `partnerit-core stop` stops it.
//!
//! `partnerit-core --socket <path>` serves only the pseudo-terminals, on that socket, with the terminal protocol of
//! `PROTOCOL.md`, for as long as its parent keeps standard input open: the programs and tests that drive pseudo-terminals
//! directly use it (`partnerit-core-client`'s launcher).

use partnerit_pty::{debug, lifetime, log, server, set_verbose, socket};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
const HELP: &str = "\
partnerit-core: pseudo-terminals for the PartnerIT application

Usage: partnerit-core serve [--state-dir <dir> --data-dir <dir>] [--server <url> [--refresh-token key-store|window]] [--verbose]
       partnerit-core start [--state-dir <dir> --data-dir <dir>] [--server <url> [--refresh-token key-store|window]]
       partnerit-core stop [--state-dir <dir>]
       partnerit-core pair [--state-dir <dir>]
       partnerit-core windows list [--data-dir <dir>]
       partnerit-core windows revoke <key> [--data-dir <dir>]
       partnerit-core --socket <path> [--no-parent-watch] [--verbose]

  serve                The whole core: terminals, services and the link to a window, accepted only from the window
                       keys listed in authorized_windows in the data directory, or from a window that proves the
                       pairing code. One core runs per account: it holds the lock
                       ~/.local/state/partnerit-core/core.lock, which names its socket, and a second serve ends at
                       once. The socket is in /run/user/<uid>/partnerit-core/ when /run/user/<uid> exists, else in
                       ~/.local/state/partnerit-core/runtime/; the data is in ~/.local/share/partnerit-core/.
                       --state-dir and --data-dir name a test or development core instead, with its lock and socket
                       in the state directory. The directories are made private (0700). Runs until SIGTERM, SIGINT
                       or SIGHUP. Every program it started ends with it, also when it is killed.
    --server <url>     The server mode: the core logs in to this PartnerIT server (the window shows the server's
                       login page; the core registers itself as a device named <host> (<account>)), keeps and
                       renews the ticket, and lets work start only with a valid one. Without it the core works in
                       the standalone mode, with no server and no login.
    --refresh-token key-store|window
                       Where the core keeps its refresh token: the workstation's key store, or memory with a copy
                       in the attached window, so that nothing is stored on this computer (the default; use it on
                       a jumphost). The window's local core uses key-store.
  start                Attaches to the running core, or starts serve detached (standard streams on /dev/null, a new
                       session, a scope of the account's user manager when that is reachable), and prints its pid,
                       its socket and whether it was started. The core outlives start. --server and
                       --refresh-token are passed to the serve it starts; a core that already runs keeps the mode
                       it was started with.
  stop                 Stops the running core: it ends every program it started, then exits.
  pair                 Issues a one-time pairing code (16 characters, valid 10 minutes, five attempts) into the
                       pairing_code file next to the core's socket and prints it; it replaces the code issued
                       before. Works with or without a running core. While a paired window is attached, a new
                       pairing must also be confirmed in that window.
  windows list         Lists the window keys this core accepts, with their labels.
  windows revoke <key> Removes a window key (the whole key or at least its first 8 characters). The next link with
                       it is refused, a running core closes its current link within seconds, and the revocation is
                       an audit record shown to the next window that attaches.

  --socket <path>      Unix socket to listen on. Its directory must belong to this user and have mode 0700.
                       The socket gets mode 0600 and is removed when the core exits.
  --no-parent-watch    Do not treat end-of-file on standard input as the parent being gone (manual runs only;
                       the core then runs until a signal or server.stop).
  --verbose            Log connections and lifetime events (never terminal content).
  --version, --help

Standard input must be a pipe whose write end the parent keeps open and never writes to. When the parent ends,
also by SIGKILL, the pipe reaches end-of-file and the core ends every program it started and exits.
";

#[cfg(windows)]
const HELP: &str = "\
partnerit-core: pseudo-consoles for the PartnerIT application

Usage: partnerit-core --pipe \\\\.\\pipe\\<name> [--no-parent-watch] [--verbose]

  --pipe <name>        Named pipe to listen on, created for this user only and refused when any process already
                       has a pipe of that name. Choose a name nobody can guess.
  --no-parent-watch    Do not treat end-of-file on standard input as the parent being gone (manual runs only;
                       the core then runs until Ctrl+C, Ctrl+Break or server.stop).
  --verbose            Log connections and lifetime events (never terminal content).
  --version, --help

Standard input must be a pipe whose write end the parent keeps open and never writes to. When the parent ends,
also when it is killed, the pipe breaks and the core ends every program it started and exits.
";

/// The command-line flag that names where the core listens.
#[cfg(unix)]
const ENDPOINT_FLAG: &str = "--socket";
#[cfg(windows)]
const ENDPOINT_FLAG: &str = "--pipe";

struct Args {
    /// The Unix socket's path, or on Windows the pipe's name.
    socket: PathBuf,
    parent_watch: bool,
}

fn args() -> Result<Args, String> {
    let mut socket = None;
    let mut parent_watch = true;
    let mut it = std::env::args_os().skip(1);
    while let Some(a) = it.next() {
        match a.to_str() {
            Some(f) if f == ENDPOINT_FLAG => socket = Some(PathBuf::from(it.next().ok_or(format!("{ENDPOINT_FLAG} needs a value"))?)),
            Some("--no-parent-watch") => parent_watch = false,
            Some("--verbose") => set_verbose(true),
            Some("--version") => {
                println!("{} {}", server::NAME, server::VERSION);
                std::process::exit(0);
            }
            Some("--help") | Some("-h") => {
                print!("{HELP}");
                std::process::exit(0);
            }
            _ => return Err(format!("unknown argument {a:?}; see --help")),
        }
    }
    Ok(Args { socket: socket.ok_or(format!("{ENDPOINT_FLAG} is required; see --help"))?, parent_watch })
}

fn main() {
    match std::env::args_os().nth(1).and_then(|a| a.into_string().ok()).as_deref() {
        Some("serve") => std::process::exit(serve_main()),
        Some("start") => std::process::exit(start_main()),
        Some("stop") => std::process::exit(stop_main()),
        Some("pair") => std::process::exit(pair_main()),
        Some("windows") => std::process::exit(windows_main()),
        _ => {}
    }
    let args = match args() {
        Ok(a) => a,
        Err(e) => {
            log(&e);
            std::process::exit(2);
        }
    };
    if args.parent_watch {
        if let Err(e) = lifetime::check_parent_pipe() {
            log(&e);
            std::process::exit(2);
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime");
    let code = rt.block_on(run(args));
    // Tasks still blocked on a terminal must not keep the process.
    rt.shutdown_timeout(Duration::from_millis(100));
    std::process::exit(code);
}

/// Resolves with the name of the first stop signal: SIGTERM, SIGINT or SIGHUP.
#[cfg(unix)]
fn stop_signals() -> Option<impl std::future::Future<Output = &'static str>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) =
        (signal(SignalKind::terminate()), signal(SignalKind::interrupt()), signal(SignalKind::hangup()))
    else {
        return None;
    };
    Some(async move {
        tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = int.recv() => "SIGINT",
            _ = hup.recv() => "SIGHUP",
        }
    })
}

/// Windows: the console's control events stand in for the signals (the application starts the core without a
/// window, so they come only from a manual run or from the system closing the console).
#[cfg(windows)]
fn stop_signals() -> Option<impl std::future::Future<Output = &'static str>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    let (Ok(mut c), Ok(mut b), Ok(mut close)) = (ctrl_c(), ctrl_break(), ctrl_close()) else {
        return None;
    };
    Some(async move {
        tokio::select! {
            _ = c.recv() => "Ctrl+C",
            _ = b.recv() => "Ctrl+Break",
            _ = close.recv() => "console closed",
        }
    })
}

async fn run(args: Args) -> i32 {
    let (listener, guard) = match socket::bind_private(&args.socket) {
        Ok(x) => x,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let Some(signals) = stop_signals() else {
        log("cannot install signal handlers");
        return 1;
    };
    let core = server::Core::new();
    debug(&format!("listening, run {}", core.id));
    let serve = tokio::spawn(core.clone().serve(listener));
    let parent = async {
        if args.parent_watch {
            lifetime::parent_gone().await
        } else {
            std::future::pending().await
        }
    };
    let why = tokio::select! {
        _ = parent => "the parent is gone",
        s = signals => s,
        r = core.exit_requested() => r,
    };
    debug(&format!("stopping: {why}"));
    // New clients are refused from here on; the socket file goes with the guard.
    serve.abort();
    drop(guard);
    core.shutdown().await;
    core.flush(Duration::from_secs(1)).await;
    debug("stopped");
    0
}

/// How long `partnerit-core stop` waits for the core to end its programs and exit.
#[cfg(unix)]
const STOP_TIME_LIMIT: Duration = Duration::from_secs(60);

/// The value of `flag` among `args` (an absolute path) when given, and the arguments that are not it.
fn dir_flag(args: Vec<String>, flag: &str) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let (mut dir, mut rest) = (None, Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == flag {
            dir = Some(PathBuf::from(it.next().ok_or(format!("{flag} needs a value"))?));
        } else {
            rest.push(a);
        }
    }
    match dir {
        Some(d) if !d.is_absolute() => Err(format!("{flag} must be an absolute path")),
        d => Ok((d, rest)),
    }
}

fn args_after(n: usize) -> Result<Vec<String>, String> {
    std::env::args_os().skip(n).map(|a| a.into_string().map_err(|a| format!("unreadable argument {a:?}"))).collect()
}

fn no_more(rest: &[String]) -> Result<(), String> {
    match rest.first() {
        Some(a) => Err(format!("unknown argument {a:?}; see --help")),
        None => Ok(()),
    }
}

/// The arguments of `serve` and `start`.
#[cfg(unix)]
struct ServeArgs {
    /// `--state-dir` and `--data-dir` together, or neither for the account's core.
    places: partnerit_core::places::Places,
    /// The server mode (`--server`).
    server: Option<String>,
    refresh_token: Option<partnerit_core::login::RefreshTokenPlace>,
    /// `--server` and `--refresh-token` as given: what `start` passes to the `serve` it starts.
    mode_args: Vec<std::ffi::OsString>,
}

#[cfg(unix)]
fn serve_args(args: Vec<String>) -> Result<ServeArgs, String> {
    let (state_dir, rest) = dir_flag(args, "--state-dir")?;
    let (data_dir, rest) = dir_flag(rest, "--data-dir")?;
    let (mut server, mut refresh_token, mut mode_args) = (None, None, Vec::new());
    let mut it = rest.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--server" => {
                let url = it.next().ok_or("--server needs a value")?;
                if !(url.starts_with("https://") || url.starts_with("http://")) {
                    return Err("--server must be an http or https address".into());
                }
                mode_args.extend(["--server".into(), url.clone().into()]);
                server = Some(url);
            }
            "--refresh-token" => {
                let v = it.next().ok_or("--refresh-token needs a value")?;
                refresh_token = Some(partnerit_core::login::RefreshTokenPlace::parse(&v).ok_or("--refresh-token is key-store or window")?);
                mode_args.extend(["--refresh-token".into(), v.into()]);
            }
            "--verbose" => set_verbose(true),
            _ => return Err(format!("unknown argument {a:?}; see --help")),
        }
    }
    if server.is_none() && refresh_token.is_some() {
        return Err("--refresh-token needs --server".into());
    }
    Ok(ServeArgs { places: partnerit_core::places::Places::from_flags(state_dir, data_dir)?, server, refresh_token, mode_args })
}

/// The state directory of the account's core (the running core's, else the next one's).
#[cfg(unix)]
fn account_state_dir() -> Result<PathBuf, String> {
    partnerit_core::places::Places::account_state_dir().map_err(|e| format!("the core's state directory could not be found: {e}"))
}

#[cfg(windows)]
fn account_state_dir() -> Result<PathBuf, String> {
    Err("--state-dir is required on Windows; see --help".into())
}

/// The data directory of the account's core.
#[cfg(unix)]
fn account_data_dir() -> Result<PathBuf, String> {
    partnerit_core::places::Places::account().map(|p| p.data_dir).map_err(|e| format!("the core's data directory could not be found: {e}"))
}

#[cfg(windows)]
fn account_data_dir() -> Result<PathBuf, String> {
    Err("--data-dir is required on Windows; see --help".into())
}

fn exit_code(r: Result<(), String>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            log(&e);
            2
        }
    }
}

/// `partnerit-core pair [--state-dir <dir>]`: issues a pairing code and prints it.
fn pair_main() -> i32 {
    exit_code((|| {
        let (state_dir, rest) = dir_flag(args_after(2)?, "--state-dir")?;
        no_more(&rest)?;
        let state_dir = match state_dir {
            Some(d) => d,
            None => account_state_dir()?,
        };
        let code = partnerit_core::admin::pair(&state_dir).map_err(|e| format!("the pairing code could not be issued: {e}"))?;
        let minutes = partnerit_link::pairing::CODE_LIFETIME.as_secs() / 60;
        println!("{}", code.grouped().as_str());
        eprintln!("Type this code into the PartnerIT window within {minutes} minutes. It pairs one window, and five wrong attempts spend it.");
        Ok(())
    })())
}

/// `partnerit-core windows list|revoke <key> [--data-dir <dir>]`.
fn windows_main() -> i32 {
    exit_code((|| {
        let (data_dir, rest) = dir_flag(args_after(2)?, "--data-dir")?;
        let data_dir = match data_dir {
            Some(d) => d,
            None => account_data_dir()?,
        };
        match rest.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["list"] => {
                let entries = partnerit_core::admin::list(&data_dir);
                if entries.is_empty() {
                    eprintln!("No window is paired with this core.");
                }
                for e in entries {
                    println!("{}  {}", e.key, e.label);
                }
                Ok(())
            }
            ["revoke", key] => match partnerit_core::admin::revoke(&data_dir, key).map_err(|e| e.to_string())? {
                Some(e) => {
                    println!("revoked {}  {}", e.key, e.label);
                    Ok(())
                }
                None => Err(format!("no paired window key starts with {key:?}")),
            },
            _ => Err("usage: partnerit-core windows list|revoke <key> [--data-dir <dir>]; see --help".into()),
        }
    })())
}

#[cfg(windows)]
fn serve_main() -> i32 {
    log("serve is not available on Windows yet: the core's named pipe is still to come");
    2
}

#[cfg(windows)]
fn start_main() -> i32 {
    log("start is not available on Windows yet: the core's named pipe is still to come");
    2
}

#[cfg(windows)]
fn stop_main() -> i32 {
    log("stop is not available on Windows yet: the core's named pipe is still to come");
    2
}

/// `partnerit-core serve`: the core of the account (or of the given directories) for as long as it is not stopped.
#[cfg(unix)]
fn serve_main() -> i32 {
    use partnerit_core::daemon;
    use partnerit_services::rt;
    let args = match args_after(2).and_then(serve_args) {
        Ok(a) => a,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let places = &args.places;
    // One core per account: the lock is held until the process ends, after every program has ended.
    let lock = match partnerit_link::CoreLock::take(&places.lock_dir) {
        Ok(Ok(lock)) => lock,
        Ok(Err(pid)) => {
            let pid = pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
            log(&format!("a core already runs here{pid}; `partnerit-core stop` ends it"));
            return 1;
        }
        Err(e) => {
            log(&format!("the core's lock in {} could not be taken: {e}", places.lock_dir.display()));
            return 2;
        }
    };
    daemon::log_to_file_when_detached(&places.lock_dir);
    daemon::not_dumpable();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    rt::set(runtime.handle().clone());
    // The programs of the core's terminals get the account's usual environment, not the variables of whoever started
    // the core.
    let env = partnerit_client::EnvPolicy::user().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
    let settings = partnerit_core::Settings {
        state_dir: places.state_dir.clone(),
        data_dir: places.data_dir.clone(),
        helper_dir: partnerit_services::services::helper_dir(),
        resource_dir: None,
        env,
        hooks: Default::default(),
        login: args.server.map(|server| partnerit_core::login::LoginSettings::new(server, args.refresh_token.unwrap_or(partnerit_core::login::RefreshTokenPlace::Window))),
    };
    let program = match runtime.block_on(partnerit_core::Program::start(settings)) {
        Ok(p) => p,
        Err(e) => {
            log(&format!("the core could not start: {e}"));
            return 1;
        }
    };
    if let Err(e) = lock.publish(program.socket()) {
        log(&format!("the core's socket could not be named in {}: {e}", lock.path().display()));
        program.stop_blocking();
        return 1;
    }
    log(&format!("serving {} as {}", program.socket().display(), program.core().instance));
    let why = runtime.block_on(async {
        match stop_signals() {
            Some(s) => s.await,
            None => {
                log("cannot install signal handlers");
                "no signal handlers"
            }
        }
    });
    debug(&format!("stopping: {why}"));
    program.stop_blocking();
    runtime.shutdown_timeout(Duration::from_millis(200));
    drop(lock);
    0
}

/// `partnerit-core start`: attaches to the running core or starts it detached, prints its pid and socket, and exits.
#[cfg(unix)]
fn start_main() -> i32 {
    exit_code((|| {
        let args = serve_args(args_after(2)?)?;
        let program = std::env::current_exe().map_err(|e| format!("this program's path could not be read: {e}"))?;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let attached = rt
            .block_on(partnerit_link::attach_or_start(&program, &args.places.link, &args.mode_args, partnerit_link::start::START_TIME_LIMIT))
            .map_err(|e| format!("the core could not be started: {e}"))?;
        println!("pid {}", attached.pid);
        println!("socket {}", attached.socket.display());
        println!("{}", if attached.started { "started" } else { "running" });
        Ok(())
    })())
}

/// `partnerit-core stop [--state-dir <dir>]`: asks the running core to stop (SIGTERM) and waits until it has ended
/// its programs and exited.
#[cfg(unix)]
fn stop_main() -> i32 {
    use partnerit_link::start::{probe, Holder};
    exit_code((|| {
        let (state_dir, rest) = dir_flag(args_after(2)?, "--state-dir")?;
        no_more(&rest)?;
        let lock_dir = match state_dir {
            Some(d) => d,
            None => partnerit_core::places::Places::account().map_err(|e| format!("the account's places could not be found: {e}"))?.lock_dir,
        };
        let read = || probe(&lock_dir).map_err(|e| format!("the core's lock in {} could not be read: {e}", lock_dir.display()));
        let pid = match read()? {
            Holder::None => {
                eprintln!("No core runs.");
                return Ok(());
            }
            h => h.pid().ok_or("a core holds the lock, but its process cannot be seen from here")?,
        };
        // SAFETY: kill takes plain integers; the lock under this account's own directory names this account's core.
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("the core (pid {pid}) could not be asked to stop: {e}"));
            }
        }
        let deadline = std::time::Instant::now() + STOP_TIME_LIMIT;
        while read()? != Holder::None {
            if std::time::Instant::now() >= deadline {
                return Err(format!("the core (pid {pid}) did not stop within {STOP_TIME_LIMIT:?}"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        println!("stopped {pid}");
        Ok(())
    })())
}
