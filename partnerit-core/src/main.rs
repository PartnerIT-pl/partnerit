//! partnerit-core: the PartnerIT core.
//!
//! `partnerit-core serve --state-dir <dir> --data-dir <dir>` runs the whole core in the foreground: the
//! pseudo-terminals, the services and the link to a window on `<state-dir>/core.sock` (see `src/lib.rs`). It runs
//! until a signal (TERM, INT, HUP), then ends the services and every program of its terminals and removes the socket.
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

Usage: partnerit-core serve --state-dir <dir> --data-dir <dir> [--server <url> [--refresh-token key-store|window]] [--verbose]
       partnerit-core pair --state-dir <dir>
       partnerit-core windows list --data-dir <dir>
       partnerit-core windows revoke <key> --data-dir <dir>
       partnerit-core --socket <path> [--no-parent-watch] [--verbose]

  serve                The whole core: terminals, services and the link to a window on <state-dir>/core.sock,
                       accepted only from the window keys listed in <data-dir>/authorized_windows, or from a window
                       that proves the pairing code. Both directories are made private (0700) when missing. Runs
                       until SIGTERM, SIGINT or SIGHUP.
    --server <url>     The server mode: the core logs in to this PartnerIT server (the window shows the server's
                       login page; the core registers itself as a device named <host> (<account>)), keeps and
                       renews the ticket, and lets work start only with a valid one. Without it the core works in
                       the standalone mode, with no server and no login.
    --refresh-token key-store|window
                       Where the core keeps its refresh token: the workstation's key store, or memory with a copy
                       in the attached window, so that nothing is stored on this computer (the default; use it on
                       a jumphost). The window's local core uses key-store.
  pair                 Issues a one-time pairing code (16 characters, valid 10 minutes, five attempts) into
                       <state-dir>/pairing_code and prints it; it replaces the code issued before. Works with or
                       without a running core. While a paired window is attached, a new pairing must also be
                       confirmed in that window.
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

struct ServeArgs {
    state_dir: PathBuf,
    data_dir: PathBuf,
    server: Option<String>,
    refresh_token: Option<partnerit_core::login::RefreshTokenPlace>,
}

fn serve_args() -> Result<ServeArgs, String> {
    let (mut state_dir, mut data_dir, mut server, mut refresh_token) = (None, None, None, None);
    let mut it = std::env::args_os().skip(2);
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--state-dir") => state_dir = Some(PathBuf::from(it.next().ok_or("--state-dir needs a value")?)),
            Some("--data-dir") => data_dir = Some(PathBuf::from(it.next().ok_or("--data-dir needs a value")?)),
            Some("--server") => {
                let url = it.next().and_then(|v| v.into_string().ok()).ok_or("--server needs a value")?;
                if !(url.starts_with("https://") || url.starts_with("http://")) {
                    return Err("--server must be an http or https address".into());
                }
                server = Some(url);
            }
            Some("--refresh-token") => {
                let v = it.next().and_then(|v| v.into_string().ok()).ok_or("--refresh-token needs a value")?;
                refresh_token = Some(partnerit_core::login::RefreshTokenPlace::parse(&v).ok_or("--refresh-token is key-store or window")?);
            }
            Some("--verbose") => set_verbose(true),
            _ => return Err(format!("unknown argument {a:?}; see --help")),
        }
    }
    let absolute = |p: Option<PathBuf>, flag: &str| match p {
        Some(p) if p.is_absolute() => Ok(p),
        Some(_) => Err(format!("{flag} must be an absolute path")),
        None => Err(format!("{flag} is required; see --help")),
    };
    if server.is_none() && refresh_token.is_some() {
        return Err("--refresh-token needs --server".into());
    }
    Ok(ServeArgs { state_dir: absolute(state_dir, "--state-dir")?, data_dir: absolute(data_dir, "--data-dir")?, server, refresh_token })
}

/// The value of `flag` among `args` (an absolute path), and the arguments that are not it.
fn dir_flag(args: Vec<String>, flag: &str) -> Result<(PathBuf, Vec<String>), String> {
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
        Some(d) if d.is_absolute() => Ok((d, rest)),
        Some(_) => Err(format!("{flag} must be an absolute path")),
        None => Err(format!("{flag} is required; see --help")),
    }
}

fn args_after(n: usize) -> Result<Vec<String>, String> {
    std::env::args_os().skip(n).map(|a| a.into_string().map_err(|a| format!("unreadable argument {a:?}"))).collect()
}

/// `partnerit-core pair --state-dir <dir>`: issues a pairing code and prints it.
fn pair_main() -> i32 {
    let run = || -> Result<(), String> {
        let (state_dir, rest) = dir_flag(args_after(2)?, "--state-dir")?;
        if let Some(a) = rest.first() {
            return Err(format!("unknown argument {a:?}; see --help"));
        }
        let code = partnerit_core::admin::pair(&state_dir).map_err(|e| format!("the pairing code could not be issued: {e}"))?;
        let minutes = partnerit_link::pairing::CODE_LIFETIME.as_secs() / 60;
        println!("{}", code.grouped().as_str());
        eprintln!("Type this code into the PartnerIT window within {minutes} minutes. It pairs one window, and five wrong attempts spend it.");
        Ok(())
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            log(&e);
            2
        }
    }
}

/// `partnerit-core windows list|revoke <key> --data-dir <dir>`.
fn windows_main() -> i32 {
    let run = || -> Result<(), String> {
        let (data_dir, rest) = dir_flag(args_after(2)?, "--data-dir")?;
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
            _ => Err("usage: partnerit-core windows list|revoke <key> --data-dir <dir>; see --help".into()),
        }
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            log(&e);
            2
        }
    }
}

#[cfg(windows)]
fn serve_main() -> i32 {
    log("serve is not available on Windows yet: the core's named pipe is still to come");
    2
}

#[cfg(unix)]
fn serve_main() -> i32 {
    use partnerit_services::rt;
    let args = match serve_args() {
        Ok(a) => a,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    rt::set(runtime.handle().clone());
    // The programs of the core's terminals get the account's usual environment, not the variables of whoever started
    // the core.
    let env = partnerit_client::EnvPolicy::user().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
    let settings = partnerit_core::Settings {
        state_dir: args.state_dir,
        data_dir: args.data_dir,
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
    0
}
