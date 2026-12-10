//! partnerit-core: holds pseudo-terminals for the partnerit application. See `PROTOCOL.md`.
//!
//! The application starts it as a child: `partnerit-core --socket <dir>/core.sock` with a pipe as standard input. It
//! serves clients on that one socket until its parent is gone (end-of-file on standard input), a signal (TERM, INT,
//! HUP) or `server.stop`; then it ends every program it started, removes the socket and exits. It keeps nothing on
//! disk and never detaches from its parent.

mod events;
mod flow;
mod frame;
mod lifetime;
mod pty;
mod rpc;
mod screen;
mod server;
mod socket;
mod terminal;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// A line on standard error. Never terminal content or a program's arguments: those may hold anything the user
/// typed or a program printed.
pub fn log(msg: &str) {
    eprintln!("partnerit-core[{}]: {msg}", std::process::id());
}

/// A line on standard error with `--verbose` only.
pub fn debug(msg: &str) {
    if VERBOSE.load(Ordering::Relaxed) {
        log(msg);
    }
}

const HELP: &str = "\
partnerit-core: pseudo-terminals for the partnerit application

Usage: partnerit-core --socket <path> [--no-parent-watch] [--verbose]

  --socket <path>      Unix socket to listen on. Its directory must belong to this user and have mode 0700.
                       The socket gets mode 0600 and is removed when the core exits.
  --no-parent-watch    Do not treat end-of-file on standard input as the parent being gone (manual runs only;
                       the core then runs until a signal or server.stop).
  --verbose            Log connections and lifetime events (never terminal content).
  --version, --help

Standard input must be a pipe whose write end the parent keeps open and never writes to. When the parent ends,
also by SIGKILL, the pipe reaches end-of-file and the core ends every program it started and exits.
";

struct Args {
    socket: PathBuf,
    parent_watch: bool,
}

fn args() -> Result<Args, String> {
    let mut socket = None;
    let mut parent_watch = true;
    let mut it = std::env::args_os().skip(1);
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--socket") => socket = Some(PathBuf::from(it.next().ok_or("--socket needs a path")?)),
            Some("--no-parent-watch") => parent_watch = false,
            Some("--verbose") => VERBOSE.store(true, Ordering::Relaxed),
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
    Ok(Args { socket: socket.ok_or("--socket <path> is required; see --help")?, parent_watch })
}

fn main() {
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

async fn run(args: Args) -> i32 {
    use tokio::signal::unix::{signal, SignalKind};
    let (listener, guard) = match socket::bind_private(&args.socket) {
        Ok(x) => x,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) =
        (signal(SignalKind::terminate()), signal(SignalKind::interrupt()), signal(SignalKind::hangup()))
    else {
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
        _ = term.recv() => "SIGTERM",
        _ = int.recv() => "SIGINT",
        _ = hup.recv() => "SIGHUP",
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
