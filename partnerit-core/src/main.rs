//! partnerit-core: the PartnerIT core.
//!
//! `partnerit-core serve` runs the whole core: the pseudo-terminals, the services and the link to a window (see
//! `src/lib.rs`). Its settings come from `src/config.rs` (flags, variables, the two `core.toml` files). Without directories it is the account's core, one per account: it holds a lock under the account's
//! home that names its socket (`partnerit_link::start`, `src/places.rs`). `--state-dir` and `--data-dir` name the
//! directories of a test or development core instead. It runs until a signal (TERM, INT, HUP), then ends the services
//! and every program of its terminals and removes the socket. `partnerit-core start` attaches to the running core or
//! starts it detached; `partnerit-core stop` stops it.
//!
//! On Windows the same commands run the core on its named pipe, except `stdio`: a core on Windows has no SSH transport.
//! `front install|uninstall|service` there register, remove and run the front listener as a Windows service (plan,
//! "Windows"). The core runs until
//! `partnerit-core stop` sets its stop event, or Ctrl+C or Ctrl+Break when it was started by hand; a job object ends
//! every program it started when it ends in any way.

use partnerit_pty::{debug, log, server, set_verbose};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
const HELP: &str = "\
partnerit-core: pseudo-terminals for the PartnerIT application

Usage: partnerit-core serve [--state-dir <dir>] [settings] [--verbose]
       partnerit-core start [--state-dir <dir>] [settings]
       partnerit-core stdio [--x11] [--pair-for <window key>] [--state-dir <dir>] [settings]
       partnerit-core stop [--state-dir <dir>]
       partnerit-core pair [--state-dir <dir>]
       partnerit-core windows list [--data-dir <dir>]
       partnerit-core windows revoke <key> [--data-dir <dir>]
       partnerit-core config show [--on-demand] [settings]
       partnerit-core front [--listen <address>] [--system-config <file>] [--handoff <socket>] [--verbose]

  serve                The whole core: terminals, services and the link to a window, accepted only from the window
                       keys listed in authorized_windows in the data directory, or from a window that proves the
                       pairing code. One core runs per account: it holds the lock
                       ~/.local/state/partnerit-core/core.lock, which names its socket, and a second serve ends at
                       once. The socket is in /run/user/<uid>/partnerit-core/ when /run/user/<uid> exists, else in
                       ~/.local/state/partnerit-core/runtime/; the data is in ~/.local/share/partnerit-core/ unless
                       the data setting names another directory. --state-dir (with a data directory) names a test
                       or development core instead, with its lock and socket in the state directory. The directories
                       are made private (0700). Runs until SIGTERM, SIGINT or SIGHUP. Every program it started ends
                       with it, also when it is killed.
  settings             Each setting is given, strongest first, by its flag, its PARTNERIT_CORE_* variable (read only
                       by a serve started directly: a core started on demand has a cleared environment), the user's
                       file ~/.config/partnerit-core/core.toml and the system file /etc/partnerit-core/core.toml.
                       lock = true in the system file makes every setting it sets binding. Both files are TOML with
                       the settings' names as keys (--user-config <file> and --system-config <file> name other files,
                       for tests); a file that cannot be read or understood stops the core.
    --ssh, --no-ssh    Accept links from `stdio` (default: on; PARTNERIT_CORE_SSH=0|1).
    --wss, --no-wss    Accept links handed over by the front listener (default: off, never on by default;
                       PARTNERIT_CORE_WSS=0|1). A link over a switched-off transport is refused with the reason.
    --tls-cert <file>, --tls-key <file>
                       The WSS certificate of this account's core (PARTNERIT_CORE_TLS_CERT, PARTNERIT_CORE_TLS_KEY).
    --behind-proxy     Drop the exporter binding, for a core behind a TLS proxy (PARTNERIT_CORE_BEHIND_PROXY=1).
    --web-local, --no-web-local
                       Web sessions may run the browser on the operator's machine (default: off;
                       PARTNERIT_CORE_WEB_LOCAL=0|1).
    --display, --no-display
                       Display sessions for GUI programs (default: on; PARTNERIT_CORE_DISPLAY=0|1).
    --data-dir <dir>   The data directory (PARTNERIT_CORE_DATA; key data).
    --path <dirs>      The search path (PATH) of the terminals and agents the core starts (PARTNERIT_CORE_PATH; key
                       path). Default: the PATH the account's login shell sets, as an SSH session gets it.
    --server <url>     The server mode: the core logs in to this PartnerIT server (the window shows the server's
                       login page; the core registers itself as a device named <host> (<account>)), keeps and
                       renews the ticket, and lets work start only with a valid one. Without it the core works in
                       the standalone mode, with no server and no login (PARTNERIT_CORE_SERVER).
    --refresh-token key-store|window
                       Where the core keeps its refresh token: the workstation's key store, or memory with a copy
                       in the attached window, so that nothing is stored on this computer (the default; use it on
                       a jumphost). The window's local core uses key-store (PARTNERIT_CORE_REFRESH_TOKEN).
  start                Attaches to the running core, or starts serve detached (standard streams on /dev/null, a new
                       session, a scope of the account's user manager when that is reachable), and prints its pid,
                       its socket and whether it was started. The core outlives start. The settings' flags are
                       passed to the serve it starts; a core that already runs keeps the configuration it was
                       started with.
  stdio                The core's end of an SSH link: attaches to the running core or starts it as start does, states
                       the transport `ssh`, and copies frames between its standard streams and the core's socket
                       until either ends. The window runs it as `ssh -T <account>@<jumphost> partnerit-core stdio`.
                       The output carries nothing but frames; diagnostics go to the error output. The core refuses
                       the link when its SSH switch is off. With --pair-for <window key> (a window's first link) it
                       first writes the core's pairing code as one frame when the core does not accept that key yet,
                       so the window pairs in the same SSH login. With --x11 (the window forwards X11 with `ssh -X` or
                       `-Y`) the statement of the transport also carries this login's DISPLAY and the path of its
                       cookie file (XAUTHORITY, only when set), which the core gives to the terminals the person opens
                       from this link and to nothing else; without it the login's environment is ignored.
  stop                 Stops the running core: it ends every program it started, then exits.
  pair                 Issues a one-time pairing code (16 characters, valid 10 minutes, five attempts) into the
                       pairing_code file next to the core's socket and prints it; it replaces the code issued
                       before. Works with or without a running core. While a paired window is attached, a new
                       pairing must also be confirmed in that window.
  windows list         Lists the window keys this core accepts, with their labels.
  windows revoke <key> Removes a window key (the whole key or at least its first 8 characters). The next link with
                       it is refused, a running core closes its current link within seconds, and the revocation is
                       an audit record shown to the next window that attaches.

  config show          Prints the effective value of every setting and where it comes from. It reads the
                       variables as a serve started directly does; --on-demand shows what a core started on demand
                       has (the files and the flags only).

  front                The front listener (Linux): the one WSS port of a jumphost, run by the system service
                       partnerit-core-front.service as its own unprivileged user. It reads the TLS ClientHello
                       without consuming it, takes the account from the server name <account>.<jumphost>, serves
                       only the accounts of the group named by group in the [front] section of the system file
                       (required; root never), limits connections per source and per account, and hands the
                       untouched connection to that account's core over the hand-off socket
                       (/run/partnerit-core-front/handoff.sock, or --handoff). When the account's core is not
                       linked to it, it starts partnerit-core@<account>.service and waits for that core. It sees no
                       plaintext and holds no key. --listen (else listen in [front], else [::]:7443) is the address.

  --verbose            Log connections and lifetime events (never terminal content).
  --version, --help
  --protocol           Print the window-core link protocol this core speaks and the oldest it accepts
                       (`partnerit-core protocol <current> min <oldest>`): a window links a core whose protocol is
                       compatible with its own, whatever their versions.
";

#[cfg(windows)]
const HELP: &str = "\
partnerit-core: the PartnerIT core

Usage: partnerit-core serve [--state-dir <dir>] [settings] [--verbose]
       partnerit-core start [--state-dir <dir>] [settings]
       partnerit-core stop [--state-dir <dir>]
       partnerit-core pair [--state-dir <dir>]
       partnerit-core pair --for <window key> [--state-dir <dir>] [settings]
       partnerit-core windows list [--data-dir <dir>]
       partnerit-core windows revoke <key> [--data-dir <dir>]
       partnerit-core config show [--on-demand] [settings]
       partnerit-core front install --group <local group> [--listen <address>]
       partnerit-core front uninstall

  serve                The whole core: terminals (Windows pseudo-consoles), services and the link to a window,
                       accepted only from the window keys listed in authorized_windows in the data directory, or from
                       a window that proves the pairing code. One core runs per account: it holds the lock
                       %LOCALAPPDATA%\\PartnerIT\\core\\core.lock, which names its named pipe (a new name with 128
                       random bits at every start, open only to this account and only on this computer), and a second
                       serve ends at once. Its runtime files are in %LOCALAPPDATA%\\PartnerIT\\core\\runtime, its data
                       in %LOCALAPPDATA%\\PartnerIT\\core unless the data setting names another directory. --state-dir
                       (with a data directory) names a test or development core instead, with its lock in the state
                       directory. Runs until partnerit-core stop, Ctrl+C or Ctrl+Break. Every program it started ends
                       with it, also when it is killed.
  settings             Each setting is given, strongest first, by its flag, its PARTNERIT_CORE_* variable (read only
                       by a serve started directly: a core started on demand has the account's own environment
                       without them), the user's file %APPDATA%\\PartnerIT\\core\\core.toml and the system file
                       %ProgramData%\\PartnerIT\\core\\core.toml, which is ignored with a warning unless only
                       SYSTEM and Administrators own and can write it and its folders. lock = true in the system
                       file makes every setting it sets binding. Both files are TOML with the settings'
                       names as keys (--user-config <file> and
                       --system-config <file> name other files, for tests); a file that cannot be read or understood
                       stops the core.
    --wss, --no-wss    Accept links handed over by the front listener (default: off, never on by default;
                       PARTNERIT_CORE_WSS=0|1). A link over a switched-off transport is refused with the reason.
    --tls-cert <file>, --tls-key <file>
                       The WSS certificate of this account's core (PARTNERIT_CORE_TLS_CERT, PARTNERIT_CORE_TLS_KEY).
    --behind-proxy     Drop the exporter binding, for a core behind a TLS proxy (PARTNERIT_CORE_BEHIND_PROXY=1).
    --web-local, --no-web-local
                       Web sessions may run the browser on the operator's machine (default: off;
                       PARTNERIT_CORE_WEB_LOCAL=0|1).
    --display, --no-display
                       Display sessions for GUI programs (default: on; PARTNERIT_CORE_DISPLAY=0|1).
    --data-dir <dir>   The data directory (PARTNERIT_CORE_DATA; key data).
    --path <dirs>      The search path (PATH) of the terminals and agents the core starts (PARTNERIT_CORE_PATH; key
                       path). Default: the account's own PATH.
    --server <url>     The server mode: the core logs in to this PartnerIT server (the window shows the server's
                       login page; the core registers itself as a device named <host> (<account>)), keeps and
                       renews the ticket, and lets work start only with a valid one. Without it the core works in
                       the standalone mode, with no server and no login (PARTNERIT_CORE_SERVER).
    --refresh-token key-store|window
                       Where the core keeps its refresh token: the workstation's key store, or memory with a copy
                       in the attached window, so that nothing is stored on this computer (the default). The
                       window's local core uses key-store (PARTNERIT_CORE_REFRESH_TOKEN).
  start                Attaches to the running core, or starts serve detached (standard streams on NUL, a console of
                       its own without a window, a new process group, out of the starter's job object when that job
                       allows it), and prints its pid, its pipe and whether it was started. The core outlives start.
                       The settings' flags are passed to the serve it starts; a core that already runs keeps the
                       configuration it was started with.
  stop                 Stops the running core: it ends every program it started, then exits.
  pair                 Issues a one-time pairing code (16 characters, valid 10 minutes, five attempts) into the
                       pairing_code file in the core's runtime directory and prints it; it replaces the code issued
                       before. Works with or without a running core. While a paired window is attached, a new
                       pairing must also be confirmed in that window.
  pair --for <key>     The first RDP link of a window, run by the PowerShell worker that window starts in its own RDP
                       connection: attaches to the core or starts it, as start does, and prints accepted when the core
                       accepts that window key, code <code> with the valid pairing code (or a new one) otherwise, or
                       unavailable. The window pairs with it inside the same RDP connection.
  windows list         Lists the window keys this core accepts, with their labels.
  windows revoke <key> Removes a window key (the whole key or at least its first 8 characters). The next link with
                       it is refused, a running core closes its current link within seconds, and the revocation is
                       an audit record shown to the next window that attaches.

  config show          Prints the effective value of every setting and where it comes from. It reads the
                       variables as a serve started directly does; --on-demand shows what a core started on demand
                       has (the files and the flags only).

  front install        The front listener, the WSS port of this computer, as a Windows service (run it in an elevated
                       prompt). It copies this program to %ProgramFiles%\\PartnerIT\\front, registers the service
                       PartnerITFront disabled, run as its own virtual account NT SERVICE\\PartnerITFront, and adds
                       the inbound firewall rule \"PartnerIT front listener\" for its port (--listen, else
                       0.0.0.0:7443). The front serves only the accounts of the local group --group (a name or a
                       SID; it must exist, with the accounts as its members). Enable it with
                       Set-Service PartnerITFront -StartupType Automatic; Start-Service PartnerITFront. It reads
                       the TLS ClientHello without consuming it, takes the account from the server name
                       <account>.<computer>, and hands the untouched connection to that account's core; it sees no
                       plaintext and holds no key. When the account's core is not running, the front starts it in
                       the account's interactive session through the account's task, which a core whose WSS switch
                       is set registers at its start (and a core whose switch is off deletes); while the account is
                       not logged on, the link is refused with that reason. Its log is
                       %ProgramData%\\PartnerIT\\front\\front.log.
  front uninstall      Stops and removes the service, its firewall rule, its program and its log (elevated).

  A core on Windows has no SSH transport (no stdio command): a window on this computer links it over its named pipe,
  a window on another computer over WSS or over RDP. The account's core serves the RDP link of its own Windows
  session: while an RDP client that registered the link channel PartnerIT::Link is connected to the session, the
  link runs over that channel of the same connection. When the RDP connection ends, the session stays (disconnected,
  not logged off), the core and its programs keep running, and the next RDP link resumes the window session. Nothing
  is installed for the whole computer and nothing needs elevation.

  --verbose            Log connections and lifetime events (never terminal content).
  --version, --help
  --protocol           Print the window-core link protocol this core speaks and the oldest it accepts
                       (`partnerit-core protocol <current> min <oldest>`): a window links a core whose protocol is
                       compatible with its own, whatever their versions.
";

/// The options that need no subcommand: `--version` and `--help`.
fn top_level() -> i32 {
    match std::env::args_os().nth(1).as_deref().and_then(|a| a.to_str()) {
        Some("--version") => {
            println!("{} {}", server::NAME, server::VERSION);
            0
        }
        // The window's core wizard asks a core it finds whether it can link with the window (job-q38c): the link protocol
        // this core speaks and the oldest it accepts. A core before v0.2.10 answers "unknown argument" and exit code 2.
        Some("--protocol") => {
            println!("{} protocol {} min {}", server::NAME, partnerit_link::PROTOCOL, partnerit_link::MIN_PROTOCOL);
            0
        }
        Some("--help") | Some("-h") => {
            print!("{HELP}");
            0
        }
        Some(a) => {
            log(&format!("unknown argument {a:?}; see --help"));
            2
        }
        None => {
            log("a command is required; see --help");
            2
        }
    }
}

fn main() {
    // First, before the arguments, logging and any runtime: `ssh` runs this program as its `SSH_ASKPASS`, with the
    // askpass selector in the environment and the question as the one argument (design `credential-handoff.md`). With
    // the selector this never returns.
    partnerit_ssh::askpass_mode::run_if_selected();
    // Second, for the same reasons: an agent CLI runs `partnerit-core mcp-bridge …` as its MCP server and
    // `partnerit-core hook-bridge …` as its hook command. A bridge sets up no logging, no runtime and no data
    // directory; the hook bridge's deadline counts from here. With either subcommand this never returns.
    partnerit_mcp::bridge::run_if_bridge();
    // The executable this core started from, read once now: the program `ssh` is told to run in askpass mode.
    let _ = partnerit_ssh::askpass_mode::own_exe();
    match std::env::args_os().nth(1).and_then(|a| a.into_string().ok()).as_deref() {
        Some("serve") => std::process::exit(serve_main()),
        Some("start") => std::process::exit(start_main()),
        Some("stdio") => std::process::exit(stdio_main()),
        Some("stop") => std::process::exit(stop_main()),
        Some("pair") => std::process::exit(pair_main()),
        Some("windows") => std::process::exit(windows_main()),
        Some("config") => std::process::exit(config_main()),
        Some("front") => std::process::exit(front_main()),
        _ => std::process::exit(top_level()),
    }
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

/// Windows: resolves with the name of the first console event that asks the core to stop (a core run by hand).
#[cfg(windows)]
fn stop_signals() -> Option<impl std::future::Future<Output = &'static str>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    let (Ok(mut c), Ok(mut b), Ok(mut x)) = (ctrl_c(), ctrl_break(), ctrl_close()) else {
        return None;
    };
    Some(async move {
        tokio::select! {
            _ = c.recv() => "Ctrl+C",
            _ = b.recv() => "Ctrl+Break",
            _ = x.recv() => "the console closing",
        }
    })
}

/// Windows: the core's stop event, named after its pipe (`partnerit_link::start::stop_event_name`), which
/// `partnerit-core stop` sets; resolves when it is set. Made before the lock names the pipe, so a `stop` that reads the
/// name finds the event.
#[cfg(windows)]
fn stop_event(socket: &std::path::Path) -> Result<impl std::future::Future<Output = &'static str>, String> {
    let name = partnerit_link::start::stop_event_name(socket);
    let event = partnerit_pipe::Event::create(&name).map_err(|e| format!("the core's stop event {name} could not be made: {e}"))?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new()
        .name("partnerit-core-stop".into())
        .spawn(move || {
            event.wait();
            let _ = tx.send(());
        })
        .map_err(|e| format!("the core's stop event could not be watched: {e}"))?;
    Ok(async move {
        let _ = rx.await;
        "partnerit-core stop"
    })
}

/// Unix: `partnerit-core stop` sends SIGTERM ([`stop_signals`]).
#[cfg(unix)]
fn stop_event(_socket: &std::path::Path) -> Result<std::future::Pending<&'static str>, String> {
    Ok(std::future::pending())
}

/// How long `partnerit-core stop` waits for the core to end its programs and exit.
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

/// A flag without a value taken out of `args`: whether it was there, and the other arguments.
#[cfg(unix)]
fn switch_flag(args: Vec<String>, flag: &str) -> (bool, Vec<String>) {
    let found = args.iter().any(|a| a == flag);
    (found, args.into_iter().filter(|a| a != flag).collect())
}

/// `flag <value>` taken out of `args`: the value, and the other arguments.
fn text_flag(args: Vec<String>, flag: &str) -> Result<(Option<String>, Vec<String>), String> {
    let (mut value, mut rest) = (None, Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == flag {
            value = Some(it.next().ok_or(format!("{flag} needs a value"))?);
        } else {
            rest.push(a);
        }
    }
    Ok((value, rest))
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

/// The arguments of `serve`, `start` and `config show`.
struct ServeArgs {
    /// `--state-dir`: a test or development core (it needs a data directory too).
    state_dir: Option<PathBuf>,
    /// The settings' flags (`partnerit_core::config`).
    flags: partnerit_core::config::Layer,
    /// The configuration files: the account's, or the ones `--user-config` and `--system-config` name.
    files: partnerit_core::config::Files,
    /// What `start` passes to the `serve` it starts: the settings' flags and the files, as given.
    forwarded: Vec<std::ffi::OsString>,
    /// A test core's login timers (`--test-login-tuning`, `test_driver::LoginTuning`), checked.
    #[cfg(feature = "test-driver")]
    login_tuning: Option<String>,
    /// A test core's guard wait in seconds (`--test-guard-wait`) and its `HOME` (`--test-home`).
    #[cfg(feature = "test-driver")]
    guard_wait: Option<u64>,
    #[cfg(feature = "test-driver")]
    home: Option<PathBuf>,
}

/// The value of `flag` among `args` (an absolute path) when given, and the arguments that are not it.
fn path_flag(args: Vec<String>, flag: &str) -> Result<(Option<PathBuf>, Vec<String>), String> {
    dir_flag(args, flag)
}

fn serve_args(args: Vec<String>) -> Result<ServeArgs, String> {
    use partnerit_core::config::{Files, Layer};
    let (state_dir, rest) = dir_flag(args, "--state-dir")?;
    let (user_file, rest) = path_flag(rest, "--user-config")?;
    let (system_file, rest) = path_flag(rest, "--system-config")?;
    #[cfg(feature = "test-driver")]
    let (login_tuning, rest) = partnerit_core::test_driver::login_tuning_flag(rest)?;
    #[cfg(feature = "test-driver")]
    let (guard_wait, rest) = partnerit_core::test_driver::guard_wait_flag(rest)?;
    #[cfg(feature = "test-driver")]
    let (home, rest) = partnerit_core::test_driver::home_flag(rest)?;
    let mut rest: Vec<String> = rest
        .into_iter()
        .filter(|a| {
            let verbose = a == "--verbose";
            if verbose {
                set_verbose(true);
            }
            !verbose
        })
        .collect();
    let (flags, left) = Layer::from_flags(rest.clone())?;
    no_more(&left)?;
    let mut files = Files::account();
    if let Some(f) = &user_file {
        files.user = Some(f.clone());
    }
    if let Some(f) = &system_file {
        files.system = f.clone();
    }
    // With `--state-dir` the places carry the data directory (`Places::serve_args`), so it is not forwarded twice.
    if state_dir.is_some() {
        rest = dir_flag(rest, "--data-dir")?.1;
    }
    let mut forwarded: Vec<std::ffi::OsString> = rest.into_iter().map(Into::into).collect();
    for (flag, file) in [("--user-config", &user_file), ("--system-config", &system_file)] {
        if let Some(f) = file {
            forwarded.extend([flag.into(), f.into()]);
        }
    }
    #[cfg(feature = "test-driver")]
    if let Some(t) = &login_tuning {
        forwarded.extend([partnerit_core::test_driver::LOGIN_TUNING_FLAG.into(), t.into()]);
    }
    #[cfg(feature = "test-driver")]
    if let Some(s) = guard_wait {
        forwarded.extend([partnerit_core::test_driver::GUARD_WAIT_FLAG.into(), s.to_string().into()]);
    }
    #[cfg(feature = "test-driver")]
    if let Some(h) = &home {
        forwarded.extend([partnerit_core::test_driver::HOME_FLAG.into(), h.into()]);
    }
    Ok(ServeArgs {
        state_dir,
        flags,
        files,
        forwarded,
        #[cfg(feature = "test-driver")]
        login_tuning,
        #[cfg(feature = "test-driver")]
        guard_wait,
        #[cfg(feature = "test-driver")]
        home,
    })
}

/// The arguments of a command that starts a core on demand: [`serve_args`], without a server address the core would not
/// talk to.
fn on_demand_args(args: Vec<String>) -> Result<ServeArgs, String> {
    let args = serve_args(args)?;
    args.flags.refuse_insecure_server()?;
    Ok(args)
}

/// The effective configuration of a core started on demand (the files and the flags) or, with `environment`, of a core
/// started directly.
fn effective(args: &ServeArgs, environment: bool) -> Result<partnerit_core::config::Effective, String> {
    let var = |k: &str| std::env::var(k).ok();
    partnerit_core::config::Effective::load(&args.files, &args.flags, environment.then_some(&var as &dyn Fn(&str) -> Option<String>))
}

/// The state directory of the account's core (the running core's, else the next one's).
fn account_state_dir() -> Result<PathBuf, String> {
    partnerit_core::places::Places::account_state_dir().map_err(|e| format!("the core's state directory could not be found: {e}"))
}

/// The data directory of the account's core: the one the configuration files name, else the fixed one.
fn account_data_dir() -> Result<PathBuf, String> {
    let files = partnerit_core::config::Files::account();
    let configured = partnerit_core::config::Effective::load(&files, &Default::default(), None)?;
    partnerit_core::places::Places::account_with_data(configured.data()).map(|p| p.data_dir).map_err(|e| format!("the core's data directory could not be found: {e}"))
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
    #[cfg(windows)]
    if std::env::args_os().skip(2).any(|a| a == "--for") {
        return pair_for_main();
    }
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

/// `partnerit-core pair --for <window key> [--state-dir <dir>] [settings]` (Windows): the window's first RDP link. The
/// PowerShell worker the window started in its own RDP connection runs it, so the window pairs inside that connection:
/// the RDP logon is the proof, and the person types no code (as `stdio --pair-for` does over SSH). It attaches to the
/// account's core or starts it detached, as `start` does, and prints one line: `accepted` when the core accepts that
/// public key already, `code <pairing code>` with the core's valid pairing code (or a new one) otherwise, or
/// `unavailable` when no code could be had. The worker hands the line to the window over the RDP connection's
/// redirected drive and nothing keeps it here.
#[cfg(windows)]
fn pair_for_main() -> i32 {
    exit_code((|| {
        let (key, rest) = text_flag(args_after(2)?, "--for")?;
        let key = key.as_deref().and_then(partnerit_link::WindowKey::from_text).ok_or("--for needs a window's public key")?;
        let args = on_demand_args(rest)?;
        let config = effective(&args, false).map_err(|e| format!("the configuration is not valid: {e}"))?;
        let places = partnerit_core::places::Places::resolve(args.state_dir.clone(), config.data())?;
        let program = std::env::current_exe().map_err(|e| format!("this program's path could not be read: {e}"))?;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let attached = rt
            .block_on(partnerit_link::attach_or_start(&program, &places.link, &args.forwarded, partnerit_link::start::START_TIME_LIMIT))
            .map_err(|e| format!("the core could not be started: {e}"))?;
        let accepted = partnerit_link::WindowKeys::accepts(&partnerit_core::authorized::AuthorizedWindows::in_data_dir(&places.data_dir), &key);
        if accepted {
            println!("accepted");
            return Ok(());
        }
        match partnerit_link::CodeFile::automatic_in_dir(&attached.pairing_dir).current_or_issue() {
            Ok(code) => println!("code {}", code.as_str()),
            Err(e) => {
                log(&format!("the pairing code could not be issued: {e}"));
                println!("unavailable");
            }
        }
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
                    eprintln!("If that window held a copy of the core's login, the core makes it useless as soon as it runs and reaches the server.");
                    Ok(())
                }
                None => Err(format!("no paired window key starts with {key:?}")),
            },
            _ => Err("usage: partnerit-core windows list|revoke <key> [--data-dir <dir>]; see --help".into()),
        }
    })())
}

/// `partnerit-core config show [--on-demand] [setting flags]`: the effective values and where each comes from.
fn config_main() -> i32 {
    exit_code((|| {
        let mut args = args_after(2)?;
        match args.first().map(String::as_str) {
            Some("show") => {
                args.remove(0);
            }
            _ => return Err("usage: partnerit-core config show [--on-demand] [settings' flags]; see --help".into()),
        }
        // A core started on demand reads the files alone; one started directly reads its environment too.
        let on_demand = args.iter().any(|a| a == "--on-demand");
        args.retain(|a| a != "--on-demand");
        let args = serve_args(args)?;
        let config = effective(&args, !on_demand).map_err(|e| format!("the configuration is not valid: {e}"))?;
        for (name, file) in [("user file", args.files.user.as_deref()), ("system file", Some(args.files.system.as_path()))] {
            match file {
                Some(f) => {
                    let state = match f.is_file() {
                        false => "not there",
                        true if name == "system file" && config.ignored().is_some() => "ignored, see the warning below",
                        true => "read",
                    };
                    eprintln!("{name}: {} ({state})", f.display());
                }
                None => eprintln!("{name}: none"),
            }
        }
        print!("{}", config.show());
        if let Some(warning) = config.insecure_server() {
            eprintln!("{warning}");
        }
        Ok(())
    })())
}

/// The services' test hooks of a core built with the test driver: the guard's wait the run asks for.
#[cfg(feature = "test-driver")]
fn test_hooks(args: &ServeArgs) -> partnerit_services::services::TestHooks {
    let mut hooks = partnerit_services::services::TestHooks::default();
    if let Some(s) = args.guard_wait {
        hooks.adjust_guard_wait = Some(partnerit_core::test_driver::guard_wait_hook(s));
    }
    hooks
}

#[cfg(not(feature = "test-driver"))]
fn test_hooks(_args: &ServeArgs) -> partnerit_services::services::TestHooks {
    Default::default()
}

/// Where this core finds Kubernetes contexts. A test build runs under the account of whoever tests, so it looks only when
/// the run gave it a `HOME` of its own that holds a kubeconfig (the window's `cluster` case); never in the tester's files.
#[cfg(feature = "test-driver")]
fn kube_setup(args: &ServeArgs) -> Option<partnerit_services::KubeSetup> {
    let home = args.home.as_ref()?;
    home.join(".kube").join("config").is_file().then(|| partnerit_services::KubeSetup::from_env(|k| std::env::var_os(k)))
}

#[cfg(not(feature = "test-driver"))]
fn kube_setup(_args: &ServeArgs) -> Option<partnerit_services::KubeSetup> {
    Some(partnerit_services::KubeSetup::from_env(|k| std::env::var_os(k)))
}

/// `partnerit-core serve`: the core of the account (or of the given directories) for as long as it is not stopped.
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
    // `serve` started directly reads the variables of its environment, the one source a core started on demand lacks.
    let config = match effective(&args, true) {
        Ok(c) => c,
        Err(e) => {
            log(&format!("the configuration is not valid: {e}"));
            return 2;
        }
    };
    let places = match partnerit_core::places::Places::resolve(args.state_dir.clone(), config.data()) {
        Ok(p) => p,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let places = &places;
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
    // Windows: every program the core starts from now on ends with it, also when it is killed.
    #[cfg(windows)]
    if let Err(e) = partnerit_pty::pty::end_programs_with_this_process() {
        log(&format!("the core's job object could not be made, so its programs may outlive a crash of the core: {e}"));
    }
    // A test core's own `HOME` (`--test-home`), before the search path and the runtime read the environment.
    #[cfg(feature = "test-driver")]
    if let Some(home) = &args.home {
        std::env::set_var("HOME", home);
        // Nor the files the tester's own variables name: only what is under the test's HOME is found (`kube_setup`).
        for key in ["KUBECONFIG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG"] {
            std::env::remove_var(key);
        }
    }
    if let Some(warning) = config.ignored() {
        log(warning);
    }
    for (key, source) in config.overridden() {
        log(&format!("{} from the {source} is ignored: the system file locks it", key.name()));
    }
    // The settings are read: no program the core starts inherits them.
    let own: Vec<_> = std::env::vars_os().map(|(k, _)| k).filter(|k| k.to_string_lossy().starts_with("PARTNERIT_CORE_")).collect();
    for k in own {
        std::env::remove_var(k);
    }
    // The search path of the terminals and the agent launches: the `path` setting, else the account's login shell (the
    // starter's fixed path stays when the shell fails). Before the runtime starts threads: it changes this process's PATH.
    #[cfg(unix)]
    log(&partnerit_core::search_path::apply(config.path()));
    // Windows: the account's own PATH, which the core's environment already has, unless the `path` setting names one.
    #[cfg(windows)]
    if let Some(path) = config.path() {
        std::env::set_var("PATH", path);
        log("the PATH is the `path` setting");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    rt::set(runtime.handle().clone());
    // The programs of the core's terminals get the account's usual environment, not the variables of whoever started
    // the core.
    let env = partnerit_client::EnvPolicy::user().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
    let settings = partnerit_core::Settings {
        state_dir: places.state_dir.clone(),
        data_dir: places.data_dir.clone(),
        program: partnerit_ssh::askpass_mode::own_exe().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/nonexistent/partnerit-core")),
        resource_dir: std::env::current_exe().ok().and_then(|exe| partnerit_core::bundle_resource_dir(&exe)),
        env,
        hooks: test_hooks(&args),
        kube: kube_setup(&args),
        login: config.server().map(|server| {
            #[allow(unused_mut)]
            let mut login = partnerit_core::login::LoginSettings::new(server, config.refresh_token().and_then(partnerit_core::login::RefreshTokenPlace::parse).unwrap_or(partnerit_core::login::RefreshTokenPlace::Window));
            #[cfg(feature = "test-driver")]
            if let Some(t) = args.login_tuning.as_deref().and_then(|t| partnerit_core::test_driver::LoginTuning::parse(t).ok()) {
                t.adjust(&mut login);
            }
            login
        }),
        switches: config.switches(),
        wss_tls: partnerit_core::wss::WssTls { cert: config.tls_cert().map(Into::into), key: config.tls_key().map(Into::into), behind_proxy: config.behind_proxy() },
        display: config.display(),
        web_local: config.web_local(),
        work_mode: partnerit_core::work_mode::WorkModeConfig {
            user_file: args.files.user.clone(),
            server: config.server().map(str::to_string),
            source: config.source(partnerit_core::config::Key::Server),
        },
    };
    let program = match runtime.block_on(partnerit_core::Program::start(settings)) {
        Ok(p) => p,
        Err(e) => {
            log(&format!("the core could not start: {e}"));
            return 1;
        }
    };
    let stopped = match stop_event(program.socket()) {
        Ok(s) => s,
        Err(e) => {
            log(&e);
            program.stop_blocking();
            return 1;
        }
    };
    if let Err(e) = lock.publish(program.socket()) {
        log(&format!("the core's socket could not be named in {}: {e}", lock.path().display()));
        program.stop_blocking();
        return 1;
    }
    log(&format!("serving {} as {}", program.socket().display(), program.core().instance));
    // The account's core links itself to the front listener, which hands it the WSS connections of this account; a core
    // of the tests or of a development build never meets the system's front.
    // The account's core on Windows serves the RDP link of its session; a test or development core leaves the session's
    // one link channel alone.
    #[cfg(windows)]
    if places.link == partnerit_link::Places::Account {
        program.serve_rdp_link();
        let wss = program.wss();
        partnerit_core::front::windows::core_side::prepare_and_link(config.switches().wss, wss.known(), move |s| wss.hand(s));
    }
    #[cfg(target_os = "linux")]
    if places.link == partnerit_link::Places::Account {
        use partnerit_core::front::handoff;
        let wss = program.wss();
        runtime.spawn(handoff::serve_handed(handoff::SOCKET.into(), handoff::RETRY, wss.known(), move |s| handoff::handed(s, &wss)));
    }
    let why = runtime.block_on(async {
        let signals = async {
            match stop_signals() {
                Some(s) => s.await,
                None => {
                    log("cannot install signal handlers");
                    std::future::pending().await
                }
            }
        };
        tokio::select! {
            why = signals => (why, partnerit_core::upgrade::restarts_this_core()),
            why = stopped => (why, false),
            _ = program.stop_requested() => ("the window changed the work mode", false),
        }
    });
    let (why, upgrade) = why;
    debug(&format!("stopping: {why}{}", if upgrade { ", for the upgrade of the package" } else { "" }));
    if upgrade {
        program.stop_for_upgrade_blocking();
    } else {
        program.stop_blocking();
    }
    runtime.shutdown_timeout(Duration::from_millis(200));
    drop(lock);
    0
}

/// `partnerit-core start`: attaches to the running core or starts it detached, prints its pid and socket, and exits.
fn start_main() -> i32 {
    exit_code((|| {
        let args = on_demand_args(args_after(2)?)?;
        // The core it starts reads the files alone; a configuration it would refuse is told here, where the person sees it.
        let config = effective(&args, false).map_err(|e| format!("the configuration is not valid: {e}"))?;
        let places = partnerit_core::places::Places::resolve(args.state_dir.clone(), config.data())?;
        let program = std::env::current_exe().map_err(|e| format!("this program's path could not be read: {e}"))?;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let attached = rt
            .block_on(partnerit_link::attach_or_start(&program, &places.link, &args.forwarded, partnerit_link::start::START_TIME_LIMIT))
            .map_err(|e| format!("the core could not be started: {e}"))?;
        println!("pid {}", attached.pid);
        println!("socket {}", attached.socket.display());
        println!("{}", if attached.started { "started" } else { "running" });
        Ok(())
    })())
}

/// `partnerit-core stdio`: the core's end of an SSH link. It attaches to the account's core or starts it detached (it
/// reads the configuration files, as `start` does: `sshd` gives it a fresh environment, so the SSH switch is the
/// core's own, [`partnerit_core::config::Switches`]), and passes frames between its standard streams and the core's
/// socket. Nothing but frames goes to the output.
///
/// `--pair-for <window key>`: the window's first link. When the core does not accept that public key yet, the program
/// takes the core's pairing code (the valid one, else a new one, as the window's local link does) and writes it to the
/// window before the core's first byte, so the window pairs in this login: the SSH login is the proof, and the person
/// answers `ssh`'s questions once (`partnerit_link::stdio`).
#[cfg(unix)]
fn stdio_main() -> i32 {
    exit_code((|| {
        let (forwards_x11, rest) = switch_flag(args_after(2)?, "--x11");
        let (pair_for, rest) = text_flag(rest, "--pair-for")?;
        let pair_for = match pair_for {
            Some(text) => Some(partnerit_link::WindowKey::from_text(&text).ok_or("--pair-for needs a window's public key")?),
            None => None,
        };
        let args = on_demand_args(rest)?;
        let config = effective(&args, false).map_err(|e| format!("the configuration is not valid: {e}"))?;
        let places = partnerit_core::places::Places::resolve(args.state_dir.clone(), config.data())?;
        let program = std::env::current_exe().map_err(|e| format!("this program's path could not be read: {e}"))?;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        rt.block_on(async {
            let attached = partnerit_link::attach_or_start(&program, &places.link, &args.forwarded, partnerit_link::start::START_TIME_LIMIT)
                .await
                .map_err(|e| format!("the core could not be started: {e}"))?;
            let mut output = tokio::io::stdout();
            if let Some(key) = &pair_for {
                use partnerit_link::stdio::PairingOffer;
                let accepted = partnerit_link::WindowKeys::accepts(&partnerit_core::authorized::AuthorizedWindows::in_data_dir(&places.data_dir), key);
                let code = if accepted {
                    None
                } else {
                    partnerit_link::CodeFile::automatic_in_dir(&attached.pairing_dir).current_or_issue().map_err(|e| log(&format!("the pairing code could not be issued: {e}"))).ok()
                };
                let offer = match (&code, accepted) {
                    (Some(code), _) => PairingOffer::Code(code),
                    (None, true) => PairingOffer::Accepted,
                    (None, false) => PairingOffer::Unavailable,
                };
                partnerit_link::stdio::offer_pairing_code(&mut output, offer).await.map_err(|e| format!("the pairing code could not be written: {e}"))?;
            }
            // The window's own setting decides: without `--x11` whatever the login's environment has is ignored. With it,
            // only `DISPLAY` and the cookie file's path are passed (never the cookie), and the core gives them to
            // terminals of this link only.
            let x11 = forwards_x11.then(|| partnerit_link::x11_from_env(|k| std::env::var(k).ok()));
            partnerit_link::stdio::proxy(&attached.socket, tokio::io::stdin(), output, x11.as_deref()).await.map_err(|e| format!("the link to the core ended: {e}"))
        })
    })())
}

#[cfg(windows)]
fn stdio_main() -> i32 {
    log("stdio is not available on Windows: a core on Windows has no SSH transport; it is linked over its named pipe on this computer, over RDP or WSS from another");
    2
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

/// `partnerit-core stop [--state-dir <dir>]` on Windows: sets the running core's stop event and waits until it has
/// ended its programs and exited. A core that has not named its pipe yet is waited for first.
#[cfg(windows)]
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
        let deadline = std::time::Instant::now() + STOP_TIME_LIMIT;
        let (pid, socket) = loop {
            match read()? {
                Holder::None => {
                    eprintln!("No core runs.");
                    return Ok(());
                }
                Holder::Ready { pid, socket } => break (pid, socket),
                Holder::Starting { .. } if std::time::Instant::now() >= deadline => return Err(format!("the core did not name its pipe within {STOP_TIME_LIMIT:?}")),
                Holder::Starting { .. } => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        partnerit_pipe::Event::set(&partnerit_link::start::stop_event_name(&socket)).map_err(|e| format!("the core (pid {pid}) could not be asked to stop: {e}"))?;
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

/// `partnerit-core front`: the front listener, until SIGTERM, SIGINT or SIGHUP.
#[cfg(target_os = "linux")]
fn front_main() -> i32 {
    use partnerit_core::config::{File, SYSTEM_FILE};
    use partnerit_core::front::{self, directory::Group, handoff, Config, Front, Systemd};
    let setup = (|| {
        let (listen, rest) = value_flag(args_after(2)?, "--listen")?;
        let (system, rest) = path_flag(rest, "--system-config")?;
        let (handoff_socket, mut rest) = path_flag(rest, "--handoff")?;
        rest.retain(|a| {
            let verbose = a == "--verbose";
            if verbose {
                set_verbose(true);
            }
            !verbose
        });
        no_more(&rest)?;
        // The system file at its own place must be root's and closed to everyone else, as the core requires.
        let file = match &system {
            Some(p) => File::read(p, true)?,
            None => File::read_owned_by(std::path::Path::new(SYSTEM_FILE), 0)?,
        };
        let section = file.front.unwrap_or_default();
        let at = system.as_deref().unwrap_or(std::path::Path::new(SYSTEM_FILE)).display().to_string();
        let group = section.group.ok_or(format!("the front serves only the accounts of one group: set group in the [front] section of {at}"))?;
        let group = Group::new(&group).map_err(|e| format!("{at}: [front] group: {e}"))?;
        let listen = listen.or(section.listen).unwrap_or_else(|| front::LISTEN.to_string());
        let listen: std::net::SocketAddr = listen.parse().map_err(|e| format!("the front's address {listen:?}: {e}"))?;
        Ok::<_, String>((Config::new(listen, handoff_socket.unwrap_or_else(|| handoff::SOCKET.into())), group))
    })();
    let (config, group) = match setup {
        Ok(x) => x,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime");
    rt.block_on(async {
        let handoff_socket = config.handoff.clone();
        let front = match Front::bind(config, std::sync::Arc::new(group), std::sync::Arc::new(Systemd)).await {
            Ok(f) => f,
            Err(e) => {
                log(&format!("the front could not listen: {e}"));
                return 1;
            }
        };
        let listening = front.local_addr().map(|a| a.to_string()).unwrap_or_default();
        log(&format!("the front listens on {listening} and hands over through {}", handoff_socket.display()));
        let Some(signals) = stop_signals() else {
            log("cannot install signal handlers");
            return 1;
        };
        let why = tokio::select! {
            _ = front.run() => "the front failed",
            s = signals => s,
        };
        debug(&format!("stopping: {why}"));
        let _ = std::fs::remove_file(&handoff_socket);
        0
    })
}

/// `partnerit-core front install|uninstall|service` on Windows: the front listener as a Windows service
/// (`partnerit_core::front::windows`).
#[cfg(windows)]
fn front_main() -> i32 {
    use partnerit_core::front::windows::service;
    let args = match args_after(2) {
        Ok(a) => a,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let (command, rest) = match args.split_first() {
        Some((c, rest)) => (c.as_str(), rest.to_vec()),
        None => {
            log("front needs a command: install, uninstall or service; see --help");
            return 2;
        }
    };
    match command {
        "install" => exit_code((|| {
            let (group, rest) = value_flag(rest, "--group")?;
            let (listen, rest) = value_flag(rest, "--listen")?;
            no_more(&rest)?;
            let group = group.ok_or("front install needs --group <local group>: the front serves only the accounts of that group")?;
            service::install(&group, listen.as_deref())
        })()),
        "uninstall" => exit_code(no_more(&rest).and_then(|()| service::uninstall())),
        "service" => front_service(rest),
        other => {
            log(&format!("unknown front command {other:?}; see --help"));
            2
        }
    }
}

/// `partnerit-core front service --group <SID> [--listen <address>] [--verbose]`: run by the service manager only.
#[cfg(windows)]
fn front_service(args: Vec<String>) -> i32 {
    use partnerit_core::front::rules;
    use partnerit_core::front::windows::{service, Config, Front, LocalGroup};
    let setup = (|| {
        let (group, rest) = value_flag(args, "--group")?;
        let (listen, mut rest) = value_flag(rest, "--listen")?;
        rest.retain(|a| {
            let verbose = a == "--verbose";
            if verbose {
                set_verbose(true);
            }
            !verbose
        });
        no_more(&rest)?;
        let group = group.ok_or("front service needs --group <SID>")?;
        let listen = listen.unwrap_or_else(|| rules::LISTEN.to_string());
        let listen: std::net::SocketAddr = listen.parse().map_err(|e| format!("the front's address {listen:?}: {e}"))?;
        Ok::<_, String>((group, listen))
    })();
    let (group, listen) = match setup {
        Ok(x) => x,
        Err(e) => {
            log(&e);
            return 2;
        }
    };
    let run = move |stop: std::sync::Arc<tokio::sync::Notify>| -> i32 {
        service::log_to_file();
        let group = match LocalGroup::new(&group) {
            Ok(g) => g,
            Err(e) => {
                log(&format!("the front's group {group}: {e}"));
                return 2;
            }
        };
        let (group_name, group_sid) = (group.name().to_string(), group.sid().to_string());
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime");
        rt.block_on(async {
            let front = match Front::bind(Config::new(listen), group).await {
                Ok(f) => f,
                Err(e) => {
                    log(&format!("the front could not listen: {e}"));
                    return 1;
                }
            };
            let listening = front.local_addr().map(|a| a.to_string()).unwrap_or_default();
            log(&format!("the front listens on {listening}, serving the accounts of the group {group_name} ({group_sid}), and hands over through {}", rules::PIPE));
            service::running();
            tokio::select! {
                _ = front.run() => {}
                _ = stop.notified() => debug("stopping: the service manager"),
            }
            0
        })
    };
    match service::dispatch(Box::new(run)) {
        Ok(()) => 0,
        Err(e) => {
            log(&format!("front service is run by the Windows service manager only ({e}); install it with partnerit-core front install"));
            2
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn front_main() -> i32 {
    log("front is not available on this system");
    2
}

/// The value of `flag` among `args` when given, and the arguments that are not it.
#[cfg(any(target_os = "linux", windows))]
fn value_flag(args: Vec<String>, flag: &str) -> Result<(Option<String>, Vec<String>), String> {
    let (mut value, mut rest) = (None, Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == flag {
            value = Some(it.next().ok_or(format!("{flag} needs a value"))?);
        } else {
            rest.push(a);
        }
    }
    Ok((value, rest))
}
