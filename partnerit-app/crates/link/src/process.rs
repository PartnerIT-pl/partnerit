//! The window's side of the SSH transport: the link to a core on another computer over the system `ssh`.
//!
//! The window runs `ssh -T [options] <destination> partnerit-core stdio` ([`Ssh::command`]; the remote command finds
//! the core on the login's `PATH` or at the installation's places first, [`Remote::command`]) and runs the handshake over
//! the process's standard streams; on the other end `partnerit-core stdio` attaches to the account's core or starts it
//! and states the transport `ssh` ([`crate::stdio`]). `sshd` authenticates the account and encrypts; the window key
//! authenticates the window. The window checks the jumphost through `ssh` (its host keys), and `ssh` asks its questions
//! (password, passphrase, host key) through the `SSH_ASKPASS` program the caller names in the command's environment, so
//! no credential passes through this crate: it never reads, stores or logs one.
//!
//! **Pairing.** The SSH login is the proof for the first pairing, and it happens in the link's own login, so the
//! person answers `ssh`'s questions once: the first link runs `partnerit-core stdio --pair-for <window key>`
//! ([`Remote::pair_for`]), which writes the core's pairing code as one message before the core's first byte when
//! the core does not accept the key yet (no code when it does); the window then pairs with that code in the same
//! handshake, or links without pairing ([`link`]). The person types nothing. A window that must not pair
//! ([`link_paired_only`], the reconnect after a link broke) runs plain `partnerit-core stdio` and never does.
//!
//! **X11 forwarding** ([`X11Mode`]) is the core's entry's setting and off by default. Untrusted (`-X` with
//! `ForwardX11Trusted=no` and `ForwardX11Timeout=0`) or trusted (`-Y`) forwarding makes `ssh` ask `sshd` for a display,
//! and `partnerit-core stdio --x11` hands the `DISPLAY` that arrived (and the cookie file's path when the login has
//! one) to the core as part of its statement of the transport; the welcome says whether it had one
//! ([`Welcomed::x11`]). The command passes the options itself because the defaults differ between systems (Debian's
//! `ssh_config` makes `-X` trusted, and the 20-minute timeout of an untrusted cookie breaks a long-lived link).
//!
//! **The process.** The window kills its own `ssh` when the link ends (an open channel would keep it running); an
//! `ssh` that ends first ends the link. Why `ssh` ended is read from its error output and exit status when the
//! handshake did not open ([`diagnose`]): the codes `ssh_auth_failed`, `ssh_host_key_failed`, `ssh_unreachable` and
//! `remote_core_missing`. The error output of `ssh` carries no answer to a question.

use crate::conn::Options;
use crate::handshake::{connect_meant, pair_meant, read_pairing_offer, HandshakeError, Meant, Transport, Welcomed, WindowHello, WINDOW_TIME_LIMIT};
use crate::key::WindowKey;
use crate::pairing::{PairingCode, PAIRING_TIME_LIMIT};
use crate::window::{Questions, WindowEnd};
use std::ffi::{OsStr, OsString};
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

/// How long a login may take before the handshake starts: `ssh` waits for the person's answers to its questions
/// through the askpass program, which has its own limit. The handshake's own limit comes on top.
pub const LOGIN_TIME_LIMIT: Duration = Duration::from_secs(5 * 60);
/// How much of `ssh`'s error output is kept for the diagnosis.
const STDERR_KEEP: usize = 4096;
/// How long the window waits for an `ssh` that failed to exit, to read its status.
const EXIT_WAIT: Duration = Duration::from_secs(2);

/// The POSIX `sh` lines that find `partnerit-core` on the jumphost and leave its path in `c` (empty when it is not
/// found). The places are the login's `PATH`, then the ones an installation puts it in when that `PATH` lacks them: the
/// per-user installation of the core wizard (`~/.local/bin`, which the `PATH` of a non-interactive login usually lacks)
/// and the system's (`/usr/local/bin` of the release `.tar.gz`, `/usr/bin` of the packages). The link's command and the
/// core wizard's probe and checks use the same lines, so what the probe finds is what the link runs.
///
/// With more than one core there, the newest one this window can link with runs, by its full path (job-grsi: an older
/// core earlier in the order hid the one just installed). "Can link" is the protocol range of `--protocol` against
/// [`PROTOCOL`](crate::PROTOCOL) and [`MIN_PROTOCOL`](crate::MIN_PROTOCOL), whose values stand in the lines; a core
/// that says none (before v0.2.10) ranks below every one that can. Equal ones: the earlier place. A single core is
/// run without being asked anything. Nothing is changed or removed.
///
/// One line with no `'`, `\`, `!` or line end: it goes inside the single quotes of `sh -c '...'`, which every login
/// shell (sh, bash, zsh, fish, csh) passes to `sh` unchanged. It ends with status 0 whatever it found, so it also runs
/// under `set -e` (the steps of the core wizard).
const CORE_SEARCH: &str = r#"c=; q=; k() { f=$1; v=$("$f" --version </dev/null 2>/dev/null) || v=; v=${v##* }; case $v in *[a-zA-Z_+-]*) v=0.0.0;; [0-9]*.[0-9]*.[0-9]*) ;; *) v=0.0.0;; esac; o=$IFS; IFS=.; set -- $v; IFS=$o; n=$(($1*1000000+$2*1000+$3)); set -- $("$f" --protocol </dev/null 2>/dev/null); if [ "$2" = protocol ] && [ "$3" -ge 1 ] 2>/dev/null && [ "$5" -le 1 ] 2>/dev/null; then n=$((n+1000000000000)); fi; echo "$n"; }; for p in "$(command -v partnerit-core 2>/dev/null)" "$HOME/.local/bin/partnerit-core" /usr/local/bin/partnerit-core /usr/bin/partnerit-core; do if [ -n "$p" ] && [ -x "$p" ]; then if [ -z "$c" ]; then c=$p; elif [ "$p" -ef "$c" ]; then :; else [ -n "$q" ] || q=$(k "$c"); r=$(k "$p"); if [ "$r" -gt "$q" ]; then c=$p; q=$r; fi; fi; fi; done"#;

/// [`CORE_SEARCH`], in a test build with its fence (`crate::fence`, job-52v5): no test runs the person's own core.
pub fn core_search() -> String {
    #[cfg(feature = "test-fence")]
    return crate::fence::fenced(CORE_SEARCH);
    #[cfg(not(feature = "test-fence"))]
    CORE_SEARCH.to_string()
}

/// Where [`core_search`] looks besides the login's `PATH`, as the messages name it.
pub const CORE_PLACES: &str = "~/.local/bin, /usr/local/bin or /usr/bin";

/// What the window runs on the jumphost: `partnerit-core stdio`, with the flags below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// `--pair-for <key>`: the link is preceded by the pairing code when the core does not accept the window's public
    /// key yet. `None` for the link of a window that does not pair.
    pub pair_for: Option<WindowKey>,
    /// `--x11`: the window forwards X11, so `stdio` passes the login's `DISPLAY` and cookie file path to the core.
    pub x11: bool,
}

impl Remote {
    /// The flags after `stdio`.
    fn flags(&self) -> String {
        let mut c = String::new();
        if self.x11 {
            c.push_str(" --x11");
        }
        if let Some(key) = &self.pair_for {
            // The key's text is base64url (letters, digits, `-`, `_`): nothing the remote shell would read.
            c.push_str(" --pair-for ");
            c.push_str(&key.to_text());
        }
        c
    }

    /// The remote command: `sh` finds the core ([`core_search`]) and runs `<its path> stdio <flags>`, or ends with 127
    /// and `partnerit-core: not found ...` on its error output, which [`diagnose`] names `remote_core_missing`.
    ///
    /// Differs from the bare `partnerit-core stdio` of before on purpose (job-uxx7): a core the wizard installed for the
    /// account alone is in `~/.local/bin`, which the `PATH` of a non-interactive login usually lacks. The core runs by
    /// its absolute path and the login's `PATH` stays as it was, because the core passes `PATH` on to the programs of
    /// its terminals.
    pub fn command(&self) -> String {
        format!(
            "sh -c '{}; [ -n \"$c\" ] || {{ echo \"partnerit-core: not found on the PATH of this login, in {CORE_PLACES}\" >&2; exit 127; }}; exec \"$c\" stdio{}'",
            core_search(),
            self.flags()
        )
    }
}

/// What the window's `ssh` forwards of the person's X11 (the core entry's setting; [`X11Mode::Off`] by default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum X11Mode {
    /// No X11 forwarding.
    #[default]
    Off,
    /// `-X` with `ForwardX11Trusted=no` and `ForwardX11Timeout=0`: remote programs get a restricted cookie and cannot
    /// read the person's keyboard or screen. Needs the SECURITY extension in the person's X server; without it `ssh`
    /// sets up no display (the welcome then has `x11` false).
    Untrusted,
    /// `-Y`: remote programs are trusted and can read the person's keyboard and screen.
    Trusted,
}

impl X11Mode {
    pub fn forwards(self) -> bool {
        self != X11Mode::Off
    }
}

/// How a core is reached over SSH: the destination and the person's options of the core's entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh {
    /// `[user@]host`, as `ssh` takes it (the caller has checked that it is not an option).
    pub destination: String,
    /// `ssh_config` options, each `Key=Value`.
    pub options: Vec<String>,
    /// Agent forwarding (`-A`): off unless the core's entry says so.
    pub forward_agent: bool,
    /// X11 forwarding: off unless the core's entry says so.
    pub x11: X11Mode,
}

impl Ssh {
    /// The `ssh` arguments for `remote`. The window's own options come first (`ssh` keeps the first value it gets of
    /// an option), so neither the person's options nor their `ssh_config` can switch on a forwarding, a control master
    /// or a local command for this link.
    pub fn args(&self, remote: Remote) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec!["-T".into()];
        let x11: &[&str] = match self.x11 {
            X11Mode::Off => &["ForwardX11=no"],
            // The explicit trust options: `-X` alone is trusted where `ForwardX11Trusted` defaults to yes.
            X11Mode::Untrusted => &["ForwardX11=yes", "ForwardX11Trusted=no", "ForwardX11Timeout=0"],
            X11Mode::Trusted => &["ForwardX11=yes", "ForwardX11Trusted=yes"],
        };
        let fixed = [
            "ClearAllForwardings=yes",
            if self.forward_agent { "ForwardAgent=yes" } else { "ForwardAgent=no" },
            "ControlMaster=no",
            "ControlPath=none",
            "PermitLocalCommand=no",
            "ConnectTimeout=15",
            // A link that goes silent (sleep, a lost network) ends within a minute instead of hanging.
            "ServerAliveInterval=15",
            "ServerAliveCountMax=4",
        ];
        for o in fixed.iter().copied().chain(x11.iter().copied()).chain(self.options.iter().map(String::as_str)) {
            args.push("-o".into());
            args.push(o.into());
        }
        args.push("--".into());
        args.push(self.destination.clone().into());
        args.push(remote.command().into());
        args
    }

    /// The command that runs `remote` on the jumphost with the system `ssh` found as `program`. The caller adds the
    /// askpass variables to its environment.
    pub fn command(&self, program: &OsStr, remote: Remote) -> Command {
        let mut c = Command::new(program);
        c.args(self.args(remote));
        // Windows: the window is a GUI program without a console, so a console program it starts gets a console
        // window of its own, which the person could see and close (closing it ends the link). CREATE_NO_WINDOW gives
        // `ssh` a console without a window; its questions go to the askpass mode (SSH_ASKPASS_REQUIRE=force), never to
        // that console.
        #[cfg(windows)]
        c.creation_flags(0x0800_0000);
        c
    }
}

/// How a command that runs `remote` is made. The command's streams are set by this module.
pub type Spawn<'a> = &'a (dyn Fn(Remote) -> Command + Send + Sync);

/// A running `ssh`: its streams, and what it printed to its error output (the end of it).
struct Running {
    child: Child,
    stdout: BufReader<ChildStdout>,
    stdin: ChildStdin,
    stderr: Arc<Mutex<Vec<u8>>>,
}

fn start(spawn: Spawn<'_>, remote: Remote) -> io::Result<Running> {
    let mut command = spawn(remote);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = command.spawn()?;
    let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no standard input"))?;
    let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no standard output"))?;
    let stderr = keep_tail(child.stderr.take().ok_or_else(|| io::Error::other("no error output"))?);
    Ok(Running { child, stdout: BufReader::new(stdout), stdin, stderr })
}

/// Reads the error output in the background, keeping only its end.
fn keep_tail(mut err: ChildStderr) -> Arc<Mutex<Vec<u8>>> {
    let tail = Arc::new(Mutex::new(Vec::new()));
    let keep = tail.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            match err.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    let mut t = keep.lock().unwrap_or_else(|p| p.into_inner());
                    t.extend_from_slice(&buf[..n]);
                    if t.len() > STDERR_KEEP {
                        let cut = t.len() - STDERR_KEEP;
                        t.drain(..cut);
                    }
                }
            }
        }
    });
    tail
}

/// What `ssh` said, as text.
fn said(tail: &Mutex<Vec<u8>>) -> String {
    String::from_utf8_lossy(&tail.lock().unwrap_or_else(|p| p.into_inner())).into_owned()
}

/// Waits a moment for `child` to exit and reads its status (the child is killed when it does not).
async fn exit_status(child: &mut Child) -> Option<ExitStatus> {
    match tokio::time::timeout(EXIT_WAIT, child.wait()).await {
        Ok(Ok(status)) => Some(status),
        _ => {
            let _ = child.start_kill();
            None
        }
    }
}

/// Why a link over `ssh` did not open, from what `ssh` printed and how it exited: a refusal with a code the window
/// shows, or `None` when `ssh` says nothing the window can name. Only the texts of OpenSSH are read (the same ones the
/// askpass classification reads); a text that matches nothing leaves the generic error.
pub fn diagnose(said: &str, status: Option<ExitStatus>) -> Option<HandshakeError> {
    let last = said.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let refused = |code: &str, what: &str| Some(HandshakeError::Refused { code: code.into(), message: if last.is_empty() { what.into() } else { format!("{what}: {last}") } });
    let lower = said.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("too many authentication failures") || lower.contains("no more authentication methods") {
        return refused("ssh_auth_failed", "the jumphost did not accept the login");
    }
    if lower.contains("host key verification failed") || lower.contains("remote host identification has changed") {
        return refused("ssh_host_key_failed", "the jumphost's host key was not accepted");
    }
    let code = status.and_then(|s| s.code());
    if lower.contains("command not found") || lower.contains("partnerit-core: not found") || code == Some(127) {
        return refused("remote_core_missing", &format!("partnerit-core was not found on the jumphost: not on the PATH of its non-interactive logins, nor in {CORE_PLACES}"));
    }
    // 255 is `ssh`'s own failure: no route, a refused connection, a timeout, a dropped connection.
    let unreachable = ["connection refused", "connection timed out", "could not resolve", "no route to host", "connection closed", "connection reset"];
    if code == Some(255) || unreachable.iter().any(|t| lower.contains(t)) {
        return refused("ssh_unreachable", "ssh could not reach the jumphost");
    }
    None
}

/// Whether a failed handshake is the stream ending (so `ssh`'s own output may say why), not a refusal of the core.
fn stream_ended(e: &HandshakeError) -> bool {
    matches!(e, HandshakeError::Io(_) | HandshakeError::Timeout | HandshakeError::Malformed(_))
}

/// The handshake over the streams of a started `ssh`: with `pairing`, the pairing offer is read first and the window
/// pairs when it carries a code. The login (the person's answers included) comes before the first message, and its
/// time counts here.
async fn handshake(mut stdout: BufReader<ChildStdout>, stdin: ChildStdin, hello: &WindowHello<'_>, pairing: bool, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    const SSH: Meant<'static> = Meant::Over(Transport::Ssh);
    let code: Option<PairingCode> = if pairing {
        match tokio::time::timeout(LOGIN_TIME_LIMIT, read_pairing_offer(&mut stdout)).await {
            Ok(offer) => offer?,
            Err(_) => return Err(HandshakeError::Timeout),
        }
    } else {
        None
    };
    match &code {
        // The login is over once the offer came: only the pairing's own limit is left.
        Some(code) => pair_meant(stdout, stdin, hello, code, SSH, &[], PAIRING_TIME_LIMIT, opts).await,
        None if pairing => connect_meant(stdout, stdin, hello, SSH, &[], WINDOW_TIME_LIMIT, opts).await,
        None => connect_meant(stdout, stdin, hello, SSH, &[], LOGIN_TIME_LIMIT + WINDOW_TIME_LIMIT, opts).await,
    }
}

/// One attempt: starts `ssh` (with the pairing offer when `pairing`), runs the handshake over its streams, and on
/// success keeps the process until the link ends.
async fn attempt(spawn: Spawn<'_>, hello: &WindowHello<'_>, pairing: bool, x11: bool, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let remote = Remote { pair_for: pairing.then(|| hello.key.public()), x11 };
    let Running { mut child, stdout, stdin, stderr } = start(spawn, remote).map_err(HandshakeError::Io)?;
    let result = handshake(stdout, stdin, hello, pairing, opts).await;
    match result {
        Ok((welcomed, end, questions)) => {
            let watched = end.clone();
            tokio::spawn(async move {
                watched.closed().await;
                // The link ended: so does its `ssh`.
                let _ = child.start_kill();
                let _ = child.wait().await;
            });
            Ok((welcomed, end, questions))
        }
        Err(e) if stream_ended(&e) => {
            let status = exit_status(&mut child).await;
            // Lets the reader of the error output see its end.
            tokio::task::yield_now().await;
            Err(diagnose(&said(&stderr), status).unwrap_or(e))
        }
        Err(e) => {
            let _ = child.start_kill();
            Err(e)
        }
    }
}

/// The link to the core on the jumphost in one `ssh` login; when the core does not accept the window's key yet, the
/// window pairs in that link's handshake (see the module). [`Welcomed::paired`] says whether it did.
/// `x11`: the window forwards X11 (`Remote::x11`).
pub async fn link(spawn: Spawn<'_>, hello: &WindowHello<'_>, x11: bool, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    attempt(spawn, hello, true, x11, opts).await
}

/// The link for a window whose key the core accepted before: it never pairs, so a key revoked in the meantime ends in
/// `window_key_not_accepted`. The window reconnects this way after a link broke.
pub async fn link_paired_only(spawn: Spawn<'_>, hello: &WindowHello<'_>, x11: bool, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    attempt(spawn, hello, false, x11, opts).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(forward_agent: bool) -> Ssh {
        Ssh { destination: "op@jump.example".into(), options: vec!["Port=2222".into(), "ProxyJump=bastion".into()], forward_agent, x11: X11Mode::Off }
    }

    fn stdio(pair_for: Option<WindowKey>, x11: bool) -> Remote {
        Remote { pair_for, x11 }
    }

    fn strings(a: Vec<OsString>) -> Vec<String> {
        a.into_iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    /// Whether the remote command `cmd` runs the found core's `stdio` with exactly `flags`.
    fn runs(cmd: &str, flags: &str) -> bool {
        cmd.starts_with("sh -c '") && cmd.ends_with(&format!("exec \"$c\" stdio{flags}'"))
    }

    /// The remote command run by a login shell (`bash -c`, as `sshd` runs it) with `home` as `HOME` and `path` as
    /// `PATH`: what it printed and its exit code. The test's directory (`crate::fence`) is `root`.
    #[cfg(unix)]
    fn login_runs(cmd: &str, root: &std::path::Path, home: &std::path::Path, path: &str) -> (String, String, Option<i32>) {
        // By its path: the child's `PATH` is the login's, which has no `bash`.
        let shell = if std::path::Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
        let o = std::process::Command::new(shell).arg("-c").arg(cmd).env_clear().env(crate::fence::ROOT, root).env("HOME", home).env("PATH", path).stdin(Stdio::null()).output().unwrap();
        (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned(), o.status.code())
    }

    /// A stand-in core in `dir` that answers `--version` and `--protocol` (none for an empty `protocol`, as a core
    /// before v0.2.10) and prints `said`, its arguments and its `PATH` for anything else.
    #[cfg(unix)]
    fn stub_core(dir: &std::path::Path, said: &str, version: &str, protocol: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join("partnerit-core");
        let protocol = if protocol.is_empty() { "exit 2".into() } else { format!("echo \"partnerit-core protocol {protocol}\"") };
        std::fs::write(&p, format!("#!/bin/sh\ncase $1 in --version) echo \"partnerit-core {version}\";; --protocol) {protocol};; *) echo \"{said} $* PATH=$PATH\";; esac\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// job-grsi: an older core earlier in the order does not hide a newer one; a core this window cannot link with loses
    /// to one it can, whatever its version.
    #[cfg(unix)]
    #[test]
    fn the_newest_core_the_window_can_link_with_runs() {
        let home = tempfile::tempdir().unwrap();
        let sys = home.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        std::os::unix::fs::symlink("/bin/sh", sys.join("sh")).unwrap();
        let early = home.path().join("early");
        let user = home.path().join(".local/bin");
        let path = format!("{}:{}", early.display(), sys.display());
        let cmd = Remote { pair_for: None, x11: false }.command();
        let runs = || {
            let (out, err, rc) = login_runs(&cmd, home.path(), home.path(), &path);
            assert_eq!(rc, Some(0), "{err}");
            out.split(' ').next().unwrap().to_string()
        };
        let ours = format!("{} min {}", crate::PROTOCOL, crate::MIN_PROTOCOL);
        let newer_only = format!("{n} min {n}", n = crate::PROTOCOL + 1);
        for (early_is, user_is, wins) in [
            (("900.0.9", ours.as_str()), ("900.0.10", ours.as_str()), "user"),
            (("900.1.0", ours.as_str()), ("900.0.10", ours.as_str()), "early"),
            (("901.0.0", newer_only.as_str()), ("900.0.0", ours.as_str()), "user"),
            (("901.0.0", ""), ("900.0.0", ours.as_str()), "user"),
            (("901.0.0", ""), ("902.0.0", ""), "user"),
        ] {
            stub_core(&early, "early", early_is.0, early_is.1);
            stub_core(&user, "user", user_is.0, user_is.1);
            assert_eq!(runs(), wins, "{early_is:?} {user_is:?}");
        }
    }

    /// job-52v5: a core outside the test's directory is never run, not even to ask its version, wherever the search
    /// meets it: on the login's `PATH`, in its `~/.local/bin` or at the system's places. Without the variable that names
    /// the directory the search finds nothing at all.
    #[cfg(unix)]
    #[test]
    fn a_core_outside_the_test_s_directory_is_never_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let (root, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ran = outside.path().join("ran");
        // The marker core says it is the newest there is, and leaves a trace whatever it is asked.
        let marker = |dir: std::path::PathBuf| {
            std::fs::create_dir_all(&dir).unwrap();
            let p = dir.join("partnerit-core");
            std::fs::write(&p, format!("#!/bin/sh\necho \"$0 $*\" >> '{}'\ncase $1 in --version) echo 'partnerit-core 999.0.0';; --protocol) echo 'partnerit-core protocol 1 min 1';; esac\n", ran.display())).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let on_path = marker(outside.path().join("bin"));
        marker(outside.path().join("home/.local/bin"));
        let path = format!("{}:/usr/local/bin:/usr/bin:/bin", outside.path().join("bin").display());
        let cmd = Remote { pair_for: None, x11: false }.command();
        // The marker works: run directly, it leaves its trace.
        assert!(std::process::Command::new(&on_path).arg("--version").status().unwrap().success());
        assert!(std::fs::read_to_string(&ran).unwrap().contains("--version"));
        std::fs::remove_file(&ran).unwrap();

        // The person's home and `PATH` with a core in both, and whatever the workstation has installed: nothing runs.
        let (out, err, rc) = login_runs(&cmd, root.path(), &outside.path().join("home"), &path);
        assert_eq!((rc, out.as_str()), (Some(127), ""), "{err}");
        // A core in the test's directory runs, although the ones outside say they are newer.
        stub_core(&root.path().join("usr/bin"), "ours", "0.0.1", "1 min 1");
        let (out, err, rc) = login_runs(&cmd, root.path(), &outside.path().join("home"), &path);
        assert!(rc == Some(0) && out.starts_with("ours stdio"), "{out} {err}");
        // A shell that no test told its directory.
        let o = std::process::Command::new("/bin/sh").arg("-c").arg(&cmd).env_clear().env("HOME", outside.path().join("home")).env("PATH", &path).stdin(Stdio::null()).output().unwrap();
        assert_eq!(o.status.code(), Some(127), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(!ran.exists(), "a core outside the test's directory ran: {}", std::fs::read_to_string(&ran).unwrap_or_default());

        // The released lines, which this build does not run, know nothing of the test's directory.
        assert!(!CORE_SEARCH.contains("PARTNERIT_") && CORE_SEARCH.contains(" /usr/local/bin/partnerit-core /usr/bin/partnerit-core;"));
    }

    /// The protocol numbers written into [`CORE_SEARCH`] are this build's.
    #[test]
    fn the_search_knows_this_window_s_protocols() {
        assert!(CORE_SEARCH.contains(&format!("\"$3\" -ge {} ]", crate::MIN_PROTOCOL)) && CORE_SEARCH.contains(&format!("\"$5\" -le {} ]", crate::PROTOCOL)), "{CORE_SEARCH}");
    }

    /// The real remote command in a real shell: the core on the login's `PATH` wins, then `~/.local/bin` (which that
    /// `PATH` lacks); the found core gets `stdio` and the flags as its arguments and the login's `PATH` unchanged; a core
    /// found nowhere ends with 127 and a message that names the places, which the diagnosis reads as
    /// `remote_core_missing`.
    #[cfg(unix)]
    #[test]
    fn the_remote_command_finds_the_core_on_the_path_then_in_the_user_s_bin() {
        let home = tempfile::tempdir().unwrap();
        // The same version for all: the order of the places decides.
        let stub = |dir: &std::path::Path, said: &str| stub_core(dir, said, "900.0.0", "1 min 1");
        let cmd = Remote { pair_for: None, x11: true }.command();
        // The login's PATH: a directory with `sh` alone (the search needs only the shell's built-ins).
        let sys = home.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        std::os::unix::fs::symlink("/bin/sh", sys.join("sh")).unwrap();
        let system = sys.display().to_string();
        let login_runs = |cmd: &str, h: &std::path::Path, path: &str| login_runs(cmd, home.path(), h, path);
        let (_, err, rc) = login_runs(&cmd, home.path(), &system);
        assert_eq!(rc, Some(127), "{err}");
        assert!(err.contains("partnerit-core: not found") && err.contains("~/.local/bin"), "{err}");
        let e = diagnose(&err, None).unwrap();
        assert_eq!(e.code(), "remote_core_missing");
        assert!(e.to_string().contains("~/.local/bin"), "{e}");
        // The system's places (under the test's directory, `crate::fence`), the first one first.
        stub(&home.path().join("usr/bin"), "packaged");
        assert!(login_runs(&cmd, home.path(), &system).0.starts_with("packaged stdio"));
        stub(&home.path().join("usr/local/bin"), "archive");
        assert!(login_runs(&cmd, home.path(), &system).0.starts_with("archive stdio"));
        stub(&home.path().join(".local/bin"), "user-level");
        let (out, err, rc) = login_runs(&cmd, home.path(), &system);
        assert_eq!(rc, Some(0), "{err}");
        assert_eq!(out.trim(), format!("user-level stdio --x11 PATH={system}"), "found in ~/.local/bin, the login's PATH unchanged");
        let on_path = home.path().join("on-path");
        stub(&on_path, "on-path");
        let path = format!("{}:{system}", on_path.display());
        let (out, _, rc) = login_runs(&cmd, home.path(), &path);
        assert_eq!(rc, Some(0));
        assert_eq!(out.trim(), format!("on-path stdio --x11 PATH={path}"), "the login's PATH comes first");
        // A home with a space and a quote in its name changes nothing.
        let odd = home.path().join("it's a home");
        stub(&odd.join(".local/bin"), "odd");
        let (out, _, _) = login_runs(&cmd, &odd, &path);
        assert!(out.starts_with("on-path"), "{out}");
        let (out, _, rc) = login_runs(&cmd, &odd, &system);
        assert_eq!((out.split(' ').next(), rc), (Some("odd"), Some(0)), "{out}");
    }

    #[test]
    fn the_remote_command_is_one_line_a_login_shell_passes_to_sh_unchanged() {
        let key = crate::key::WindowKeyPair::generate().unwrap().public();
        let cmd = Remote { pair_for: Some(key), x11: true }.command();
        let inner = cmd.strip_prefix("sh -c '").and_then(|c| c.strip_suffix('\'')).unwrap();
        assert!(!inner.contains(['\'', '\\', '!', '\n', '\r']), "{inner}");
        assert!(inner.contains(&core_search()));
        // The search finding nothing does not end a script that runs under `set -e`.
        #[cfg(unix)]
        {
            let o = std::process::Command::new("/bin/sh").arg("-c").arg(format!("set -e; HOME=/nonexistent; PATH=/nonexistent; {}; echo \"after [$c]\"", core_search())).output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(o.status.success() && out.starts_with("after ["), "{out}");
        }
    }

    #[test]
    fn the_command_is_ssh_t_with_the_options_then_the_destination_and_the_remote_command() {
        let args = strings(ssh(false).args(stdio(None, false)));
        assert_eq!(args[0], "-T");
        assert_eq!(&args[args.len() - 3..args.len() - 1], ["--", "op@jump.example"]);
        assert!(runs(args.last().unwrap(), ""), "{}", args.last().unwrap());
        let key = crate::key::WindowKeyPair::generate().unwrap().public();
        let pairing = strings(ssh(false).args(stdio(Some(key.clone()), false)));
        assert!(runs(pairing.last().unwrap(), &format!(" --pair-for {}", key.to_text())));
        assert!(key.to_text().chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "the key is safe for the remote shell");
        let opts: Vec<&str> = args.windows(2).filter(|w| w[0] == "-o").map(|w| w[1].as_str()).collect();
        assert_eq!(&opts[opts.len() - 2..], ["Port=2222", "ProxyJump=bastion"], "the person's options follow the window's own");
    }

    #[test]
    fn agent_forwarding_is_off_unless_the_core_says_so_and_always_stated() {
        let off = strings(ssh(false).args(stdio(None, false)));
        let on = strings(ssh(true).args(stdio(None, false)));
        assert!(off.contains(&"ForwardAgent=no".to_string()) && !off.contains(&"ForwardAgent=yes".to_string()));
        assert!(on.contains(&"ForwardAgent=yes".to_string()) && !on.contains(&"ForwardAgent=no".to_string()));
        assert!(!off.iter().any(|a| a == "-A" || a == "-X" || a == "-Y"));
        for a in [&off, &on] {
            assert!(a.contains(&"ClearAllForwardings=yes".to_string()) && a.contains(&"ForwardX11=no".to_string()) && a.contains(&"ControlPath=none".to_string()));
        }
    }

    #[test]
    fn x11_forwarding_is_off_by_default_and_names_its_trust_when_on() {
        let opts = |mode: X11Mode| {
            let mut s = ssh(false);
            s.x11 = mode;
            strings(s.args(stdio(None, mode.forwards())))
        };
        let off = opts(X11Mode::Off);
        assert!(off.contains(&"ForwardX11=no".to_string()) && !off.iter().any(|a| a.starts_with("ForwardX11Trusted")));
        assert!(runs(off.last().unwrap(), ""), "no --x11 when nothing is forwarded");
        let untrusted = opts(X11Mode::Untrusted);
        for want in ["ForwardX11=yes", "ForwardX11Trusted=no", "ForwardX11Timeout=0"] {
            assert!(untrusted.contains(&want.to_string()), "{want}");
        }
        assert!(!untrusted.contains(&"ForwardX11=no".to_string()) && !untrusted.contains(&"ForwardX11Trusted=yes".to_string()));
        assert!(runs(untrusted.last().unwrap(), " --x11"));
        let trusted = opts(X11Mode::Trusted);
        assert!(trusted.contains(&"ForwardX11=yes".to_string()) && trusted.contains(&"ForwardX11Trusted=yes".to_string()));
        assert!(!trusted.iter().any(|a| a == "ForwardX11Trusted=no" || a == "ForwardX11Timeout=0"));
        // The window's own options come before the person's, so the person's ssh_config cannot turn forwarding on or
        // change its trust (`ssh` keeps the first value it gets).
        let first = |v: &[String], key: &str| v.iter().position(|a| a.starts_with(key));
        let mut person = ssh(false);
        person.options.push("ForwardX11Trusted=yes".into());
        let args = strings(person.args(stdio(None, false)));
        assert!(first(&args, "ForwardX11=").unwrap() < first(&args, "ForwardX11Trusted=").unwrap());
        let key = crate::key::WindowKeyPair::generate().unwrap().public();
        let both = strings(ssh(false).args(stdio(Some(key.clone()), true)));
        assert!(runs(both.last().unwrap(), &format!(" --x11 --pair-for {}", key.to_text())));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_pairing_offer_carries_the_code_or_nothing_and_comes_first() {
        use crate::handshake::{offer_pairing_code, state_transport, PairingOffer, Transport};
        let code = PairingCode::parse("ABCD-EFGH-JKMN-PQRS").unwrap();
        let (mut a, mut b) = tokio::io::duplex(4096);
        offer_pairing_code(&mut a, PairingOffer::Code(&code)).await.unwrap();
        offer_pairing_code(&mut a, PairingOffer::Accepted).await.unwrap();
        offer_pairing_code(&mut a, PairingOffer::Unavailable).await.unwrap();
        state_transport(&mut a, Transport::Ssh).await.unwrap();
        assert_eq!(read_pairing_offer(&mut b).await.unwrap().unwrap().as_str(), code.as_str());
        assert!(read_pairing_offer(&mut b).await.unwrap().is_none(), "a core that accepts the key offers no code");
        assert_eq!(read_pairing_offer(&mut b).await.unwrap_err().code(), "pairing_unavailable");
        let not_an_offer = read_pairing_offer(&mut b).await.unwrap_err();
        assert!(matches!(not_an_offer, HandshakeError::Malformed(_)), "another message where the offer is due: {not_an_offer}");
    }

    #[test]
    fn ssh_failures_are_named() {
        let code = |s: &str| diagnose(s, None).map(|e| e.code().to_string());
        assert_eq!(code("op@jump: Permission denied (publickey,password).").as_deref(), Some("ssh_auth_failed"));
        assert_eq!(code("Host key verification failed.").as_deref(), Some("ssh_host_key_failed"));
        assert_eq!(code("ssh: connect to host jump port 22: Connection refused").as_deref(), Some("ssh_unreachable"));
        assert_eq!(code("bash: partnerit-core: command not found").as_deref(), Some("remote_core_missing"));
        assert_eq!(code("something else entirely"), None);
        let e = diagnose("ssh: Could not resolve hostname nowhere: Name or service not known", None).unwrap();
        assert!(e.to_string().contains("Could not resolve hostname"), "{e}");
    }
}
