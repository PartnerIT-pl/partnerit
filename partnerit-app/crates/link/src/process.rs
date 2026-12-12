//! The window's side of the SSH transport: the link to a core on another computer over the system `ssh`.
//!
//! The window runs `ssh -T [options] <destination> partnerit-core stdio` ([`Ssh::command`]) and runs the handshake over
//! the process's standard streams; on the other end `partnerit-core stdio` attaches to the account's core or starts it
//! and states the transport `ssh` ([`crate::stdio`]). `sshd` authenticates the account and encrypts; the window key
//! authenticates the window. The window checks the jumphost through `ssh` (its host keys), and `ssh` asks its questions
//! (password, passphrase, host key) through the `SSH_ASKPASS` program the caller names in the command's environment, so
//! no credential passes through this crate: it never reads, stores or logs one.
//!
//! **Pairing.** The SSH login is the proof for the first pairing: when the core does not accept the window's key yet,
//! the window runs `partnerit-core pair` in an `ssh` login of its own, reads the code from its output, and pairs on a
//! second link with it ([`link`]). The person types nothing. A window that must not pair ([`link_paired_only`], the
//! reconnect after a link broke) never does.
//!
//! **The process.** The window kills its own `ssh` when the link ends (an open channel would keep it running); an
//! `ssh` that ends first ends the link. Why `ssh` ended is read from its error output and exit status when the
//! handshake did not open ([`diagnose`]): the codes `ssh_auth_failed`, `ssh_host_key_failed`, `ssh_unreachable` and
//! `remote_core_missing`. The error output of `ssh` carries no answer to a question.

use crate::conn::Options;
use crate::handshake::{connect, pair, HandshakeError, Welcomed, WindowHello, WINDOW_TIME_LIMIT};
use crate::pairing::{PairingCode, PAIRING_TIME_LIMIT};
use crate::window::{Questions, WindowEnd};
use std::ffi::{OsStr, OsString};
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use zeroize::Zeroizing;

/// How long a login may take before the handshake starts: `ssh` waits for the person's answers to its questions
/// through the askpass program, which has its own limit. The handshake's own limit comes on top.
pub const LOGIN_TIME_LIMIT: Duration = Duration::from_secs(5 * 60);
/// How long `partnerit-core pair` may take in a login (the login included).
const PAIR_COMMAND_LIMIT: Duration = Duration::from_secs(LOGIN_TIME_LIMIT.as_secs() + 30);
/// How much of `ssh`'s error output is kept for the diagnosis.
const STDERR_KEEP: usize = 4096;
/// How long the window waits for an `ssh` that failed to exit, to read its status.
const EXIT_WAIT: Duration = Duration::from_secs(2);

/// What the window runs on the jumphost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remote {
    /// `partnerit-core stdio`: the link.
    Stdio,
    /// `partnerit-core pair`: a one-time pairing code.
    Pair,
}

impl Remote {
    fn command(self) -> &'static str {
        match self {
            Remote::Stdio => "partnerit-core stdio",
            Remote::Pair => "partnerit-core pair",
        }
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
}

impl Ssh {
    /// The `ssh` arguments for `remote`. The window's own options come first (`ssh` keeps the first value it gets of
    /// an option), so neither the person's options nor their `ssh_config` can switch on a forwarding, a control master
    /// or a local command for this link.
    pub fn args(&self, remote: Remote) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec!["-T".into()];
        let fixed = [
            "ClearAllForwardings=yes",
            "ForwardX11=no",
            if self.forward_agent { "ForwardAgent=yes" } else { "ForwardAgent=no" },
            "ControlMaster=no",
            "ControlPath=none",
            "PermitLocalCommand=no",
            "ConnectTimeout=15",
            // A link that goes silent (sleep, a lost network) ends within a minute instead of hanging.
            "ServerAliveInterval=15",
            "ServerAliveCountMax=4",
        ];
        for o in fixed.iter().copied().chain(self.options.iter().map(String::as_str)) {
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
        return refused("remote_core_missing", "partnerit-core is not installed on the jumphost, or not on the path of its non-interactive logins");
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

/// One attempt: starts `ssh`, runs the handshake over its streams (pairing with `code` when given), and on success
/// keeps the process until the link ends.
async fn attempt(spawn: Spawn<'_>, hello: &WindowHello<'_>, code: Option<&PairingCode>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let Running { mut child, stdout, stdin, stderr } = start(spawn, Remote::Stdio).map_err(HandshakeError::Io)?;
    // The login (the person's answers included) comes before the handshake, and its time counts here.
    let result = match code {
        Some(code) => pair(stdout, stdin, hello, code, &[], LOGIN_TIME_LIMIT + PAIRING_TIME_LIMIT, opts).await,
        None => connect(stdout, stdin, hello, &[], LOGIN_TIME_LIMIT + WINDOW_TIME_LIMIT, opts).await,
    };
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

/// Runs `partnerit-core pair` in a login of its own and reads the code it prints.
async fn fetch_code(spawn: Spawn<'_>) -> Result<PairingCode, HandshakeError> {
    let Running { mut child, mut stdout, stdin, stderr } = start(spawn, Remote::Pair).map_err(HandshakeError::Io)?;
    drop(stdin);
    let read = async {
        let mut line = Zeroizing::new(String::new());
        stdout.read_line(&mut line).await.map(|_| line)
    };
    let line = match tokio::time::timeout(PAIR_COMMAND_LIMIT, read).await {
        Ok(Ok(line)) => line,
        Ok(Err(e)) => return Err(HandshakeError::Io(e)),
        Err(_) => {
            let _ = child.start_kill();
            return Err(HandshakeError::Timeout);
        }
    };
    let status = exit_status(&mut child).await;
    tokio::task::yield_now().await;
    match PairingCode::parse(line.trim()) {
        Some(code) if status.is_some_and(|s| s.success()) => Ok(code),
        _ => Err(diagnose(&said(&stderr), status).unwrap_or(HandshakeError::PairingUnavailable)),
    }
}

/// The link to the core on the jumphost; when the core does not accept the window's key yet, pairs first over the SSH
/// login (see the module). [`Welcomed::paired`] says whether it did.
pub async fn link(spawn: Spawn<'_>, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    match attempt(spawn, hello, None, opts.clone()).await {
        Err(e) if e.code() == "window_key_not_accepted" => {}
        other => return other,
    }
    let code = fetch_code(spawn).await?;
    attempt(spawn, hello, Some(&code), opts).await
}

/// The link for a window whose key the core accepted before: it never pairs, so a key revoked in the meantime ends in
/// `window_key_not_accepted`. The window reconnects this way after a link broke.
pub async fn link_paired_only(spawn: Spawn<'_>, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    attempt(spawn, hello, None, opts).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(forward_agent: bool) -> Ssh {
        Ssh { destination: "op@jump.example".into(), options: vec!["Port=2222".into(), "ProxyJump=bastion".into()], forward_agent }
    }

    fn strings(a: Vec<OsString>) -> Vec<String> {
        a.into_iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn the_command_is_ssh_t_with_the_options_then_the_destination_and_the_remote_command() {
        let args = strings(ssh(false).args(Remote::Stdio));
        assert_eq!(args[0], "-T");
        assert_eq!(&args[args.len() - 3..], ["--", "op@jump.example", "partnerit-core stdio"]);
        assert_eq!(strings(ssh(false).args(Remote::Pair)).last().unwrap(), "partnerit-core pair");
        let opts: Vec<&str> = args.windows(2).filter(|w| w[0] == "-o").map(|w| w[1].as_str()).collect();
        assert_eq!(&opts[opts.len() - 2..], ["Port=2222", "ProxyJump=bastion"], "the person's options follow the window's own");
    }

    #[test]
    fn agent_forwarding_is_off_unless_the_core_says_so_and_always_stated() {
        let off = strings(ssh(false).args(Remote::Stdio));
        let on = strings(ssh(true).args(Remote::Stdio));
        assert!(off.contains(&"ForwardAgent=no".to_string()) && !off.contains(&"ForwardAgent=yes".to_string()));
        assert!(on.contains(&"ForwardAgent=yes".to_string()) && !on.contains(&"ForwardAgent=no".to_string()));
        assert!(!off.iter().any(|a| a == "-A" || a == "-X" || a == "-Y"));
        for a in [&off, &on] {
            assert!(a.contains(&"ClearAllForwardings=yes".to_string()) && a.contains(&"ForwardX11=no".to_string()) && a.contains(&"ControlPath=none".to_string()));
        }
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
