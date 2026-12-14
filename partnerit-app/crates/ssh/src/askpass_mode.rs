//! The askpass mode of a PartnerIT program: the requester side of [`crate::askpass`]. `ssh` runs the program that
//! serves the endpoint (the core's own executable, `SSH_ASKPASS=<program>`) once per question; in askpass mode the
//! program forwards the question over a Unix socket (on Windows a named pipe whose server must run as this user,
//! `partnerit_pipe::PipeFile`) and prints the answer the human gave in the window.
//!
//! This replaces the separate helper program `partnerit-askpass` (design `credential-handoff.md`, option (a)): the
//! same code, now a mode of the program itself, so no helper file has to be built, shipped or found.
//!
//! Mode selection. `SSH_ASKPASS` names a program without arguments and `ssh` puts the prompt in argv[1], whose text the
//! server may choose (keyboard-interactive). So argv never selects askpass mode: [`SELECTOR`] in the environment does,
//! set by [`crate::askpass::AskpassLaunch::env`] next to `SSH_ASKPASS`. A program calls [`run_if_selected`] first in
//! `main()`, before argument parsing, logging and any runtime:
//! - selector set and exactly one argument: askpass mode and nothing else;
//! - selector set and any other argument shape: exit 2 with one line on stderr (`ssh` counts a cancel);
//! - selector absent: returns, the program goes on as usual.
//!
//! Every process `ssh` starts inherits the selector (a `ProxyCommand`, the inner `ssh` of ProxyJump). Such a process
//! that is a PartnerIT program therefore refuses with that line instead of running a subcommand chosen by a prompt.
//!
//! Protocol (from the password-window spike, `docs/spikes/askpass.md`), one JSON object per line, one connection per
//! question:
//! - request: `{"v":1,"token":"…","kind":"secret|confirm|none","prompt":"<argv text>","pid":<own pid>,"ppid":<ssh pid>}`;
//!   `kind` comes from `SSH_ASKPASS_PROMPT` (empty = `secret`); the endpoint classifies the prompt by its text;
//! - response: `{"v":1,"ok":true,"answer":"…"}` or `{"v":1,"ok":false}` (cancel).
//!
//! Environment: [`SOCK_VAR`] (socket path or pipe name), [`TOKEN_VAR`] (one token per `ssh` launch), [`TIMEOUT_VAR`]
//! (seconds to wait for the answer, default 120).
//!
//! Exit codes: 0 answer on stdout (`none`: nothing printed); 1 cancelled, denied or refused (also a requester the
//! endpoint does not accept); 2 wrong argument shape, environment or socket error; 3 timeout. On every non-zero exit
//! stdout stays empty and stderr gets one short line that never contains the answer. The answer is never put into
//! argv, the environment or a log.

use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

/// The selector: when this variable is in the environment (whatever its value), the program runs in askpass mode.
/// Any value counts, so that a stray `0` cannot make a program run a subcommand chosen by a prompt.
pub const SELECTOR: &str = "PARTNERIT_ASKPASS_MODE";
/// The endpoint: a Unix socket path, or a Windows pipe name.
pub const SOCK_VAR: &str = "PARTNERIT_ASKPASS_SOCK";
/// The token of the `ssh` launch.
pub const TOKEN_VAR: &str = "PARTNERIT_ASKPASS_TOKEN";
/// Seconds to wait for the answer.
pub const TIMEOUT_VAR: &str = "PARTNERIT_ASKPASS_TIMEOUT";

/// The prefix of the one stderr line.
const NAME: &str = "PartnerIT askpass";

/// This program's executable, read once, at the first call: call it early in `main()` (after [`run_if_selected`]),
/// so that the path is the one the program started from even when a package update replaces the file later (Linux
/// then reports the running file as deleted). `None` when the system cannot tell.
pub fn own_exe() -> Option<&'static Path> {
    static EXE: OnceLock<Option<PathBuf>> = OnceLock::new();
    EXE.get_or_init(|| std::env::current_exe().ok()).as_deref()
}

/// Runs askpass mode and exits when [`SELECTOR`] is set; returns at once when it is not. See the module.
pub fn run_if_selected() {
    if std::env::var_os(SELECTOR).is_none() {
        return;
    }
    let code = match prompt_of(std::env::args_os().collect()) {
        Ok(prompt) => run(&prompt),
        Err(e) => {
            eprintln!("{NAME}: {e}");
            2
        }
    };
    std::process::exit(code)
}

/// The prompt from the program's arguments (argv[0] first): exactly one argument. Not UTF-8 text (a server's
/// keyboard-interactive prompt may be anything) is passed on lossily; the helper this replaces panicked on it.
fn prompt_of(args: Vec<OsString>) -> Result<String, &'static str> {
    match <[OsString; 2]>::try_from(args) {
        Ok([_, prompt]) => Ok(prompt.to_string_lossy().into_owned()),
        Err(_) => Err("the askpass selector is set, so this program takes exactly one argument (the question of ssh); it was started some other way and does nothing"),
    }
}

/// A failed question: the exit code and the stderr line (never the answer).
struct Failure(i32, String);

fn failure(code: i32, msg: impl Into<String>) -> Failure {
    Failure(code, msg.into())
}

/// One question: the exit code. The answer, if any, is on stdout.
fn run(prompt: &str) -> i32 {
    match ask(prompt) {
        Ok(()) => 0,
        Err(Failure(code, msg)) => {
            eprintln!("{NAME}: {msg}");
            code
        }
    }
}

/// Overwrites the answer in memory before it is dropped (best effort).
fn wipe(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8.
    unsafe { s.as_mut_vec() }.fill(0);
    s.clear();
}

/// The endpoint's end of one question.
#[cfg(unix)]
fn connect(sock: &str) -> std::io::Result<UnixStream> {
    UnixStream::connect(sock)
}

#[cfg(windows)]
fn connect(sock: &str) -> std::io::Result<partnerit_pipe::PipeFile> {
    partnerit_pipe::PipeFile::open(sock)
}

/// The parent process (`ssh`), for the request.
#[cfg(unix)]
fn parent_id() -> u32 {
    std::os::unix::process::parent_id()
}

/// Windows has no cheap parent id; the endpoint ties a question to its launch by the token alone.
#[cfg(windows)]
fn parent_id() -> u32 {
    0
}

/// The endpoint closed the connection: an orderly close reads as end of file, but one that comes before the request
/// was read (the endpoint refuses another program or user before reading anything) resets it on Linux, and a named
/// pipe reports a broken pipe. Either is a refusal (exit 1), not an error of the connection. The helper this replaces
/// exited 2 there; it never met a refusal before the request, which the program check added.
fn closed_by_peer(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted)
}

fn ask(prompt: &str) -> Result<(), Failure> {
    let kind = match std::env::var("SSH_ASKPASS_PROMPT").as_deref() {
        Ok("confirm") => "confirm",
        Ok("none") => "none",
        _ => "secret",
    };
    let (Ok(sock), Ok(token)) = (std::env::var(SOCK_VAR), std::env::var(TOKEN_VAR)) else {
        return Err(failure(2, format!("{SOCK_VAR} or {TOKEN_VAR} missing")));
    };
    let secs: u64 = std::env::var(TIMEOUT_VAR).ok().and_then(|s| s.parse().ok()).filter(|s| *s > 0).unwrap_or(120);

    let stream = connect(&sock).map_err(|e| failure(2, format!("cannot connect to PartnerIT: {}", e.kind())))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = json!({
        "v": 1, "token": token, "kind": kind, "prompt": prompt,
        "pid": std::process::id(), "ppid": parent_id(),
    });
    let closed = || failure(1, "PartnerIT closed the question without an answer");
    if let Err(e) = writeln!(&stream, "{req}").and_then(|_| (&stream).flush()) {
        return Err(if closed_by_peer(&e) { closed() } else { failure(2, "write to PartnerIT failed") });
    }
    let mut line = String::new();
    match BufReader::new(&stream).read_line(&mut line) {
        // Also a requester the endpoint does not accept (another user, another program, an unknown token).
        Ok(0) => return Err(closed()),
        Err(e) if closed_by_peer(&e) => return Err(closed()),
        Ok(_) => {}
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
            return Err(failure(3, "timed out waiting for the answer"))
        }
        Err(e) => return Err(failure(2, format!("read from PartnerIT: {}", e.kind()))),
    };
    let mut resp: Value = serde_json::from_str(line.trim_end()).unwrap_or(Value::Null);
    wipe(&mut line);
    if resp["v"] != 1 || resp["ok"] != true {
        // Cancel, rejected token, unknown message: nothing on stdout, non-zero exit.
        return Err(failure(1, "cancelled"));
    }
    if kind == "none" {
        return Ok(()); // information only: ssh does not wait for an answer
    }
    let mut answer = match resp.get_mut("answer").map(Value::take) {
        Some(Value::String(s)) => s,
        _ => return Err(failure(2, "response without an answer field")),
    };
    if kind == "confirm" && !answer.eq_ignore_ascii_case("yes") {
        // ssh-agent (key use confirmation) reads only the exit code: 0 = allow, non-zero = deny.
        wipe(&mut answer);
        return Err(failure(1, "denied"));
    }
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{answer}");
    let _ = out.flush();
    wipe(&mut answer);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn exactly_one_argument_is_the_prompt() {
        assert_eq!(prompt_of(args(&["prog", "tester@h's password: "])).as_deref(), Ok("tester@h's password: "));
        // A prompt that looks like a subcommand or a flag is still only a prompt.
        assert_eq!(prompt_of(args(&["prog", "serve"])).as_deref(), Ok("serve"));
        assert_eq!(prompt_of(args(&["prog", "--version"])).as_deref(), Ok("--version"));
        assert!(prompt_of(args(&["prog"])).is_err());
        assert!(prompt_of(args(&["prog", "stdio", "--pair-for"])).is_err());
        assert!(prompt_of(args(&[])).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_prompt_that_is_not_utf8_is_passed_on() {
        use std::os::unix::ffi::OsStringExt;
        let p = prompt_of(vec![OsString::from("prog"), OsString::from_vec(b"(u@h) Code \xff: ".to_vec())]).unwrap();
        assert!(p.starts_with("(u@h) Code ") && p.ends_with(": "));
    }
}
