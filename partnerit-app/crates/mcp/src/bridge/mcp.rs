//! `partnerit-core mcp-bridge`: the command an agent CLI starts as its stdio MCP server.
//!
//! It was the separate helper program `partnerit-mcp-bridge`; it is now a subcommand of the one program (design
//! `credential-handoff.md`, section 5), so no helper file has to be built, shipped or found. [`run`] is what
//! `main()` calls for it, before any other start-up of the program.
//!
//! It connects to the application socket, presents the launch's token and then copies bytes both ways
//! between its stdin/stdout and the socket. It holds no logic of its own: the MCP server is in the application.
//!
//! Usage: `partnerit-core mcp-bridge --socket <path> --token-file <path> [--keep-token]`
//!
//! The token file is read and then removed, so the token does not stay on disk after the CLI connected (the
//! application accepts it only once anyway). With `--keep-token` it stays, for Grok Build, which starts the bridge more than once in a
//! launch (job-aut9); the file then goes with the launch directory, at the end of the launch. When the application is unreachable or refuses the token, the bridge
//! exits with code 1 and a message on stderr, so the CLI shows no application tools instead of hanging. The token is
//! never printed.
//!
//! On Windows the socket is a named pipe whose server must run as this user (`partnerit_pipe::PipeFile`). A named pipe
//! has no half-close, so when the CLI ends the bridge's input the bridge exits, which closes the pipe and ends the
//! session.
//!
//! A restart of the bridge after the token was used (`/mcp` reconnect) is served only in a launch of Grok Build. For every other CLI the token is
//! single-use: the application then marks its refusal with `"reconnect":true`; the bridge stays up, answers every request with a
//! JSON-RPC error telling the agent to ask the user to restart the agent from the window, and exits with code 1 when
//! stdin ends.
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The release version stamped through `PARTNERIT_VERSION` (scripts/release.sh), else this crate's version.
const VERSION: &str = match option_env!("PARTNERIT_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Time the application has to answer the preamble.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

struct Args {
    socket: PathBuf,
    token_file: PathBuf,
    keep_token: bool,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut socket = None;
    let mut token_file = None;
    let mut keep_token = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--socket") => socket = it.next().map(PathBuf::from),
            Some("--token-file") => token_file = it.next().map(PathBuf::from),
            Some(super::KEEP_TOKEN_ARG) => keep_token = true,
            Some("--version") => {
                println!("partnerit-mcp-bridge {}", VERSION);
                std::process::exit(0);
            }
            _ => return Err("usage: partnerit-core mcp-bridge --socket <path> --token-file <path> [--keep-token]".into()),
        }
    }
    Ok(Args {
        socket: socket.ok_or("missing --socket")?,
        token_file: token_file.ok_or("missing --token-file")?,
        keep_token,
    })
}

fn fail(msg: &str) -> i32 {
    // The agent's CLI shows this line when the MCP server did not start.
    eprintln!("PartnerIT MCP bridge: {msg}. A retry inside this session is pointless; ask the user to restart the agent from the PartnerIT window.");
    1
}

/// What the agent is told when its MCP connection was restarted after the launch's one-time token was used.
const RECONNECT_REFUSED: &str = "The PartnerIT MCP connection of this launch was restarted, which the application does not allow: \
its one-time launch token was already used. Ask the user to restart the agent from the PartnerIT window; \
the PartnerIT tools are not available in this session.";

/// Answers every request on stdin with a JSON-RPC error (notifications get no answer) until stdin ends.
fn refuse_requests() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
        let Some(id) = msg.get("id").filter(|_| msg.get("method").is_some()) else { continue };
        let answer = serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": RECONNECT_REFUSED}});
        if writeln!(out, "{answer}").and_then(|()| out.flush()).is_err() {
            break;
        }
    }
}

/// The connection to the application: one handle per direction.
#[cfg(unix)]
type Conn = UnixStream;

#[cfg(unix)]
fn connect(socket: &Path) -> std::io::Result<Conn> {
    UnixStream::connect(socket)
}

#[cfg(unix)]
fn second_handle(c: &Conn) -> std::io::Result<Conn> {
    c.try_clone()
}

#[cfg(unix)]
fn set_read_timeout(c: &Conn, t: Option<Duration>) {
    let _ = c.set_read_timeout(t);
}

/// The CLI closed stdin: the write side is shut down; the application then ends the session and closes the socket,
/// which ends the copy to stdout.
#[cfg(unix)]
fn input_ended(c: &Conn) {
    let _ = c.shutdown(std::net::Shutdown::Write);
}

/// Windows: the named pipe, shared by both directions (`partnerit_pipe::PipeFile` reads and writes at once).
#[cfg(windows)]
#[derive(Clone)]
struct Conn(std::sync::Arc<partnerit_pipe::PipeFile>);

#[cfg(windows)]
impl Read for &Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&*self.0).read(buf)
    }
}

#[cfg(windows)]
impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        (&*self.0).flush()
    }
}

#[cfg(windows)]
fn connect(socket: &Path) -> std::io::Result<Conn> {
    let name = socket.to_str().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the pipe name is not text"))?;
    Ok(Conn(std::sync::Arc::new(partnerit_pipe::PipeFile::open(name)?)))
}

#[cfg(windows)]
fn second_handle(c: &Conn) -> std::io::Result<Conn> {
    Ok(c.clone())
}

#[cfg(windows)]
fn set_read_timeout(c: &Conn, t: Option<Duration>) {
    c.0.set_read_timeout(t);
}

/// Windows: a named pipe has no half-close, so the bridge exits; that closes the pipe and the application ends the
/// session. The CLI that closed stdin reads nothing more.
#[cfg(windows)]
fn input_ended(_c: &Conn) {
    std::process::exit(0);
}

/// Runs the bridge with the arguments after the subcommand and returns the exit code of the process.
pub fn run(args: impl IntoIterator<Item = OsString>) -> i32 {
    let args = match parse_args(args) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    let token = match std::fs::read_to_string(&args.token_file) {
        Ok(t) => t.trim().to_string(),
        Err(e) => {
            return fail(&format!(
                "cannot read the launch token ({}); the PartnerIT tools are not available in this session",
                e.kind()
            ))
        }
    };
    if !args.keep_token {
        let _ = std::fs::remove_file(&args.token_file);
    }
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("the launch token file is malformed; the PartnerIT tools are not available in this session");
    }

    let stream = match connect(&args.socket) {
        Ok(s) => s,
        Err(e) => {
            return fail(&format!(
                "cannot reach the PartnerIT application at {} ({}); its tools are not available in this session",
                args.socket.display(),
                e.kind()
            ))
        }
    };
    let preamble = format!("{{\"v\":1,\"role\":\"mcp\",\"token\":\"{token}\"}}\n");
    drop(token);
    let mut w = match second_handle(&stream) {
        Ok(w) => w,
        Err(e) => return fail(&format!("socket error ({})", e.kind())),
    };
    if w.write_all(preamble.as_bytes()).and_then(|()| w.flush()).is_err() {
        return fail("the PartnerIT application closed the connection during the handshake");
    }
    drop(preamble);

    // The answer is one line; read it byte by byte so nothing of the MCP stream after it is consumed here.
    set_read_timeout(&stream, Some(HANDSHAKE_TIMEOUT));
    let mut reader = BufReader::with_capacity(1, &stream);
    let mut line = String::new();
    match (&mut reader).take(4096).read_line(&mut line) {
        Ok(n) if n > 0 => {}
        _ => return fail("the PartnerIT application did not answer the handshake"),
    }
    let answer: serde_json::Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(_) => return fail("the PartnerIT application answered the handshake with something unreadable"),
    };
    if answer.get("ok") != Some(&serde_json::Value::Bool(true)) {
        let why = answer.get("error").and_then(|e| e.as_str()).unwrap_or("refused");
        if answer.get("reconnect") == Some(&serde_json::Value::Bool(true)) {
            // The CLI restarted this bridge (`/mcp` reconnect) after the launch's token was used. This CLI's token is
            // single-use, so the session cannot continue; stay up and tell the agent what to ask of the user.
            eprintln!("PartnerIT MCP bridge: the PartnerIT application refused this session: {why}");
            refuse_requests();
            return 1;
        }
        return fail(&format!("the PartnerIT application refused this session: {why}"));
    }
    set_read_timeout(&stream, None);

    // stdin -> socket in a thread; socket -> stdout here, until the application closes the socket.
    let mut to_app = w;
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let _ = std::io::copy(&mut stdin, &mut to_app);
        input_ended(&to_app);
    });
    let mut from_app = reader.into_inner();
    let mut stdout = std::io::stdout().lock();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match from_app.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).and_then(|()| stdout.flush()).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    0
}
