//! `partnerit-mcp-bridge`: the program an agent CLI starts as its stdio MCP server.
//!
//! It connects to the application socket, presents the launch's one-time token and then copies bytes both ways
//! between its stdin/stdout and the socket. It holds no logic of its own: the MCP server is in the application.
//!
//! Usage: `partnerit-mcp-bridge --socket <path> --token-file <path>`
//!
//! The token file is read and then removed, so the token does not stay on disk after the CLI connected (the
//! application accepts it only once anyway). When the application is unreachable or refuses the token, the bridge
//! exits with code 1 and a message on stderr, so the CLI shows no application tools instead of hanging. The token is
//! never printed.
//!
//! A restart of the bridge after the token was used (`/mcp` reconnect) is not served: the token stays single-use. The
//! application then marks its refusal with `"reconnect":true`; the bridge stays up, answers every request with a
//! JSON-RPC error telling the agent to ask the user to restart the agent from the window, and exits with code 1 when
//! stdin ends.
// On Windows only `main` is built (job-8vg.26); the rest is the Unix program.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Time the application has to answer the preamble.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

struct Args {
    socket: PathBuf,
    token_file: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let mut socket = None;
    let mut token_file = None;
    let mut it = std::env::args_os().skip(1);
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--socket") => socket = it.next().map(PathBuf::from),
            Some("--token-file") => token_file = it.next().map(PathBuf::from),
            Some("--version") => {
                println!("partnerit-mcp-bridge {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => return Err("usage: partnerit-mcp-bridge --socket <path> --token-file <path>".into()),
        }
    }
    Ok(Args {
        socket: socket.ok_or("missing --socket")?,
        token_file: token_file.ok_or("missing --token-file")?,
    })
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("partnerit-mcp-bridge: {msg}");
    ExitCode::from(1)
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

/// Windows has no application socket yet (job-8vg.26): the bridge exits as when the application is unreachable.
#[cfg(not(unix))]
fn main() -> ExitCode {
    fail("the PartnerIT MCP bridge is not supported on Windows yet; the PartnerIT tools are not available in this session")
}

#[cfg(unix)]
fn main() -> ExitCode {
    let args = match parse_args() {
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
    let _ = std::fs::remove_file(&args.token_file);
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("the launch token file is malformed; the PartnerIT tools are not available in this session");
    }

    let stream = match UnixStream::connect(&args.socket) {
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
    let mut w = match stream.try_clone() {
        Ok(w) => w,
        Err(e) => return fail(&format!("socket error ({})", e.kind())),
    };
    if w.write_all(preamble.as_bytes()).and_then(|()| w.flush()).is_err() {
        return fail("the PartnerIT application closed the connection during the handshake");
    }
    drop(preamble);

    // The answer is one line; read it byte by byte so nothing of the MCP stream after it is consumed here.
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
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
            // The CLI restarted this bridge (`/mcp` reconnect) after the launch's token was used. The token stays
            // single-use, so the session cannot continue; stay up and tell the agent what to ask of the user.
            eprintln!("partnerit-mcp-bridge: the PartnerIT application refused this session: {why}");
            refuse_requests();
            return ExitCode::from(1);
        }
        return fail(&format!("the PartnerIT application refused this session: {why}"));
    }
    let _ = stream.set_read_timeout(None);

    // stdin -> socket in a thread; socket -> stdout here. When the CLI closes stdin, the write side is shut down;
    // the application then ends the session and closes the socket, which ends this loop.
    let mut to_app = w;
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let _ = std::io::copy(&mut stdin, &mut to_app);
        let _ = to_app.shutdown(Shutdown::Write);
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
    ExitCode::SUCCESS
}
