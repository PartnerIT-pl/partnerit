//! `partnerit-core mcp-empty`: an MCP server without tools (job-d4c0).
//!
//! A print launch of Antigravity CLI starts the MCP servers of a project without asking, and `"disabled": true` in the launch's own file does not
//! stop them; an entry of the same name that works and has no tools takes their place. This is that entry's program. It opens no socket, reads no
//! file and knows no launch.

use serde_json::{json, Value};
use std::io::{BufRead, Write};

/// The answer to one line, `None` for what gets none (a notification, an answer, something unreadable).
fn answer(line: &str) -> Option<Value> {
    let msg: Value = serde_json::from_str(line).ok()?;
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id")?;
    let result = match method {
        // The version of the client is taken: nothing here differs between the versions.
        "initialize" => json!({
            "protocolVersion": msg.pointer("/params/protocolVersion").cloned().unwrap_or_else(|| json!("2025-06-18")),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "partnerit-empty", "version": env!("CARGO_PKG_VERSION")},
        }),
        "tools/list" => json!({"tools": []}),
        "ping" => json!({}),
        _ => return Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "PartnerIT switched this MCP server off for this launch"}})),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Answers the requests on the standard input until it ends, and returns the exit code of the process.
pub fn run() -> i32 {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if let Some(a) = answer(&line) {
            if writeln!(out, "{a}").and_then(|()| out.flush()).is_err() {
                break;
            }
        }
    }
    0
}
