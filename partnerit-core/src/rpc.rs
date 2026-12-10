//! JSON-RPC 2.0 replies and the core's errors. Clients act on `error.data.kind`, a stable word; the message and the
//! hint are for people.

use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub kind: &'static str,
    pub hint: Option<&'static str>,
}

/// Errors of the core's own rules (the code JSON-RPC leaves to applications).
const APP: i64 = -32000;

impl RpcError {
    fn new(code: i64, kind: &'static str, message: impl Into<String>, hint: Option<&'static str>) -> RpcError {
        RpcError { code, message: message.into(), kind, hint }
    }
    pub fn invalid_params(message: impl Into<String>) -> RpcError {
        RpcError::new(-32602, "invalid_params", message, Some("see PROTOCOL.md"))
    }
    pub fn unknown_method(method: &str) -> RpcError {
        RpcError::new(-32601, "unknown_method", format!("no method {method:?}"), Some("see the methods in the hello reply"))
    }
    pub fn not_found(terminal: &str) -> RpcError {
        RpcError::new(APP, "not_found", format!("no terminal {terminal:?}"), Some("list the terminals with terminal.list"))
    }
    pub fn live(address: &str) -> RpcError {
        RpcError::new(APP, "live", format!("{address} is still running"), Some("end it first with terminal.kill"))
    }
    pub fn finished(address: &str) -> RpcError {
        RpcError::new(APP, "finished", format!("{address} has finished"), Some("read what it left with terminal.read"))
    }
    pub fn name_taken(name: &str) -> RpcError {
        RpcError::new(APP, "name_taken", format!("a live terminal is already named {name:?}"), Some("pick another name"))
    }
    pub fn spawn_failed(message: String) -> RpcError {
        RpcError::new(APP, "spawn_failed", message, Some("check the program name and cwd"))
    }
    pub fn stopping() -> RpcError {
        RpcError::new(APP, "stopping", "the core is stopping", None)
    }
}

pub fn ok(id: &Value, result: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": result})).expect("a reply serialises")
}

pub fn err(id: &Value, e: &RpcError) -> Vec<u8> {
    let mut data = json!({"kind": e.kind});
    if let Some(h) = e.hint {
        data["hint"] = json!(h);
    }
    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "error": {"code": e.code, "message": e.message, "data": data}}))
        .expect("an error serialises")
}
