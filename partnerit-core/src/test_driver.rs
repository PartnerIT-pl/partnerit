//! Test-only: one tool call through the services' MCP host, as if an agent of the fixed test conversation made it
//! (the same checks, the same audit records; no agent is started). It exists only with the `test-driver` feature,
//! which also turns on `partnerit-mcp/test-driver`; `partnerit-app/scripts/check-release-has-no-test-driver.sh` fails
//! when a default-feature build of a package has that feature.
//!
//! `ui.call {command: "test_tool_call", args: {tool, args}}` answers `{text, is_error}`.

use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_services::dispatch::Commands;
use partnerit_services::error::ApiError;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};

pub const COMMAND: &str = "test_tool_call";
/// The conversation of every test tool call.
pub const CONVERSATION: &str = "conv-core-test";

pub async fn call(commands: &Commands, raw: &RawValue) -> Result<Box<RawValue>, ApiError> {
    #[derive(Deserialize)]
    struct A {
        tool: String,
        #[serde(default)]
        args: Option<Map<String, Value>>,
    }
    let a: A = serde_json::from_str(raw.get()).map_err(|e| ApiError::with("invalid_arguments", json!({ "detail": e.to_string() })))?;
    let running = commands.services.running().ok_or_else(|| ApiError::new("services_stopped"))?;
    let conversation = ConversationId::native(CONVERSATION).map_err(|_| ApiError::new("unknown"))?;
    let (text, is_error) = running.host.call_tool_direct(&conversation, CliKind::Claude, &a.tool, a.args).await;
    Ok(serde_json::value::to_raw_value(&json!({ "text": text, "is_error": is_error })).expect("serialises"))
}
