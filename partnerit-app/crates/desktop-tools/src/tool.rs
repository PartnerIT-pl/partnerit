//! Helpers of the tool layer of both desktop families (moved from `partnerit-rdp-tools`' `tools` module): JSON schemas,
//! argument access, the screenshot region, and the conversion of a result to the MCP output.

use crate::fail::Fail;
use crate::grid::Region;
use partnerit_mcp::{ToolError, ToolOutput};
use serde_json::{json, Map, Value};

pub fn schema(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

pub fn str_arg<'a>(a: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub fn need<'a>(a: &'a Map<String, Value>, k: &str) -> Result<&'a str, Fail> {
    str_arg(a, k).ok_or_else(|| Fail::usage(format!("parameter `{k}` is required")))
}

pub fn int_arg(a: &Map<String, Value>, k: &str) -> Option<i64> {
    a.get(k).and_then(Value::as_i64)
}

pub fn need_int(a: &Map<String, Value>, k: &str) -> Result<i64, Fail> {
    int_arg(a, k).ok_or_else(|| Fail::usage(format!("parameter `{k}` is required (an integer)")))
}

/// A result as the tool returns it: pretty JSON, or the error's JSON with its kind.
pub fn done(r: Result<Value, Fail>) -> Result<ToolOutput, ToolError> {
    match r {
        Ok(v) => Ok(ToolOutput::text(serde_json::to_string_pretty(&v).unwrap_or_default())),
        Err(f) => Err(ToolError::new(f.kind, serde_json::to_string_pretty(&f.to_json()).unwrap_or_default())),
    }
}

/// The `region` argument of a screenshot: `{x, y, width, height}`, or none.
pub fn region_arg(a: &Map<String, Value>) -> Result<Option<Region>, Fail> {
    match a.get("region") {
        None | Some(Value::Null) => Ok(None),
        Some(r) => {
            let n = |k: &str| r.get(k).and_then(Value::as_u64).filter(|v| *v <= u64::from(u32::MAX)).map(|v| v as u32);
            match (n("x"), n("y"), n("width"), n("height")) {
                (Some(x), Some(y), Some(width), Some(height)) => Ok(Some(Region { x, y, width, height })),
                _ => Err(Fail::usage("region needs integers x, y, width and height")),
            }
        }
    }
}

/// The properties `x`, `y` and `session` (with the family's session description), plus `extra`.
pub fn xy_props(session: Value, extra: Value) -> Value {
    let mut p = json!({
        "x": {"type": "integer", "description": "Desktop x in pixels (read it off the screenshot's grid)"},
        "y": {"type": "integer", "description": "Desktop y in pixels"},
        "session": session,
    });
    if let (Value::Object(m), Value::Object(e)) = (&mut p, extra) {
        m.extend(e);
    }
    p
}
