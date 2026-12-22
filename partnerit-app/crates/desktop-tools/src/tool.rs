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
    str_arg(a, k).ok_or_else(|| Fail::usage(partnerit_tool_common::limits::missing(k, "the tool has nothing to act on without it", "Give it a non-empty value and call again.")))
}

pub fn int_arg(a: &Map<String, Value>, k: &str) -> Option<i64> {
    a.get(k).and_then(Value::as_i64)
}

pub fn need_int(a: &Map<String, Value>, k: &str) -> Result<i64, Fail> {
    int_arg(a, k).ok_or_else(|| Fail::usage(partnerit_tool_common::limits::missing(k, "it must be a whole number (a desktop coordinate in pixels, for example)", "Give it as an integer and call again.")))
}

/// A click or scroll point outside the desktop (the same refusal in the RDP, VNC and display tools).
pub fn outside_desktop(w: impl std::fmt::Display, h: impl std::fmt::Display, x: i64, y: i64) -> Fail {
    Fail::usage(format!(
        "The point x={x}, y={y} is outside the {w}x{h} pixel desktop (x must be 0 to {}, y 0 to {}): a click there would hit nothing or the wrong place. Nothing was sent. Read the coordinates off the grid of a fresh screenshot and call again.",
        w.to_string().parse::<i64>().map_or(0, |v| v - 1),
        h.to_string().parse::<i64>().map_or(0, |v| v - 1),
    ))
}

/// `direction` of a scroll that is neither `up` nor `down`.
pub fn bad_direction(got: &str) -> Fail {
    Fail::usage(partnerit_tool_common::limits::not_one_of("direction", crate::shown(got), "up, down", "the wheel turns one way or the other"))
}

/// `button` of a click that is not one of the four.
pub fn bad_button(got: &str) -> Fail {
    Fail::usage(partnerit_tool_common::limits::not_one_of("button", crate::shown(got), "left, right, middle, double", "these are the only mouse actions the tools can send"))
}

/// `clicks` (wheel notches) outside 1 to 99.
pub fn bad_clicks(got: i64) -> Fail {
    Fail::usage(partnerit_tool_common::limits::out_of_range(
        "clicks",
        got,
        1,
        99,
        "notches",
        "more notches in one call would scroll past what the screenshot showed",
        "Scroll in several calls and look at a screenshot between them.",
    ))
}

/// The `text` of a typing call that is empty.
pub fn missing_text() -> Fail {
    Fail::usage(partnerit_tool_common::limits::missing("text", "the characters to type into the desktop", "Give the text, or use the key tool for keys such as Enter."))
}

/// The `keys` of a key call that is empty; `accepted` is the family's description of the key names.
pub fn missing_keys(accepted: &str) -> Fail {
    Fail::usage(partnerit_tool_common::limits::missing("keys", &format!("at least one key to press; accepted: {accepted}"), "Give the keys and call again."))
}

/// A result as the tool returns it: pretty JSON, or the error's JSON with its kind.
pub fn done(r: Result<Value, Fail>) -> Result<ToolOutput, ToolError> {
    match r {
        Ok(v) => Ok(ToolOutput::text(serde_json::to_string_pretty(&v).unwrap_or_default())),
        // Not done yet, and not a failure: a normal result (job-mltw, `partnerit_mcp::pending`).
        Err(f) => match &f.pending {
            Some(note) => Ok(note.output(f.kind, &f.to_json())),
            None => Err(ToolError::new(f.kind, serde_json::to_string_pretty(&f.to_json()).unwrap_or_default())),
        },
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
                _ => Err(Fail::usage("`region` needs the whole numbers x, y, width and height (pixels, none negative): without all four the part of the desktop to cut out is not defined. Nothing was done. Give all four, or leave `region` out for the whole desktop.")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusals_of_the_desktop_tools_name_the_value_the_limit_and_the_reason() {
        let m = outside_desktop(1280, 720, 1300, -3).message;
        assert!(m.contains("x=1300, y=-3") && m.contains("1280x720") && m.contains("0 to 1279") && m.contains("0 to 719") && m.contains("Nothing was sent"), "{m}");
        let m = bad_clicks(100).message;
        assert!(m.contains("`clicks` is 100 notches") && m.contains("1 to 99") && m.contains("would scroll past") && m.contains("Nothing was done"), "{m}");
        let m = bad_button("triple").message;
        assert!(m.contains("`button` is 'triple'") && m.contains("left, right, middle, double") && m.contains("only mouse actions"), "{m}");
        let m = bad_direction("sideways").message;
        assert!(m.contains("`direction` is 'sideways'") && m.contains("up, down") && m.contains("Nothing was done"), "{m}");
        assert!(missing_text().message.contains("Nothing was done") && missing_keys("Return").message.contains("Return"));
        let region = |v: Value| region_arg(json!({"region": v}).as_object().unwrap()).unwrap_err().message;
        assert!(region(json!({"x": 1})).contains("not defined") && region(json!({"x": 1})).contains("Nothing was done"));
        let m = need_int(&Map::new(), "x").unwrap_err().message;
        assert!(m.contains("`x` is required") && m.contains("whole number"), "{m}");
    }
}
