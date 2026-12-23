//! What Grok Build (`grok`) puts into the `tool_response` of its post-tool events, made readable for the secret check
//! (job-zbln, design `docs/design/agent-clis-grok.md`; every shape below was captured from grok 2.0.25).
//!
//! Its results cannot be searched as they come: a shell result carries its output twice, as an array of bytes and as
//! JSON inside a string (`output_for_prompt`), where a line break is the two characters `\n` and a private key is no longer
//! recognised. So [`readable`] takes the text out, the check runs on that, and [`rendered`] turns the checked value
//! into the text that `updatedToolOutput` replaces the output with: grok takes a string there for every tool, and
//! silently ignores an object that is not exactly its own.

use serde_json::{json, Map, Value};

/// The keys of the JSON text that a shell result holds in a string. Text with any other key is not one.
const SHELL_KEYS: &[&str] = &["output", "exitCode", "shell_id", "pid", "signal", "timedOut"];

/// The shell result in `text` (`{"output":"…","exitCode":0}`), when it is one.
fn shell_text(text: &str) -> Option<Map<String, Value>> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(text) else { return None };
    (m.get("output").is_some_and(Value::is_string) && m.keys().all(|k| SHELL_KEYS.contains(&k.as_str()))).then_some(m)
}

/// The text of an array of bytes.
fn bytes_text(v: &Value) -> Option<String> {
    let bytes: Option<Vec<u8>> = v.as_array()?.iter().map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok())).collect();
    bytes.map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Every array of bytes under a key that holds output, as text.
fn decode_bytes(v: &mut Value) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(decode_bytes),
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                match bytes_text(x).filter(|t| !t.is_empty() && matches!(k.as_str(), "output" | "stdout" | "stderr")) {
                    Some(t) => *x = Value::String(t),
                    None => decode_bytes(x),
                }
            }
        }
        _ => {}
    }
}

/// `out` with its output as plain text: a string, `{"type":"Bash",…}` or `{"type":"BackgroundTaskStarted",…}` with
/// `output`, `{"content":[text, …]}` for an MCP tool, and any other result as it came, with its bytes made text.
pub(crate) fn readable(out: &Value) -> Value {
    // A result over 128 KiB, and a command run inside an `Execute` cell, come as the text alone.
    if let Value::String(s) = out {
        return shell_text(s).map_or_else(|| out.clone(), |m| json!({"type": "Bash", "output": m["output"], "exitCode": m.get("exitCode")}));
    }
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    match out.get("type").and_then(Value::as_str) {
        Some("Bash") => {
            let told = text(out, "output_for_prompt");
            let output = told
                .as_deref()
                .and_then(shell_text)
                .and_then(|m| m["output"].as_str().map(str::to_string))
                .or(told)
                .or_else(|| out.get("output").and_then(bytes_text))
                .unwrap_or_default();
            return json!({"type": "Bash", "output": output, "exitCode": out.get("exit_code")});
        }
        Some("BackgroundTaskStarted") => {
            let id = text(out, "task_id").unwrap_or_default();
            // Of a text in another shape the whole, and without one the bytes: the check must see whatever the model may read.
            // JSON is taken apart for it, because a key's line breaks are escaped inside its text.
            let output = match out.get("pre_formatted") {
                Some(Value::String(t)) if !t.is_empty() => match shell_text(t) {
                    Some(m) => m["output"].clone(),
                    None => serde_json::from_str(t).ok().filter(Value::is_object).unwrap_or_else(|| json!(t)),
                },
                None | Some(Value::Null | Value::String(_)) => out.get("output").map_or(json!(""), |o| bytes_text(o).map_or_else(|| o.clone(), Value::String)),
                Some(other) => other.clone(),
            };
            // `output_file` is empty in the event, but the model is told `…/terminals/<id>.txt`: named here, in both
            // systems' forms, so that a later read of that file is known to show this command's output.
            return json!({"type": "BackgroundTaskStarted", "task_id": id, "output": output,
                "output_file": format!("terminals/{id}.txt"), "outputPath": format!("terminals\\{id}.txt")});
        }
        Some("ReadFile") => {
            // `content` numbers some of the lines (`10→…`), `raw_output` is the same range without the numbers.
            if let Some(t) = out.get("FileContent").and_then(|f| text(f, "raw_output").or_else(|| text(f, "content"))) {
                return Value::String(t);
            }
        }
        _ => {}
    }
    if let Some(blocks) = out.pointer("/success/content").and_then(Value::as_array) {
        let texts: Vec<Value> = blocks
            .iter()
            .map(|b| match b.pointer("/text/text").or_else(|| b.get("text")).and_then(Value::as_str) {
                Some(t) => json!(t),
                None if b.get("image").is_some() => json!("[an image was left out]"),
                None => b.clone(),
            })
            .collect();
        return json!({ "content": texts });
    }
    if let (Some(t), Some(_)) = (out.pointer("/success/output").and_then(Value::as_str), out.pointer("/success/outcome")) {
        return json!(t);
    }
    let mut v = out.clone();
    decode_bytes(&mut v);
    v
}

/// The text the model reads for a value of [`readable`], in grok's own words where it has some.
pub(crate) fn rendered(v: &Value) -> String {
    let output = || match v.get("output") {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        Some(other) => other.to_string(),
    };
    match (v, v.get("type").and_then(Value::as_str)) {
        (Value::String(s), _) => s.clone(),
        (_, Some("Bash")) => match v.get("exitCode").filter(|c| c.is_number()) {
            Some(code) => format!("exit: {code}\n{}", output()),
            None => output(),
        },
        (_, Some("BackgroundTaskStarted")) => {
            let id = v.get("task_id").and_then(Value::as_str).unwrap_or_default();
            format!("Background command started successfully.\nShell ID: {id}\n{}", output())
        }
        _ => match v.get("content").and_then(Value::as_array) {
            Some(blocks) => blocks.iter().map(|b| b.as_str().map_or_else(|| b.to_string(), str::to_string)).collect::<Vec<_>>().join("\n"),
            None => v.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The results as grok 2.0.25 sent them, and the text the model then read (the parts that matter).
    #[test]
    fn captured_results_become_the_text_the_model_reads() {
        for (out, text) in [
            (
                json!({"type": "Bash", "output": [104, 105, 10], "output_for_prompt": "{\"output\":\"hi\\n\",\"exitCode\":0}", "exit_code": 0,
                    "command": "echo hi", "truncated": false, "current_dir": "/w", "output_file": "", "total_bytes": 3}),
                "exit: 0\nhi\n",
            ),
            (json!({"type": "Bash", "output": [104, 105], "exit_code": 1}), "exit: 1\nhi"),
            (json!("{\"output\":\"inner\\n\",\"exitCode\":0}"), "exit: 0\ninner\n"),
            (json!("File not found"), "File not found"),
            (
                json!({"type": "ReadFile", "FileContent": {"content": "2→b2\nc3", "content_concise": "2→b2\nc3", "absolute_path": "/w/s.txt",
                    "offset": 2, "limit": 2, "raw_output": "b2\nc3\n", "total_lines": 4}}),
                "b2\nc3\n",
            ),
            (json!({"success": {"content": [{"text": {"text": "PONG"}}, {"text": {"text": "two"}}, {"image": {"data": "AAAA"}}]}}), "PONG\ntwo\n[an image was left out]"),
            (json!({"success": {"output": "Script completed\n1\n", "outcome": "EXECUTE_OUTCOME_COMPLETED"}}), "Script completed\n1\n"),
            (
                json!({"type": "BackgroundTaskStarted", "task_id": "83025", "task_type": "bash", "output_file": "", "status": "running",
                    "command": "sleep 2", "pre_formatted": "{\"shell_id\":83025,\"pid\":1208,\"output\":\"x\"}", "pid": 1208}),
                "Background command started successfully.\nShell ID: 83025\nx",
            ),
        ] {
            assert_eq!(rendered(&readable(&out)), text, "{out}");
        }
    }

    /// Whatever shape the first output of a background command has, the check gets it.
    #[test]
    fn a_background_commands_output_is_never_dropped() {
        let token = "FAKE-TOKEN-1";
        let started = |more: Value| {
            let mut v = json!({"type": "BackgroundTaskStarted", "task_id": "7"});
            v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            readable(&v)
        };
        for (more, output) in [
            (json!({"pre_formatted": format!("{{\"output\":\"{token}\",\"pid\":1}}"), "output": [120]}), json!(token)),
            // A key that is not known: the whole, with its line breaks as they are.
            (json!({"pre_formatted": format!("{{\"output\":\"a\\n{token}\",\"later\":1}}")}), json!({"output": format!("a\n{token}"), "later": 1})),
            (json!({"pre_formatted": format!("started: {token}")}), json!(format!("started: {token}"))),
            (json!({"pre_formatted": {"text": token}}), json!({"text": token})),
            (json!({"pre_formatted": "", "output": token.as_bytes()}), json!(token)),
            (json!({"output": token}), json!(token)),
        ] {
            let v = started(more.clone());
            assert_eq!(v["output"], output, "{more}");
            assert!(rendered(&v).contains(token), "{more}");
        }
        assert_eq!(rendered(&started(json!({}))), "Background command started successfully.\nShell ID: 7\n");
    }

    /// A file that happens to be JSON with an `output` keeps every key, and unknown results keep their fields.
    #[test]
    fn other_results_are_not_taken_for_a_shells() {
        let file = json!("{\"output\":\"a\",\"name\":\"b\"}");
        assert_eq!(readable(&file), file);
        let grep = json!({"success": {"pattern": "b2", "workspaceResults": {"/w": {"content": {"totalLines": 1}}}}});
        assert_eq!(readable(&grep), grep);
        assert_eq!(readable(&json!({"type": "Later", "x": {"stdout": [104, 105], "sizes": [1, 2]}})), json!({"type": "Later", "x": {"stdout": "hi", "sizes": [1, 2]}}));
    }
}
