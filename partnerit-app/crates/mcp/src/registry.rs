//! The tool registry: other crates register their tools here; the MCP connection lists and calls them.
//!
//! Tool names are matched exactly. A call with a wrong tool name or a wrong parameter name does not close the
//! connection: it returns a tool error that names what was expected, so the agent can correct the call (agents
//! sometimes change the letter case of a name or rename a parameter).

use crate::launch::{CliKind, GuardState, LaunchScope};
use partnerit_identity::ConversationId;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

/// What a tool handler learns about its caller. The conversation is the one the application bound to the
/// connection through the launch token; the agent cannot name it.
#[derive(Debug, Clone)]
pub struct CallContext {
    /// The caller's conversation.
    pub conversation: ConversationId,
    /// Which CLI the launch runs.
    pub cli: CliKind,
    /// The guard state of the launch when the call arrived.
    pub guard: GuardState,
    /// Identifier of this call; it joins the start and the end of the call in the audit log.
    pub call_id: String,
    /// What the launch may see and reach, read from its row when the call arrived. A tool that answers from the registry
    /// reads it through the view of this scope (`partnerit_systems::AgentRegistry::view`).
    pub scope: LaunchScope,
}

/// The successful result of a tool. The text goes to the model: English, and never text the user typed.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolOutput {
    /// Text for the model.
    pub text: String,
    /// The call has not done its work yet, and that is not a failure: the command is held for the user's approval, the
    /// job still runs, the user is still logging in or has paused the session. The code (`held_for_approval`, ...)
    /// goes to the audit record as `{"status": "pending", "code": ...}`; the model gets a normal (not error) result whose
    /// first line says what did not happen yet ([`crate::pending`]). `None` for a result that did its work.
    pub pending: Option<String>,
}

impl ToolOutput {
    /// A text result.
    pub fn text(text: impl Into<String>) -> Self {
        ToolOutput { text: text.into(), pending: None }
    }

    /// A result of a call that has not done its work yet (see [`ToolOutput::pending`]); `text` is built with
    /// [`crate::pending::answer`].
    pub fn pending(code: impl Into<String>, text: impl Into<String>) -> Self {
        ToolOutput { text: text.into(), pending: Some(code.into()) }
    }

    /// A text result with an image after the text (added in work package 2.2). The image travels beside the result,
    /// through [`crate::images::attach_image`]: see [`crate::images`] for why it is not a field.
    pub fn text_with_image(text: impl Into<String>, image: crate::images::ToolImage) -> Self {
        crate::images::attach_image(image);
        ToolOutput { text: text.into(), pending: None }
    }
}

/// A failed tool call: the message is shown to the model, the code goes to the audit log.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolError {
    /// Short machine-readable code, for example `invalid_argument`.
    pub code: String,
    /// Message for the model (English).
    pub message: String,
}

impl ToolError {
    /// A tool error.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        ToolError { code: code.into(), message: message.into() }
    }
}

/// The future a handler returns.
pub type ToolFuture = Pin<Box<dyn Future<Output = Result<ToolOutput, ToolError>> + Send>>;

/// A tool handler: receives the caller's context and the arguments (already checked against the parameter names
/// of the schema) and returns the result.
pub type ToolHandler = Arc<dyn Fn(CallContext, Map<String, Value>) -> ToolFuture + Send + Sync>;

/// Writes the short description of a call's arguments for the audit record `tool_call_started`, instead of the
/// default (the arguments as JSON). A tool whose arguments may carry a secret the tool itself refuses (a command line
/// with a password) gives one that leaves the secret out, because the record is written before the handler runs and the
/// redactor may not know the rule. Added in 1.6b for the `tmux_ssh_*` tools.
pub type ArgSummary = Arc<dyn Fn(&Map<String, Value>) -> String + Send + Sync>;

/// How far a tool reaches, for an agent that works in a workspace. Every tool says it where it is registered. It enforces
/// nothing: a test of all the tools (`partnerit-services`, `tool_reach_tests`) compares it with the design, so that a new tool
/// cannot be added without the question having been asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Touches no system: the state of the launch, its own holds and its own display.
    NoTarget,
    /// Answers from the registry or the knowledge base, or writes to them: through the view of [`CallContext::scope`].
    Registry,
    /// Opens a connection, or asks the person for one: through the workspace gate, before the first packet.
    Connects,
    /// Works in a session of the conversation, which had to pass the gate to be usable.
    Session,
}

/// The description of a tool as the agent sees it.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    /// Exact name, `[a-z][a-z0-9_]*`, at most 64 characters.
    pub name: String,
    /// Description for the model (English).
    pub description: String,
    /// JSON schema of the arguments: an object schema with `properties` (and optionally `required`).
    pub input_schema: Value,
    /// How far the tool reaches. Not sent to the agent.
    pub reach: Reach,
}

/// Why a tool could not be registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The name does not match `[a-z][a-z0-9_]*` or is longer than 64 characters.
    InvalidName(String),
    /// A tool with this name is already registered.
    Duplicate(String),
    /// The schema is not an object schema with a `properties` object.
    InvalidSchema(String),
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName(n) => write!(f, "tool name {n:?} must match [a-z][a-z0-9_]* and have at most 64 characters"),
            Self::Duplicate(n) => write!(f, "tool {n:?} is already registered"),
            Self::InvalidSchema(n) => write!(f, "tool {n:?}: the input schema must be an object schema with \"properties\""),
        }
    }
}

impl std::error::Error for RegistryError {}

struct Entry {
    spec: ToolSpec,
    params: BTreeMap<String, Option<String>>,
    required: Vec<String>,
    handler: ToolHandler,
    summary: Option<ArgSummary>,
}

/// A call that passed the name and argument checks.
pub(crate) struct Resolved {
    pub handler: ToolHandler,
    pub args: Map<String, Value>,
    pub summary: Option<ArgSummary>,
}

/// The set of tools offered to agents. Shared by all connections.
#[derive(Default)]
pub struct Registry {
    tools: RwLock<BTreeMap<String, Arc<Entry>>>,
}

/// A call that was refused before any handler ran.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Rejection {
    UnknownTool { message: String },
    BadArguments { tool: String, message: String },
}

impl Registry {
    /// Adds a tool.
    pub fn register(&self, spec: ToolSpec, handler: ToolHandler) -> Result<(), RegistryError> {
        self.register_with_summary(spec, handler, None)
    }

    /// Adds a tool whose audit summary of the arguments is written by `summary` (see [`ArgSummary`]).
    pub fn register_with_summary(&self, spec: ToolSpec, handler: ToolHandler, summary: Option<ArgSummary>) -> Result<(), RegistryError> {
        if !valid_name(&spec.name) {
            return Err(RegistryError::InvalidName(spec.name));
        }
        let props = spec
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .filter(|_| spec.input_schema.get("type").and_then(Value::as_str) == Some("object"))
            .ok_or_else(|| RegistryError::InvalidSchema(spec.name.clone()))?;
        let params = props
            .iter()
            .map(|(k, v)| (k.clone(), v.get("type").and_then(Value::as_str).map(str::to_string)))
            .collect();
        let required = spec
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let mut tools = self.tools.write().unwrap_or_else(|p| p.into_inner());
        if tools.contains_key(&spec.name) {
            return Err(RegistryError::Duplicate(spec.name));
        }
        tools.insert(spec.name.clone(), Arc::new(Entry { spec, params, required, handler, summary }));
        Ok(())
    }

    /// Names of the registered tools, sorted.
    pub fn names(&self) -> Vec<String> {
        self.tools.read().unwrap_or_else(|p| p.into_inner()).keys().cloned().collect()
    }

    /// The registered tools, sorted by name.
    pub fn specs(&self) -> Vec<ToolSpec> {
        self.tools.read().unwrap_or_else(|p| p.into_inner()).values().map(|e| e.spec.clone()).collect()
    }

    /// Finds the tool and checks the argument names and basic types. On success returns the handler and the
    /// arguments.
    pub(crate) fn resolve(
        &self,
        name: &str,
        args: Option<Map<String, Value>>,
    ) -> Result<Resolved, Rejection> {
        let entry = {
            let tools = self.tools.read().unwrap_or_else(|p| p.into_inner());
            match tools.get(name) {
                Some(e) => e.clone(),
                None => {
                    let names: Vec<&str> = tools.keys().map(String::as_str).collect();
                    return Err(Rejection::UnknownTool { message: unknown_tool_message(name, &names) });
                }
            }
        };
        let args = args.unwrap_or_default();
        let expected = || {
            if entry.params.is_empty() {
                "this tool takes no parameters".to_string()
            } else {
                let list: Vec<String> = entry
                    .params
                    .keys()
                    .map(|k| if entry.required.contains(k) { format!("`{k}` (required)") } else { format!("`{k}`") })
                    .collect();
                format!("expected parameters: {}", list.join(", "))
            }
        };
        for key in args.keys() {
            if !entry.params.contains_key(key) {
                let names: Vec<&str> = entry.params.keys().map(String::as_str).collect();
                let hint = closest(key, &names).map(|c| format!(" Did you mean `{c}`?")).unwrap_or_default();
                return Err(Rejection::BadArguments {
                    tool: name.to_string(),
                    message: format!(
                        "Tool `{name}` has no parameter `{}`.{hint} {}. The tool did not run; call it again with the right parameter names.",
                        shown(key),
                        capitalised(&expected())
                    ),
                });
            }
        }
        for req in &entry.required {
            if !args.contains_key(req) {
                return Err(Rejection::BadArguments {
                    tool: name.to_string(),
                    message: format!("Tool `{name}` is missing the required parameter `{req}`, which it cannot work without. {}. The tool did not run; call it again with the parameter.", capitalised(&expected())),
                });
            }
        }
        for (key, value) in &args {
            if let Some(Some(ty)) = entry.params.get(key) {
                if !type_matches(ty, value) {
                    return Err(Rejection::BadArguments {
                        tool: name.to_string(),
                        message: format!("Parameter `{key}` of tool `{name}` came as {}, but a value of type {ty} is expected. The tool did not run; call it again with a value of that type.", json_type(value)),
                    });
                }
            }
        }
        Ok(Resolved { handler: entry.handler.clone(), args, summary: entry.summary.clone() })
    }
}

fn valid_name(n: &str) -> bool {
    let mut chars = n.chars();
    n.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The JSON type of a value, for the message that says what came.
fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(n) if n.is_f64() => "a non-integer number",
        Value::Number(_) => "an integer",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

fn type_matches(ty: &str, v: &Value) -> bool {
    match ty {
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "null" => v.is_null(),
        _ => true,
    }
}

fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// A name the agent sent, shortened and limited to printable ASCII before it is echoed back.
fn shown(s: &str) -> String {
    let t: String = s.chars().take(64).map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect();
    if s.chars().count() > 64 {
        t + "..."
    } else {
        t
    }
}

pub(crate) fn unknown_tool_message(name: &str, names: &[&str]) -> String {
    let hint = closest(name, names).map(|c| format!(" Did you mean `{c}`?")).unwrap_or_default();
    let list: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
    format!(
        "There is no tool named `{}`; tool names are matched exactly. Nothing was run.{hint} Available tools: {}.",
        shown(name),
        if list.is_empty() { "none".to_string() } else { list.join(", ") }
    )
}

/// The candidate closest to `name`: equal ignoring case, `-`/`_` and a `partnerit_`/server prefix, or within an edit
/// distance of 2.
fn closest<'a>(name: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let norm = |s: &str| s.to_ascii_lowercase().replace('-', "_");
    let n = norm(name);
    // How the CLIs show a tool to the model: `mcp__partnerit__partnerit_status` (Claude Code), `partnerit-partnerit_status` (Copilot CLI),
    // `partnerit/partnerit_status` (Copilot permission requests).
    let stripped = n.rsplit(['.', '/']).next().unwrap_or(&n).to_string();
    let stripped = stripped.rsplit("__").next().unwrap_or(&stripped).to_string();
    let stripped = stripped.strip_prefix("partnerit_partnerit_").map(|r| format!("partnerit_{r}")).unwrap_or(stripped);
    if let Some(c) = candidates.iter().find(|c| norm(c) == n || norm(c) == stripped) {
        return Some(c);
    }
    candidates
        .iter()
        .map(|c| (distance(&stripped, &norm(c)), *c))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c)
}

fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn noop() -> ToolHandler {
        Arc::new(|_, _| Box::pin(async { Ok(ToolOutput::text("ok")) }))
    }

    fn reg() -> Registry {
        let r = Registry::default();
        r.register(
            ToolSpec {
                name: "partnerit_echo".into(),
                description: "d".into(),
                input_schema: json!({"type":"object","properties":{"text":{"type":"string"},"count":{"type":"integer"}},"required":["text"]}),
                reach: Reach::NoTarget,
            },
            noop(),
        )
        .unwrap();
        r
    }

    #[test]
    fn names_and_schemas_are_checked_at_registration() {
        let r = reg();
        let spec = |n: &str, s: Value| ToolSpec { name: n.into(), description: "d".into(), input_schema: s, reach: Reach::NoTarget };
        let obj = json!({"type":"object","properties":{}});
        assert_eq!(r.register(spec("Bad", obj.clone()), noop()), Err(RegistryError::InvalidName("Bad".into())));
        assert_eq!(r.register(spec("partnerit_echo", obj.clone()), noop()), Err(RegistryError::Duplicate("partnerit_echo".into())));
        assert!(matches!(r.register(spec("x", json!({"type":"string"})), noop()), Err(RegistryError::InvalidSchema(_))));
        assert!(r.register(spec("x", obj), noop()).is_ok());
    }

    #[test]
    fn wrong_tool_name_names_the_expected_one() {
        let r = reg();
        let Err(Rejection::UnknownTool { message }) = r.resolve("PARTNERIT_Echo", None) else { panic!() };
        assert!(message.contains("Did you mean `partnerit_echo`?"), "{message}");
        let Err(Rejection::UnknownTool { message }) = r.resolve("mcp__partnerit__partnerit_echo", None) else { panic!() };
        assert!(message.contains("Did you mean `partnerit_echo`?"), "{message}");
        let Err(Rejection::UnknownTool { message }) = r.resolve("something_else", None) else { panic!() };
        assert!(message.contains("Available tools: `partnerit_echo`."), "{message}");
    }

    #[test]
    fn every_rejection_says_that_the_tool_did_not_run() {
        let r = reg();
        let args = json!({"Text":"a"}).as_object().cloned();
        let Err(Rejection::BadArguments { message, .. }) = r.resolve("partnerit_echo", args) else { panic!() };
        assert!(message.contains("did not run") && message.contains("right parameter names"), "{message}");
        let Err(Rejection::BadArguments { message, .. }) = r.resolve("partnerit_echo", None) else { panic!() };
        assert!(message.contains("cannot work without") && message.contains("did not run"), "{message}");
        let Err(Rejection::UnknownTool { message }) = r.resolve("nothing_here", None) else { panic!() };
        assert!(message.contains("Nothing was run"), "{message}");
    }

    #[test]
    fn wrong_parameter_name_names_the_expected_one() {
        let r = reg();
        let args = json!({"Text":"a"}).as_object().cloned();
        let Err(Rejection::BadArguments { message, .. }) = r.resolve("partnerit_echo", args) else { panic!() };
        assert!(message.contains("no parameter `Text`. Did you mean `text`?"), "{message}");
        assert!(message.contains("`text` (required)"), "{message}");
        let Err(Rejection::BadArguments { message, .. }) = r.resolve("partnerit_echo", None) else { panic!() };
        assert!(message.contains("missing the required parameter `text`"), "{message}");
        let args = json!({"text":"a","count":"x"}).as_object().cloned();
        let Err(Rejection::BadArguments { message, .. }) = r.resolve("partnerit_echo", args) else { panic!() };
        assert!(message.contains("a value of type integer is expected") && message.contains("came as a string"), "{message}");
        assert!(message.contains("The tool did not run"), "{message}");
        assert!(r.resolve("partnerit_echo", json!({"text":"a","count":2}).as_object().cloned()).is_ok());
    }
}
