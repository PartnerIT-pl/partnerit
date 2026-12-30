//! The MCP tool `bd`: the only way an agent of the application reads and writes open issues.
//!
//! The agent's shell has `bd` blocked (the launch rules deny it by name); this tool runs the bundled `bd` through
//! the library: the allow list of subcommands and flags ([`crate::allow`]), the location guard, a database per target.
//! Nothing is passed through a shell: `args` is an array of strings.
//!
//! # Call
//!
//! | Parameter | Meaning |
//! |---|---|
//! | `system` | the system's prefix or UUID from the registry, `general` (issues of no system), or `area:<id>` (issues shared by the systems of an area) |
//! | `args` | the `bd` subcommand and its arguments, an array of strings |
//! | `host` | optional: the host, by its id, its short id or a name that only one host has. With `create` and `update` the issue gets the label `host:<short id>`; with the reads that know labels (`list`, `ready`, `search`, `count`, `blocked`, `stale`) only issues with that label are returned |
//!
//! # An issue of one host (`host`)
//!
//! - `create` and `update` resolve the host in the registry, so the parameter cannot write a label for a host that does
//!   not exist; `label add` and `--add-label` take any text and are not the way. The label is all there is: `bd` has no
//!   hosts, and the label goes wherever the issue goes (synchronisation, the server, other stations).
//! - In the database of a system the host must be in that system (`host_not_in_system`, with the system's hosts). For
//!   `area:<id>` it must be in a system of that area, because the issue is shared by those systems only. `general` takes
//!   every host, as it always has: an unplaced host has nowhere else to go, and issues made there stay there.
//! - A read takes every host of the registry, also one that left the system: its issues are still there.
//! - A label outlives the placement: when the host leaves the system, or its record is merged into another, the label
//!   stays as it was, in every database. `kb_system` and the connect digest mark such an issue (`partnerit-kb-tools`).
//!
//! # An agent in a workspace
//!
//! The registry is read through the launch's view ([`AgentRegistry`]), so only the systems and hosts of the workspace are
//! resolved and listed, and a name from outside gets the words of a name that does not exist. `general` holds the issues of
//! every workspace and is closed. `area:<id>` is open only while every system of the area is in the workspace. A host that the
//! person only allowed the agent to connect to has no place in a system, so no issue is tied to it. An agent without a
//! workspace notices nothing of this.
//!
//! # What happens to a call, in order
//!
//! 1. The shape of the arguments is checked (`invalid_argument`).
//! 2. Every string (`system`, `host`, each item of `args`) goes through `partnerit_secrets::scan`. A hit refuses the call
//!    (`secret_refused`): the error names the rule and the argument (its position and option), never the text, and
//!    each secret becomes an incident, as in `kb_note` (job-pxv3: the agent had it, whatever became of the issue), with its
//!    `secret_detected` record in the audit log. Neither has the text; the window may show it from memory until the person
//!    decides ([`partnerit_secrets::Detected`]).
//! 3. The subcommand and flags go through the allow list (`not_allowed`, with the list of allowed subcommands).
//! 4. The target is resolved (`unknown_system`, with the known systems; `unknown_host`).
//! 5. A read runs at once on the library's read-only handle. A write first waits for its turn: one write at a time
//!    per database directory, in arrival order, across all conversations (an async lock per directory). A write that
//!    waits longer than [`Options::write_wait`] returns `busy` ("try again") and changes nothing. The first write to a
//!    target creates its database, with the prefix of the system (the registry's); for `general` and an area the
//!    prefix is derived (see [`general_prefix`], [`area_prefix`]) unless the database already exists.
//! 6. The output is redacted with `partnerit_secrets::redact` and bounded ([`Options::max_output`]); a cut is announced.
//!
//! The actor of a write is `<cli>:<conversation id>` (`claude:conv-…`), so the journal and `created_by` show which
//! conversation changed an issue.
//!
//! # Audit
//!
//! The host writes `tool_call_started` / `tool_call_finished` for every call. The started record carries the summary
//! of [`summarise_args`]: the target as the agent named it, the subcommand, the issue id when the call names one, the
//! option names and the lengths of the free text (titles, descriptions, notes), never the text itself. The finished
//! record carries the outcome (`ok`, or the error code above). A refusal of `bd` itself is `open_children`, `issue_blocked` or
//! `issue_claimed`, and `bd_failed` when it is none of the three.
//!
//! # Difference from the original knowledge base (PP)
//!
//! None to port: the PP practice runs `bd` in the shell. Here the shell is closed and every write passes this one door.

use std::{sync::Arc, time::Duration};

use partnerit_audit::{Reach, Reached, Writer};
use partnerit_mcp::{ArgSummary, CallContext, Registry, RegistryError, ToolError, ToolHandler, ToolOutput, ToolSpec};
use partnerit_secrets::{incident_id, AuditSink, Detected, IncidentSink, Occurrence, Origin, Route, Where as Place, Who, MAX_GROUPS};
use partnerit_systems::{AgentRegistry, Standing, View};
use serde_json::{json, Map, Value};

use crate::{
    allow,
    db::{Beads, RunOutput},
    error::Error,
    queue::Busy,
    target::Target,
};

/// The name of the tool.
pub const TOOL_NAME: &str = "bd";

/// Most items in `args`, and most bytes of all items together.
pub const MAX_ARGS: usize = 64;
pub const MAX_ARGS_BYTES: usize = 64 * 1024;

/// Tuning of the tool.
#[derive(Debug, Clone)]
pub struct Options {
    /// How long a write waits for its turn before it answers `busy`.
    pub write_wait: Duration,
    /// Most bytes of `bd` output returned to the agent.
    pub max_output: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { write_wait: Duration::from_secs(60), max_output: 32 * 1024 }
    }
}

/// Prefix of the general database of the workstation (when it does not exist yet).
pub fn general_prefix() -> &'static str {
    "general"
}

/// Prefix of the database of an area (when it does not exist yet): `area` and the letters and digits of the area
/// identifier, at most 12 characters. Two areas whose identifiers agree in these characters collide: the second one is
/// refused with the library's `PrefixTaken` error.
pub fn area_prefix(area: &str) -> String {
    let mut p = String::from("area");
    p.extend(area.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    p.truncate(12);
    p
}

struct Tool {
    beads: Beads,
    systems: AgentRegistry,
    incidents: Arc<dyn IncidentSink>,
    user_id: Option<String>,
    options: Options,
}

/// Registers the tool `bd` on `registry`, with the default [`Options`].
///
/// `beads` is the set of databases (one data root), `systems` the registry of hosts and systems (prefixes, hosts),
/// `audit` the log the host writes to (for the secret record: the incidents are in it alone; the application keeps them
/// with [`register_tools_reporting`]).
pub fn register_tools(
    registry: &Registry,
    beads: Beads,
    systems: AgentRegistry,
    audit: Arc<Writer>,
    user_id: Option<String>,
) -> Result<(), RegistryError> {
    register_tools_with(registry, beads, systems, audit, user_id, Options::default())
}

/// [`register_tools`] with explicit [`Options`].
pub fn register_tools_with(
    registry: &Registry,
    beads: Beads,
    systems: AgentRegistry,
    audit: Arc<Writer>,
    user_id: Option<String>,
    options: Options,
) -> Result<(), RegistryError> {
    register(registry, Tool { beads, systems, incidents: Arc::new(AuditSink::new(audit)), user_id, options })
}

/// [`register_tools`] with the store of the incidents, which writes their audit records too.
pub fn register_tools_reporting(
    registry: &Registry,
    beads: Beads,
    systems: AgentRegistry,
    incidents: Arc<dyn IncidentSink>,
    user_id: Option<String>,
) -> Result<(), RegistryError> {
    register(registry, Tool { beads, systems, incidents, user_id, options: Options::default() })
}

fn register(registry: &Registry, tool: Tool) -> Result<(), RegistryError> {
    let tool = Arc::new(tool);
    let handler: ToolHandler = Arc::new(move |ctx, args| {
        let tool = tool.clone();
        Box::pin(async move { tool.call(ctx, args).await })
    });
    let summary: ArgSummary = Arc::new(summarise_args);
    registry.register_with_summary(
        ToolSpec { name: TOOL_NAME.into(), description: DESCRIPTION.into(), input_schema: schema(), reach: partnerit_mcp::Reach::Registry },
        handler,
        Some(summary),
    )
}

const DESCRIPTION: &str = "Read and write the open issues (Beads) of a system. This is the only way to do it: the `bd` program is blocked in your shell. `system` is the system's prefix or id (an unknown one returns the list of known systems), `general` for an issue that belongs to no system, or `area:<id>` for an issue shared by an area's systems (an agent started in a workspace uses only the systems of it: `general` is closed there, and so is an area with a system outside); `args` is the bd subcommand and its arguments as a list of strings (list, show, search, ready, create, update, note, close, comment, dep, label ...; anything else returns the allowed list). The first create for a system makes its database (a read before that returns an empty result); `unclaim <id>` gives a claimed issue back; `--force` (close, update, unclaim) overrides a refusal of bd (open children, a blocker, a claim of another actor) and is for when that refusal is meant to be overridden; writes of several conversations are queued, and a `busy` error means: try again. `host` (the short id of a host or a cluster) ties an issue to one host: with create or update the issue gets the label host:<id> (in a system's database the host must be in that system; `general` takes any host), and with list, ready, search, count, blocked or stale only that host's issues are returned. Use it whenever an issue is about one host, not a label written by hand. Never put a secret in an issue. Example: {\"system\": \"web1\", \"args\": [\"create\", \"--title=Renew the TLS certificate\", \"--type=task\", \"--priority=2\", \"--description=State: ...\\nTo do: ...\"]}. Example: {\"system\": \"web1\", \"args\": [\"list\", \"--status=open\"]}.";

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "system": {"type": "string", "description": "The system's prefix (for example web1) or id; `general`; or `area:<id>`"},
            "args": {"type": "array", "items": {"type": "string"}, "description": "The bd subcommand and its arguments, each a separate string, for example [\"list\", \"--status=open\"]. A value that starts with '-' is written --flag=value"},
            "host": {"type": "string", "description": "The name, id or short id of the host or cluster the issue is about. With create and update: the issue gets the label host:<id>. With list, ready, search, count, blocked and stale: only issues with that label"},
        },
        "required": ["system", "args"],
        "additionalProperties": false,
    })
}

fn fail(code: &str, message: impl Into<String>) -> ToolError {
    ToolError::new(code, message)
}

/// The arguments of a call after the shape check.
struct Call<'a> {
    system: &'a str,
    argv: Vec<String>,
    host: Option<&'a str>,
}

fn parse<'a>(args: &'a Map<String, Value>) -> Result<Call<'a>, ToolError> {
    let system = args
        .get("system")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| fail("invalid_argument", "parameter `system` is required: a system's prefix or id, `general` or `area:<id>`"))?;
    let list = args
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("invalid_argument", "parameter `args` is required: the bd subcommand and its arguments as an array of strings, for example [\"list\", \"--status=open\"]"))?;
    if list.is_empty() || list.len() > MAX_ARGS {
        let got = list.len();
        let why = if got == 0 { "a call needs at least the bd subcommand" } else { "one call is one bd command, and a longer command line is refused so that it stays reviewable" };
        return Err(fail("invalid_argument", format!("`args` holds {got} strings and must hold 1 to {MAX_ARGS}: {why}. Nothing was run. Send one bd command with fewer arguments, and split the work into several calls.")));
    }
    let mut argv = Vec::with_capacity(list.len());
    for (i, item) in list.iter().enumerate() {
        match item.as_str() {
            Some(s) => argv.push(s.to_string()),
            None => {
                let ty = match item {
                    Value::Null => "null",
                    Value::Bool(_) => "a boolean",
                    Value::Number(_) => "a number",
                    Value::Array(_) => "an array",
                    _ => "an object",
                };
                return Err(fail(
                    "invalid_argument",
                    format!("`args` must be an array of strings: item {i} is {ty}. Write numbers as strings, for example \"--priority=2\"."),
                ));
            }
        }
    }
    if argv.iter().map(String::len).sum::<usize>() > MAX_ARGS_BYTES {
        let total: usize = argv.iter().map(String::len).sum();
        return Err(fail("invalid_argument", format!("`args` takes {total} bytes in all and the most is {MAX_ARGS_BYTES}: a command line longer than that is refused so that one call stays reviewable. Nothing was run. Write the long text in several shorter calls, for example one comment each.")));
    }
    let host = match args.get("host") {
        None => None,
        Some(v) => Some(v.as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| fail("invalid_argument", "parameter `host` must be the name, id or short id of a host, as text. Nothing was run. kb_system and kb_search show host ids"))?),
    };
    Ok(Call { system, argv, host })
}

/// What a secret hit refers to, for the error message: the item's position and the option it belongs to.
struct Where {
    /// Audit field name: `system`, `host` or `args[<index>]`.
    field: String,
    /// For the agent.
    shown: String,
}

/// Names the option an item of `args` belongs to: `--flag=value` (this item), or the flag right before it.
fn option_of(argv: &[String], i: usize) -> Option<String> {
    let flag_name = |s: &str| -> Option<String> {
        let name = s.split_once('=').map_or(s, |(n, _)| n);
        let ok = name.starts_with('-') && name.len() > 1 && name[1..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        ok.then(|| name.to_string())
    };
    if argv[i].starts_with('-') {
        if let Some(n) = flag_name(&argv[i]) {
            return Some(n);
        }
    }
    (i > 0 && !argv[i - 1].contains('=')).then(|| flag_name(&argv[i - 1])).flatten()
}

/// The strings of the call, each with its place.
fn texts_of<'a>(call: &'a Call<'_>) -> Vec<(Where, &'a str)> {
    let mut out = vec![(Where { field: "system".into(), shown: "`system`".into() }, call.system)];
    out.extend(call.host.map(|h| (Where { field: "host".into(), shown: "`host`".into() }, h)));
    for (i, a) in call.argv.iter().enumerate() {
        let shown = match option_of(&call.argv, i) {
            Some(o) => format!("`args` item {i} (option {o})"),
            None => format!("`args` item {i}"),
        };
        out.push((Where { field: format!("args[{i}]"), shown }, a.as_str()));
    }
    out
}

/// Who sent a refused text, and by what.
#[derive(Clone)]
pub struct Sender {
    pub who: Who,
    pub route: Route,
    pub origin: Origin,
    /// Whether a model has the text.
    pub model: Reach,
}

/// The incidents of the secrets in the texts of one refused call, each text with the name of its field. The same secret
/// several times is one incident, at its first place, and there are at most [`MAX_GROUPS`]. Also for the window's Issues view
/// (`partnerit-services`), whose texts are refused by the same rules.
pub fn refused_secrets<'a>(texts: impl IntoIterator<Item = (String, &'a str)>, from: &Sender) -> Vec<Detected> {
    let mut found: Vec<(&'static str, &'a str, Detected)> = Vec::new();
    for (field, text) in texts {
        for hit in partnerit_secrets::scan(text) {
            let (rule, value) = (hit.rule().id(), text.get(hit.range()).unwrap_or(text));
            if let Some((.., same)) = found.iter_mut().find(|(r, v, _)| *r == rule && *v == value) {
                same.incident.occurrences = same.incident.occurrences.saturating_add(1);
                continue;
            }
            if found.len() == MAX_GROUPS {
                continue;
            }
            let occurrence = Occurrence {
                id: incident_id(),
                who: from.who.clone(),
                where_: Place::default(),
                at: time::OffsetDateTime::now_utc(),
                route: from.route,
                origin: from.origin.clone(),
                field: Some(field.clone()),
                // Nothing was run, so nothing was stored.
                reached: Reached { model: from.model, host: Reach::No, disk: Reach::No },
            };
            found.push((rule, value, Detected::from_command(&hit.command_secret(text), text, None, occurrence)));
        }
    }
    found.into_iter().map(|(.., d)| d).collect()
}

impl Tool {
    async fn call(&self, ctx: CallContext, args: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        let call = parse(&args)?;

        // 2. Secrets: before anything else looks at the text, and before anything echoes it.
        let texts = texts_of(&call);
        let first = texts.iter().find_map(|(w, text)| partnerit_secrets::scan(text).first().map(|hit| (w, hit.rule().id())));
        if let Some((first, rule)) = first {
            let from = Sender {
                who: Who { user: self.user_id.clone(), conversation: Some(ctx.conversation.clone()) },
                route: Route::Command,
                origin: Origin::ToolCall { tool: TOOL_NAME.into(), call_id: ctx.call_id.clone() },
                model: Reach::Yes,
            };
            self.incidents.record_all(refused_secrets(texts.iter().map(|(w, text)| (w.field.clone(), *text)), &from));
            return Err(fail(
                "secret_refused",
                format!(
                    "Refused: {} contains what looks like a secret (rule {rule}). Nothing was run and nothing of it was recorded. \
                     Do not put a password, token, key or other secret in an issue: write where it is kept instead, then repeat the call.",
                    first.shown
                ),
            ));
        }

        // 3. The allow list.
        // `update <id> --unclaim` is not a flag of bd; it means `unclaim <id>`.
        let call_argv = allow::normalise(&call.argv);
        let checked = allow::check(&call_argv).map_err(|e| lib_error(&e, false))?;
        let write = checked.rule.write;
        let subcommand = checked.rule.path.join(" ");

        // 4. The target.
        let view = self.systems.view(ctx.scope.workspace.as_deref(), &ctx.scope.granted);
        let scoped = view.workspace().is_some();
        let (target, prefix) = self.resolve(&view, call.system)?;
        let mut argv = call_argv.clone();
        let (target, prefix, notes) = self.follow_ids(&view, target, prefix, &subcommand, &mut argv, scoped)?;
        if let Some(host) = call.host {
            let flag = match subcommand.as_str() {
                "create" => "labels",
                "update" => "add-label",
                _ if !write && checked.rule.flags.contains(&"label") => "label",
                _ => {
                    return Err(fail(
                        "invalid_argument",
                        format!("`host` cannot be used with `bd {subcommand}`: it applies to create and update (the issue gets the label host:<id>) and to list, ready, search, count, blocked and stale (only the issues of that host). Nothing was run. Leave `host` out, or use one of those subcommands"),
                    ))
                }
            };
            let host = find_host(&view, host)?;
            if write {
                check_place(&view, &host, &target)?;
            }
            // Right behind the subcommand (one word for each of these), before any `--`.
            argv.insert(1, format!("--{flag}=host:{}", host.short_id()));
        }
        let actor = actor_of(&ctx);
        let argv_for_shape = argv.clone();
        let db = self
            .beads
            .database(target, &prefix)
            .and_then(|d| d.as_actor(&actor))
            .map_err(|e| lib_error(&e, scoped))?;

        // 5. Run: a write waits for its turn, a read does not.
        let output = if write {
            let guard = self.beads.queue().enter(db.dir(), self.options.write_wait).await.map_err(|Busy| {
                fail(
                    "busy",
                    format!(
                        "Another write to this database did not finish within {} s, so this one did not start and nothing was changed. Try again.",
                        self.options.write_wait.as_secs()
                    ),
                )
            })?;
            // The turn is held until `bd` has finished, even if the caller gives up meanwhile.
            tokio::task::spawn_blocking(move || {
                let _turn = guard;
                db.run(&argv)
            })
            .await
        } else {
            tokio::task::spawn_blocking(move || db.run(&argv)).await
        };
        // A read of a target that has no database yet is an empty result, as a read of an empty database would be.
        let mut notes = notes;
        let output = match output {
            Ok(Err(Error::NoDatabase(_))) if !write => {
                notes.push("This system has no issue database yet, so there are no issues to read. The first create makes the database.".to_string());
                Ok(Ok(empty_read(&argv_for_shape, &subcommand)))
            }
            other => other,
        };
        let output = output.map_err(|e| fail("internal", format!("the bd run was interrupted inside PartnerIT ({e}), which is not caused by your arguments. A write may or may not have been applied: read the issue back before you repeat it, and tell the user when it happens again")))?.map_err(|e| lib_error(&e, scoped))?;
        let mut text = render(&output, self.options.max_output);
        for note in notes {
            text.push_str(&format!("\n[{note}]"));
        }
        Ok(ToolOutput::text(text))
    }

    /// Identifiers an agent still uses after their prefix was changed or their issue was moved lead to the issue: the call
    /// runs with the identifier it has now, in the database that holds it when the agent sees that one. An issue that
    /// went to a system outside the workspace is only said to have left it: no name, prefix or identifier of the other
    /// side. Returns the target, its prefix and the notes that tell the new identifiers.
    fn follow_ids(&self, view: &View, target: Target, prefix: String, subcommand: &str, argv: &mut [String], scoped: bool) -> Result<(Target, String, Vec<String>), ToolError> {
        if !ID_COMMANDS.contains(&subcommand) {
            return Ok((target, prefix, Vec::new()));
        }
        let words = subcommand.split(' ').count();
        let mut dest = target.clone();
        let mut notes = Vec::new();
        for i in id_positions(argv, words) {
            let r = self.beads.resolve_id(&target, &argv[i]);
            if !r.changed && !r.moved {
                continue;
            }
            if r.moved {
                let sees = match &r.target {
                    Target::System(id) => view.systems().iter().any(|s| s.id == *id),
                    _ => !scoped,
                };
                if !sees {
                    return Err(fail("moved_out_of_workspace", format!("The issue {} was moved out of this workspace. Nothing was run.", shown(&argv[i]))));
                }
                if dest != target && dest != r.target {
                    return Err(fail("invalid_argument", "The issues named in one call are in different systems now. Nothing was run. Make one call for each system."));
                }
                dest = r.target.clone();
            }
            notes.push(format!("the issue {} is now {}", shown(&argv[i]), r.id));
            argv[i] = r.id;
        }
        if dest == target {
            return Ok((target, prefix, notes));
        }
        let prefix = self.beads.existing(dest.clone()).map_err(|e| lib_error(&e, scoped))?.map(|d| d.prefix().to_string()).unwrap_or(prefix);
        Ok((dest, prefix, notes))
    }

    /// The target and the prefix of its database.
    fn resolve(&self, view: &View, system: &str) -> Result<(Target, String), ToolError> {
        let scoped = view.workspace().is_some();
        let existing_or = |target: Target, derived: String| -> Result<(Target, String), ToolError> {
            let prefix = match self.beads.existing(target.clone()).map_err(|e| lib_error(&e, scoped))? {
                Some(db) => db.prefix().to_string(),
                None => derived,
            };
            Ok((target, prefix))
        };
        if system.eq_ignore_ascii_case("general") {
            if scoped {
                return Err(fail(
                    "outside_workspace",
                    "`general` is closed for an agent in a workspace: it holds the issues of no system, whatever workspace they are about. Nothing was run. Record the issue in a system of your workspace.",
                ));
            }
            return existing_or(Target::General, general_prefix().to_string());
        }
        if let Some(area) = system.strip_prefix("area:") {
            let target = Target::area(area).map_err(|e| fail("invalid_argument", format!("{e}. Nothing was run. Use `area:<id>` with an area that kb_system or the user names")))?;
            if !view.has_area(area) {
                // The same words for an area that does not exist and for one with a system outside the workspace.
                return Err(fail("unknown_area", format!("There is no area {:?} that is wholly in your workspace. Nothing was run. Use a system of your workspace.", shown(area))));
            }
            return existing_or(target, area_prefix(area));
        }
        let mut found = view.find_systems(system);
        if found.is_empty() {
            // A prefix the system had before it was changed leads to the system, when the agent sees it.
            let formerly = self.beads.systems_formerly(&system.to_ascii_lowercase());
            found = view.systems().into_iter().filter(|s| formerly.contains(&s.id)).collect();
        }
        if found.len() > 1 {
            // A prefix is unique within a workspace only: never the first of several.
            let list = found.iter().map(|s| format!("{} ({}, workspace {}, id {})", s.prefix, s.name, view.workspace_name_of(s).unwrap_or_else(|| "none".into()), s.id)).collect::<Vec<_>>().join("; ");
            return Err(fail("ambiguous_system", format!("The prefix {:?} names {} systems: {list}. Nothing was run. Repeat the call with the id of the one you mean as `system`.", shown(system), found.len())));
        }
        match found.into_iter().next() {
            Some(s) => Ok((Target::system(&s.id).map_err(|e| lib_error(&e, scoped))?, s.prefix)),
            None => {
                let systems = view.systems();
                let known = if systems.is_empty() {
                    "there are no systems yet".to_string()
                } else {
                    systems.iter().map(|s| format!("{} ({})", s.prefix, s.name)).collect::<Vec<_>>().join(", ")
                };
                let others = if scoped { "" } else { " Use `general` for an issue that belongs to no system, or `area:<id>` for an area." };
                Err(fail(
                    "unknown_system",
                    format!(
                        "There is no system {:?}. Known systems (prefix and name): {known}.{others} A system you found that is missing can be created with kb_add_system, when your tool list has it; its prefix works here at once.",
                        shown(system)
                    ),
                ))
            }
        }
    }
}

/// An issue of a system (or of an area) is tied only to a host of that system (of a system of that area).
fn check_place(view: &View, host: &partnerit_systems::Host, target: &Target) -> Result<(), ToolError> {
    if view.standing(&host.id) == Some(Standing::Granted) {
        return Err(fail(
            "outside_workspace",
            format!("The {} {} is not in your workspace; the person only allowed you to use it in this conversation, so no issue can be tied to it. Nothing was changed. The person places it in the window; otherwise leave `host` out.", host.kind.label(), named(host)),
        ));
    }
    let all = view.systems();
    let shown = match target {
        Target::General => return Ok(()),
        Target::System(id) => all.iter().find(|s| s.id == *id).map_or_else(|| "this system".into(), |s| format!("the system {}", s.prefix)),
        Target::Area(area) => format!("a system of the area {area}"),
    };
    let systems = crate::place::systems_of(&all, target);
    if systems.iter().any(|s| host.systems.contains(&s.id)) {
        return Ok(());
    }
    let members: Vec<_> = view.hosts().into_iter().filter(|h| systems.iter().any(|s| h.systems.contains(&s.id))).collect();
    let prefix = if let [only] = systems.as_slice() { only.prefix.as_str() } else { "<prefix>" };
    if !host.is_host() {
        // An issue of a cluster or an account works like a host's, but `kb_add_host` does not place one.
        let how = if host.kind == partnerit_systems::RecordKind::Cluster { "When you know which of its namespaces belong to the system, add them first with kb_set_scope (when your tool list has it); otherwise ask the user, or leave `host` out." } else { "Ask the user to place it in the system, or leave `host` out." };
        return Err(fail(
            "host_not_in_system",
            format!("The {} {} is not in {shown}, so no issue there can be tied to it; nothing was changed. {how}", host.kind.label(), named(host)),
        ));
    }
    Err(fail(
        "host_not_in_system",
        format!(
            "The host {} is not in {shown}, so no issue there can be tied to it; nothing was changed. Hosts there (short id and name): {}. When you know that the host belongs to it, place it first with kb_add_host {{\"host\": \"{}\", \"system\": \"{prefix}\", \"how\": \"...\"}} (when your tool list has it), then repeat the call; otherwise ask the user, or leave `host` out.",
            named(host),
            named_list(&members),
            host.short_id()
        ),
    ))
}

fn find_host(view: &View, host: &str) -> Result<partnerit_systems::Host, ToolError> {
    if let Some(h) = view.find_host(host) {
        return Ok(h);
    }
    let named = view.hosts_named(host);
    if let (true, Some(kept)) = (named.is_empty(), view.merged_into(host)) {
        return Err(fail("unknown_host", format!("The record {:?} was merged into {}, which is the same machine. Nothing was done. Repeat the call with that id.", shown(host), self::named(&kept))));
    }
    match &named[..] {
        [only] => Ok(only.clone()),
        [_, _, ..] => Err(fail(
            "ambiguous_host",
            format!("{:?} names {} hosts (short id and name): {}. Nothing was done. Repeat the call with the id of the one you mean.", shown(host), named.len(), named_list(&named)),
        )),
        [] => Err(fail(
            "unknown_host",
            format!(
                "There is no host {:?}. Known hosts (short id and name): {}. A host you found that is missing can be added with kb_add_host, when your tool list has it.",
                shown(host),
                named_list(&view.hosts())
            ),
        )),
    }
}

/// `<short id> (<machine name>)`, the name a machine reported checked for secrets; a cluster or a cloud account says so.
fn named(h: &partnerit_systems::Host) -> String {
    let name = h.shown_name().map(|n| partnerit_secrets::redact(n).text);
    match (name, h.is_host()) {
        (Some(n), true) => format!("{} ({n})", h.short_id()),
        (None, true) => h.short_id(),
        (Some(n), false) => format!("{} ({n}, a {})", h.short_id(), h.kind.label()),
        (None, false) => format!("{} (a {})", h.short_id(), h.kind.label()),
    }
}

/// The first 20 of `hosts`.
fn named_list(hosts: &[partnerit_systems::Host]) -> String {
    if hosts.is_empty() {
        return "none yet".into();
    }
    let mut out: Vec<String> = hosts.iter().take(20).map(named).collect();
    if hosts.len() > 20 {
        out.push(format!("and {} more", hosts.len() - 20));
    }
    out.join(", ")
}

/// `<cli>:<conversation id>`, at most 128 characters.
fn actor_of(ctx: &CallContext) -> String {
    let mut a = format!("{}:{}", ctx.cli.as_str(), ctx.conversation.as_str());
    a.truncate(128);
    a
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

fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut at = max;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
    }
    s
}

/// The error for the agent. The text of `bd`'s standard error goes through the redaction first. `scoped`: the agent is in a
/// workspace.
fn lib_error(e: &Error, scoped: bool) -> ToolError {
    match e {
        Error::NotAllowed(m) => fail("not_allowed", format!("{m}{} Nothing was run, so nothing was changed.", if m.ends_with('.') { "" } else { "." })),
        // Only a write or a command that is not a read reaches this (a read is answered by `empty_read`).
        Error::NoDatabase(_) => fail(
            "no_database",
            "Nothing has been recorded for this target yet: its database is created by the first write (a create). There are no issues to read.",
        ),
        Error::Failed { subcommand, code, stderr } => {
            let text = cut(partnerit_secrets::redact(stderr.expose()).text, 2048);
            let code = code.map_or("none (killed by a signal)".to_string(), |c| c.to_string());
            let refusal = Refusal::of(subcommand, &text);
            fail(refusal.map_or("bd_failed", Refusal::code), format!("bd {subcommand} failed with exit code {code}: {}{}", text.trim(), refusal.map_or(String::new(), |r| r.hint(subcommand))))
        }
        Error::TimedOut { subcommand, seconds } => fail("timed_out", format!("bd {subcommand} did not finish within {seconds} s and was stopped, because one call may not hold the database longer. A write may have been applied in part: read the issue back before you repeat it. Narrow the command, for example with --limit or one issue id")),
        // The library names the target that has the prefix, which may be a system outside the workspace.
        Error::PrefixTaken { prefix, .. } if scoped => fail("prefix_conflict", format!("The prefix {prefix:?} is taken by another database, so two systems cannot share it. Nothing was run. Tell the user.")),
        Error::PrefixTaken { .. } | Error::PrefixMismatch { .. } | Error::InvalidPrefix { .. } => fail("prefix_conflict", format!("{e}. Issue identifiers are made of the prefix, so it must be unique and stay the same. Nothing was run. Tell the user")),
        Error::InvalidName { .. } => fail("invalid_argument", format!("{e}. Nothing was run. Send the value in the form the reason names")),
        Error::Busy(_) => fail("bd_error", format!("{e}. Nothing was changed by this call. Try again in a few seconds")),
        other => fail("bd_error", format!("{other}. PartnerIT could not run bd or read its answer, which is not caused by your arguments. A write may or may not have been applied: read the issue back before you repeat it, and tell the user when it happens again")),
    }
}

/// Why `bd` itself (not this tool) refused a call: `close`, `update` and `unclaim` refuse an issue that has open children, a
/// live blocker or a claim of another actor, and say `--force` in their message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    OpenChildren,
    Blocked,
    Claimed,
    /// Another reason that `--force` overrides.
    Other,
}

impl Refusal {
    fn of(subcommand: &str, stderr: &str) -> Option<Refusal> {
        if !matches!(subcommand, "close" | "update" | "unclaim") {
            return None;
        }
        let lower = stderr.to_lowercase();
        if lower.contains("open child") {
            Some(Refusal::OpenChildren)
        } else if lower.contains("blocked by") || lower.contains("live blocker") {
            Some(Refusal::Blocked)
        } else if lower.contains("assignee is") || lower.contains("claimed by") || lower.contains("held by") {
            Some(Refusal::Claimed)
        } else {
            lower.contains("--force").then_some(Refusal::Other)
        }
    }

    /// The code of the error, which is all the audit log has of the reason (job-s18g): the text of `bd` can name an issue.
    fn code(self) -> &'static str {
        match self {
            Refusal::OpenChildren => "open_children",
            Refusal::Blocked => "issue_blocked",
            Refusal::Claimed => "issue_claimed",
            Refusal::Other => "bd_failed",
        }
    }

    /// The agent's choices in its own terms; the text of `bd` stays in front of it.
    fn hint(self, subcommand: &str) -> String {
        let force = if subcommand == "unclaim" { "repeat with --force" } else { "repeat the call with --force" };
        match self {
            Refusal::OpenChildren => format!(" [Nothing was changed. The issue has open children: close them first (`children <id>` lists them), or, when it must close with them open, {force}.]"),
            Refusal::Blocked => format!(" [Nothing was changed. An open issue blocks this one: close or remove the blocker first (`dep list <id>`), or {force} to override it.]"),
            Refusal::Claimed => format!(" [Nothing was changed. Another actor holds the claim: leave the issue to them and add a note, or, when the claim is abandoned, {force}.]"),
            Refusal::Other => " [Nothing was changed. `bd` offers --force to override this refusal; use it only when the refusal is not meant to stop you.]".to_string(),
        }
    }
}

/// The answer to a read of a target whose database does not exist yet: the empty result in the shape of `bd`'s own answer
/// on an empty database (checked on 1.3.4). The caller adds the sentence that says why.
fn empty_read(argv: &[String], subcommand: &str) -> RunOutput {
    let grouped = argv.iter().any(|a| a.starts_with("--by-"));
    let value = match subcommand {
        "count" if grouped => json!({"groups": [], "schema_version": 1, "total": 0}),
        "count" => json!({"count": 0, "schema_version": 1}),
        "status" => json!({"schema_version": 1, "summary": {
            "average_lead_time_hours": 0, "blocked_issues": 0, "closed_issues": 0, "deferred_issues": 0,
            "epics_eligible_for_closure": 0, "in_progress_issues": 0, "open_issues": 0, "pinned_issues": 0,
            "ready_issues": 0, "total_issues": 0}}),
        _ => json!([]),
    };
    let stdout = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "[]".into());
    RunOutput { stdout, json: Some(value), stderr: crate::Captured::default() }
}

/// The result text: `bd`'s output redacted and bounded, with the warnings of `bd` after it.
fn render(out: &RunOutput, max: usize) -> String {
    let redacted = partnerit_secrets::redact(&out.stdout).text;
    let total = redacted.len();
    let mut text = cut(redacted, max);
    if text.len() < total {
        text.push_str(&format!(
            "\n[output cut: the first {} of {total} bytes are shown; narrow the call, for example with --limit, --status or a search]",
            text.len()
        ));
    }
    if text.trim().is_empty() {
        text = "(bd printed nothing: the command succeeded)".to_string();
    }
    if !out.stderr.is_empty() {
        let warn = cut(partnerit_secrets::redact(out.stderr.expose()).text, 1024);
        text.push_str(&format!("\n[bd warnings: {}]", warn.trim()));
    }
    text
}

/// Flags that take no value: the token after them is not their value.
const BOOLEAN_FLAGS: &[&str] = &[
    "all", "assigned", "brief", "brief-deps", "children", "claim", "dry-run", "explain", "flat", "include-comments",
    "include-dependents", "include-deferred", "local-time", "long", "no-activity", "no-assignee", "no-blocked",
    "no-inherit-labels", "no-labels", "no-parent", "overdue", "plain", "pretty", "r", "ready", "refs", "reverse",
    "sections", "short", "silent", "suggest-next", "thread", "tree", "u", "unassigned", "deferred",
];

/// Subcommands whose first plain argument is an issue identifier.
const ID_COMMANDS: &[&str] = &[
    "show", "update", "note", "close", "reopen", "comment", "unclaim", "defer", "undefer", "children", "dep add",
    "dep remove", "dep relate", "dep unrelate", "dep list", "dep tree", "link", "label add", "label remove",
];

/// The positions of the arguments after the subcommand words that are plain (neither a flag nor the value of one) and look
/// like an issue identifier.
fn id_positions(argv: &[String], words: usize) -> Vec<usize> {
    let mut found = Vec::new();
    let (mut ended, mut skip_value) = (false, false);
    for (i, token) in argv.iter().enumerate().skip(words) {
        if skip_value {
            skip_value = false;
            continue;
        }
        if !ended && token == "--" {
            ended = true;
            continue;
        }
        if !ended && token.starts_with('-') && token.len() > 1 {
            let body = token.trim_start_matches('-');
            if !body.contains('=') && !BOOLEAN_FLAGS.contains(&body) {
                skip_value = true;
            }
            continue;
        }
        if looks_like_issue_id(token) {
            found.push(i);
        }
    }
    found
}

fn looks_like_issue_id(s: &str) -> bool {
    s.len() <= 64
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.contains('-')
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

/// The audit summary of a call (see `partnerit_mcp::ArgSummary`), written before the call runs: the target as named, the
/// subcommand, the issue identifier when the call names one, the option names and the lengths of the free text.
/// Nothing of a title, description, note or reason is copied, and a value that holds a secret is not copied either.
pub fn summarise_args(args: &Map<String, Value>) -> String {
    let word = |s: &str| -> Value {
        let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'));
        if ok && partnerit_secrets::scan(s).is_empty() {
            json!(s)
        } else {
            json!("(withheld)")
        }
    };
    let system = args.get("system").and_then(Value::as_str).map_or(Value::Null, word);
    let host = args.get("host").and_then(Value::as_str).map(word);
    let argv: Vec<String> = args
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|v| v.as_str().unwrap_or_default().to_string()).collect())
        .unwrap_or_default();
    let argv = allow::normalise(&argv);

    // Only an allowed subcommand is named; anything else may be text the agent should not have sent.
    let rule = allow::check(&argv).ok().map(|c| c.rule);
    let command = rule.map_or("(not allowed)".to_string(), |r| r.path.join(" "));
    let words = rule.map_or(0, |r| r.path.len());
    let takes_id = ID_COMMANDS.contains(&command.as_str());

    let mut options: Vec<String> = Vec::new();
    let mut lengths: Vec<usize> = Vec::new();
    let mut issue: Option<String> = None;
    let mut ended = false; // after a bare `--` everything is plain
    let mut skip_value = false;
    for token in argv.iter().skip(words) {
        if skip_value {
            skip_value = false;
            lengths.push(token.len());
            continue;
        }
        if !ended && token == "--" {
            ended = true;
            continue;
        }
        if !ended && token.starts_with('-') && token.len() > 1 {
            let body = token.trim_start_matches('-');
            let (name, value) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (body, None),
            };
            let name_ok = !name.is_empty() && name.len() <= 40 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if name_ok {
                options.push(name.to_string());
            }
            match value {
                Some(v) => lengths.push(v.len()),
                None if !BOOLEAN_FLAGS.contains(&name) => skip_value = true,
                None => {}
            }
            continue;
        }
        if takes_id && issue.is_none() && looks_like_issue_id(token) {
            issue = Some(token.clone());
        } else {
            lengths.push(token.len());
        }
    }
    let mut v = json!({
        "system": system,
        "command": command,
        "issue": issue,
        "options": options,
        "text_lengths": lengths,
    });
    if let Some(h) = host {
        v["host"] = h;
    }
    cut(v.to_string(), 512)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    // Visibly fake, built from parts so that no secret-shaped literal is in the source.
    fn fake_secret() -> String {
        ["API", "_TOKEN", "=fake-not-secret-", "bd-0001"].concat()
    }

    #[test]
    fn the_summary_holds_names_and_lengths_but_no_text() {
        let s = summarise_args(&m(json!({"system": "web1", "args": ["create", "--title=Renew the certificate", "--description=State: expired", "--priority=2"]})));
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["system"], "web1");
        assert_eq!(v["command"], "create");
        assert_eq!(v["options"], json!(["title", "description", "priority"]));
        assert_eq!(v["text_lengths"], json!([21, 14, 1]));
        assert!(!s.contains("Renew") && !s.contains("expired"), "{s}");
    }

    #[test]
    fn the_summary_names_the_issue_and_skips_the_value_of_a_flag() {
        let s = summarise_args(&m(json!({"system": "web1", "args": ["update", "--title", "fix-it", "web1-ab3", "--claim"]})));
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["issue"], "web1-ab3");
        assert_eq!(v["options"], json!(["title", "claim"]));
        assert!(!s.contains("fix-it"), "{s}");
        let s = summarise_args(&m(json!({"system": "web1", "args": ["note", "web1-ab3", "a note that is long"]})));
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["issue"], "web1-ab3");
        assert_eq!(v["text_lengths"], json!([19]));
        // A read names no issue; a title that looks like an identifier is a length.
        let v: Value = serde_json::from_str(&summarise_args(&m(json!({"system": "web1", "args": ["create", "fix-it"]})))).unwrap();
        assert_eq!(v["issue"], Value::Null);
    }

    #[test]
    fn the_summary_never_carries_a_secret_or_a_command_that_is_not_allowed() {
        let secret = fake_secret();
        let s = summarise_args(&m(json!({"system": secret, "args": ["create", format!("--description={secret}")], "host": secret})));
        assert!(!s.contains("fake-not-secret"), "{s}");
        assert!(s.contains("(withheld)"), "{s}");
        let s = summarise_args(&m(json!({"system": "web1", "args": [secret, "x"]})));
        assert!(!s.contains("fake-not-secret") && s.contains("(not allowed)"), "{s}");
        let s = summarise_args(&m(json!({"system": "web1", "args": ["sql", "drop table x"]})));
        assert!(!s.contains("drop") && s.contains("(not allowed)"), "{s}");
        // Wrong types do not panic.
        let _ = summarise_args(&m(json!({"system": 5, "args": [1, null]})));
    }

    #[test]
    fn the_option_of_a_hit_is_named() {
        let argv: Vec<String> = ["create", "--description=x", "--notes", "y", "plain"].map(String::from).to_vec();
        assert_eq!(option_of(&argv, 1).as_deref(), Some("--description"));
        assert_eq!(option_of(&argv, 3).as_deref(), Some("--notes"));
        assert_eq!(option_of(&argv, 4), None);
        assert_eq!(option_of(&argv, 0), None);
    }

    #[test]
    fn the_shape_of_the_arguments_is_checked() {
        let bad = |v: Value| parse(&m(v)).err().map(|e| (e.code, e.message));
        assert!(bad(json!({"args": ["list"]})).unwrap().1.contains("`system` is required"));
        assert!(bad(json!({"system": "a"})).unwrap().1.contains("`args` is required"));
        assert!(bad(json!({"system": "a", "args": []})).unwrap().1.contains("1 to 64"));
        let (code, msg) = bad(json!({"system": "a", "args": ["list", 5]})).unwrap();
        assert_eq!(code, "invalid_argument");
        assert!(msg.contains("item 1 is a number"), "{msg}");
        assert!(bad(json!({"system": "a", "args": ["list"], "host": 3})).unwrap().1.contains("`host`"));
        assert!(bad(json!({"system": "a", "args": ["list"]})).is_none());
    }

    #[test]
    fn a_secret_in_any_string_is_found_with_its_place_and_no_text() {
        let secret = fake_secret();
        let args = m(json!({"system": "web1", "args": ["create", "--title=ok", "--description", secret]}));
        let call = parse(&args).unwrap();
        let texts = texts_of(&call);
        let hit: Vec<&Where> = texts.iter().filter(|(_, t)| !partnerit_secrets::scan(t).is_empty()).map(|(w, _)| w).collect();
        assert_eq!(hit.len(), 1);
        assert_eq!((hit[0].field.as_str(), hit[0].shown.as_str()), ("args[3]", "`args` item 3 (option --description)"));
    }

    #[test]
    fn a_refused_secret_is_one_incident_without_its_text() {
        let (secret, other) = (fake_secret(), fake_secret().replace("0001", "0002"));
        let from = Sender { who: Who { user: Some("alice".into()), conversation: None }, route: Route::Command, origin: Origin::ToolCall { tool: "bd".into(), call_id: "c-1".into() }, model: Reach::Yes };
        let found = refused_secrets([("args[1]".to_string(), "--title=ok"), ("args[2]".to_string(), secret.as_str()), ("args[3]".to_string(), secret.as_str()), ("args[4]".to_string(), other.as_str())], &from);
        assert_eq!(found.iter().map(|d| (d.incident.location.field.as_deref().unwrap(), d.incident.occurrences)).collect::<Vec<_>>(), [("args[2]", 2), ("args[4]", 1)]);
        let i = &found[0].incident;
        assert!(i.rule.starts_with("text.secret.") && i.reached == Reached { model: Reach::Yes, host: Reach::No, disk: Reach::No });
        let stored = serde_json::to_string(&found.iter().map(|d| &d.incident).collect::<Vec<_>>()).unwrap();
        assert!(!stored.contains("fake-not-secret"), "{stored}");
        // More than a person can decide about one by one.
        let many: Vec<String> = (0..MAX_GROUPS + 20).map(|n| fake_secret().replace("0001", &format!("{n:04}"))).collect();
        assert_eq!(refused_secrets(many.iter().map(|t| ("args[0]".to_string(), t.as_str())), &from).len(), MAX_GROUPS);
    }

    #[test]
    fn a_refusal_of_bd_has_its_reason_as_the_code() {
        let code = |sub: &str, text: &str| lib_error(&Error::Failed { subcommand: sub.into(), code: Some(1), stderr: crate::Captured::new(text.into()) }, false).code;
        assert_eq!(code("close", "cannot close web1-1: 2 open children; use --force"), "open_children");
        assert_eq!(code("close", "cannot close web1-1: blocked by web1-2"), "issue_blocked");
        assert_eq!(code("unclaim", "web1-1 assignee is claude:conv-example, not you"), "issue_claimed");
        assert_eq!(code("update", "use --force to do it"), "bd_failed");
        assert_eq!(code("create", "blocked by a full disk"), "bd_failed", "only what bd refuses about an issue");
    }

    #[test]
    fn the_output_is_redacted_and_bounded_with_a_note() {
        let secret = fake_secret();
        let out = RunOutput { stdout: format!("{{\"notes\": \"{secret}\"}}"), json: None, stderr: crate::Captured::new(String::new()) };
        let text = render(&out, 1000);
        assert!(!text.contains("fake-not-secret") && text.contains("[REDACTED:"), "{text}");
        let long = RunOutput { stdout: "é".repeat(500), json: None, stderr: crate::Captured::new("a warning".into()) };
        let text = render(&long, 101);
        assert!(text.contains("[output cut: the first 100 of 1000 bytes are shown") && text.contains("[bd warnings: a warning]"), "{text}");
        let empty = RunOutput { stdout: String::new(), json: None, stderr: crate::Captured::new(String::new()) };
        assert!(render(&empty, 10).contains("printed nothing"));
    }

    #[test]
    fn the_area_prefix_is_a_valid_prefix() {
        for a in ["web", "db-2_x", "9", "a-b-c-d-e-f-g-h-i-j-k"] {
            let p = area_prefix(a);
            crate::validate_prefix(&p).unwrap_or_else(|e| panic!("{a}: {p}: {e}"));
        }
    }

    #[test]
    fn a_refusal_gives_its_reason_says_nothing_was_run_and_what_to_do() {
        let many: Vec<String> = (0..70).map(|i| format!("a{i}")).collect();
        let long = vec!["x".repeat(MAX_ARGS_BYTES + 1)];
        let refusals = [
            parse(&m(json!({"system": "web1", "args": []}))).err(),
            parse(&m(json!({"system": "web1", "args": many}))).err(),
            parse(&m(json!({"system": "web1", "args": long}))).err(),
            parse(&m(json!({"system": "web1", "args": ["list"], "host": 5}))).err(),
            Some(lib_error(&Error::NotAllowed("bd subcommand \"sql\" is not allowed. Allowed subcommands: list.".into()), false)),
            Some(lib_error(&Error::TimedOut { subcommand: "list".into(), seconds: 30 }, false)),
            Some(lib_error(&Error::Busy("web1".into()), false)),
            Some(lib_error(&Error::Parse { subcommand: "list".into(), detail: "x".into() }, false)),
            Some(lib_error(&Error::InvalidName { what: "area", value: "a b".into(), reason: "must be letters" }, false)),
        ];
        for e in refusals {
            let e = e.expect("refused");
            let text = e.message.to_lowercase();
            assert!(text.len() > 80, "too short to explain: {e:?}");
            assert!(text.contains("nothing was") || text.contains("read the issue back") || text.contains("try again"), "does not say what happened to the data: {e:?}");
        }
        // The size of the call and the limit are named.
        let e = parse(&m(json!({"system": "web1", "args": ["x".repeat(MAX_ARGS_BYTES + 1)]}))).err().unwrap().message;
        assert!(e.contains(&format!("{} bytes", MAX_ARGS_BYTES + 1)) && e.contains(&MAX_ARGS_BYTES.to_string()), "{e}");
    }
}
