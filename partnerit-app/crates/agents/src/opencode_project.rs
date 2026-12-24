//! What an OpenCode launch takes from the project ([`read`]).
//!
//! The launch turns the project's OpenCode configuration off as a whole and hands on only what is listed here. Two other ways were tried
//! (OpenCode 2.6.7): a list of what to turn off by name follows neither the values that OpenCode puts in (`{env:…}`, `{file:…}`) nor every
//! spelling of a plugin, and a project's policies outrank it; and `opencode debug config`, which answers with the configuration that counts,
//! already runs the project's plugins.
//!
//! Taken over: the models, the default agent, permissions, instructions (with `AGENTS.md` or `CLAUDE.md`), skills, agents, commands and a few
//! settings of the conversation. Left out and named in a warning: everything else that OpenCode knows (MCP servers, plugins, providers,
//! policies, formatters, language servers, the shell and so on), because it can start a program, send the conversation elsewhere or change
//! which guards run. A configuration file that cannot be read is an error: nobody can say then what it would have brought.
//!
//! What a value means is OpenCode's: a value with `{env:…}` or `{file:…}` in it is left out, except a prompt that is one file of the project.
//! Longer texts lie in the launch directory and are named with `{file:…}`, because one environment variable holds 128 KiB on Linux.

use crate::{private_dir, symlink, write_private};
use partnerit_mcp::jsonc::strip_jsonc;
use serde_json::{json, Map, Value};
use std::io;
use std::path::{Component, Path, PathBuf};

/// The configuration files in a directory that OpenCode walks (`packages/core/src/config/discovery.ts`), the later one stronger.
const FILES: &[&str] = &["opencode.json", "opencode.jsonc"];
/// Settings handed on as they are.
const PLAIN: &[&str] = &["model", "small_model", "default_agent", "compaction", "tool_output", "watcher", "timezone", "snapshots", "snapshot"];
/// Settings that mean nothing in a launch, not worth a warning.
const SILENT: &[&str] = &["$schema", "theme", "keybinds", "tui", "layout", "username", "update", "autoupdate", "logLevel", "automations"];
/// The fields of an agent in either form of OpenCode's configuration. Not `request` and `options`: they reach the model's provider.
const AGENT_FIELDS: &[&str] = &[
    "name", "description", "mode", "model", "variant", "system", "prompt", "hidden", "color", "steps", "maxSteps", "disabled", "disable", "permissions", "permission", "tools",
    "temperature", "top_p",
];
/// The fields of a command.
const COMMAND_FIELDS: &[&str] = &["template", "description", "agent", "model", "variant", "subagent", "subtask"];
/// The folders of `.opencode` with Markdown files, and whether they hold agents.
const MARKDOWN: &[(&str, bool)] = &[("agent", true), ("agents", true), ("mode", true), ("modes", true), ("command", false), ("commands", false)];
/// The folders of `.opencode` whose content OpenCode runs.
const CODE: &[&str] = &["plugin", "plugins", "tool", "tools"];
/// A text longer than this lies in a file of the launch.
const INLINE_TEXT: usize = 1024;
/// More than this is not put into the environment.
const MAX_SETTINGS: usize = 64 * 1024;
/// Files read from one project folder at most, and how deep.
const MAX_FILES: usize = 1000;
const MAX_DEPTH: usize = 8;

/// What [`read`] took over.
#[derive(Debug, Default)]
pub struct Project {
    /// The settings for the inline configuration, in OpenCode's native form.
    pub settings: Map<String, Value>,
    /// The agents that the project defines or changes and does not turn off, by name.
    pub agents: Vec<String>,
    /// The project's Markdown agents and commands: the path below a configuration directory, and the text.
    pub files: Vec<(PathBuf, String)>,
    /// What stayed out, for the person.
    pub warnings: Vec<String>,
}

/// Where the project is read from and what the launch has.
pub struct Input<'a> {
    pub workdir: &'a Path,
    pub home: &'a Path,
    /// The user's own OpenCode configuration directory, which is no part of the project.
    pub user_dir: &'a Path,
    /// `CLAUDE.md` and `.claude/skills` count.
    pub claude: bool,
    /// The launch's folder for longer texts (made when it is needed).
    pub texts: &'a Path,
    /// Relative `instructions` of the user's own configuration: OpenCode looks for them in the project, but not when that is off.
    pub user_instructions: &'a [String],
}

struct Reader<'a> {
    input: &'a Input<'a>,
    /// The folder in which the agent starts, and those above it up to the project's own.
    inside: Vec<PathBuf>,
    out: Project,
    permissions: Vec<Value>,
    instructions: Vec<String>,
    skills: Vec<String>,
    agents: Map<String, Value>,
    commands: Map<String, Value>,
    texts: usize,
}

/// Reads the project of a launch. An error is a refusal with the text for the person.
pub fn read(input: &Input) -> io::Result<Project> {
    let start = std::path::absolute(input.workdir).unwrap_or_else(|_| input.workdir.to_path_buf());
    let root = start.ancestors().find(|d| d.join(".git").exists()).unwrap_or(&start);
    let mut r = Reader {
        input,
        inside: start.ancestors().take_while(|d| d.starts_with(root)).map(Path::to_path_buf).collect(),
        out: Project::default(),
        permissions: Vec::new(),
        instructions: Vec::new(),
        skills: Vec::new(),
        agents: Map::new(),
        commands: Map::new(),
        texts: 0,
    };
    let same = |a: &Path, b: &Path| std::fs::canonicalize(a).is_ok_and(|a| std::fs::canonicalize(b).is_ok_and(|b| a == b));
    // OpenCode's order, the later one stronger: the files of every folder from the outside in, then the `.opencode` folders the same way.
    // It walks to the root of the file system, not only to that of the project.
    let mut folders: Vec<&Path> = start.ancestors().collect();
    folders.reverse();
    r.instruction_files(&start, root);
    for own in input.user_instructions {
        r.instruction(own);
    }
    for dir in &folders {
        if same(dir, input.user_dir) {
            continue;
        }
        for name in FILES {
            r.file(&dir.join(name), dir)?;
        }
    }
    for dir in &folders {
        let opencode = dir.join(".opencode");
        if !opencode.is_dir() || same(&opencode, input.user_dir) {
            continue;
        }
        for name in FILES {
            r.file(&opencode.join(name), dir)?;
        }
        r.folder(&opencode);
    }
    for dir in &folders {
        let kinds: &[&str] = if input.claude { &[".claude", ".agents"] } else { &[".agents"] };
        for kind in kinds {
            if !same(&dir.join(kind), &input.home.join(kind)) {
                r.skill_folder(&dir.join(kind).join("skills"));
            }
        }
    }
    r.finish()
}

impl Reader<'_> {
    fn finish(mut self) -> io::Result<Project> {
        for (key, value) in [
            ("permissions", Value::from(self.permissions)),
            ("instructions", Value::from(self.instructions)),
            ("skills", Value::from(self.skills)),
            ("agents", Value::Object(self.agents)),
            ("commands", Value::Object(self.commands)),
        ] {
            let empty = value.as_array().is_some_and(Vec::is_empty) || value.as_object().is_some_and(Map::is_empty);
            if !empty {
                self.out.settings.insert(key.into(), value);
            }
        }
        if serde_json::to_string(&self.out.settings)?.len() > MAX_SETTINGS {
            // Permissions among them, which may forbid something: a launch without them would do more than the project wants.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the project's OpenCode configuration is too large for a launch from PartnerIT, so it does not start OpenCode here; move agents and commands into Markdown files in .opencode",
            ));
        }
        Ok(self.out)
    }

    /// A file or folder of a `.opencode` that stays out.
    fn left_out(&mut self, at: &Path) {
        self.out.warnings.push(format!("this launch leaves out {} of the project, because OpenCode could run code from it", at.display()));
    }

    /// One `opencode.json(c)` in `base` or in its `.opencode`.
    fn file(&mut self, file: &Path, base: &Path) -> io::Result<()> {
        let unread = |why: String| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the project's OpenCode configuration file {} could not be read ({why}), so PartnerIT cannot tell what it would turn on, and does not start OpenCode here; correct the file or remove it", file.display()),
            )
        };
        let text = match std::fs::read(file) {
            Ok(t) => t,
            // Nothing there, also behind a link, is nothing for OpenCode either.
            Err(_) if !file.exists() => return Ok(()),
            Err(e) => return Err(unread(e.kind().to_string())),
        };
        let text = String::from_utf8(text).map_err(|_| unread("it is not UTF-8 text".into()))?;
        let text = strip_jsonc(text.trim_start_matches('\u{feff}'));
        if text.trim().is_empty() {
            return Ok(());
        }
        let config: Value = serde_json::from_str(&text).map_err(|e| unread(format!("line {}: not JSON", e.line())))?;
        let Value::Object(mut config) = config else { return Err(unread("it is not a JSON object".into())) };

        // Several forms of the same settings; OpenCode reads the older ones first.
        let tools = config.remove("tools");
        let permission = config.remove("permission");
        let native = config.remove("permissions");
        let mut out: Vec<String> = Vec::new();
        match rules(tools.as_ref(), permission.as_ref(), native.as_ref()) {
            Some(r) => self.permissions.extend(r),
            // Left out in silence, a rule that forbids something would be gone.
            None => return Err(unread("its permissions are not in a form that PartnerIT can hand on".into())),
        }
        for (key, value) in std::mem::take(&mut config) {
            match key.as_str() {
                k if SILENT.contains(&k) => {}
                k if PLAIN.contains(&k) && !substituted(&value) => {
                    self.out.settings.insert(key, value);
                }
                "share" if value == "disabled" => {
                    self.out.settings.insert(key, value);
                }
                // The default, and no reason to say something.
                "share" if value == "manual" => {}
                "instructions" => {
                    for i in value.as_array().into_iter().flatten().filter_map(Value::as_str) {
                        if !self.instruction(i) {
                            out.push(format!("instructions: {i}"));
                        }
                    }
                }
                "skills" => {
                    let paths = value.get("paths").and_then(Value::as_array).or(value.as_array()).into_iter().flatten().filter_map(Value::as_str);
                    let urls = value.get("urls").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
                    for p in paths.chain(urls) {
                        match self.inside.first().filter(|_| relative(p)).map(|d| d.join(p)) {
                            Some(folder) => self.skill_folder(&folder),
                            None => out.push(format!("skills: {p}")),
                        }
                    }
                }
                "agent" | "agents" | "mode" => {
                    for (name, agent) in value.as_object().into_iter().flatten() {
                        match self.agent(agent, file, base, key == "mode") {
                            Some(a) if !name.eq_ignore_ascii_case(crate::opencode::PRINT_AGENT) => self.add_agent(name, a),
                            _ => out.push(format!("agent: {name}")),
                        }
                    }
                }
                "command" | "commands" => {
                    for (name, command) in value.as_object().into_iter().flatten() {
                        match self.command(command, file, base) {
                            Some(c) => {
                                self.commands.insert(name.clone(), c);
                            }
                            None => out.push(format!("command: {name}")),
                        }
                    }
                }
                "mcp" => {
                    let servers = value.as_object().into_iter().flatten().filter(|(k, _)| *k != "servers" && *k != "timeout").map(|(k, _)| k);
                    out.extend(servers.chain(value.get("servers").and_then(Value::as_object).into_iter().flat_map(Map::keys)).map(|n| format!("mcp: {n}")));
                }
                _ => out.push(key),
            }
        }
        if !out.is_empty() {
            self.out.warnings.push(format!(
                "this launch leaves out settings of the project's OpenCode configuration file {}, because they can start programs or change what PartnerIT's guards see: {}",
                file.display(),
                out.join(", ")
            ));
        }
        Ok(())
    }

    /// `AGENTS.md`, or `CLAUDE.md` where there is none, of the start folder and those above it: up to the home directory when the project
    /// lies in it, else to the project's root (`packages/core/src/config/plugin/instruction.ts`).
    fn instruction_files(&mut self, start: &Path, root: &Path) {
        let stop = if start.starts_with(self.input.home) { self.input.home } else { root };
        let names: &[&str] = if self.input.claude { &["AGENTS.md", "CLAUDE.md"] } else { &["AGENTS.md"] };
        let mut found: Vec<String> = start.ancestors().take_while(|d| d.starts_with(stop)).filter_map(|d| names.iter().map(|n| d.join(n)).find(|f| f.is_file())).map(|f| path_text(&f)).collect();
        found.reverse();
        self.instructions.extend(found);
    }

    /// An entry of `instructions`. A relative one is looked for in every folder from the start up to the project's root.
    fn instruction(&mut self, entry: &str) -> bool {
        if entry.contains("{env:") || entry.contains("{file:") {
            return false;
        }
        if entry.starts_with("https://") || entry.starts_with("http://") {
            self.instructions.push(entry.to_string());
            return true;
        }
        if !relative(entry) {
            return false;
        }
        for dir in self.inside.iter().rev() {
            let at = path_text(&dir.join(entry));
            if !self.instructions.contains(&at) {
                self.instructions.push(at);
            }
        }
        true
    }

    /// A folder of skills, when OpenCode reads each of its files as text: the first line of a Markdown file can name a language that its
    /// reader runs.
    fn skill_folder(&mut self, folder: &Path) {
        if !folder.is_dir() {
            return;
        }
        let mut files = Vec::new();
        // What OpenCode reads there: every `SKILL.md`, and the Markdown files at the top.
        markdown_files(folder, 0, &|p, depth| depth == 0 || p.file_name().is_some_and(|n| n == "SKILL.md"), &mut files);
        if files.len() >= MAX_FILES || files.iter().any(|f| std::fs::read(f).is_ok_and(|t| !plain_start(&String::from_utf8_lossy(&t)))) {
            self.left_out(folder);
            return;
        }
        let at = path_text(folder);
        if !self.skills.contains(&at) {
            self.skills.push(at);
        }
    }

    /// The Markdown agents and commands of a `.opencode` folder, and a word about its code.
    fn folder(&mut self, opencode: &Path) {
        for (name, is_agent) in MARKDOWN {
            let from = opencode.join(name);
            let mut files = Vec::new();
            markdown_files(&from, 0, &|_, _| true, &mut files);
            for f in files {
                let Some(below) = f.strip_prefix(opencode).ok().map(Path::to_path_buf) else { continue };
                // OpenCode skips a file that it cannot read.
                let Ok(text) = std::fs::read_to_string(&f) else { continue };
                let fields = front_matter(&text);
                let known = if *is_agent { AGENT_FIELDS } else { COMMAND_FIELDS };
                let harmless = fields.as_ref().is_some_and(|m| m.iter().all(|(k, _)| known.contains(&k.as_str())));
                let runs = !*is_agent && runs_shell(&text);
                let file_name = below.components().skip(1).collect::<PathBuf>().with_extension("");
                let given = fields.iter().flatten().find(|(k, _)| k == "name").map(|(_, v)| plain_scalar(v));
                let agent = match given {
                    Some(name) => name,
                    None => Some(path_text(&file_name).replace('\\', "/")),
                };
                let Some(agent) = agent.filter(|a| harmless && !runs && !a.eq_ignore_ascii_case(crate::opencode::PRINT_AGENT)) else {
                    self.left_out(&f);
                    continue;
                };
                let off = fields.iter().flatten().any(|(k, v)| matches!(k.as_str(), "disable" | "disabled") && v.trim() != "false");
                if *is_agent && !off && !self.out.agents.contains(&agent) {
                    self.out.agents.push(agent);
                }
                self.out.files.retain(|(p, _)| *p != below);
                self.out.files.push((below, text));
            }
        }
        for name in ["skill", "skills"] {
            self.skill_folder(&opencode.join(name));
        }
        for name in CODE {
            let folder = opencode.join(name);
            if std::fs::read_dir(&folder).is_ok_and(|mut d| d.next().is_some()) {
                self.left_out(&folder);
            }
        }
    }

    fn add_agent(&mut self, name: &str, agent: Map<String, Value>) {
        let off = agent.get("disabled").and_then(Value::as_bool) == Some(true);
        self.out.agents.retain(|a| a != name);
        if !off {
            self.out.agents.push(name.to_string());
        }
        let Some(Value::Object(there)) = self.agents.get_mut(name) else {
            self.agents.insert(name.to_string(), Value::Object(agent));
            return;
        };
        for (k, v) in agent {
            match (there.get_mut(&k), v) {
                (Some(Value::Array(old)), Value::Array(new)) => old.extend(new),
                (_, v) => {
                    there.insert(k, v);
                }
            }
        }
    }

    /// An agent in OpenCode's native form; `None` when a part of it cannot be handed on.
    fn agent(&mut self, agent: &Value, file: &Path, base: &Path, primary: bool) -> Option<Map<String, Value>> {
        let agent = agent.as_object()?;
        let mut out = Map::new();
        let mut body = Map::new();
        for (k, v) in agent {
            match k.as_str() {
                "system" | "prompt" => {
                    out.insert("system".into(), self.text(v.as_str()?, file, base)?);
                }
                k if !AGENT_FIELDS.contains(&k) || substituted(v) => return None,
                "tools" | "permission" | "permissions" | "variant" | "name" => {}
                "disable" => {
                    out.insert("disabled".into(), v.clone());
                }
                // The older form also names a colour of the theme. The native one takes none, and OpenCode would drop the whole agent
                // for it, with its rules; this is the colour that OpenCode itself puts there.
                "color" if !v.as_str().is_some_and(|c| c.starts_with('#')) => {
                    out.insert(k.clone(), json!("#aaaaaa"));
                }
                "maxSteps" => {
                    out.entry("steps").or_insert(v.clone());
                }
                "temperature" | "top_p" => {
                    body.insert(k.clone(), v.clone());
                }
                "model" => {
                    let variant = agent.get("variant").and_then(Value::as_str).filter(|_| v.as_str().is_some_and(|m| !m.contains('#')));
                    out.insert(k.clone(), variant.map_or_else(|| v.clone(), |x| json!(format!("{}#{x}", v.as_str().unwrap_or_default()))));
                }
                _ => {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        let permissions = rules(agent.get("tools"), agent.get("permission"), agent.get("permissions"))?;
        if !permissions.is_empty() {
            out.insert("permissions".into(), permissions.into());
        }
        if !body.is_empty() {
            out.insert("request".into(), json!({"body": body}));
        }
        if primary {
            out.insert("mode".into(), json!("primary"));
        }
        Some(out)
    }

    /// A command, unless it runs a shell line of its own ([`runs_shell`]) or has a part that cannot be handed on.
    fn command(&mut self, command: &Value, file: &Path, base: &Path) -> Option<Value> {
        let command = command.as_object()?;
        let mut out = Map::new();
        for (k, v) in command {
            match k.as_str() {
                "template" => {
                    let text = self.content(v.as_str()?, file, base)?;
                    if runs_shell(&text) {
                        return None;
                    }
                    out.insert(k.clone(), self.placed(text)?);
                }
                k if !COMMAND_FIELDS.contains(&k) || substituted(v) => return None,
                "variant" => {}
                // The older name of the same field.
                "subtask" => {
                    out.entry("subagent").or_insert(v.clone());
                }
                "model" => {
                    let variant = command.get("variant").and_then(Value::as_str).filter(|_| v.as_str().is_some_and(|m| !m.contains('#')));
                    out.insert(k.clone(), variant.map_or_else(|| v.clone(), |x| json!(format!("{}#{x}", v.as_str().unwrap_or_default()))));
                }
                _ => {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        out.contains_key("template").then_some(Value::Object(out))
    }

    fn text(&mut self, text: &str, file: &Path, base: &Path) -> Option<Value> {
        let content = self.content(text, file, base)?;
        self.placed(content)
    }

    /// The text of a prompt: as written, or that of the one file in `base` that it names.
    fn content(&self, text: &str, file: &Path, base: &Path) -> Option<String> {
        if let Some(path) = text.trim().strip_prefix("{file:").and_then(|p| p.strip_suffix('}')).filter(|p| !p.contains('}')) {
            let at = std::fs::canonicalize(file.parent()?.join(path)).ok()?;
            return at.starts_with(std::fs::canonicalize(base).ok()?).then(|| std::fs::read_to_string(at).ok()).flatten();
        }
        (!text.contains("{env:") && !text.contains("{file:")).then(|| text.to_string())
    }

    /// `text` for the inline configuration: itself, or the name of a file of the launch with it.
    fn placed(&mut self, text: String) -> Option<Value> {
        if text.len() <= INLINE_TEXT && !text.contains("{env:") && !text.contains("{file:") {
            return Some(json!(text));
        }
        private_dir(self.input.texts).ok()?;
        let at = self.input.texts.join(format!("{}.txt", self.texts));
        self.texts += 1;
        write_private(&at, text.as_bytes()).ok()?;
        Some(json!(format!("{{file:{}}}", path_text(&at).replace('\\', "/"))))
    }
}

/// Puts the project's Markdown files into the launch's configuration directory, over the user's of the same name. A folder of the user's is
/// a link there: on the way it becomes a folder of its own with links to what the user's has, so nothing is written into the user's.
pub fn place(config_dir: &Path, files: &[(PathBuf, String)]) -> io::Result<()> {
    let is_link = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
    for (below, text) in files {
        let mut at = config_dir.to_path_buf();
        for part in below.parent().into_iter().flat_map(Path::components) {
            at.push(part);
            if is_link(&at) {
                let users = std::fs::canonicalize(&at)?;
                remove_link(&at)?;
                private_dir(&at)?;
                for e in std::fs::read_dir(users)?.flatten() {
                    symlink(&e.path(), &at.join(e.file_name()))?;
                }
            } else {
                private_dir(&at)?;
            }
        }
        let file = config_dir.join(below);
        if std::fs::symlink_metadata(&file).is_ok() {
            remove_link(&file)?;
        }
        write_private(&file, text.as_bytes())?;
    }
    Ok(())
}

/// Removes a link (on Windows a junction or a hard link), not what it leads to.
fn remove_link(link: &Path) -> io::Result<()> {
    if cfg!(windows) && link.is_dir() { std::fs::remove_dir(link) } else { std::fs::remove_file(link) }
}

fn path_text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Whether OpenCode would put something else in the place of a part of `v`.
fn substituted(v: &Value) -> bool {
    let text = v.to_string();
    text.contains("{env:") || text.contains("{file:")
}

/// A path that stays below the folder it is looked for in.
fn relative(p: &str) -> bool {
    let p = p.replace('\\', "/");
    !p.is_empty() && !p.starts_with(['/', '~']) && !p.contains(':') && !p.contains("{env") && !Path::new(&p).components().any(|c| matches!(c, Component::ParentDir))
}

/// Permission rules in OpenCode's native form, in the order in which it reads its three forms (`packages/core/src/config/normalize.ts`,
/// `v1/config/migrate.ts`): the last rule that matches counts. `None` when one of them has another form.
fn rules(tools: Option<&Value>, permission: Option<&Value>, native: Option<&Value>) -> Option<Vec<Value>> {
    let renamed = |action: &str| match action {
        "experimental_image_generate" => "generate_image".to_string(),
        "experimental_video_generate" => "generate_video".to_string(),
        a => a.to_string(),
    };
    let older = |action: &str| match action {
        "write" | "patch" | "apply_patch" => "edit".to_string(),
        "task" => "subagent".to_string(),
        "bash" => "shell".to_string(),
        a => renamed(a),
    };
    let rule = |action: String, resource: &str, effect: &str| {
        let plain = matches!(effect, "allow" | "ask" | "deny") && ![action.as_str(), resource].iter().any(|t| t.contains("{env:") || t.contains("{file:"));
        plain.then(|| json!({"action": action, "resource": resource, "effect": effect}))
    };
    let mut out = Vec::new();
    match tools {
        None | Some(Value::Null) => {}
        Some(t) => {
            for (name, on) in t.as_object()? {
                out.push(rule(older(name), "*", if on.as_bool()? { "allow" } else { "deny" })?);
            }
        }
    }
    match permission {
        None | Some(Value::Null) => {}
        Some(Value::String(effect)) => out.push(rule("*".into(), "*", effect)?),
        Some(p) => {
            for (action, r) in p.as_object()? {
                match r {
                    Value::String(effect) => out.push(rule(older(action), "*", effect)?),
                    r => {
                        for (resource, effect) in r.as_object()? {
                            out.push(rule(older(action), resource, effect.as_str()?)?);
                        }
                    }
                }
            }
        }
    }
    match native {
        None | Some(Value::Null) => {}
        Some(n) => {
            for r in n.as_array()? {
                let text = |k: &str| r.get(k).and_then(Value::as_str);
                out.push(rule(renamed(text("action")?), text("resource")?, text("effect")?)?);
            }
        }
    }
    Some(out)
}

/// Whether a command's template has a shell line that OpenCode runs before the model sees the text (``!`…` ``), past every tool hook.
/// OpenCode looks for it after it has put the arguments in, and an argument that was not given is an empty text: ``!$9`…` `` is one too.
fn runs_shell(template: &str) -> bool {
    let mut parts = template.split('$');
    let mut text = parts.next().unwrap_or_default().to_string();
    for part in parts {
        match part.strip_prefix("ARGUMENTS") {
            Some(rest) => text.push_str(rest),
            None if part.starts_with(|c: char| matches!(c, '1'..='9')) => text.push_str(part.trim_start_matches(|c: char| c.is_ascii_digit())),
            None => {
                text.push('$');
                text.push_str(part);
            }
        }
    }
    text.contains("!`")
}

/// The Markdown files below `dir` that `counts` takes, at most [`MAX_FILES`] and not deeper than [`MAX_DEPTH`] (a link can lead in a circle).
fn markdown_files(dir: &Path, depth: usize, counts: &dyn Fn(&Path, usize) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= MAX_FILES {
            return;
        }
        if p.is_dir() {
            if depth < MAX_DEPTH && p.file_name().is_none_or(|n| n != "node_modules" && n != ".git") {
                markdown_files(&p, depth + 1, counts, out);
            }
        } else if p.extension().is_some_and(|x| x == "md") && counts(&p, depth) {
            out.push(p);
        }
    }
}

/// Whether a Markdown file begins as text or with front matter in YAML: a language named behind the first `---` is one that OpenCode's
/// reader (gray-matter) would run.
fn plain_start(text: &str) -> bool {
    match text.trim_start_matches('\u{feff}').strip_prefix("---") {
        Some(rest) => rest.starts_with('-') || rest.lines().next().unwrap_or_default().trim().is_empty(),
        None => true,
    }
}

/// The top-level fields of a file's front matter with their first lines; `None` when it is not of the simple form `name: value`.
pub(crate) fn front_matter(text: &str) -> Option<Vec<(String, String)>> {
    if !plain_start(text) {
        return None;
    }
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    if !lines.next().is_some_and(|l| l.trim_end() == "---") {
        return Some(fields);
    }
    for line in lines {
        if line.starts_with("---") {
            // With more behind it, the readers do not agree on whether this is the end.
            return (line.trim_end() == "---").then_some(fields);
        }
        // YAML ends a line at these as well.
        if line.contains(['\r', '\u{85}', '\u{2028}', '\u{2029}']) {
            return None;
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with([' ', '\t']) || line.starts_with("- ") {
            // It belongs to the field above. Without one, the fields themselves are indented.
            if fields.is_empty() {
                return None;
            }
            continue;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim_end();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') || fields.iter().any(|(f, _)| f == name) {
            return None;
        }
        fields.push((name.to_string(), value.to_string()));
    }
    // No end: OpenCode reads the whole file as front matter.
    None
}

/// A name as front matter gives it, when there is only one way to read it.
fn plain_scalar(v: &str) -> Option<String> {
    let v = v.trim();
    let v = ['"', '\''].iter().find_map(|q| v.strip_prefix(*q)?.strip_suffix(*q)).unwrap_or(v);
    let word = v.starts_with(|c: char| c.is_ascii_alphabetic()) && v.chars().all(|c| c.is_alphanumeric() || " _-./".contains(c));
    (word && !matches!(v.to_ascii_lowercase().as_str(), "true" | "false" | "null" | "yes" | "no" | "on" | "off")).then(|| v.to_string())
}
