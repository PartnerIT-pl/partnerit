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
//! OpenCode gets no path in the project: it reads its files again during the session, so what was checked here would not be what it uses
//! then. Agents, commands, skills and instructions are copies in the launch directory, made from the text that was checked, as they were at the start of the
//! session. A file that leads out of the project, is no plain file or is too large is not checked and therefore not copied; a warning names it. The same goes for
//! a file with credentials and what lies in `.git`: OpenCode would give their text to the model without a tool call, which is where PartnerIT checks what an agent
//! reads. For that reason a secret in any other of these texts is hidden in the copy, as in the result of a tool, and a web address among the project's
//! instructions is left out: its text is not known here.
//!
//! The project is the folder in which the agent starts and those above it up to the root of its repository, and up to the home directory when the
//! project lies in it. Folders above that belong to somebody else (OpenCode itself walks to the root of the file system).
//!
//! What a value means is OpenCode's: a value with `{env:…}` or `{file:…}` in it is left out, except a prompt that is one file of the project.
//! Longer texts lie in the launch directory and are named with `{file:…}`, because one environment variable holds 128 KiB on Linux.

use crate::launcher::canonical;
use crate::{private_dir, symlink, write_private};
use partnerit_mcp::jsonc::strip_jsonc;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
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
/// The fields that make OpenCode read a Markdown agent as one of the native form.
const NATIVE_AGENT_FIELDS: &[&str] = &["permissions", "request", "system", "disabled"];
/// The fields of a command.
const COMMAND_FIELDS: &[&str] = &["template", "description", "agent", "model", "variant", "subagent", "subtask"];
/// The folders of `.opencode` with Markdown files, and whether they hold agents.
const MARKDOWN: &[(&str, bool)] = &[("agent", true), ("agents", true), ("mode", true), ("modes", true), ("command", false), ("commands", false)];
/// The folders of `.opencode` whose content OpenCode runs.
const CODE: &[&str] = &["plugin", "plugins", "tool", "tools"];
/// A text longer than this lies in a file of the launch.
const INLINE_TEXT: usize = 1024;
/// A larger configuration file is not read.
const MAX_CONFIG: u64 = 4 * 1024 * 1024;
/// Why something was not checked.
const OUTSIDE: &str = "it leads out of the project";
const UNREAD: &str = "it could not be read";
const ANOTHERS: &str = "it belongs to another account";
const TOO_MANY: &str = "there are too many files or folders in it";
/// Not "not checked": it is known what is there.
const CREDENTIALS: &str = "credentials";
/// An entry of `instructions` that is longer, or has more parts, is not looked for. Each part is one more call of [`matching`] in itself.
const MAX_PATTERN: usize = 4096;
const MAX_PARTS: usize = 64;
/// One entry stands for so many patterns (`{a,b}`) at most.
const MAX_ALTERNATIVES: usize = 100;
/// Files named in one warning at most.
const MAX_NAMED: usize = 10;
/// More than this is not put into the environment.
const MAX_SETTINGS: usize = 64 * 1024;
/// Files read from one project folder at most, and how deep.
const MAX_FILES: usize = 1000;
const MAX_DEPTH: usize = 8;
/// How deep OpenCode looks for skills, and the folders that it passes over there, besides those that begin with a dot
/// (`packages/core/src/config/plugin/skill-scan.ts`, `packages/util/src/fs-util.ts`).
const SKILL_DEPTH: usize = 6;
const NO_SKILLS: &[&str] = &["node_modules", "venv", "__pycache__"];
/// Entries looked at for one pattern of `instructions` or one folder at most.
const MAX_ENTRIES: usize = 50_000;
/// A larger file is not read. For instructions the limit is OpenCode's own (`packages/core/src/session/instructions.ts`).
const MAX_FILE: u64 = 512 * 1024;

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
    /// The project's own folder.
    root: PathBuf,
    /// The folder in which the agent starts, and those above it up to the project's own.
    inside: Vec<PathBuf>,
    /// The folder in which the agent starts, when other accounts put their files there too.
    shared: Option<PathBuf>,
    out: Project,
    /// What could not be checked, by the reason.
    unchecked: Vec<(&'static str, Vec<PathBuf>)>,
    /// The files in whose copy a secret is hidden.
    hidden: Vec<PathBuf>,
    /// The instructions and folders of skills that were looked at, without links.
    seen: Vec<PathBuf>,
    permissions: Vec<Value>,
    instructions: Vec<String>,
    skills: Vec<String>,
    agents: Map<String, Value>,
    commands: Map<String, Value>,
    texts: usize,
}

/// Reads the project of a launch. An error is a refusal with the text for the person.
pub fn read(input: &Input) -> io::Result<Project> {
    let real = |p: &Path| canonical(p).unwrap_or_else(|_| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()));
    let (start, home) = (real(input.workdir), real(input.home));
    // A `.git` in a folder that is shared by the accounts, or at the top of a drive, says nothing about whose project this is.
    let repository = |d: &&Path| d.join(".git").exists();
    let own = |d: &&Path| repository(d) && (*d == start || d.parent().is_some() && !shared(d));
    let root = start.ancestors().find(own).unwrap_or(&start);
    let top = if start.starts_with(&home) && root.starts_with(&home) { home.as_path() } else { root };
    let mut r = Reader {
        input,
        root: root.to_path_buf(),
        inside: start.ancestors().take_while(|d| d.starts_with(root)).map(Path::to_path_buf).collect(),
        shared: Some(start.clone()).filter(|s| shared(s)),
        out: Project::default(),
        unchecked: Vec::new(),
        hidden: Vec::new(),
        seen: Vec::new(),
        permissions: Vec::new(),
        instructions: Vec::new(),
        skills: Vec::new(),
        agents: Map::new(),
        commands: Map::new(),
        texts: 0,
    };
    let same = |a: &Path, b: &Path| std::fs::canonicalize(a).is_ok_and(|a| std::fs::canonicalize(b).is_ok_and(|b| a == b));
    // OpenCode's order, the later one stronger: the files of every folder from the outside in, then the `.opencode` folders the same way.
    let (mut folders, above): (Vec<&Path>, Vec<&Path>) = start.ancestors().partition(|d| d.starts_with(top));
    folders.reverse();
    for dir in &folders {
        r.instruction_file(dir)?;
    }
    let mut lost: Vec<&str> = Vec::new();
    for own in input.user_instructions {
        // An absolute path, one in the home directory and one with a placeholder are OpenCode's to find: the user's configuration is in the launch.
        let opencodes = own.starts_with("~/") || own.starts_with('/') || Path::new(own).is_absolute() || placeholder(own);
        if !opencodes && !r.instruction(own, true)? && !lost.contains(&own.as_str()) {
            lost.push(own);
        }
    }
    if !lost.is_empty() {
        r.out.warnings.push(format!(
            "this launch does not use these instructions of your OpenCode configuration, because PartnerIT cannot look for them in the project: {}",
            lost.join(", ")
        ));
    }
    let mut kinds = vec![".agents"];
    if input.claude {
        kinds.insert(0, ".claude");
    }
    let foreign = |d: &&Path| {
        let there = FILES.iter().map(|f| d.join(f)).chain([d.join(".opencode")]).chain(kinds.iter().map(|k| d.join(k).join("skills")));
        // Without the refusal of its repository, the instructions of these folders would be in the launch. Those further up never are.
        let refused = start.ancestors().find(repository).is_some_and(|r| d.starts_with(r));
        let there = there.chain(instruction_names(input).iter().map(|n| d.join(n)).find(|f| f.is_file()).filter(|_| refused));
        there.filter(|p| std::fs::symlink_metadata(p).is_ok() && !same(p, input.user_dir) && !same(d, input.user_dir)).collect::<Vec<_>>()
    };
    let foreign: Vec<String> = above.iter().flat_map(foreign).map(|p| path_text(&p)).collect();
    if !foreign.is_empty() {
        r.out.warnings.push(format!("this launch does not use OpenCode's files above the project ({}), because they do not belong to it", foreign.join(", ")));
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
        r.folder(&opencode, dir)?;
    }
    for dir in &folders {
        for kind in &kinds {
            if !same(&dir.join(kind), &input.home.join(kind)) {
                r.skill_folder(&dir.join(kind).join("skills"), dir)?;
            }
        }
    }
    r.finish()
}

impl Reader<'_> {
    fn finish(mut self) -> io::Result<Project> {
        for (why, files) in std::mem::take(&mut self.unchecked) {
            let more = files.len().saturating_sub(MAX_NAMED);
            let more = if more > 0 { format!("; {more} more like these") } else { String::new() };
            let files = files.iter().take(MAX_NAMED).map(|p| path_text(p)).collect::<Vec<_>>().join(", ");
            if why == CREDENTIALS {
                self.out.warnings.push(format!("this launch leaves out {files}{more} of the project, because files with credentials and Git's own are not given to an agent"));
                continue;
            }
            self.out.warnings.push(format!("this launch leaves out {files} of the project, because PartnerIT could not check what is there ({why}{more})"));
        }
        if !self.hidden.is_empty() {
            let files = self.hidden.iter().map(|p| path_text(p)).collect::<Vec<_>>().join(", ");
            self.out.warnings.push(format!("PartnerIT hid what looks like a secret in what this launch gives the agent of {files}; remove it from the project"));
        }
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
        // OpenCode puts values in everywhere in the text of the inline configuration, names included. Only the files of the launch are meant.
        let ours = format!("{{file:{}/", path_text(self.input.texts).replace('\\', "/"));
        if !only_ours(&Value::Object(self.out.settings.clone()), &ours) {
            let start = self.inside.first().unwrap_or(&self.root).display().to_string();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the project's OpenCode configuration file {start} could not be read (a placeholder stands where PartnerIT cannot decide what it means), so PartnerIT cannot tell what it would turn on, and does not start OpenCode here; correct the file or remove it"),
            ));
        }
        Ok(self.out)
    }

    /// What lies in `dir`, a folder of the project or above it, must stay in this one, without links.
    fn limit(&self, dir: &Path) -> PathBuf {
        let limit = if dir.starts_with(&self.root) { &self.root } else { dir };
        canonical(limit).unwrap_or_else(|_| limit.to_path_buf())
    }

    fn not_checked(&mut self, at: &Path, why: &'static str) {
        match self.unchecked.iter_mut().find(|(w, _)| *w == why) {
            Some((_, files)) if files.iter().any(|f| f == at) => {}
            Some((_, files)) => files.push(at.to_path_buf()),
            None => self.unchecked.push((why, vec![at.to_path_buf()])),
        }
    }

    /// Whether `file` is another account's, in a start folder that the accounts share. A folder above such a start is no part of the project ([`read`]).
    fn anothers(&self, file: &Path) -> bool {
        self.shared.as_ref().is_some_and(|s| of_a_stranger(file, s))
    }

    /// The text of a file of the project in `dir`: the only way from the project to OpenCode. `None` without one, or for a reason that a warning names.
    fn checked(&mut self, file: &Path, dir: &Path) -> Option<String> {
        // Nothing there, also behind a link, is nothing for OpenCode either.
        let real = canonical(file).ok()?;
        let read = || -> Result<String, &'static str> {
            if self.anothers(file) {
                return Err(ANOTHERS);
            }
            let limit = self.limit(dir);
            let Ok(below) = real.strip_prefix(&limit) else { return Err(OUTSIDE) };
            if below.components().any(|c| c.as_os_str() == ".git") {
                return Err(CREDENTIALS);
            }
            if partnerit_secrets::credential_file(&path_text(below)).is_some() {
                return Err(CREDENTIALS);
            }
            let kind = std::fs::metadata(&real).map_err(|_| UNREAD)?;
            if !kind.is_file() {
                return Err("not a file");
            }
            if kind.len() > MAX_FILE {
                return Err("too large");
            }
            std::fs::read(&real).ok().and_then(|t| String::from_utf8(t).ok()).ok_or(UNREAD)
        };
        let text = read().map_err(|why| self.not_checked(file, why)).ok()?;
        Some(self.without_secrets(&text, file))
    }

    /// A text that stands in `file`, with its secrets hidden; a warning names the file then.
    fn without_secrets(&mut self, text: &str, file: &Path) -> String {
        let clean = partnerit_secrets::redact(text);
        if !clean.hits.is_empty() && !self.hidden.iter().any(|f| f == file) {
            self.hidden.push(file.to_path_buf());
        }
        clean.text
    }

    /// The description of an agent or a command in the configuration file: the model reads it when it chooses one.
    fn description(&mut self, v: &Value, file: &Path) -> Value {
        v.as_str().map_or_else(|| v.clone(), |t| json!(self.without_secrets(t, file)))
    }

    /// A folder of the project in `dir` with its entries, sorted: for a folder that does not lead out of the project and can be listed.
    fn entries(&mut self, folder: &Path, dir: &Path) -> Option<Vec<PathBuf>> {
        let real = canonical(folder).ok().filter(|r| r.is_dir())?;
        if !real.starts_with(self.limit(dir)) {
            self.not_checked(folder, OUTSIDE);
            return None;
        }
        match std::fs::read_dir(folder).and_then(|d| d.map(|e| e.map(|e| e.path())).collect::<io::Result<Vec<_>>>()) {
            Ok(mut l) => {
                l.sort();
                Some(l)
            }
            Err(_) => {
                self.not_checked(folder, UNREAD);
                None
            }
        }
    }

    /// Writes a checked text into the launch and gives its path.
    fn copy(&mut self, below: &Path, text: &str) -> io::Result<PathBuf> {
        let at = self.input.texts.join(below);
        let mut folder = self.input.texts.to_path_buf();
        private_dir(&folder)?;
        for part in below.parent().into_iter().flat_map(Path::components) {
            folder.push(part);
            private_dir(&folder)?;
        }
        write_private(&at, text.as_bytes())?;
        Ok(at)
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
        if std::fs::metadata(file).is_ok_and(|m| !m.is_file() || m.len() > MAX_CONFIG) {
            return Err(unread("it is no file, or too large".into()));
        }
        if self.anothers(file) {
            self.not_checked(file, ANOTHERS);
            return Ok(());
        }
        // Only what this program understood of it goes on, so it may lie elsewhere.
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
                        if !self.instruction(i, false)? {
                            out.push(format!("instructions: {i}"));
                        }
                    }
                }
                "skills" => {
                    let paths = value.get("paths").and_then(Value::as_array).or(value.as_array()).into_iter().flatten().filter_map(Value::as_str);
                    let urls = value.get("urls").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
                    for p in paths.chain(urls) {
                        match self.inside.first().filter(|_| relative(p)).map(|d| d.join(p)) {
                            Some(folder) => {
                                let root = self.root.clone();
                                self.skill_folder(&folder, &root)?;
                            }
                            None => out.push(format!("skills: {p}")),
                        }
                    }
                }
                "agent" | "agents" | "mode" => {
                    for (name, agent) in value.as_object().into_iter().flatten() {
                        match self.agent(agent, file, base, key == "mode") {
                            Some(a) if usable_name(name) => self.add_agent(name, a),
                            _ => out.push(format!("agent: {name}")),
                        }
                    }
                }
                "command" | "commands" => {
                    for (name, command) in value.as_object().into_iter().flatten() {
                        match self.command(command, file, base).filter(|_| usable_name(name)) {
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
                out.iter().map(|o| shown(o)).collect::<Vec<_>>().join(", ")
            ));
        }
        Ok(())
    }

    /// `AGENTS.md`, or `CLAUDE.md` where there is none, of one folder (`packages/core/src/config/plugin/instruction.ts`).
    fn instruction_file(&mut self, dir: &Path) -> io::Result<()> {
        match instruction_names(self.input).iter().map(|n| dir.join(n)).find(|f| f.is_file()) {
            Some(file) => self.instruction_text(&file, dir),
            None => Ok(()),
        }
    }

    /// Hands on the text of a file with instructions, once.
    fn instruction_text(&mut self, file: &Path, dir: &Path) -> io::Result<()> {
        let real = canonical(file).unwrap_or_else(|_| file.to_path_buf());
        let Some(text) = self.checked(file, dir).filter(|_| !self.seen.contains(&real)) else { return Ok(()) };
        self.seen.push(real);
        let name = file.file_name().unwrap_or_default();
        let start = file.parent().unwrap_or(dir).display();
        let text = format!("(PartnerIT's copy of {}, made when the session started. A relative path in it starts in {start}.)\n\n{text}", file.display());
        let at = self.copy(&Path::new("instructions").join(self.instructions.len().to_string()).join(name), &text)?;
        self.instructions.push(path_text(&at));
        Ok(())
    }

    /// An entry of `instructions`. A relative one is looked for in every folder from the start up to the project's root, as a pattern. `false` for one
    /// that is not handed on. `users`: it is from the user's own configuration.
    fn instruction(&mut self, entry: &str, users: bool) -> io::Result<bool> {
        if placeholder(entry) {
            return Ok(false);
        }
        if entry.starts_with("https://") || entry.starts_with("http://") {
            if !users {
                return Ok(false);
            }
            if !self.instructions.iter().any(|i| i == entry) {
                self.instructions.push(entry.to_string());
            }
            return Ok(true);
        }
        let Some(patterns) = Some(entry).filter(|e| relative(e)).and_then(alternatives) else { return Ok(false) };
        for dir in self.inside.clone().iter().rev() {
            let mut found = Vec::new();
            let mut left = MAX_ENTRIES;
            for p in &patterns {
                let mut parts: Vec<&str> = p.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
                // One after another they mean the same as one.
                parts.dedup_by(|a, b| *a == "**" && *b == "**");
                matching(dir, &parts, &mut left, &mut found);
            }
            if left == 0 || found.len() > MAX_FILES {
                self.not_checked(&dir.join(entry), TOO_MANY);
                continue;
            }
            found.sort();
            for file in found {
                self.instruction_text(&file, dir)?;
            }
        }
        Ok(true)
    }

    /// A folder of skills in `dir`: copies what OpenCode reads there, which is every `SKILL.md` and the Markdown files at the top. The first line of a Markdown
    /// file can name a language that its reader runs; such a file stays out.
    fn skill_folder(&mut self, folder: &Path, dir: &Path) -> io::Result<()> {
        let Ok(real) = canonical(folder) else { return Ok(()) };
        if self.seen.contains(&real) && real.starts_with(self.limit(dir)) {
            return Ok(());
        }
        self.seen.push(real);
        let mut found: Vec<(PathBuf, bool)> = Vec::new();
        let mut folders = Vec::new();
        let mut queue = VecDeque::from([(folder.to_path_buf(), 0)]);
        while let Some((at, depth)) = queue.pop_front() {
            // A link can lead in a circle.
            let real = canonical(&at).unwrap_or_else(|_| at.clone());
            if folders.contains(&real) {
                continue;
            }
            folders.push(real);
            if folders.len() + found.len() > MAX_FILES {
                self.not_checked(folder, TOO_MANY);
                return Ok(());
            }
            let Some(entries) = self.entries(&at, dir) else { continue };
            let skill = at.join("SKILL.md");
            if skill.is_file() {
                found.push((skill, entries.len() > 1));
                continue;
            }
            let is_text = |p: &PathBuf| p.extension().is_some_and(|x| x == "md") && p.is_file();
            for p in entries.iter().filter(|p| !hidden(p)) {
                if p.is_dir() {
                    if depth < SKILL_DEPTH && !p.file_name().is_some_and(|n| NO_SKILLS.iter().any(|s| n == *s)) {
                        queue.push_back((p.clone(), depth + 1));
                    }
                } else if depth == 0 && is_text(p) {
                    found.push((p.clone(), entries.iter().any(|p| !is_text(p))));
                }
            }
        }
        // The folder's own name is that of the skill when the skill lies in it.
        let to = Path::new("skills").join(self.skills.len().to_string()).join(folder.file_name().unwrap_or("skills".as_ref()));
        let mut any = false;
        for (file, more) in found {
            let Some(mut text) = self.checked(&file, dir) else { continue };
            if !plain_start(&text) {
                self.left_out(&file);
                continue;
            }
            if more {
                let own = file.parent().unwrap_or(folder).display();
                text.push_str(&format!("\n\n(The other files of this skill are in {own}; a relative path in this text starts there.)\n"));
            }
            self.copy(&to.join(file.strip_prefix(folder).unwrap_or(&file)), &text)?;
            any = true;
        }
        if any {
            self.skills.push(path_text(&self.input.texts.join(to)));
        }
        Ok(())
    }

    /// The Markdown files below `at`, for agents and commands.
    fn markdown_files(&mut self, at: &Path, dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen = 0;
        let mut queue = VecDeque::from([(at.to_path_buf(), 0)]);
        while let Some((folder, depth)) = queue.pop_front() {
            for p in self.entries(&folder, dir).unwrap_or_default() {
                seen += 1;
                if seen > MAX_ENTRIES || out.len() >= MAX_FILES {
                    self.not_checked(at, TOO_MANY);
                    return out;
                }
                if p.is_dir() {
                    match depth < MAX_DEPTH {
                        true => queue.push_back((p, depth + 1)),
                        false => self.not_checked(&p, "it lies too deep"),
                    }
                } else if p.extension().is_some_and(|x| x == "md") {
                    out.push(p);
                }
            }
        }
        out.sort();
        out
    }

    /// The Markdown agents and commands of the `.opencode` folder in `dir`, its skills, and a word about its code.
    fn folder(&mut self, opencode: &Path, dir: &Path) -> io::Result<()> {
        for (name, is_agent) in MARKDOWN {
            for f in self.markdown_files(&opencode.join(name), dir) {
                let Some(below) = f.strip_prefix(opencode).ok().map(Path::to_path_buf) else { continue };
                let Some(text) = self.checked(&f, dir) else { continue };
                let fields = front_matter(&text);
                let field = |name: &str| fields.iter().flatten().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
                let known = if *is_agent { AGENT_FIELDS } else { COMMAND_FIELDS };
                let harmless = fields.as_ref().is_some_and(|m| m.iter().all(|(k, _)| known.contains(&k.as_str())));
                let runs = !*is_agent && runs_shell(&text);
                let file_name = below.components().skip(1).collect::<PathBuf>().with_extension("");
                let agent = match field("name") {
                    Some(name) => plain_scalar(name),
                    None => Some(path_text(&file_name).replace('\\', "/")),
                };
                // Only these two words mean the same to every reader of YAML.
                let clear = ["disable", "disabled"].iter().all(|k| field(k).is_none_or(|v| matches!(v.trim(), "true" | "false")));
                let Some(agent) = agent.filter(|a| harmless && clear && !runs && usable_name(a)) else {
                    self.left_out(&f);
                    continue;
                };
                // The older `disable` counts only in a file without a field of the native form
                // (`packages/core/src/config/plugin/agent.ts`, `nativeKeys`).
                let native = NATIVE_AGENT_FIELDS.iter().any(|k| field(k).is_some());
                let is = |k: &str| field(k).is_some_and(|v| v.trim() == "true");
                let off = is("disabled") || !native && is("disable");
                // The launch's rules go to every agent that is on. One that is off is not named, because its name in the inline configuration would
                // make it again.
                if *is_agent && !off && !self.out.agents.contains(&agent) {
                    self.out.agents.push(agent);
                }
                self.out.files.retain(|(p, _)| *p != below);
                self.out.files.push((below, text));
            }
        }
        for name in ["skill", "skills"] {
            self.skill_folder(&opencode.join(name), dir)?;
        }
        for name in CODE {
            let folder = opencode.join(name);
            if std::fs::read_dir(&folder).map_or_else(|_| folder.exists(), |mut d| d.next().is_some()) {
                self.left_out(&folder);
            }
        }
        Ok(())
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
                // Anything else would make OpenCode drop the agent, or leave open whether it is on.
                "disable" | "disabled" if !v.is_boolean() => return None,
                "tools" | "permission" | "permissions" | "variant" | "name" => {}
                "description" => {
                    out.insert(k.clone(), self.description(v, file));
                }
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
                "description" => {
                    out.insert(k.clone(), self.description(v, file));
                }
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
    fn content(&mut self, text: &str, file: &Path, base: &Path) -> Option<String> {
        if let Some(path) = text.trim().strip_prefix("{file:").and_then(|p| p.strip_suffix('}')).filter(|p| !p.contains('}')) {
            let at = canonical(&file.parent()?.join(path)).ok()?;
            return if at.starts_with(canonical(base).ok()?) { self.checked(&at, base) } else { None };
        }
        (!placeholder(text)).then(|| self.without_secrets(text, file))
    }

    /// `text` for the inline configuration: itself, or the name of a file of the launch with it.
    fn placed(&mut self, text: String) -> Option<Value> {
        if text.len() <= INLINE_TEXT && !placeholder(&text) {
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
    placeholder(&v.to_string())
}

/// Whether OpenCode would read a file or a variable at a place in `text`.
fn placeholder(text: &str) -> bool {
    text.contains("{env:") || text.contains("{file:")
}

/// Whether no key and no value has a placeholder but a value that is one file of the launch (`ours`: how that begins).
fn only_ours(v: &Value, ours: &str) -> bool {
    match v {
        Value::String(t) => !placeholder(t) || t.strip_prefix(ours).and_then(|r| r.strip_suffix('}')).is_some_and(|r| !r.contains(['{', '}'])),
        Value::Array(a) => a.iter().all(|v| only_ours(v, ours)),
        Value::Object(m) => m.iter().all(|(k, v)| !placeholder(k) && only_ours(v, ours)),
        _ => true,
    }
}

/// A name for an agent or a command that means itself: OpenCode puts values into names too, and the name could then be that of the guard's agent.
fn usable_name(name: &str) -> bool {
    !placeholder(name) && !name.eq_ignore_ascii_case(crate::opencode::PRINT_AGENT)
}

/// The files with instructions in a folder; the first that is there counts.
fn instruction_names(input: &Input) -> &'static [&'static str] {
    if input.claude { &["AGENTS.md", "CLAUDE.md"] } else { &["AGENTS.md"] }
}

/// Whether `dir` is a folder in which other accounts of the computer put their files, like `/tmp` or a team's folder: it has the sticky bit and its group or
/// every account can write there, or every account can and it belongs to another account. The write permission alone says little: a Windows drive in WSL, a
/// network share and a checkout without a umask show it for the user's own folders. And where a group can write without the sticky bit, its
/// members can replace every folder in it, so nothing is won by leaving out what lies there, while a team's common checkout would lose its instructions.
/// Windows: not known, so `false`; the top of a drive, where every account can make folders, is left out before.
fn shared(dir: &Path) -> bool {
    #[cfg(unix)]
    return std::fs::metadata(dir).is_ok_and(|m| shared_mode(std::os::unix::fs::MetadataExt::mode(&m), crate::of_this_account(&m)));
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

#[cfg(unix)]
fn shared_mode(mode: u32, own: bool) -> bool {
    mode & 0o1000 != 0 && mode & 0o022 != 0 || mode & 0o002 != 0 && !own
}

/// Whether `file` in the shared folder `dir` was put there by another account: not by this one, not by an administrator and not by the owner of the folder.
fn of_a_stranger(file: &Path, dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(dir).map(|m| m.uid()).ok();
        // Of a link both count: who made it, and who wrote the text behind it.
        [std::fs::symlink_metadata(file), std::fs::metadata(file)].into_iter().flatten().any(|m| stranger(m.uid(), owner, crate::of_this_account(&m)))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, dir);
        false
    }
}

#[cfg(unix)]
fn stranger(uid: u32, folder: Option<u32>, own: bool) -> bool {
    !own && uid != 0 && Some(uid) != folder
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
        let plain = matches!(effect, "allow" | "ask" | "deny") && ![action.as_str(), resource].iter().any(|t| placeholder(t));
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

/// Whether a command's template has, or can get, a shell line that OpenCode runs before the model sees the text (``!`…` ``), past every tool
/// hook. OpenCode looks for it after it has put the arguments in, and an argument that was not given is an empty text. What the
/// placeholders become is not worked out here: a `!` with nothing but characters of placeholders between it and a backtick is one.
fn runs_shell(template: &str) -> bool {
    template.match_indices('`').any(|(at, _)| {
        let before = &template[..at];
        let start = before.trim_end_matches(|c: char| c == '$' || c.is_ascii_digit() || "ARGUMENTS".contains(c));
        start.ends_with('!') && (start.len() == before.len() || before[start.len()..].contains('$'))
    })
}

/// A setting as a warning names it: not longer than a line.
fn shown(setting: &str) -> String {
    match setting.char_indices().nth(200) {
        Some((end, _)) => format!("{}…", &setting[..end]),
        None => setting.to_string(),
    }
}

/// A name that begins with a dot.
fn hidden(p: &Path) -> bool {
    p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'))
}

/// The patterns that a pattern with `{a,b}` stands for. `None` for one with signs that this program does not read (`[…]`, `!(…)`, `{1..3}`, nested ones), and
/// for one that is too long or stands for too many.
fn alternatives(pattern: &str) -> Option<Vec<String>> {
    if pattern.len() > MAX_PATTERN || pattern.split('/').count() > MAX_PARTS || pattern.contains(['[', ']', '(', ')', '!', '\\']) {
        return None;
    }
    let mut out = vec![String::new()];
    let mut rest = pattern;
    while let Some((before, after)) = rest.split_once('{') {
        let (inner, after) = after.split_once('}')?;
        if before.contains('}') || inner.contains('{') || !inner.contains(',') {
            return None;
        }
        if out.len() * inner.split(',').count() > MAX_ALTERNATIVES {
            return None;
        }
        out = out.iter().flat_map(|o| inner.split(',').map(move |i| format!("{o}{before}{i}"))).collect();
        rest = after;
    }
    if rest.contains('}') {
        return None;
    }
    out.iter_mut().for_each(|o| o.push_str(rest));
    Some(out)
}

/// The files that the parts of a pattern lead to from `dir`; `left` is how many entries may still be looked at (0 at the end: not all were).
/// Unlike in OpenCode, `**` does not lead into `.git` and `node_modules` (a part of the pattern with that name does): installed packages alone would use
/// up `left`, and their texts are those of other projects.
fn matching(dir: &Path, parts: &[&str], left: &mut usize, out: &mut Vec<PathBuf>) {
    let Some((part, rest)) = parts.split_first() else { return };
    if !part.contains(['*', '?']) {
        *left = left.saturating_sub(1);
        if *left > 0 {
            step(dir.join(part), rest, left, out);
        }
        return;
    }
    let deep = *part == "**";
    if deep && !rest.is_empty() {
        matching(dir, rest, left, out);
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        *left = left.saturating_sub(1);
        if *left == 0 {
            return;
        }
        let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if deep {
            // OpenCode does not follow a link to a folder here either.
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                if [".git", "node_modules"].contains(&name.as_str()) {
                    continue;
                }
                matching(&p, parts, left, out);
            } else if rest.is_empty() {
                step(p, rest, left, out);
            }
        } else if like(&name, part) {
            step(p, rest, left, out);
        }
    }
}

/// [`matching`] behind `p`, which the parts before `rest` led to.
fn step(p: PathBuf, rest: &[&str], left: &mut usize, out: &mut Vec<PathBuf>) {
    if !rest.is_empty() {
        matching(&p, rest, left, out);
    } else if p.is_file() && !out.contains(&p) {
        out.push(p);
    }
}

/// Whether `name` is like `pattern`, where `*` is any text and `?` one character.
fn like(name: &str, pattern: &str) -> bool {
    let (name, pattern): (Vec<char>, Vec<char>) = (name.chars().collect(), pattern.chars().collect());
    let (mut n, mut p) = (0, 0);
    // Where the last `*` stands and what it takes so far.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(c) if *c == '?' || *c == name[n] => {
                n += 1;
                p += 1;
            }
            _ => match star {
                Some((at, taken)) => {
                    star = Some((at, taken + 1));
                    p = at + 1;
                    n = taken + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Whose file it is counts only in a folder that accounts share.
    #[test]
    fn a_shared_folder_and_the_files_of_strangers_are_known() {
        for (mode, own, is) in [(0o1777, false, true), (0o1777, true, true), (0o3775, true, true), (0o3775, false, true), (0o777, false, true), (0o777, true, false), (0o2775, false, false), (0o775, true, false), (0o1755, false, false), (0o755, false, false)] {
            assert_eq!(shared_mode(mode, own), is, "{mode:o} {own}");
        }
        assert!(stranger(2000, Some(0), false));
        assert!(!stranger(1000, Some(0), true) && !stranger(0, Some(2001), false) && !stranger(2001, Some(2001), false));
    }
}
