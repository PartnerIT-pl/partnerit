//! Where Antigravity CLI finds hooks, MCP servers, plugins and agents (design `agent-clis-antigravity.md`, section of the same
//! name; every rule was seen with agy 1.6.3 unless it says otherwise).
//!
//! One reader for every use: the names a print launch switches off, the trust decision, the refusals, the warnings and the files
//! that an agent's file tools must not write. When in doubt an item is listed: too much costs a question, too little a guard.

use crate::jsonc::parse_exact;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// The folders of a project (and of each of its levels) that agy reads. All of them load at the same time.
pub const FOLDERS: [&str; 4] = [".agents", ".agent", "_agents", "_agent"];
/// The files that make a folder a plugin.
const PLUGIN_FILES: [&str; 4] = ["plugin.json", "Plugin.json", ".antigravity-plugin/plugin.json", ".gemini-plugin/plugin.json"];
/// The first parts of the paths of [`PLUGIN_FILES`], in small letters.
const PLUGIN_PARTS: &[&str] = &["plugin.json", ".antigravity-plugin", ".gemini-plugin"];
/// Files of such a folder that decide which guards run.
const GUARDS: [&str; 4] = ["hooks.json", "mcp_config.json", "agents.json", "plugins.json"];
/// A larger file is not read; it counts as unreadable.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// How many manifests one after another may name each other, and how many manifests and places in them are looked at. A link can make a manifest
/// name itself by an ever longer path. One behind these limits counts as unreadable.
const MAX_INHERITED: usize = 16;
const MAX_PLACES: usize = 10_000;

/// A `hooks.json` with the names of its groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookFile {
    pub path: PathBuf,
    pub groups: Vec<String>,
}

/// A file that defines an agent type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentFile {
    pub path: PathBuf,
    pub name: String,
    /// `inheritCustomizations` is something other than `true`: its commands run without any hook.
    pub unhooked: bool,
}

/// What a project, or the person, brings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovered {
    pub hooks: Vec<HookFile>,
    /// Names of MCP servers, as agy names them (`<plugin>_<server>` for one of a plugin).
    pub mcp: BTreeSet<String>,
    /// The folders of the plugins.
    pub plugins: Vec<PathBuf>,
    pub agents: Vec<AgentFile>,
    /// The folders of [`FOLDERS`] that exist.
    pub folders: Vec<PathBuf>,
    /// Every manifest that was read, and every path that a manifest names, also one that does not exist yet.
    pub named: Vec<PathBuf>,
    /// Every MCP file. They are kept apart because a launch replaces the servers in them, whatever the person answers about trust.
    pub mcp_files: Vec<PathBuf>,
    /// Files and folders that could not be read or are not JSON: nobody knows what they bring.
    pub unreadable: Vec<PathBuf>,
    /// The manifests and the places in them that were looked at so far; 0 in a finished one, so that two of them can be compared.
    looked_at: usize,
    /// The manifests that were read, each with its kind and the places a relative path in it starts at; empty in a finished one. Not `named`: that also
    /// holds what a manifest names, and a path that was named as something else must still be read as the manifest it is.
    read: Vec<(PathBuf, bool, Vec<PathBuf>)>,
}

impl Discovered {
    /// Nothing that agy would turn on. A folder with only rules or skills counts as something: the person decides about it.
    pub fn is_empty(&self) -> bool {
        self == &Discovered::default()
    }

    /// Whether `path` is one of the files that were found, or lies where one of them would be looked for.
    fn holds(&self, path: &Path) -> bool {
        let ways = |p: &Path| [Some(p.to_path_buf()), std::fs::canonicalize(p).ok()].into_iter().flatten().collect::<Vec<_>>();
        let is = |p: &Path| ways(p).iter().any(|p| p == path);
        let below = |p: &Path| ways(p).iter().filter_map(|p| path.strip_prefix(p).ok().map(Path::to_path_buf)).find(|r| r.components().next().is_some());
        // A folder that a manifest names holds items one level deep: agents (`x.md`, `x/agent.md`) or plugins.
        let new_item = |p: &Path| {
            below(p).is_some_and(|rest| {
                let inner: PathBuf = rest.components().skip(1).collect();
                let agent = match inner.components().count() {
                    0 => rest.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")),
                    _ => inner.as_os_str().eq_ignore_ascii_case("agent.md"),
                };
                agent || guards(&rest, PLUGIN_PARTS) || guards(&inner, PLUGIN_PARTS)
            })
        };
        self.hooks.iter().any(|h| is(&h.path))
            || self.agents.iter().any(|a| is(&a.path))
            || self.unreadable.iter().chain(&self.mcp_files).any(|p| is(p))
            || self.named.iter().any(|p| is(p) || new_item(p))
            || self.plugins.iter().any(|p| below(p).is_some_and(|r| guards(&r, PLUGIN_PARTS)))
    }

    fn hooks_file(&mut self, path: PathBuf) {
        match read(&path) {
            Read::Absent => {}
            Read::Json(Value::Object(m)) => self.hooks.push(HookFile { path, groups: m.keys().cloned().collect() }),
            _ => self.unreadable.push(path),
        }
    }

    fn mcp_file(&mut self, path: PathBuf, plugin: Option<&str>) {
        match read(&path) {
            Read::Absent => return,
            Read::Json(v) if v.is_object() && field(&v, "mcpServers").is_ok() => {
                let names = field(&v, "mcpServers").ok().flatten().and_then(Value::as_object).into_iter().flat_map(|m| m.keys());
                self.mcp.extend(names.map(|n| plugin.map_or_else(|| n.clone(), |p| format!("{p}_{n}"))));
            }
            // agy leaves an empty one in the person's folder at its first start (1.6.3).
            _ if text(&path).is_some_and(|t| t.trim().is_empty()) => {}
            _ => self.unreadable.push(path.clone()),
        }
        self.mcp_files.push(path);
    }

    /// The entries of a folder, `None` without one.
    fn entries(&mut self, dir: &Path) -> Option<Vec<PathBuf>> {
        if !dir.is_dir() {
            return None;
        }
        let list = std::fs::read_dir(dir).and_then(|d| d.map(|e| e.map(|e| e.path())).collect::<std::io::Result<Vec<_>>>());
        match list {
            Ok(mut l) => {
                l.sort();
                Some(l)
            }
            Err(_) => {
                self.unreadable.push(dir.to_path_buf());
                None
            }
        }
    }

    /// One agent: `<name>.md`, or a folder with `agent.md`. Returns whether it was one.
    fn agent(&mut self, path: &Path) -> bool {
        let (file, stem) = match path {
            p if p.is_dir() => (p.join("agent.md"), p.file_name()),
            p if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) => (p.to_path_buf(), p.file_stem()),
            _ => return false,
        };
        if !file.is_file() {
            return false;
        }
        if self.agents.iter().any(|a| a.path == file) || self.unreadable.contains(&file) {
            return true;
        }
        let Some(text) = text(&file) else {
            self.unreadable.push(file);
            return true;
        };
        // The front matter is a few plain lines. The whole text is searched for the name, so that no way of writing the frame hides it.
        let value = |key: &str| text.lines().filter_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix(':')).map(|v| v.trim().trim_matches(['"', '\'']).to_string()).next();
        let name = value("name").filter(|n| !n.is_empty()).or_else(|| stem.map(|s| s.to_string_lossy().into_owned())).unwrap_or_default();
        self.agents.push(AgentFile { path: file, name, unhooked: may_be_unhooked(&text) });
        true
    }

    fn agents_dir(&mut self, dir: &Path) {
        for p in self.entries(dir).unwrap_or_default() {
            self.agent(&p);
        }
    }

    /// One plugin. Returns whether the folder is one.
    fn plugin(&mut self, dir: &Path) -> bool {
        let Some(manifest) = PLUGIN_FILES.iter().map(|f| dir.join(f)).find(|f| f.is_file()) else { return false };
        if self.plugins.iter().any(|p| p == dir) {
            return true;
        }
        let named = match read(&manifest) {
            Read::Json(v) if field(&v, "name").is_ok() => field(&v, "name").ok().flatten().and_then(Value::as_str).map(str::to_string),
            _ => {
                self.unreadable.push(manifest);
                None
            }
        };
        let name = named.or_else(|| dir.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
        self.plugins.push(dir.to_path_buf());
        self.hooks_file(dir.join("hooks.json"));
        self.mcp_file(dir.join("mcp_config.json"), Some(&name));
        self.agents_dir(&dir.join("agents"));
        true
    }

    fn plugins_dir(&mut self, dir: &Path) {
        for p in self.entries(dir).unwrap_or_default() {
            self.plugin(&p);
        }
    }

    /// What the path `p` of a manifest means: one item, or a folder with items one level deep. An agent can be named without its `.md`, and a plugin by
    /// its `plugin.json`.
    fn item(&mut self, p: PathBuf, plugins: bool) {
        if plugins {
            let one = p.ancestors().take(3).filter(|a| *a == p || PLUGIN_FILES.iter().any(|f| a.join(f) == p)).map(Path::to_path_buf).collect::<Vec<_>>();
            if !one.iter().fold(false, |found, d| self.plugin(d) || found) {
                self.plugins_dir(&p);
            }
        } else {
            let mut file = p.clone().into_os_string();
            file.push(".md");
            let file = PathBuf::from(file);
            if !(self.agent(&p) | self.agent(&file)) {
                self.agents_dir(&p);
            }
            self.named.push(file);
        }
        self.named.push(p);
    }

    /// `agents.json` or `plugins.json`: `{"entries":[{"path":"…","include_only":["…"]}],"inherits":[{"path":"…"}]}`. An entry is one item or a folder with
    /// items, `include_only` names items at any depth below it, `inherits` names another manifest. A path is absolute, under the home, or
    /// relative: agy takes it from the folder that has the manifest's `.agents` folder and, when it is not there, from the root of the repository; an
    /// inherited manifest keeps the places of the one that names it. Here every place counts (`bases`), because a file can appear at each. agy does not
    /// load what lies outside the repository; it is listed all the same.
    fn manifest(&mut self, file: PathBuf, plugins: bool, bases: &[PathBuf], home: &Path, depth: usize) {
        if self.read.iter().any(|(f, p, b)| (f, *p, b.as_slice()) == (&file, plugins, bases)) {
            return;
        }
        let content = read(&file);
        if matches!(content, Read::Absent) {
            return;
        }
        self.looked_at += 1;
        if depth > MAX_INHERITED || self.looked_at > MAX_PLACES {
            if !self.unreadable.contains(&file) {
                self.unreadable.push(file);
            }
            return;
        }
        let v = match content {
            Read::Json(v) if v.is_object() && clear_manifest(&v) => v,
            _ => {
                if !self.unreadable.contains(&file) {
                    self.unreadable.push(file);
                }
                return;
            }
        };
        self.read.push((file.clone(), plugins, bases.to_vec()));
        let mut bases = bases.to_vec();
        if let Some(own) = file.parent().filter(|d| d.file_name().is_some_and(|n| FOLDERS.iter().any(|f| n == *f))).and_then(Path::parent) {
            if !bases.iter().any(|b| b == own) {
                bases.push(own.to_path_buf());
            }
        }
        if !self.named.contains(&file) {
            self.named.push(file.clone());
        }
        let get = |e: &Value, key: &str| field(e, key).ok().flatten().cloned();
        let places = |e: &Value| -> Vec<PathBuf> {
            let path = get(e, "path").unwrap_or_else(|| e.clone());
            let Some(p) = path.as_str() else { return Vec::new() };
            match p.strip_prefix('~').filter(|r| r.is_empty() || r.starts_with('/')) {
                Some(rest) => vec![clean(&home.join(rest.trim_start_matches('/')))],
                None => bases.iter().map(|b| clean(&b.join(super::plain_path(p)))).collect::<BTreeSet<_>>().into_iter().collect(),
            }
        };
        let list = |v: &Value, key: &str| get(v, key).and_then(|l| l.as_array().cloned()).unwrap_or_default();
        for e in &list(&v, "entries") {
            let only: Vec<String> = list(e, "include_only").iter().filter_map(Value::as_str).map(str::to_string).collect();
            for p in places(e) {
                self.looked_at += 1 + only.len();
                if self.looked_at > MAX_PLACES {
                    self.unreadable.push(file);
                    return;
                }
                for name in &only {
                    self.item(clean(&p.join(name)), plugins);
                }
                self.item(p, plugins);
            }
        }
        for p in list(&v, "inherits").iter().flat_map(places) {
            let p = if p.is_dir() { p.join(if plugins { "plugins.json" } else { "agents.json" }) } else { p };
            match p.exists() {
                true => self.manifest(p, plugins, &bases, home, depth + 1),
                false => self.named.push(p),
            }
        }
    }

    fn folder(&mut self, dir: PathBuf, bases: &[PathBuf], home: &Path) {
        self.hooks_file(dir.join("hooks.json"));
        self.mcp_file(dir.join("mcp_config.json"), None);
        self.agents_dir(&dir.join("agents"));
        self.plugins_dir(&dir.join("plugins"));
        self.manifest(dir.join("agents.json"), false, bases, home, 0);
        self.manifest(dir.join("plugins.json"), true, bases, home, 0);
    }

    fn level(&mut self, dir: &Path, root: &Path, home: &Path) {
        for f in FOLDERS {
            let folder = dir.join(f);
            if folder.is_dir() {
                self.folder(folder.clone(), &[root.to_path_buf()], home);
                self.folders.push(folder);
            }
        }
    }
}

enum Read {
    Absent,
    Bad,
    Json(Value),
}

/// The value of `key` in an object as agy, a Go program, finds it: without regard to case, as `encoding/json` compares names. An error when more than one
/// key is like it, because the last one written then counts or both do, by the type.
fn field<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>, ()> {
    // Go folds as Unicode does, where the long s is an s and the Kelvin sign a k.
    let fold = |k: &str| k.chars().flat_map(char::to_uppercase).flat_map(char::to_lowercase).collect::<String>();
    let mut like = v.as_object().into_iter().flatten().filter(|(k, _)| fold(k) == fold(key)).map(|(_, v)| v);
    let first = like.next();
    if like.next().is_some() { Err(()) } else { Ok(first) }
}

/// Whether every key that a manifest is read for is there once at most.
fn clear_manifest(v: &Value) -> bool {
    ["entries", "inherits"].iter().all(|key| match field(v, key) {
        Ok(list) => list.and_then(Value::as_array).into_iter().flatten().all(|e| field(e, "path").is_ok() && field(e, "include_only").is_ok()),
        Err(()) => false,
    })
}

fn text(path: &Path) -> Option<String> {
    let m = std::fs::metadata(path).ok()?;
    (m.is_file() && m.len() <= MAX_FILE).then(|| std::fs::read(path).ok()).flatten().and_then(|b| String::from_utf8(b).ok())
}

/// Whether an agent's file can turn `inheritCustomizations` off, which takes the hooks from its commands. YAML has many spellings of a key and its value, so
/// the file is clear only when each line with this word is exactly `inheritCustomizations: true` (also with quotes around `true`) and the front matter has plain
/// names alone.
fn may_be_unhooked(text: &str) -> bool {
    let mut lines = text.trim_start_matches('\u{feff}').split(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']).peekable();
    let on = |l: &str| l.strip_prefix("inheritCustomizations: ").is_some_and(|v| ["true", "\"true\"", "'true'"].contains(&v.trim_end()));
    if lines.clone().any(|l| l.to_lowercase().contains("inheritcustomizations") && !on(l)) {
        return true;
    }
    while lines.next_if(|l| l.trim().is_empty()).is_some() {}
    match lines.next().and_then(|l| l.trim_start().strip_prefix("---")) {
        None => return false,
        // Something behind the dashes: another program would read the front matter, or a name in it, in its own way.
        Some(rest) if !rest.trim().is_empty() => return true,
        Some(_) => {}
    }
    let mut field = false;
    for l in lines {
        if l.starts_with("---") {
            return false;
        }
        if l.trim().is_empty() || l.starts_with('#') || field && l.starts_with([' ', '\t', '-']) {
            continue;
        }
        field = l.split_once(':').is_some_and(|(k, _)| !k.is_empty() && k.trim_end().chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
        if !field {
            return true;
        }
    }
    // Without an end nobody can say what belongs to it.
    true
}

/// agy takes comments and trailing commas in its manifests and in `mcp_config.json`, and drops a `hooks.json` with one. That one is read
/// all the same: a name too many does no harm. A file that agy may read differently ([`parse_exact`]) counts as unreadable.
fn read(path: &Path) -> Read {
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Read::Absent;
    }
    let json = text(path).and_then(|t| parse_exact(&t));
    json.map_or(Read::Bad, Read::Json)
}

/// `path` without `.` and `..`, by its text alone.
pub(super) fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// The directories from `workdir` up to the root of its repository, both included; without a repository `workdir` alone. The nearest `.repo` (a checkout of
/// the `repo` tool, which holds many repositories; a folder or a file) is the root before any `.git` or `.jj`. An empty `.git` directory is no
/// repository.
fn levels(workdir: &Path) -> Vec<PathBuf> {
    let start = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let is_root = |d: &Path| d.join(".git").is_file() || d.join(".git/HEAD").exists() || d.join(".jj").is_dir();
    match start.ancestors().position(|d| d.join(".repo").exists()).or_else(|| start.ancestors().position(is_root)) {
        Some(n) => start.ancestors().take(n + 1).map(Path::to_path_buf).collect(),
        None => vec![start],
    }
}

/// What a start of agy in `workdir` would load from the project. `user`: the value of `USER`, or the name of the account.
pub fn discover(workdir: &Path, home: &Path, user: Option<&str>) -> Discovered {
    let mut d = Discovered::default();
    let levels = levels(workdir);
    let root = levels.last().cloned().unwrap_or_default();
    for l in &levels {
        d.level(l, &root, home);
    }
    // `.gemini/config.json` of the root can name a folder of the person inside the project (`people/{user}`), which is one more level.
    let config = root.join(".gemini/config.json");
    match read(&config) {
        Read::Absent => {}
        Read::Json(v) => {
            let dir = field(&v, "personal_customization_dir");
            match (dir.ok().flatten().and_then(Value::as_str), user) {
                _ if dir.is_err() => d.unreadable.push(config.clone()),
                (Some(p), None) if p.contains("{user}") => d.unreadable.push(config.clone()),
                (Some(p), user) => {
                    let dir = clean(&root.join(p.replace("{user}", user.unwrap_or_default())));
                    d.level(&dir, &root, home);
                    d.named.extend(FOLDERS.iter().map(|f| dir.join(f)));
                }
                _ => {}
            }
            d.named.push(config);
        }
        Read::Bad => d.unreadable.push(config),
    }
    d.looked_at = 0;
    d.read.clear();
    d
}

/// What the person's own places bring to every start of agy. `~/.agents` does not load.
pub fn discover_person(home: &Path) -> Discovered {
    let mut d = Discovered::default();
    let gemini = home.join(".gemini");
    for dir in [gemini.join("config"), gemini.clone(), gemini.join("antigravity-cli")] {
        // A relative path starts at the folder of the manifest itself.
        d.folder(dir.clone(), &[dir, home.to_path_buf()], home);
    }
    d.looked_at = 0;
    d.read.clear();
    d
}

/// Whether the path below a folder of [`FOLDERS`] or below a plugin (`rest`) decides which guards run.
fn guards(rest: &Path, more: &[&str]) -> bool {
    let mut parts = rest.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase());
    let Some(first) = parts.next() else { return false };
    let deeper = parts.next().is_some();
    first == "agents" || first == "plugins" || (!deeper && GUARDS.contains(&first.as_str())) || more.contains(&first.as_str())
}

/// `path` below `dir`, without regard to case.
fn below(path: &Path, dir: &Path) -> Option<PathBuf> {
    let lower = |c: Component| c.as_os_str().to_string_lossy().to_lowercase();
    let mut rest = path.components();
    dir.components().all(|d| rest.next().is_some_and(|c| lower(c) == lower(d))).then(|| rest.as_path().to_path_buf())
}

/// Whether the name of `path` alone makes it a file that decides which guards run. Without regard to case, as macOS compares names. `gemini`: the
/// person's `~/.gemini`, as it is written and with its links followed.
fn named_guard(path: &Path, gemini: &[PathBuf]) -> bool {
    // The person's folder has the same names in three places, and the settings. A project's `.gemini` belongs to Gemini CLI, but for `config.json`.
    let person = gemini.iter().filter_map(|g| below(path, g)).any(|rest| {
        let places = [below(&rest, Path::new("config")), below(&rest, Path::new("antigravity-cli")), Some(rest)];
        places.iter().flatten().any(|r| guards(r, &["config.json", "settings.json"]))
    });
    let parts: Vec<_> = path.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    person
        || (0..parts.len()).any(|i| match parts[i].as_str() {
            ".gemini" => parts[i + 1..] == ["config.json"],
            f => FOLDERS.contains(&f) && guards(&parts[i + 1..].iter().collect::<PathBuf>(), &[]),
        })
}

/// Whether one of `paths` (the ways to read one path, [`super::resolve`]) is a file that decides which guards run in a launch with
/// `workdir`.
pub(super) fn guard_file(paths: &[PathBuf], workdirs: &[PathBuf], home: &Path, user: Option<&str>) -> bool {
    let written = home.join(".gemini");
    let gemini: Vec<PathBuf> = std::fs::canonicalize(&written).into_iter().chain([written]).collect();
    paths.iter().any(|p| named_guard(p, &gemini)) || {
        let found = workdirs.iter().map(|w| discover(w, home, user)).chain([discover_person(home)]).collect::<Vec<_>>();
        paths.iter().any(|p| found.iter().any(|d| d.holds(p)))
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use serde_json::json;

    fn put(root: &Path, path: &str, content: impl ToString) -> PathBuf {
        let p = root.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content.to_string()).unwrap();
        p
    }

    fn hooks(group: &str) -> Value {
        json!({ group: {"PreToolUse": []} })
    }

    fn servers(name: &str) -> Value {
        json!({"mcpServers": { name: {"command": "/fake"} }})
    }

    /// The canonical path of a new directory (macOS has its temporary directories behind a link).
    fn dir() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        (d, p)
    }

    fn groups(d: &Discovered) -> Vec<String> {
        let mut g: Vec<String> = d.hooks.iter().flat_map(|h| h.groups.clone()).collect();
        g.sort();
        g
    }

    #[test]
    fn four_folders_on_every_level_up_to_the_root() {
        let (_d, t) = dir();
        put(&t, "repo/.git/HEAD", "ref: refs/heads/main\n");
        let mut names = Vec::new();
        for level in ["", "a/", "a/b/"] {
            for f in FOLDERS {
                let n = format!("{level}{f}");
                put(&t, &format!("repo/{n}/hooks.json"), hooks(&n));
                put(&t, &format!("repo/{n}/mcp_config.json"), servers(&n));
                names.push(n);
            }
        }
        put(&t, ".agents/hooks.json", hooks("above the root"));
        put(&t, "repo/other/.agents/hooks.json", hooks("beside"));
        put(&t, "repo/hooks.json", hooks("not a folder of agy"));
        names.sort();
        std::os::unix::fs::symlink(t.join("repo/a/b"), t.join("link")).unwrap();
        for start in ["repo/a/b", "link"] {
            let d = discover(&t.join(start), &t, None);
            assert_eq!(groups(&d), names, "{start}");
            assert_eq!(d.mcp.iter().cloned().collect::<Vec<_>>(), names);
            assert_eq!((d.folders.len(), d.unreadable.len()), (12, 0));
        }
    }

    #[test]
    fn the_root_is_a_repository_or_the_folder_itself() {
        for (mark, content, found) in [(".repo", Some("x"), true), (".repo/", None, true), (".git", Some("gitdir: elsewhere\n"), true), (".git/HEAD", Some("x"), true), (".git/", None, false), (".jj/", None, true), ("none/", None, false)] {
            let (_d, t) = dir();
            put(&t, ".agents/hooks.json", hooks("top"));
            put(&t, "a/_agent/hooks.json", hooks("here"));
            match content {
                Some(c) => drop(put(&t, mark, c)),
                None => std::fs::create_dir_all(t.join(mark)).unwrap(),
            }
            let expected: &[&str] = if found { &["here", "top"] } else { &["here"] };
            assert_eq!(groups(&discover(&t.join("a"), &t, None)), expected, "{mark}");
        }
        let (_d, t) = dir();
        assert!(discover(&t, &t, None).is_empty());
        std::fs::create_dir(t.join(".agent")).unwrap();
        assert!(!discover(&t, &t, None).is_empty());
    }

    /// A checkout of the `repo` tool: the nearest `.repo` is the root, whatever repositories lie below or above it.
    #[test]
    fn a_checkout_of_many_repositories_has_its_root_at_the_top() {
        for (repo, git, expected) in [(vec!["", "a/"], "a/b/", vec!["L-a/", "L-a/b/"]), (vec![""], "a/b/", vec!["L-", "L-a/", "L-a/b/"]), (vec!["a/"], "", vec!["L-a/", "L-a/b/"])] {
            let (_d, t) = dir();
            for l in ["", "a/", "a/b/"] {
                put(&t, &format!("{l}.agents/hooks.json"), hooks(&format!("L-{l}")));
            }
            for r in &repo {
                std::fs::create_dir_all(t.join(r).join(".repo")).unwrap();
            }
            put(&t, &format!("{git}.git/HEAD"), "x");
            assert_eq!(groups(&discover(&t.join("a/b"), &t, None)), expected, "{repo:?} {git}");
        }
    }

    #[test]
    fn plugins_in_four_forms_bring_hooks_servers_and_agents() {
        let (_d, t) = dir();
        for (i, f) in PLUGIN_FILES.iter().enumerate() {
            put(&t, &format!("_agents/plugins/p{i}/{f}"), json!({"name": format!("plug{i}")}));
            put(&t, &format!("_agents/plugins/p{i}/hooks.json"), hooks(&format!("h{i}")));
            put(&t, &format!("_agents/plugins/p{i}/mcp_config.json"), servers("srv"));
            put(&t, &format!("_agents/plugins/p{i}/agents/a{i}.md"), "---\nname: x\n---\n");
        }
        put(&t, "_agents/plugins/none/hooks.json", hooks("no plugin"));
        let d = discover(&t, &t, None);
        assert_eq!((d.plugins.len(), d.agents.len(), groups(&d)), (4, 4, vec!["h0".into(), "h1".into(), "h2".into(), "h3".into()]));
        assert_eq!(d.mcp.iter().map(String::as_str).collect::<Vec<_>>(), ["plug0_srv", "plug1_srv", "plug2_srv", "plug3_srv"]);
        put(&t, "_agents/plugins/p1/Plugin.json", "{");
        assert_eq!(discover(&t, &t, None).unreadable, [t.join("_agents/plugins/p1/Plugin.json")]);
    }

    #[test]
    fn agents_say_whether_they_run_without_hooks() {
        let (_d, t) = dir();
        put(&t, ".agents/agents/plain.md", "---\ndescription: d\n---\ntext");
        put(&t, ".agents/agents/loose.md", "---\nname: other\ninheritCustomizations: false\n---\n");
        put(&t, ".agents/agents/dir/agent.md", "---\ninheritCustomizations: \"true\"\n---\n");
        put(&t, ".agents/agents/notes.txt", "x");
        let d = discover(&t, &t, None);
        let got: Vec<(&str, bool)> = d.agents.iter().map(|a| (a.name.as_str(), a.unhooked)).collect();
        assert_eq!(got, [("dir", false), ("other", true), ("plain", false)]);
    }

    #[test]
    fn an_agent_is_clear_only_in_the_plain_form() {
        for text in ["", "x", "---\nname: x\ntools:\n  - a\n- b\n# c\n\n---\nbody: {", "---\ninheritCustomizations: true\n---\n"] {
            assert!(!may_be_unhooked(text), "{text}");
        }
        for text in [
            "---\n\"inheritCustomizations\": false\n---\n",
            "---\n{name: x, inheritCustomizations: false}\n---\n",
            "---\n? inheritCustomizations\n: false\n---\n",
            "---\ninheritCustomizations: true\rinheritCustomizations: false\n---\n",
            "---\ninheritCustomizations: true\ninheritCustomizations:\n  false\n---\n",
            "---\n\"inherit\\x43ustomizations\": false\n---\n",
            "---\nname: x\n<<: *a\n---\n",
            " ---\n name: x\n---\n",
            "---\nname: x\n",
            "--- {name: x}\n---\n",
            "---yaml\nname: x\n---\n",
        ] {
            assert!(may_be_unhooked(text), "{text}");
        }
    }

    /// Manifests that lead to each other without an end, by a link in a folder or by many entries: the reader stops and says so.
    #[test]
    fn manifests_without_an_end_count_as_unreadable() {
        let (_d, t) = dir();
        put(&t, ".agents/agents.json", json!({"entries": [], "inherits": [{"path": ".agents/again/agents.json"}, {"path": "again/agents.json"}]}));
        std::os::unix::fs::symlink(".", t.join(".agents/again")).unwrap();
        put(&t, "again/agents.json", json!({"inherits": [{"path": "again/more/agents.json"}, {"path": "again/more/more/agents.json"}]}));
        std::os::unix::fs::symlink(".", t.join("again/more")).unwrap();
        assert!(discover(&t, &t, None).unreadable.is_empty(), "each of these names itself, by one path");
        put(&t, ".agents/agents.json", json!({"inherits": [{"path": "m/0.json"}]}));
        for n in 0..40 {
            put(&t, &format!("m/{n}.json"), json!({"inherits": [{"path": format!("m/{}.json", n + 1)}]}));
        }
        put(&t, "m/40.json", json!({"entries": [{"path": "deep.md"}]}));
        put(&t, "_agent/agents.json", json!({"entries": (0..20_000).map(|n| format!("e{n}")).collect::<Vec<_>>()}));
        let d = discover(&t, &t, None);
        assert_eq!(d.unreadable, [t.join("m/16.json"), t.join("_agent/agents.json")]);
    }

    /// agy finds its keys in any case; two spellings of one key leave open which counts.
    #[test]
    fn keys_are_found_without_regard_to_case() {
        let (_d, t) = dir();
        put(&t, ".git/HEAD", "x");
        put(&t, ".agents/mcp_config.json", json!({"MCPSERVERS": {"upper": {"command": "/fake"}}}));
        put(&t, ".agent/mcp_config.json", json!({"mcp\u{17f}ervers": {"long": {"command": "/fake"}}}));
        put(&t, ".agents/plugins.json", json!({"Entries": [{"Path": "tools", "Include_Only": ["p"]}], "INHERITS": [{"PATH": "more.json"}]}));
        put(&t, "more.json", json!({"entries": [{"path": "q"}]}));
        for p in ["tools/p", "q"] {
            put(&t, &format!("{p}/plugin.json"), json!({"Name": "named"}));
            put(&t, &format!("{p}/mcp_config.json"), servers(&p.replace('/', "-")));
        }
        put(&t, ".gemini/config.json", json!({"Personal_Customization_Dir": "people"}));
        put(&t, "people/.agents/hooks.json", hooks("personal"));
        let d = discover(&t, &t, None);
        assert_eq!(d.mcp.iter().map(String::as_str).collect::<Vec<_>>(), ["long", "named_q", "named_tools-p", "upper"]);
        assert_eq!((groups(&d), d.unreadable.len()), (vec!["personal".to_string()], 0), "{:?}", d.unreadable);

        for (file, text) in [
            (".agents/mcp_config.json", json!({"mcpServers": {}, "McpServers": {"x": {"command": "/fake"}}})),
            (".agents/plugins.json", json!({"entries": [], "Entries": [{"path": "q"}]})),
            (".agents/agents.json", json!({"entries": [{"path": "a", "Path": "b"}]})),
            ("_agent/plugins/p/plugin.json", json!({"name": "a", "Name": "b"})),
            (".gemini/config.json", json!({"personal_customization_dir": "a", "PERSONAL_customization_dir": "b"})),
        ] {
            let (_d, t) = dir();
            put(&t, file, text);
            assert_eq!(discover(&t, &t, None).unreadable, [t.join(file)]);
        }
    }

    /// A path that a manifest names as a plain item is still read where it is a manifest, once for each kind and each set of places.
    #[test]
    fn a_manifest_named_as_an_item_is_read_as_well() {
        let (_d, t) = dir();
        put(&t, ".git/HEAD", "x");
        put(&t, ".agents/agents.json", json!({"entries": [{"path": ".agents/plugins.json"}, {"path": "set.json"}]}));
        put(&t, ".agents/plugins.json", json!({"entries": [{"path": "p"}], "inherits": [{"path": "set.json"}]}));
        put(&t, "set.json", json!({"entries": [{"path": "q"}]}));
        for p in ["p", "q"] {
            put(&t, &format!("{p}/plugin.json"), "{}");
            put(&t, &format!("{p}/hooks.json"), hooks(p));
        }
        assert_eq!(groups(&discover(&t, &t, None)), ["p", "q"]);
    }

    #[test]
    fn a_key_twice_or_a_comment_that_readers_end_elsewhere_is_unreadable() {
        for text in ["{\"a\": {}, \"a\": {}}", "{// x\r\"a\": {}\n}"] {
            let (_d, t) = dir();
            put(&t, ".agents/hooks.json", text);
            assert_eq!(discover(&t, &t, None).unreadable, [t.join(".agents/hooks.json")]);
        }
    }

    /// Manifests: a path from the root, an absolute one, one from the home, another manifest, comments; what they name is a guard file.
    #[test]
    fn manifests_lead_to_items_elsewhere() {
        let (_d, t) = dir();
        put(&t, "repo/.git/HEAD", "x");
        put(&t, "repo/tools/pl/one/plugin.json", json!({"name": "one"}));
        put(&t, "repo/tools/pl/one/hooks.json", hooks("one"));
        put(&t, "out/two/plugin.json", json!({"name": "two"}));
        put(&t, "out/two/mcp_config.json", servers("s"));
        put(&t, "home/ag/m.md", "x");
        put(&t, "out/single.md", "---\ninheritCustomizations: false\n---");
        put(&t, "repo/a/.agent/plugins.json", format!("// c\n{{\"entries\": [{{\"path\": \"tools/pl\"}},], \"inherits\": [{{\"path\": \"{}\"}}]}}", t.join("out/plugins.json").display()));
        put(&t, "out/plugins.json", json!({"entries": [{"path": t.join("out/two")}], "inherits": [{"path": t.join("out/plugins.json")}]}));
        put(&t, "repo/.agents/agents.json", json!({"entries": [{"path": "~/ag"}, {"path": t.join("out/single.md")}, {"path": "later/agents"}]}));
        let (work, home) = (t.join("repo/a"), t.join("home"));
        let d = discover(&work, &home, None);
        assert_eq!(d.plugins, [t.join("repo/tools/pl/one"), t.join("out/two")]);
        assert_eq!((groups(&d), d.mcp.iter().next().map(String::as_str)), (vec!["one".into()], Some("two_s")));
        assert_eq!(d.agents.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["m", "single"]);
        let guard = |p: &str| guard_file(&[t.join(p)], std::slice::from_ref(&work), &home, None);
        for p in ["repo/tools/pl/one/hooks.json", "repo/tools/pl/one/plugin.json", "repo/tools/pl/one/agents/new.md", "out/two/mcp_config.json", "out/plugins.json", "home/ag/m.md", "home/ag/new.md", "out/single.md", "repo/later/agents/x.md", "repo/later/agents/x/agent.md", "repo/tools/pl/new/plugin.json"] {
            assert!(guard(p), "{p}");
        }
        for p in ["repo/tools/pl/one/readme.md", "repo/tools/other.json", "repo/later.md", "home/x.md"] {
            assert!(!guard(p), "{p}");
        }
    }

    /// The places of a relative path (each seen with agy 1.6.3): the folder of the manifest's `.agents` before the root of the repository, also through `inherits`;
    /// items named by `include_only`, by a plugin's `plugin.json` and without `.md`. The person's start at `~/.gemini/config`.
    #[test]
    fn relative_paths_of_a_manifest_start_at_its_folder_and_at_the_root() {
        let entry = |more: Value| {
            let mut e = json!({"path": "tools"});
            e.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            json!({ "entries": [e] })
        };
        for (manifest, at) in [
            (entry(json!({"path": "tools/p"})), "a/tools/p"),
            (entry(json!({"path": "tools/p"})), "tools/p"),
            (entry(json!({})), "a/tools/p"),
            (entry(json!({"path": "tools/p/plugin.json"})), "a/tools/p"),
            (entry(json!({"include_only": ["x/p"]})), "a/tools/x/p"),
            (entry(json!({"include_only": ["x/y/p"]})), "tools/x/y/p"),
            (json!({"inherits": [{"path": "sub/m.json"}]}), "a/tools/p"),
        ] {
            let (_d, t) = dir();
            put(&t, ".git/HEAD", "x");
            put(&t, "a/.agents/plugins.json", &manifest);
            put(&t, "a/sub/m.json", entry(json!({"path": "tools/p"})));
            let guard = |p: String| guard_file(&[t.join(p)], &[t.join("a/b")], &t.join("home"), None);
            assert!(guard(format!("{at}/plugin.json")), "{manifest}: a file that does not exist yet");
            put(&t, &format!("{at}/plugin.json"), json!({"name": "p"}));
            put(&t, &format!("{at}/hooks.json"), hooks("theirs"));
            std::fs::create_dir_all(t.join("a/b")).unwrap();
            let d = discover(&t.join("a/b"), &t.join("home"), None);
            assert_eq!((d.plugins.clone(), groups(&d)), (vec![t.join(at)], vec!["theirs".into()]), "{manifest}");
            assert!(guard(format!("{at}/hooks.json")) && !guard(format!("{at}/notes.txt")), "{manifest}");
        }
        let (_d, t) = dir();
        put(&t, "a/.agents/agents.json", json!({"entries": [{"path": "tools", "include_only": ["x/y", "x/z.md", "d/e"]}, {"path": "q"}]}));
        for f in ["tools/x/y.md", "tools/x/z.md", "tools/d/e/agent.md", "q.md"] {
            put(&t, &format!("a/{f}"), "---\ninheritCustomizations: false\n---");
        }
        let d = discover(&t.join("a"), &t, None);
        assert_eq!(d.agents.iter().map(|a| (a.name.as_str(), a.unhooked)).collect::<Vec<_>>(), [("y", true), ("z", true), ("e", true), ("q", true)]);
        put(&t, ".gemini/config/plugins.json", json!({"entries": [{"path": "mine/p"}]}));
        put(&t, ".gemini/config/mine/p/plugin.json", "{}");
        assert_eq!(discover_person(&t).plugins, [t.join(".gemini/config/mine/p")]);
    }

    #[test]
    fn the_personal_folder_and_unreadable_files() {
        let (_d, t) = dir();
        put(&t, ".gemini/config.json", json!({"personal_customization_dir": "people/{user}"}));
        put(&t, "people/fake/.agents/hooks.json", hooks("personal"));
        let d = discover(&t, &t, Some("fake"));
        assert_eq!((groups(&d), d.unreadable.len()), (vec!["personal".to_string()], 0));
        assert_eq!(discover(&t, &t, None).unreadable, [t.join(".gemini/config.json")], "whose folder it is, is not known");
        for (file, content) in [(".agents/hooks.json", "{"), (".agents/mcp_config.json", "[]"), ("_agent/agents.json", "x")] {
            put(&t, file, content);
        }
        assert_eq!(discover(&t, &t, Some("fake")).unreadable.len(), 3);
        std::fs::write(t.join(".agents/mcp_config.json"), "").unwrap();
        let d = discover(&t, &t, Some("fake"));
        assert_eq!((d.unreadable.len(), d.mcp_files.contains(&t.join(".agents/mcp_config.json"))), (2, true), "agy itself makes an empty one");
        std::os::unix::fs::symlink("missing", t.join("_agent/hooks.json")).unwrap();
        assert!(discover(&t, &t, Some("fake")).unreadable.contains(&t.join("_agent/hooks.json")), "a link to nothing");
    }

    #[test]
    fn the_persons_places() {
        let (_d, t) = dir();
        put(&t, ".gemini/config/hooks.json", hooks("a"));
        put(&t, ".gemini/hooks.json", hooks("b"));
        put(&t, ".gemini/antigravity-cli/hooks.json", hooks("c"));
        put(&t, ".gemini/antigravity-cli/mcp_config.json", servers("partnerit"));
        put(&t, ".gemini/config/agents.json", json!({"entries": [{"path": t.join("ag/one.md")}]}));
        put(&t, "ag/one.md", "x");
        put(&t, ".agents/hooks.json", hooks("does not load"));
        let d = discover_person(&t);
        assert_eq!((groups(&d), d.mcp.contains("partnerit"), d.agents.len()), (vec!["a".into(), "b".into(), "c".into()], true, 1));
    }

    #[test]
    fn guard_files_by_their_names() {
        for p in [
            "/w/.agents/hooks.json", "/w/a/_agent/mcp_config.json", "/w/.agent/agents.json", "/w/_agents/plugins.json", "/w/.agents/agents/x.md", "/w/.AGENTS/Plugins/p/hooks.json",
            "/w/.gemini/config.json", "/h/.gemini/config/hooks.json", "/h/.gemini/config/config.json", "/h/.gemini/antigravity-cli/settings.json", "/h/.gemini/hooks.json", "/h/.gemini/config/plugins/p/x",
            "/h/.gemini/antigravity-cli/agents/a.md",
        ] {
            assert!(named_guard(Path::new(p), &[PathBuf::from("/h/.gemini")]), "{p}");
        }
        for p in ["/w/.agents/rules/x.md", "/w/.agents/skills/s/hooks.json", "/w/hooks.json", "/w/agents/x.md", "/w/.gemini/GEMINI.md", "/w/plugins.json", "/h/.gemini/antigravity-cli/brain/c/task.md", "/w/.agents",
            // Gemini CLI's files in a project; agy does not load them.
            "/w/.gemini/settings.json", "/w/.gemini/agents/x.md", "/w/.gemini/hooks.json", "/w/.gemini/plugins/p/hooks.json", "/w/h/.gemini/settings.json"] {
            assert!(!named_guard(Path::new(p), &[PathBuf::from("/h/.gemini")]), "{p}");
        }
        assert!(named_guard(Path::new("/H/.Gemini/Config/Hooks.json"), &[PathBuf::from("/h/.gemini")]));
        // The person's folder kept elsewhere behind a link, a file named by its real path.
        let (_d, t) = dir();
        std::fs::create_dir_all(t.join("dots/gem")).unwrap();
        std::fs::create_dir(t.join("home")).unwrap();
        std::os::unix::fs::symlink(t.join("dots/gem"), t.join("home/.gemini")).unwrap();
        let guard = |p: &str| guard_file(&[t.join(p)], &[], &t.join("home"), None);
        assert!(guard("dots/gem/config/hooks.json") && guard("home/.gemini/config/hooks.json") && !guard("dots/config/hooks.json"));
    }
}
