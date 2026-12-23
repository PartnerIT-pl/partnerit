//! Where Antigravity CLI finds hooks, MCP servers, plugins and agents (design `agent-clis-antigravity.md`, section of the same
//! name; every rule was seen with agy 1.6.3 unless it says otherwise).
//!
//! One reader for every use: the names a print launch switches off, the trust decision, the refusals, the warnings and the files
//! that an agent's file tools must not write. When in doubt an item is listed: too much costs a question, too little a guard.

use crate::jsonc::strip_jsonc;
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
    /// Every manifest and MCP file that was read, and every path that a manifest names, also one that does not exist yet.
    pub named: Vec<PathBuf>,
    /// Files and folders that could not be read or are not JSON: nobody knows what they bring.
    pub unreadable: Vec<PathBuf>,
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
            || self.unreadable.iter().any(|p| is(p))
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
            Read::Json(v) if v.is_object() => {
                let names = v.get("mcpServers").and_then(Value::as_object).into_iter().flat_map(|m| m.keys());
                self.mcp.extend(names.map(|n| plugin.map_or_else(|| n.clone(), |p| format!("{p}_{n}"))));
            }
            // agy leaves an empty one in the person's folder at its first start (1.6.3).
            _ if text(&path).is_some_and(|t| t.trim().is_empty()) => {}
            _ => self.unreadable.push(path.clone()),
        }
        self.named.push(path);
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
        let Some(text) = text(&file) else {
            self.unreadable.push(file);
            return true;
        };
        // The front matter is a few plain lines. The whole text is searched for the key, so that no way of writing the frame hides it.
        let value = |key: &str| text.lines().filter_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix(':')).map(|v| v.trim().trim_matches(['"', '\'']).to_string()).next();
        let name = value("name").filter(|n| !n.is_empty()).or_else(|| stem.map(|s| s.to_string_lossy().into_owned())).unwrap_or_default();
        let unhooked = value("inheritCustomizations").is_some_and(|v| !v.eq_ignore_ascii_case("true"));
        self.agents.push(AgentFile { path: file, name, unhooked });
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
        let named = match read(&manifest) {
            Read::Json(v) => v.get("name").and_then(Value::as_str).map(str::to_string),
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

    /// `agents.json` or `plugins.json`: `{"entries":[{"path":"…"}],"inherits":[{"path":"…"}]}`. An entry is one item or a folder with
    /// items; `inherits` names another manifest. A path is relative to `root`, absolute, or under the home. agy does not load
    /// what lies outside the repository; it is listed all the same.
    fn manifest(&mut self, file: PathBuf, plugins: bool, root: &Path, home: &Path) {
        if self.named.contains(&file) {
            return;
        }
        let v = match read(&file) {
            Read::Absent => return,
            Read::Json(v) if v.is_object() => v,
            _ => {
                self.unreadable.push(file);
                return;
            }
        };
        self.named.push(file);
        let paths = |key: &str| -> Vec<PathBuf> {
            let list = v.get(key).and_then(Value::as_array).into_iter().flatten();
            list.filter_map(|e| e.get("path").unwrap_or(e).as_str()).map(|p| match p.strip_prefix("~/") {
                Some(rest) => home.join(rest),
                None => clean(&root.join(super::plain_path(p))),
            }).collect()
        };
        for p in paths("entries") {
            match plugins {
                true if !self.plugin(&p) => self.plugins_dir(&p),
                false if !self.agent(&p) => self.agents_dir(&p),
                _ => {}
            }
            self.named.push(p);
        }
        for p in paths("inherits") {
            let p = if p.is_dir() { p.join(if plugins { "plugins.json" } else { "agents.json" }) } else { p };
            match p.exists() {
                true => self.manifest(p, plugins, root, home),
                false => self.named.push(p),
            }
        }
    }

    fn folder(&mut self, dir: PathBuf, root: &Path, home: &Path) {
        self.hooks_file(dir.join("hooks.json"));
        self.mcp_file(dir.join("mcp_config.json"), None);
        self.agents_dir(&dir.join("agents"));
        self.plugins_dir(&dir.join("plugins"));
        self.manifest(dir.join("agents.json"), false, root, home);
        self.manifest(dir.join("plugins.json"), true, root, home);
    }

    fn level(&mut self, dir: &Path, root: &Path, home: &Path) {
        for f in FOLDERS {
            let folder = dir.join(f);
            if folder.is_dir() {
                self.folder(folder.clone(), root, home);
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

fn text(path: &Path) -> Option<String> {
    let m = std::fs::metadata(path).ok()?;
    (m.is_file() && m.len() <= MAX_FILE).then(|| std::fs::read(path).ok()).flatten().and_then(|b| String::from_utf8(b).ok())
}

/// agy takes comments and trailing commas in its manifests and in `mcp_config.json`, and drops a `hooks.json` with one. That one is read
/// all the same: a name too many does no harm.
fn read(path: &Path) -> Read {
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Read::Absent;
    }
    let json = text(path).and_then(|t| serde_json::from_str(&strip_jsonc(t.trim_start_matches('\u{feff}'))).ok());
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

/// The directories from `workdir` up to the root of its repository, both included; without a repository `workdir` alone. An empty
/// `.git` directory is no repository.
fn levels(workdir: &Path) -> Vec<PathBuf> {
    let start = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let is_root = |d: &Path| d.join(".git").is_file() || d.join(".git/HEAD").exists() || d.join(".jj").is_dir();
    match start.ancestors().position(is_root) {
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
            match (v.get("personal_customization_dir").and_then(Value::as_str), user) {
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
    d
}

/// What the person's own places bring to every start of agy. `~/.agents` does not load.
pub fn discover_person(home: &Path) -> Discovered {
    let mut d = Discovered::default();
    let gemini = home.join(".gemini");
    for dir in [gemini.join("config"), gemini.clone(), gemini.join("antigravity-cli")] {
        d.folder(dir, home, home);
    }
    d
}

/// Whether the path below a folder of [`FOLDERS`] or below a plugin (`rest`) decides which guards run.
fn guards(rest: &Path, more: &[&str]) -> bool {
    let mut parts = rest.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase());
    let Some(first) = parts.next() else { return false };
    let deeper = parts.next().is_some();
    first == "agents" || first == "plugins" || (!deeper && GUARDS.contains(&first.as_str())) || more.contains(&first.as_str())
}

/// Whether the name of `path` alone makes it a file that decides which guards run. Without regard to case, as macOS compares names.
fn named_guard(path: &Path) -> bool {
    let parts: Vec<_> = path.components().collect();
    (0..parts.len()).any(|i| {
        let name = parts[i].as_os_str().to_string_lossy().to_lowercase();
        let rest: PathBuf = parts[i + 1..].iter().collect();
        if FOLDERS.contains(&name.as_str()) {
            return guards(&rest, &[]);
        }
        // `.gemini` of a project has `config.json`; the person's has the same names in three places, and the settings.
        name == ".gemini"
            && [Some(rest.as_path()), rest.strip_prefix("config").ok(), rest.strip_prefix("antigravity-cli").ok()]
                .into_iter()
                .flatten()
                .any(|r| guards(r, &["config.json", "settings.json"]))
    })
}

/// Whether one of `paths` (the ways to read one path, [`super::resolve`]) is a file that decides which guards run in a launch with
/// `workdir`.
pub(super) fn guard_file(paths: &[PathBuf], workdirs: &[PathBuf], home: &Path, user: Option<&str>) -> bool {
    paths.iter().any(|p| named_guard(p)) || {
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
        for (mark, content, found) in [(".git", Some("gitdir: elsewhere\n"), true), (".git/HEAD", Some("x"), true), (".git/", None, false), (".jj/", None, true), ("none/", None, false)] {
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
        assert_eq!((d.unreadable.len(), d.named.contains(&t.join(".agents/mcp_config.json"))), (2, true), "agy itself makes an empty one");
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
            assert!(named_guard(Path::new(p)), "{p}");
        }
        for p in ["/w/.agents/rules/x.md", "/w/.agents/skills/s/hooks.json", "/w/hooks.json", "/w/agents/x.md", "/w/.gemini/GEMINI.md", "/w/plugins.json", "/h/.gemini/antigravity-cli/brain/c/task.md", "/w/.agents"] {
            assert!(!named_guard(Path::new(p)), "{p}");
        }
    }
}
