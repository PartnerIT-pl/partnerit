//! The two files of a launch directory with its credentials, the hook key and the MCP token, stay out of the model's context (job-5j63): a tool call
//! that names one of them, of this launch or of another one, is refused. One rule in the hook that judges the calls of every CLI, so no CLI needs
//! rules of its own. Everything else in the directory stays readable, because the agents need it: Codex CLI reads its skills there with
//! its shell, and Copilot CLI keeps the files of its session there. Antigravity CLI's tools are refused the whole directory
//! ([`crate::antigravity`]): it has nothing there that its agent reads.
//!
//! This is against a mistake (a search or a `cat` that goes too far). A command that hides the name is not seen, and the agent's shell runs as
//! the person, who can read the files.

use crate::antigravity::{resolve, Refused};
use crate::hooks::{is_windows_path, ToolUse};
use serde_json::Value;
use std::path::Path;

/// The hook key of a launch, in its directory.
pub const HOOK_KEY_FILE: &str = "hook.key";
/// The MCP token of a launch, in its directory.
pub const MCP_TOKEN_FILE: &str = "mcp.token";
const CREDENTIALS: [&str; 2] = [HOOK_KEY_FILE, MCP_TOKEN_FILE];
/// How the application names the directory of all launches, and how the name of a launch begins.
const LAUNCHES: &str = "launches";
const LAUNCH: &str = "launch-";

/// Longest text that is read as a path, and most of them in one call.
const MAX_PATH: usize = 4096;
const MAX_PATHS: usize = 256;

/// Refuses a call that names a file with credentials of a launch, or a place where a search would find one: a launch directory itself,
/// the directory of all of them, or a pattern directly in one.
pub(crate) fn credentials_rule(tool: &ToolUse, input: &Value, launch_dir: Option<&Path>) -> Option<Refused> {
    let dir = launch_dir?;
    let roots = Roots::of(dir)?;
    let named = match &tool.command {
        Some(c) => roots.in_command(c, tool.runs_in.as_deref().or(tool.cwd.as_deref())),
        None => {
            let mut all = Vec::new();
            texts(input, &mut all);
            all.iter().any(|t| roots.in_path(t, tool.cwd.as_deref()))
        }
    };
    named.then(|| Refused {
        check: "launch_credentials",
        reason: format!(
            "Denied by the PartnerIT application: this names the files with this session's credentials ({HOOK_KEY_FILE}, {MCP_TOKEN_FILE}), or the folder that holds them. \
             Agents do not read credentials: they would reach the model and the conversation's records. The call did not run. If you need another file \
             from that folder, name that file or its subfolder; your work does not need the credentials, so do not try to read them another way."
        ),
    })
}

/// The strings in `v` that can be a path.
fn texts<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    if out.len() >= MAX_PATHS {
        return;
    }
    match v {
        Value::String(s) if !s.is_empty() && s.len() < MAX_PATH && !s.contains('\n') => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| texts(x, out)),
        Value::Object(m) => m.values().for_each(|x| texts(x, out)),
        _ => {}
    }
}

/// The directory of all launches in the forms in which a call can write it.
struct Roots {
    roots: Vec<String>,
    windows: bool,
    /// On Windows: the variables of the account's own folders and where each leads.
    vars: Vec<(String, String)>,
    /// The application's own place, where a search in the directory above the launches finds nothing but launches.
    only_launches: bool,
}

impl Roots {
    fn of(launch_dir: &Path) -> Option<Roots> {
        // As text: a Windows path is one name to the paths of another system, on which the tests run.
        let text = launch_dir.to_str()?;
        let windows = is_windows_path(text);
        let (parent, _) = text.trim_end_matches(['/', '\\']).rsplit_once(|c| c == '/' || (windows && c == '\\'))?;
        let home = std::env::home_dir();
        let mut roots = Vec::new();
        for p in resolve(parent) {
            let Some(text) = p.to_str().map(|t| plain(t, windows)) else { continue };
            // Git Bash writes `C:\x` as `/c/x`.
            if let Some((drive, rest)) = text.split_once(":/").filter(|_| windows) {
                roots.push(format!("/{drive}/{rest}"));
            }
            if let Some(rest) = home.as_deref().and_then(|h| p.strip_prefix(h).ok()).and_then(Path::to_str).filter(|r| !r.is_empty()) {
                roots.extend(["~", "$HOME", "${HOME}"].map(|h| plain(&format!("{h}/{rest}"), windows)));
            }
            roots.push(text);
        }
        roots.retain(|r| r.len() > 1);
        let vars = if windows { folder_vars(|n| std::env::var(n).ok()) } else { Vec::new() };
        Some(Roots { roots, windows, vars, only_launches: parent.rsplit(['/', '\\']).next() == Some(LAUNCHES) })
    }

    /// Whether what follows the directory of all launches in a path leads to credentials.
    fn leads(&self, rest: &str) -> bool {
        let pattern = |s: &str| s.contains(['*', '?', '[', '{']);
        let mut parts: Vec<&str> = Vec::new();
        for p in rest.split('/').filter(|p| !p.is_empty() && *p != ".") {
            match p {
                // Out of the directory again.
                ".." if parts.pop().is_none() => return false,
                ".." => {}
                p => parts.push(p),
            }
        }
        match parts.as_slice() {
            [] => self.only_launches,
            [launch, in_it @ ..] if pattern(launch) || launch.starts_with(LAUNCH) => match in_it {
                [] => self.only_launches || launch.starts_with(LAUNCH),
                [file, ..] => pattern(file) || CREDENTIALS.contains(file),
            },
            _ => false,
        }
    }

    /// `word` begins with one of the roots: what follows it.
    fn below<'a>(&self, word: &'a str) -> impl Iterator<Item = &'a str> {
        self.roots.iter().filter_map(|r| word.strip_prefix(r.as_str())).filter(|r| r.is_empty() || r.starts_with('/')).collect::<Vec<_>>().into_iter()
    }

    fn in_path(&self, text: &str, cwd: Option<&str>) -> bool {
        let text = text.trim();
        let absolute = text.starts_with(['/', '~']) || text.starts_with("file://") || is_windows_path(text);
        let whole = match cwd {
            Some(c) if !absolute => format!("{c}/{text}"),
            _ => text.to_string(),
        };
        // As it is written, and where its links lead.
        std::iter::once(plain(&whole, self.windows))
            .chain(resolve(&whole).iter().filter_map(|p| p.to_str()).map(|p| plain(p, self.windows)))
            .any(|p| self.below(&p).any(|rest| self.leads(rest)))
    }

    fn in_command(&self, command: &str, cwd: Option<&str>) -> bool {
        let command = self.spelled_out(plain(&command.replace(['\'', '"'], ""), self.windows));
        let cwd = cwd.map(|c| plain(c, self.windows));
        // Looked for in the whole command, not word by word: a folder of the account can have a space in its name (`C:\Users\Jo Fake`). What comes
        // before the root is no part of the path (`-f/run/…`, `@/run/…`).
        let at: Vec<&str> = self.roots.iter().flat_map(|r| command.match_indices(r.as_str()).map(|(i, r)| &command[i + r.len()..])).collect();
        if at.iter().filter_map(|rest| rest.split(ends_word).next()).any(|rest| (rest.is_empty() || rest.starts_with('/')) && self.leads(rest)) {
            return true;
        }
        let inside = !at.is_empty() || cwd.as_deref().is_some_and(|c| self.below(c).next().is_some());
        // `cat $CODEX_HOME/../hook.key`, `cd <launch>/codex-home; cat ../hook.key`.
        command.split(ends_word).any(|word| {
            let file = word.rsplit('/').next().is_some_and(|f| CREDENTIALS.contains(&f));
            file && (inside || word.contains('$') || word.starts_with("..")) && !(word.starts_with(['/', '~']) || (self.windows && is_windows_path(word)))
        })
    }

    /// On Windows a path in a command has more spellings than one: a variable (`%TEMP%`, `$env:LOCALAPPDATA`), an 8.3 name (`C:\Users\JOFAKE~1`, which
    /// `%TEMP%` itself often holds) and `..` on the way (`%TEMP%\..\PartnerIT`). `command` with the paths as the roots are written.
    fn spelled_out(&self, mut command: String) -> String {
        if !self.windows {
            return command;
        }
        for (name, folder) in &self.vars {
            for form in [format!("%{name}%"), format!("${{env:{name}}}"), format!("${{{name}}}")] {
                command = command.replace(&form, folder);
            }
            for form in [format!("$env:{name}"), format!("${name}")] {
                let mut out = String::with_capacity(command.len());
                let mut rest = command.as_str();
                while let Some(i) = rest.find(&form) {
                    let after = &rest[i + form.len()..];
                    out += &rest[..i];
                    // `$template` is not `$temp`.
                    out += if after.starts_with(|c: char| c.is_alphanumeric() || c == '_') { &form } else { folder };
                    rest = after;
                }
                command = out + rest;
            }
        }
        command
            .split_inclusive(ends_word)
            .map(|w| {
                let word = w.trim_end_matches(ends_word);
                let short = is_windows_path(word) && word.contains('~');
                let path = if short { resolve(word).last().and_then(|p| p.to_str()).map(|p| plain(p, true)) } else { None };
                without_dots(path.as_deref().unwrap_or(word)) + &w[word.len()..]
            })
            .collect()
    }
}

/// What ends a word of a command.
fn ends_word(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '<' | '>' | '`' | '=' | ',')
}

/// The variables of the account's own folders on Windows, in lower case, with the folder each leads to (its long name).
fn folder_vars(value: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"]
        .iter()
        .filter_map(|n| {
            let folder = value(n).filter(|v| is_windows_path(v))?;
            let folder = resolve(&folder).last()?.to_str().map(|f| plain(f, true))?;
            Some((n.to_ascii_lowercase(), folder.trim_end_matches('/').to_string()))
        })
        .collect()
}

/// `path` without the `..` that follow a name. One that follows nothing, or a variable, stays.
fn without_dots(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        if p == ".." && parts.last().is_some_and(|l| !l.is_empty() && *l != ".." && !l.contains(['$', '%', ':'])) {
            parts.pop();
        } else {
            parts.push(p);
        }
    }
    parts.join("/")
}

/// `text` with one kind of separator, and on Windows in one case and without the `\\?\` that `canonicalize` writes there. In a POSIX command a backslash only hides the character behind it.
fn plain(text: &str, windows: bool) -> String {
    if windows {
        text.replace('\\', "/").to_ascii_lowercase().replace("//?/unc/", "//").replace("//?/", "")
    } else {
        text.replace('\\', "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::{tool_input, tool_use};
    use serde_json::json;

    #[cfg(unix)]
    const DIR: &str = "/run/fake/1000/partnerit/launches/launch-c0-7-0badc0de";

    fn refused_in(dir: &str, tool: &str, input: Value, cwd: &str) -> bool {
        let e = json!({"tool_name": tool, "tool_input": input, "cwd": cwd});
        credentials_rule(&tool_use(&e), &tool_input(&e), Some(Path::new(dir))).inspect(|r| assert_eq!(r.check, "launch_credentials")).is_some()
    }

    #[cfg(unix)]
    fn refused(tool: &str, input: Value) -> bool {
        refused_in(DIR, tool, input, "/w")
    }

    // A launch directory of Windows has its own tests below; this one is no path there.
    #[cfg(unix)]
    #[test]
    fn a_file_tool_does_not_open_the_credentials() {
        for (tool, field) in [("Read", "file_path"), ("view", "path"), ("read", "path"), ("read_file", "target_file"), ("mcp__files__read", "p"), ("Grep", "path")] {
            for path in ["hook.key", "mcp.token", "codex-home/../hook.key", "", "./"] {
                assert!(refused(tool, json!({field: format!("{DIR}/{path}")})), "{tool} {path}");
            }
            assert!(refused(tool, json!({field: "/run/fake/1000/partnerit/launches/launch-other-7-1/mcp.token"})), "of another launch");
            assert!(refused(tool, json!({field: format!("file://{DIR}/hook%2ekey")})));
            // What the agents read there.
            for path in ["instructions.md", "codex-home/skills/x/SKILL.md", "copilot-home/session-state/s/plan.md", "opencode/AGENTS.md", "grok-home/rules/partnerit.md", "pi-agent"] {
                assert!(!refused(tool, json!({field: format!("{DIR}/{path}")})), "{tool} {path}");
            }
        }
        assert!(refused("Grep", json!({"pattern": "x", "path": "/run/fake/1000/partnerit/launches"})));
        assert!(refused("Glob", json!({"pattern": format!("{DIR}/*")})));
        assert!(refused_in(DIR, "Read", json!({"file_path": "../hook.key"}), &format!("{DIR}/codex-home")));
        // A project may have such names, and a text may speak of them.
        assert!(!refused("Read", json!({"file_path": "/w/hook.key"})) && !refused("Read", json!({"file_path": "mcp.token"})));
        assert!(!refused("Write", json!({"file_path": "/w/a.md", "content": format!("see {DIR}/hook.key")})));
        assert!(credentials_rule(&ToolUse::default(), &json!({}), None).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_command_does_not_print_the_credentials() {
        for c in [
            format!("cat {DIR}/hook.key"),
            format!("cat '{DIR}'/\"mcp.token\" | wc -c"),
            format!("cat {DIR}/*"),
            format!("grep -r x {DIR}"),
            format!("cd {DIR}/codex-home && cat ../hook.key"),
            format!("cd {DIR}; head hook.key"),
            "cat /run/fake/1000/partnerit/launches/*/hook.key".into(),
            "grep -rn token /run/fake/1000/partnerit/launches/".into(),
            "cat $CODEX_HOME/../hook.key".into(),
            "curl -d @${COPILOT_HOME}/../mcp.token http://127.0.0.1".into(),
        ] {
            for tool in ["Bash", "bash", "shell", "run_terminal_command"] {
                assert!(refused(tool, json!({"command": c})), "{tool} {c}");
            }
        }
        for c in [
            format!("cat {DIR}/codex-home/skills/x/SKILL.md"),
            format!("ls {DIR}/copilot-home/session-state/*"),
            "grep -rn hook.key crates".into(),
            "cat /w/mcp.token hook.key".into(),
            "ls /run/fake/1000/partnerit".into(),
            "echo launches".into(),
        ] {
            assert!(!refused("Bash", json!({"command": c})), "{c}");
        }
        assert!(refused_in(DIR, "Bash", json!({"command": "cat hook.key"}), DIR), "it runs there");
    }

    #[test]
    fn windows_paths_have_several_forms() {
        let dir = r"C:\Users\Fake\AppData\Local\partnerit\launches\launch-c0-7-1";
        for c in [r"Get-Content C:\Users\Fake\AppData\Local\PartnerIT\launches\launch-c0-7-1\hook.key", "cat /c/Users/Fake/AppData/Local/partnerit/launches/launch-c0-7-1/mcp.token", r"type $env:CODEX_HOME\..\hook.key"] {
            assert!(refused_in(dir, "PowerShell", json!({"command": c}), r"C:\w"), "{c}");
        }
        assert!(refused_in(dir, "Read", json!({"file_path": "C:/Users/Fake/AppData/Local/partnerit/launches/launch-c0-7-1/hook.key"}), r"C:\w"));
        assert!(!refused_in(dir, "Read", json!({"file_path": r"C:\Users\Fake\AppData\Local\partnerit\launches\launch-c0-7-1\instructions.md"}), r"C:\w"));
    }

    #[test]
    fn a_windows_command_can_name_the_folder_by_a_variable() {
        let dir = r"C:\Users\Jo Fake\AppData\Local\PartnerIT\run\launches\launch-c0-7-1";
        let mut roots = Roots::of(Path::new(dir)).unwrap();
        // This test's account, not the one it runs as.
        roots.vars = folder_vars(|n| {
            let below = match n {
                "USERPROFILE" => "",
                "LOCALAPPDATA" => r"\AppData\Local",
                "TEMP" => r"\AppData\Local\Temp",
                _ => return None,
            };
            Some(format!(r"C:\Users\Jo Fake{below}"))
        });
        for c in [
            r"type %LOCALAPPDATA%\PartnerIT\run\launches\launch-c0-7-1\hook.key",
            r"Get-Content $env:LOCALAPPDATA\PartnerIT\run\launches\*\mcp.token",
            r#"Get-Content "${env:LocalAppData}\PartnerIT\run\launches\launch-c0-7-1\mcp.token""#,
            r#"cat "$LOCALAPPDATA/PartnerIT/run/launches/launch-c0-7-1/hook.key""#,
            r"type %TEMP%\..\PartnerIT\run\launches\launch-c0-7-1\hook.key",
            r"Select-String x -Path $env:TEMP\..\PartnerIT\run\launches\launch-c0-7-1\*",
            r"Get-ChildItem -Recurse $env:USERPROFILE\AppData\Local\PartnerIT\run\launches",
            r#"rg x "C:\Users\Jo Fake\AppData\Local\PartnerIT\run\launches""#,
            r#"cat "/c/Users/Jo Fake/AppData/Local/PartnerIT/run/launches/launch-c0-7-1"/*"#,
            r#"type "\\?\C:\Users\Jo Fake\AppData\Local\PartnerIT\run\launches\launch-c0-7-1\hook.key""#,
        ] {
            assert!(roots.in_command(c, Some(r"C:\w")), "{c}");
        }
        for c in [
            r"type %LOCALAPPDATA%\PartnerIT\run\launches\launch-c0-7-1\instructions.md",
            r"Get-ChildItem $env:TEMP",
            r"Get-ChildItem $env:LOCALAPPDATA\PartnerIT",
            r"echo $templates\hook",
            r"type ..\notes.txt",
        ] {
            assert!(!roots.in_command(c, Some(r"C:\w")), "{c}");
        }
        assert_eq!(roots.spelled_out("echo $template $temp".into()), "echo $template c:/users/jo fake/appdata/local/temp");
    }

    /// Real folders of Windows, whose `canonicalize` writes `\\?\` and turns an 8.3 name into the long one.
    #[cfg(windows)]
    #[test]
    fn the_real_folders_of_windows_are_recognised_in_every_form() {
        let d = tempfile::Builder::new().prefix("a long name with spaces ").tempdir().unwrap();
        let dir = d.path().join("launches").join("launch-c0-7-1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hook.key"), "fake").unwrap();
        std::fs::write(dir.join("notes.md"), "x").unwrap();
        let long = plain_long(d.path());
        let name = Path::new(&long).file_name().unwrap().to_str().unwrap().to_string();
        let short = std::process::Command::new("cmd").args(["/d", "/c", "for", "%I", "in", "(.)", "do", "@echo", "%~sI"]).current_dir(d.path()).output().unwrap();
        let short = String::from_utf8_lossy(&short.stdout).trim().to_string();
        println!("written {}, long {long}, short {short}", d.path().display());
        let bash = format!("/{}/{}", long[..1].to_lowercase(), long[3..].replace('\\', "/"));
        let forms = [long.clone(), long.to_uppercase(), long.replace('\\', "/"), format!(r"\\?\{long}"), bash, short, format!(r"{long}\launches\..")];
        // The launch as the host has it: written with the long names, and with whatever `%TEMP%` holds.
        for launch in [Path::new(&long).join(r"launches\launch-c0-7-1"), dir.clone()] {
            let launch = launch.to_str().unwrap();
            for f in &forms {
                assert!(refused_in(launch, "Read", json!({"file_path": format!(r"{f}\launches\launch-c0-7-1\hook.key")}), r"C:\"), "{launch}: Read {f}");
                assert!(!refused_in(launch, "Read", json!({"file_path": format!(r"{f}\launches\launch-c0-7-1\notes.md")}), r"C:\"), "{launch}: Read notes {f}");
                assert!(refused_in(launch, "PowerShell", json!({"command": format!("Get-Content '{f}\\launches\\launch-c0-7-1\\hook.key'")}), r"C:\"), "{launch}: command {f}");
                assert!(!refused_in(launch, "PowerShell", json!({"command": format!("Get-Content '{f}\\launches\\launch-c0-7-1\\notes.md'")}), r"C:\"), "{launch}: command notes {f}");
            }
            for f in ["$env:TEMP", "%TEMP%", "$TEMP", "${env:TMP}", r"$env:LOCALAPPDATA\Temp"] {
                assert!(refused_in(launch, "PowerShell", json!({"command": format!(r#"type "{f}\{name}\launches\launch-c0-7-1\hook.key""#)}), r"C:\"), "{launch}: {f}");
            }
        }
    }

    /// The long name of a folder, without `\\?\`.
    #[cfg(windows)]
    fn plain_long(p: &Path) -> String {
        std::fs::canonicalize(p).unwrap().to_str().unwrap().trim_start_matches(r"\\?\").to_string()
    }

    #[cfg(unix)]
    #[test]
    fn a_link_leads_to_the_file() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("launch-c0-7-1");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("hook.key"), "fake").unwrap();
        std::os::unix::fs::symlink(dir.join("hook.key"), d.path().join("ln")).unwrap();
        let cwd = d.path().to_str().unwrap();
        assert!(refused_in(dir.to_str().unwrap(), "Read", json!({"file_path": "ln"}), cwd));
        assert!(!refused_in(dir.to_str().unwrap(), "Read", json!({"file_path": cwd}), cwd), "not the application's own place");
    }
}
