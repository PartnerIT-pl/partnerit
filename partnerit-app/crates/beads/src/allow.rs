//! The allow list of `bd` subcommands and flags for the generic entry `Database::run` (the future MCP tool
//! `bd(system, command…)`).
//!
//! Decided from the real `bd --help` of 1.3.4. Everything that is not in [`RULES`] is refused by name, with an
//! English message that lists what is allowed. Arguments are always passed as an argument vector, never through a
//! shell; standard input of `bd` is always empty, so `--stdin` could not work anyway and is not allowed.
//!
//! # Allowed subcommands
//!
//! | Subcommand | Kind | Why |
//! |---|---|---|
//! | `show`, `list`, `ready`, `search`, `count`, `blocked`, `children`, `stale`, `status`, `statuses`, `types` | read | looking at issues |
//! | `dep list`, `dep tree`, `dep cycles`, `label list` | read | looking at links and labels |
//! | `create`, `update` (including `--claim`), `note`, `close`, `reopen`, `comment`, `unclaim`, `defer`, `undefer` | write | the daily work with issues |
//! | `dep add`, `dep remove`, `dep relate`, `dep unrelate`, `link`, `label add`, `label remove` | write | links and labels |
//!
//! # Refused subcommands (examples; everything not listed above is refused)
//!
//! | Subcommand | Why it is refused |
//! |---|---|
//! | `init`, `bootstrap`, `migrate`, `upgrade`, `rename-prefix`, `admin` | create, convert or rename the database; the library does this itself, once |
//! | `config`, `kv`, `remember`, `forget`, `metrics`, `setup`, `hooks`, `onboard`, `rules` | change settings, install hooks or write files outside the database; the library sets what it needs |
//! | `edit`, `create-form`, `todo`, `human` | open an editor or an interactive form |
//! | `import`, `export`, `backup`, `restore`, `audit` | read or write arbitrary paths; the library does its own full export |
//! | `sync`, `dolt`, `vc`, `branch`, `federation`, `diff`, `conflicts`, `serve`, `repo`, `worktree` | remote access, other branches or databases, long-running servers |
//! | `delete`, `purge`, `prune`, `gc`, `flatten`, `compact`, `events` (including `prune`) | destroy history or journal records the upload still needs |
//! | `sql` | raw SQL bypasses every check and the journal |
//! | `jira`, `linear`, `github`, `gitlab`, `ado`, `notion`, `mail`, `ship` | network integrations |
//! | `formula`, `mol`, `cook`, `gate`, `swarm`, `epic`, `merge-slot`, `heartbeat`, `reclaim`, `promote` | workflow engines the application does not use |
//! | `doctor`, `where`, `info`, `context`, `ping`, `prime`, `quickstart`, `completion`, `schema`, `version`, `help` | not needed; `doctor` can repair (write) |
//! | `--db`, `--database`, `-C`/`--directory`, `--global`, `--readonly`, `--sandbox`, `--actor`, `--dolt-auto-commit`, `--cpu-profile`, `--mem-profile` | flags that change the database location, the identity or where `bd` writes: global flags are never accepted |
//!
//! Flags are allowed per subcommand, from the same help text. Never allowed anywhere: flags that read or write a
//! file (`--file`, `--body-file`, `--design-file`, `--reason-file`, `--output`/`-o`, `--graph`, `--metadata`,
//! which accepts `@file`), `--stdin`, `--repo` and `--prefix` (they route an issue to another repository),
//! `--force` of `create` (it overrides the prefix check, so an issue could get a prefix that is not the database's),
//! `--watch` (never ends) and the flags of workflow engines.
//!
//! `--force` (`-f` on `close`) is allowed (owner's decision, 2026-12-22) where `bd` 1.3.4 has it besides `create`:
//! `close` (open children, a live blocker, a claim of another actor), `update` (overwrite another actor's claim, close
//! despite children) and `unclaim` (release a claim held by another actor).
//!
//! `update <id> --unclaim` is not a flag of `bd` 1.3.4; agents write it, so [`normalise`] turns it into `unclaim <id>`.
//!
//! A value that starts with `-` must be written as `--flag=value`, otherwise it is read as a flag and refused.
//! After a bare `--` everything is an argument (an issue text, an identifier), never a flag.

use crate::error::{Error, Result};

#[derive(Debug)]
pub struct Rule {
    /// One or two words: `["show"]` or `["dep", "add"]`.
    pub path: &'static [&'static str],
    /// Writes to the database: it goes through the write queue, may create the database and is refused in a
    /// read-only handle.
    pub write: bool,
    /// Allowed flags, long names without dashes plus single-letter short names.
    pub flags: &'static [&'static str],
}

macro_rules! flags {
    ($($extra:literal),* $(,)?) => {
        &[$($extra),*]
    };
}

const LIST_FLAGS: &[&str] = &[
    "assignee", "a", "all", "brief", "closed-after", "closed-before", "created-after", "created-before", "deferred",
    "desc-contains", "due-after", "due-before", "exclude-label", "exclude-type", "flat", "id", "label", "l",
    "label-any", "limit", "n", "long", "no-assignee", "no-labels", "no-parent", "notes-contains", "overdue", "parent",
    "pretty", "priority", "p", "priority-max", "priority-min", "ready", "reverse", "r", "sort", "status", "s", "title",
    "title-contains", "tree", "type", "t", "updated-after", "updated-before",
];

const SEARCH_FLAGS: &[&str] = &[
    "assignee", "a", "closed-after", "closed-before", "created-after", "created-before", "desc-contains", "label",
    "l", "label-any", "limit", "n", "long", "no-assignee", "no-labels", "notes-contains", "priority-max",
    "priority-min", "query", "reverse", "r", "sort", "status", "s", "type", "t", "updated-after", "updated-before",
];

const COUNT_FLAGS: &[&str] = &[
    "assignee", "a", "by-assignee", "by-label", "by-priority", "by-status", "by-type", "closed-after", "closed-before",
    "created-after", "created-before", "desc-contains", "empty-description", "id", "label", "l", "label-any",
    "no-assignee", "no-labels", "notes-contains", "priority", "p", "priority-max", "priority-min", "status", "s",
    "title", "title-contains", "type", "t", "updated-after", "updated-before",
];

/// The allowed flags that take no value in any subcommand (`bd --help` of 1.3.4; `-r` is `--reverse` in one and `--reason` in
/// another, so it is not here).
const SWITCHES: &[&str] = &[
    "all", "assigned", "brief", "brief-deps", "by-assignee", "by-label", "by-priority", "by-status", "by-type", "children", "claim", "dry-run", "empty-description", "explain", "f", "flat", "force",
    "include-comments", "include-deferred", "include-dependents", "local-time", "long", "no-activity", "no-assignee", "no-blocked", "no-inherit-labels", "no-labels", "no-parent", "no-pinned", "overdue", "pinned", "plain",
    "pretty", "ready", "refs", "reverse", "sections", "short", "silent", "suggest-next", "thread", "tree", "u", "unassigned",
];

/// The allow list. Order matters only for the message that lists it.
pub const RULES: &[Rule] = &[
    Rule { path: &["show"], write: false, flags: flags!["brief-deps", "children", "id", "include-comments", "include-dependents", "local-time", "long", "refs", "short", "thread"] },
    Rule { path: &["list"], write: false, flags: LIST_FLAGS },
    Rule {
        path: &["ready"],
        write: false,
        flags: flags!["assignee", "a", "brief", "exclude-label", "exclude-type", "explain", "include-deferred", "label", "l", "label-any", "limit", "n", "parent", "plain", "priority", "p", "sort", "s", "type", "t", "unassigned", "u"],
    },
    Rule { path: &["search"], write: false, flags: SEARCH_FLAGS },
    Rule { path: &["count"], write: false, flags: COUNT_FLAGS },
    Rule { path: &["blocked"], write: false, flags: flags!["exclude-label", "label", "l", "label-any", "parent"] },
    Rule { path: &["children"], write: false, flags: flags!["pretty"] },
    Rule { path: &["stale"], write: false, flags: flags!["days", "d", "exclude-label", "label", "l", "label-any", "limit", "n", "status", "s"] },
    Rule { path: &["status"], write: false, flags: flags!["all", "assigned", "no-activity", "no-blocked"] },
    Rule { path: &["statuses"], write: false, flags: flags![] },
    Rule { path: &["types"], write: false, flags: flags!["sections"] },
    Rule { path: &["dep", "list"], write: false, flags: flags!["direction", "type", "t"] },
    Rule { path: &["dep", "tree"], write: false, flags: flags!["direction", "max-depth", "d", "status"] },
    Rule { path: &["dep", "cycles"], write: false, flags: flags![] },
    Rule { path: &["label", "list"], write: false, flags: flags![] },
    Rule {
        path: &["create"],
        write: true,
        flags: flags!["acceptance", "assignee", "a", "context", "defer", "deps", "description", "d", "design", "dry-run", "due", "estimate", "e", "external-ref", "id", "labels", "l", "no-inherit-labels", "notes", "parent", "priority", "p", "silent", "spec-id", "status", "s", "title", "type", "t"],
    },
    Rule {
        path: &["update"],
        write: true,
        flags: flags!["acceptance", "add-label", "append-notes", "assignee", "a", "claim", "defer", "description", "d", "design", "due", "estimate", "e", "external-ref", "if-assignee", "if-status", "notes", "parent", "priority", "p", "remove-label", "set-labels", "spec-id", "status", "s", "title", "type", "t", "force"],
    },
    Rule { path: &["note"], write: true, flags: flags![] },
    Rule { path: &["close"], write: true, flags: flags!["reason", "r", "suggest-next", "force", "f"] },
    Rule { path: &["reopen"], write: true, flags: flags!["reason", "r"] },
    Rule { path: &["comment"], write: true, flags: flags![] },
    Rule { path: &["unclaim"], write: true, flags: flags!["if-assignee", "reason", "r", "force"] },
    Rule { path: &["defer"], write: true, flags: flags!["reason", "until"] },
    Rule { path: &["undefer"], write: true, flags: flags![] },
    Rule { path: &["dep", "add"], write: true, flags: flags!["blocked-by", "depends-on", "type", "t"] },
    Rule { path: &["dep", "remove"], write: true, flags: flags![] },
    Rule { path: &["dep", "relate"], write: true, flags: flags![] },
    Rule { path: &["dep", "unrelate"], write: true, flags: flags![] },
    Rule { path: &["link"], write: true, flags: flags!["type", "t"] },
    Rule { path: &["label", "add"], write: true, flags: flags![] },
    Rule { path: &["label", "remove"], write: true, flags: flags![] },
];

/// The allowed commands as one line, for error messages.
pub fn allowed_commands() -> String {
    RULES.iter().map(|r| r.path.join(" ")).collect::<Vec<_>>().join(", ")
}

/// One sentence for the refusals of `help` and `--help`: where the allowed subcommands are described.
const HELP_HINT: &str = "For what the allowed subcommands do and which arguments they take, read the description of this tool (`bd` has no help here).";

fn asks_for_help(argv: &[String]) -> bool {
    argv.first().is_some_and(|f| f == "help") || argv.iter().take_while(|a| *a != "--").any(|a| a == "--help" || a == "-h")
}

/// Rewrites the one spelling that agents use and `bd` does not have: `update <id> --unclaim` becomes `unclaim <id>`
/// (the other arguments stay and are checked by the rules of `unclaim`). Everything else is returned as it is.
pub fn normalise(argv: &[String]) -> Vec<String> {
    let flag = |a: &String| a == "--unclaim";
    if argv.first().is_some_and(|f| f == "update") && argv.iter().take_while(|a| *a != "--").any(flag) {
        let mut out = vec!["unclaim".to_string()];
        let mut ended = false;
        for a in &argv[1..] {
            if !ended && a == "--" {
                ended = true;
            }
            if ended || !flag(a) {
                out.push(a.clone());
            }
        }
        return out;
    }
    argv.to_vec()
}

/// A checked command line: the rule that matched and the arguments after the subcommand words.
#[derive(Debug)]
pub struct Checked {
    pub rule: &'static Rule,
    pub rest: Vec<String>,
}

/// Checks `argv` (without the program name) against [`RULES`].
pub fn check(argv: &[String]) -> Result<Checked> {
    let Some(first) = argv.first() else {
        return Err(Error::NotAllowed(format!("no bd subcommand given. Allowed subcommands: {}.", allowed_commands())));
    };
    if first.starts_with('-') {
        return Err(Error::NotAllowed(format!(
            "bd flags before the subcommand are not accepted ({first:?}); they could change the database or the identity. \
             Allowed subcommands: {}.{}",
            allowed_commands(),
            if asks_for_help(argv) { format!(" {HELP_HINT}") } else { String::new() }
        )));
    }
    let second = argv.get(1).map(String::as_str).filter(|s| !s.starts_with('-'));
    let rule = RULES
        .iter()
        .find(|r| match r.path {
            [a] => *a == first,
            [a, b] => *a == first && Some(*b) == second,
            _ => false,
        })
        .ok_or_else(|| {
            Error::NotAllowed(format!(
                "bd subcommand {:?} is not allowed. Allowed subcommands: {}.{}",
                if matches!(first.as_str(), "dep" | "label") { format!("{first} {}", second.unwrap_or("")).trim().to_string() } else { first.clone() },
                allowed_commands(),
                if asks_for_help(argv) { format!(" {HELP_HINT}") } else { String::new() }
            ))
        })?;
    let rest: Vec<String> = argv[rule.path.len()..].to_vec();
    for (i, token) in rest.iter().enumerate() {
        if token == "--" {
            // `bd` takes the word after a flag as its value, also this one, and goes on reading flags after it (checked on 1.3.4).
            if let Some(flag) = i.checked_sub(1).map(|b| &rest[b]).filter(|f| f.len() > 1 && f.starts_with('-') && !f.contains('=') && !SWITCHES.contains(&f.trim_start_matches('-'))) {
                return Err(Error::NotAllowed(format!("\"--\" directly after the flag {flag:?} is not accepted: `bd` would read it as the value of the flag. Write the value as {flag}=value.")));
            }
            break;
        }
        if token.len() < 2 || !token.starts_with('-') {
            continue;
        }
        let name = token.trim_start_matches('-');
        let name = name.split_once('=').map_or(name, |(n, _)| n);
        let long = token.starts_with("--");
        // A short flag is one letter; `-ab` and `-5` are not flags we know.
        let known = rule.flags.contains(&name) && if long { name.len() > 1 } else { name.len() == 1 };
        if !known {
            return Err(Error::NotAllowed(format!(
                "flag {:?} is not allowed for `bd {}`. Allowed flags: {}. A value that starts with '-' must be written as --flag=value.{}",
                token.split_once('=').map_or(token.as_str(), |(n, _)| n),
                rule.path.join(" "),
                if rule.flags.is_empty() {
                    "none".to_string()
                } else {
                    rule.flags.iter().map(|f| if f.len() == 1 { format!("-{f}") } else { format!("--{f}") }).collect::<Vec<_>>().join(" ")
                },
                if asks_for_help(argv) { format!(" {HELP_HINT}") } else { String::new() }
            )));
        }
    }
    Ok(Checked { rule, rest })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn allowed_commands_pass_and_are_matched_by_one_or_two_words() {
        assert_eq!(check(&v(&["list", "--status=open", "-n", "5"])).unwrap().rule.path, ["list"]);
        assert_eq!(check(&v(&["dep", "add", "a-1", "a-2"])).unwrap().rule.path, ["dep", "add"]);
        assert!(check(&v(&["update", "a-1", "--claim"])).unwrap().rule.write);
        assert!(!check(&v(&["show", "a-1"])).unwrap().rule.write);
    }

    #[test]
    fn forbidden_subcommands_are_refused_by_name_with_the_allowed_list() {
        for cmd in [
            "init", "edit", "config", "import", "export", "daemon", "sync", "delete", "purge", "prune", "sql", "dolt",
            "events", "backup", "restore", "serve", "gc", "flatten", "admin", "migrate", "hooks", "setup", "doctor",
            "kv", "remember", "mol", "formula", "gate", "jira", "github", "bootstrap", "rename-prefix", "vc", "branch",
        ] {
            let e = check(&v(&[cmd])).unwrap_err().to_string();
            assert!(e.contains(&format!("{cmd:?}")) && e.contains("not allowed") && e.contains("Allowed subcommands: show"), "{cmd}: {e}");
        }
        assert!(check(&v(&["dep", "bogus"])).unwrap_err().to_string().contains("\"dep bogus\""));
        assert!(check(&v(&[])).is_err());
    }

    #[test]
    fn flags_that_change_the_database_location_or_reach_files_are_refused() {
        for flags in [
            vec!["--db=/x"], vec!["--db", "/x"], vec!["--database=x"], vec!["-C", "/x"], vec!["--directory=/x"],
            vec!["--global"], vec!["--readonly"], vec!["--sandbox"], vec!["--actor=root"], vec!["--dolt-auto-commit=off"],
            vec!["--cpu-profile"], vec!["--mem-profile=/x"], vec!["--body-file=/etc/passwd"], vec!["--file=x"],
            vec!["--stdin"], vec!["--metadata=@/etc/passwd"], vec!["--repo=/x"], vec!["--prefix=x"], vec!["--force"],
            vec!["--output=/x"], vec!["-o", "/x"], vec!["--graph=x"], vec!["--design-file=x"], vec!["--watch"], vec!["-w"],
        ] {
            let mut argv = v(&["create", "title"]);
            argv.extend(v(&flags));
            let e = check(&argv).unwrap_err().to_string();
            assert!(e.contains("not allowed"), "{flags:?}: {e}");
            // The same on a read command and in front of the subcommand.
            let mut argv = v(&["list"]);
            argv.extend(v(&flags));
            assert!(check(&argv).is_err(), "{flags:?}");
            let mut argv = v(&flags);
            argv.push("list".into());
            assert!(check(&argv).is_err(), "{flags:?} first");
        }
    }

    /// The end of the flags is the end for `bd` too: after a flag that takes a value, `--` would be that value.
    #[test]
    fn the_end_of_the_flags_is_not_the_value_of_a_flag() {
        for argv in [&["list", "--assignee", "--", "--db=/x"][..], &["list", "-a", "--", "--db=/x"], &["create", "--title=x", "--assignee", "--", "--body-file=/x"], &["close", "-r", "--", "--db=/x"]] {
            let e = check(&v(argv)).unwrap_err().to_string();
            assert!(e.contains("directly after the flag"), "{argv:?}: {e}");
        }
        for argv in [&["create", "--type=task", "--", "--title-like"][..], &["note", "a-1", "--", "--db is a flag"], &["list", "--assignee", "alice", "--"], &["show", "--include-comments", "--include-dependents", "--", "a-1"], &["update", "--claim", "--", "a-1"]] {
            assert!(check(&v(argv)).is_ok(), "{argv:?}");
        }
    }

    #[test]
    fn force_is_allowed_where_bd_has_it_except_for_create_and_nowhere_else() {
        for argv in [&["close", "a-1", "--force"][..], &["close", "a-1", "-f"], &["update", "a-1", "--force", "--status=closed"], &["unclaim", "a-1", "--force"]] {
            assert!(check(&v(argv)).is_ok(), "{argv:?}");
        }
        for argv in [&["create", "t", "--force"][..], &["list", "--force"], &["reopen", "a-1", "--force"], &["note", "a-1", "--force"], &["--force", "close", "a-1"], &["dep", "add", "a", "b", "--force"]] {
            assert!(check(&v(argv)).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn update_with_unclaim_becomes_unclaim() {
        assert_eq!(normalise(&v(&["update", "a-1", "--unclaim"])), v(&["unclaim", "a-1"]));
        assert_eq!(normalise(&v(&["update", "--unclaim", "a-1", "--reason=x"])), v(&["unclaim", "a-1", "--reason=x"]));
        assert_eq!(normalise(&v(&["update", "a-1", "--", "--unclaim"])), v(&["update", "a-1", "--", "--unclaim"]));
        assert_eq!(normalise(&v(&["update", "a-1", "--claim"])), v(&["update", "a-1", "--claim"]));
        assert_eq!(normalise(&v(&["list", "--unclaim"])), v(&["list", "--unclaim"]));
        assert!(check(&normalise(&v(&["update", "a-1", "--unclaim"]))).unwrap().rule.write);
    }

    #[test]
    fn a_request_for_help_is_refused_with_a_pointer_to_the_tool_description() {
        for argv in [&["help"][..], &["--help"], &["list", "--help"], &["close", "-h"], &["help", "close"]] {
            let e = check(&v(argv)).unwrap_err().to_string();
            assert!(e.contains("not allowed") || e.contains("not accepted"), "{argv:?}: {e}");
            assert!(e.contains("description of this tool"), "{argv:?}: {e}");
        }
        assert!(!check(&v(&["sql", "x"])).unwrap_err().to_string().contains("description of this tool"));
    }

    #[test]
    fn a_dash_value_needs_the_equals_form_and_double_dash_ends_the_flags() {
        assert!(check(&v(&["update", "a-1", "--notes", "-x"])).is_err());
        assert!(check(&v(&["update", "a-1", "--notes=-x"])).is_ok());
        assert!(check(&v(&["comment", "a-1", "--", "--db=/x"])).is_ok());
        assert!(check(&v(&["list", "-ab"])).is_err());
        assert!(check(&v(&["list", "-5"])).is_err());
        assert!(check(&v(&["list", "-p"])).is_ok());
        assert!(check(&v(&["list", "--p"])).is_err());
    }
}
