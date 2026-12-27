//! One source of the guard patterns: what is destructive, what ends a login shell, what looks like
//! a secret — for POSIX shells (the `tmux` driver), PowerShell (the `win-rdp` driver) and GUI
//! actions on a remote desktop (button labels, key combinations).
//!
//! The expressions are the harness drivers' own strings, recorded verbatim in
//! `data/upstream-patterns.tsv` (with the harness commit they come from) and matched by [`ere`],
//! which gives them the semantics of `grep -E` / `grep -Ei` that the drivers apply. Port of
//! `skills/tmux/tmux.sh` (`DESTRUCTIVE_PATTERNS`, `LOGIN_SHELL_PATTERNS`, `SECRET_PATTERNS`,
//! `guard`) and `skills/win-rdp/rdp.sh` (`SECRET_PATTERNS`, `DESTRUCTIVE_PATTERNS`,
//! `DESTRUCTIVE_ALLOW`, `REMOVE_*_RE`, `remove_destructive`, `LABEL_DESTRUCTIVE`, `guard_ps`,
//! `guard_label`, the key check of `cmd_key`).
//!
//! Three deliberate differences from the drivers. Two only ever refuse more: the port's own
//! expressions in `data/port-patterns.tsv` ([`additions`]: destructive commands whose options,
//! operands or command name are spelled differently from what the driver's expressions expect),
//! kept apart from the imported table; and the PowerShell check run per command as well
//! ([`powershell::destructive_hit`]: the allow list releases only the command that carries it). The third refuses less, by the
//! owner's decision of 2026-12-27 (job-8vg.55): commands that the driver's expressions take for destructive by accident pass
//! ([`posix::without_harmless`], and `shutdown /a` in front of a `;`). All are listed, text by text, in `tests/fixtures/known-differences.json`, which the
//! conformance tests check against grep.
//!
//! A secret hit returns only a stable rule identifier, never the matched text.

pub mod ere;
pub mod ps_lex;

use std::fmt;
use std::sync::OnceLock;

use ere::{Case, Ere};

/// Stable identifier of one expression, safe to log and to show (it never contains the text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(&'static str);

impl RuleId {
    pub fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// The recorded harness expressions.
pub mod upstream {
    use super::Case;

    /// The data file: `<set><TAB><expression>` lines after a `#` header.
    pub const DATA: &str = include_str!("../data/upstream-patterns.tsv");

    /// A set of expressions of one driver, in the driver's order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum PatternSet {
        TmuxDestructive,
        TmuxLoginShell,
        TmuxSecret,
        RdpSecret,
        RdpDestructive,
        RdpAllow,
        RdpRemoveCmd,
        RdpRemoveFlag,
        RdpRemoveTarget,
        RdpRemovePipe,
        RdpLabel,
        RdpKeys,
    }

    impl PatternSet {
        pub const ALL: [PatternSet; 12] = [
            PatternSet::TmuxDestructive,
            PatternSet::TmuxLoginShell,
            PatternSet::TmuxSecret,
            PatternSet::RdpSecret,
            PatternSet::RdpDestructive,
            PatternSet::RdpAllow,
            PatternSet::RdpRemoveCmd,
            PatternSet::RdpRemoveFlag,
            PatternSet::RdpRemoveTarget,
            PatternSet::RdpRemovePipe,
            PatternSet::RdpLabel,
            PatternSet::RdpKeys,
        ];

        /// Name used in the data file.
        pub fn name(self) -> &'static str {
            match self {
                PatternSet::TmuxDestructive => "tmux.destructive",
                PatternSet::TmuxLoginShell => "tmux.login_shell",
                PatternSet::TmuxSecret => "tmux.secret",
                PatternSet::RdpSecret => "rdp.secret",
                PatternSet::RdpDestructive => "rdp.destructive",
                PatternSet::RdpAllow => "rdp.allow",
                PatternSet::RdpRemoveCmd => "rdp.remove_cmd",
                PatternSet::RdpRemoveFlag => "rdp.remove_flag",
                PatternSet::RdpRemoveTarget => "rdp.remove_target",
                PatternSet::RdpRemovePipe => "rdp.remove_pipe",
                PatternSet::RdpLabel => "rdp.label",
                PatternSet::RdpKeys => "rdp.keys",
            }
        }

        pub fn from_name(name: &str) -> Option<PatternSet> {
            PatternSet::ALL.into_iter().find(|s| s.name() == name)
        }

        /// How the driver calls grep: `tmux.sh` uses `grep -Eq` for the destructive and
        /// login-shell sets and `grep -Eqi` for secrets; `rdp.sh` uses `grep -Eqi` everywhere.
        pub fn case(self) -> Case {
            match self {
                PatternSet::TmuxDestructive | PatternSet::TmuxLoginShell => Case::Sensitive,
                _ => Case::Insensitive,
            }
        }
    }

    /// The harness commit the expressions were taken from.
    pub fn harness_commit() -> &'static str {
        DATA.lines()
            .find_map(|l| l.strip_prefix("# harness-commit: "))
            .map(|c| c.split_whitespace().next().unwrap_or(c))
            .unwrap_or("unknown")
    }

    /// Parses a data file in this format into `(set name, expression)` pairs in file order.
    pub fn parse(data: &str) -> Vec<(&str, &str)> {
        data.lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| l.split_once('\t').expect("data line: <set><TAB><expression>"))
            .collect()
    }

    /// The recorded expressions of one set, in order.
    pub fn expressions(set: PatternSet) -> Vec<&'static str> {
        parse(DATA).into_iter().filter(|(s, _)| *s == set.name()).map(|(_, e)| e).collect()
    }
}

/// The port's own expressions (`data/port-patterns.tsv`), kept apart from the imported table so a
/// re-import from the harness does not lose them and the per-expression conformance with grep stays
/// a comparison of the original expressions only.
///
/// Deliberate difference from the original: the drivers have no such expressions. They close gaps
/// of the original table (option order, grouping and long forms, quoted operands, other names of
/// the same command); each one, and every corpus text whose verdict it changes, is listed in
/// `tests/fixtures/known-differences.json`.
pub mod additions {
    use super::upstream::{parse, PatternSet};

    /// The data file, in the format of [`super::upstream::DATA`].
    pub const DATA: &str = include_str!("../data/port-patterns.tsv");

    /// The port's expressions added to one set, in order (empty for sets without additions).
    pub fn expressions(set: PatternSet) -> Vec<&'static str> {
        parse(DATA).into_iter().filter(|(s, _)| *s == set.name()).map(|(_, e)| e).collect()
    }
}

use upstream::PatternSet;

/// `TRUNCATE TABLE`: counts only in a text for a database client ([`posix::destructive_rule`]).
const SQL_TRUNCATE: &str = "posix.destructive.port.sql-truncate";

/// Rule identifiers of the port's additions, position by position (see [`additions`]).
fn addition_rule_ids(set: PatternSet) -> &'static [&'static str] {
    match set {
        PatternSet::TmuxDestructive => &[
            "posix.destructive.port.rm-option-before-root",
            "posix.destructive.port.rm-option-after-root",
            "posix.destructive.port.chmod-recursive-777-root",
            "posix.destructive.port.chown-recursive-root",
            "posix.destructive.port.iptables-flush",
            "posix.destructive.port.truncate-size-zero",
            "posix.destructive.port.systemctl-stop",
            "posix.destructive.port.pfctl-flush",
            "posix.destructive.port.dd-to-device",
            "posix.destructive.port.redirect-to-disk",
            "posix.destructive.port.sql-drop",
            "posix.destructive.port.mkfs-alias",
            "posix.destructive.port.user-group-delete-alias",
            "posix.destructive.port.init-quoted",
            "posix.destructive.port.service-stop-quoted",
            "posix.destructive.port.ipfw-flush-quoted",
            "posix.destructive.port.zfs-destroy-quoted",
            "posix.destructive.port.gpart-destroy-quoted",
            "posix.destructive.port.redirect-to-other-disk",
            "posix.destructive.port.nft-flush",
            "posix.destructive.port.find-delete-root",
            "posix.destructive.port.wipefs",
            "posix.destructive.port.sgdisk-zap",
            "posix.destructive.port.shred-blkdiscard",
            SQL_TRUNCATE,
            "posix.destructive.port.kill-every-process",
            "posix.destructive.port.kill-by-name",
        ],
        PatternSet::RdpDestructive => &[
            "ps.destructive.port.service-stop-alias",
            "ps.destructive.port.set-service-value",
            "ps.destructive.port.firewall-off-value",
            "ps.destructive.port.execution-policy-value",
            "ps.destructive.port.execution-policy-bypass",
            "ps.destructive.port.process-stop-by-name",
            "ps.destructive.port.taskkill-by-name",
            "ps.destructive.port.net-user-delete",
            "ps.destructive.port.bcdedit-dash",
        ],
        PatternSet::RdpRemoveFlag => &["ps.destructive.port.remove-subdirectories"],
        _ => &[],
    }
}

/// Rule identifiers, position by position, for each recorded set.
fn rule_ids(set: PatternSet) -> &'static [&'static str] {
    match set {
        PatternSet::TmuxDestructive => &[
            "posix.destructive.rm-recursive-root",
            "posix.destructive.rm-force-root",
            "posix.destructive.mkfs",
            "posix.destructive.dd-to-device",
            "posix.destructive.redirect-to-disk",
            "posix.destructive.fork-bomb",
            "posix.destructive.shutdown",
            "posix.destructive.chmod-777-root",
            "posix.destructive.chown-root",
            "posix.destructive.iptables-flush",
            "posix.destructive.sql-drop",
            "posix.destructive.truncate-zero",
            "posix.destructive.user-group-delete",
            "posix.destructive.systemctl-stop",
            "posix.destructive.service-stop",
            "posix.destructive.ipfw-flush",
            "posix.destructive.pfctl-flush",
            "posix.destructive.newfs",
            "posix.destructive.zfs-destroy",
            "posix.destructive.gpart-destroy",
        ],
        PatternSet::TmuxLoginShell => &["posix.login-shell.exit"],
        PatternSet::TmuxSecret => &[
            "posix.secret.sshpass",
            "posix.secret.password-option",
            "posix.secret.credential-assignment",
            "posix.secret.mysql-password",
            "posix.secret.curl-user-password",
        ],
        PatternSet::RdpSecret => &[
            "ps.secret.sshpass",
            "ps.secret.password-option",
            "ps.secret.securestring-literal-before",
            "ps.secret.securestring-literal-after",
            "ps.secret.credential-parameter",
            "ps.secret.env-credential",
            "ps.secret.password-assignment",
            "ps.secret.net-use-password",
            "ps.secret.net-user-password",
            "ps.secret.tool-password-option",
            "ps.secret.http-authorization",
        ],
        PatternSet::RdpDestructive => &[
            "ps.destructive.disk",
            "ps.destructive.computer-shutdown",
            "ps.destructive.service-stop",
            "ps.destructive.account-delete",
            "ps.destructive.vm-remove",
            "ps.destructive.remoting-network-off",
            "ps.destructive.log-registry-delete",
            "ps.destructive.feature-uninstall",
            "ps.destructive.backup-boot-delete",
            "ps.destructive.defender-policy-weaken",
            "ps.destructive.sql-drop",
        ],
        PatternSet::RdpAllow => &["ps.allow.shutdown-abort", "ps.allow.whatif"],
        PatternSet::RdpRemoveCmd => &["ps.remove.command"],
        PatternSet::RdpRemoveFlag => &["ps.remove.flag"],
        PatternSet::RdpRemoveTarget => &["ps.remove.target"],
        PatternSet::RdpRemovePipe => &["ps.remove.pipe"],
        PatternSet::RdpLabel => &["gui.label.destructive"],
        PatternSet::RdpKeys => &["gui.keys.dangerous"],
    }
}

/// Rule reported for `remove_destructive` of `rdp.sh` (recursive or forced removal).
pub const PS_REMOVE_RULE: RuleId = RuleId("ps.destructive.remove-recursive");

/// A command for another shell that cannot be read (`powershell -EncodedCommand $text`), or that is nested too deep. The port's own:
/// the drivers read no such text and let it pass.
pub const PS_UNREAD_RULE: RuleId = RuleId("ps.destructive.port.unread-command");

struct Compiled {
    rules: Vec<(RuleId, Ere)>,
}

impl Compiled {
    fn first(&self, text: &str) -> Option<RuleId> {
        self.rules.iter().find(|(_, e)| e.is_match(text)).map(|(id, _)| *id)
    }

    fn all(&self, text: &str) -> Vec<RuleId> {
        self.rules.iter().filter(|(_, e)| e.is_match(text)).map(|(id, _)| *id).collect()
    }

    fn any(&self, text: &str) -> bool {
        self.first(text).is_some()
    }
}

fn compiled(set: PatternSet) -> &'static Compiled {
    static SETS: OnceLock<Vec<Compiled>> = OnceLock::new();
    let all = SETS.get_or_init(|| {
        PatternSet::ALL
            .iter()
            .map(|&s| {
                let exprs = upstream::expressions(s);
                let ids = rule_ids(s);
                assert_eq!(exprs.len(), ids.len(), "rule identifiers of {} do not match the recorded expressions", s.name());
                let rules = exprs
                    .iter()
                    .zip(ids)
                    .map(|(e, id)| (RuleId(id), Ere::new(e, s.case()).unwrap_or_else(|err| panic!("{}: {err}", s.name()))))
                    .collect();
                Compiled { rules }
            })
            .collect()
    });
    &all[PatternSet::ALL.iter().position(|&s| s == set).expect("set")]
}

/// The port's additions to a set, compiled with the set's case rule.
fn compiled_additions(set: PatternSet) -> &'static Compiled {
    static SETS: OnceLock<Vec<Compiled>> = OnceLock::new();
    let all = SETS.get_or_init(|| {
        PatternSet::ALL
            .iter()
            .map(|&s| {
                let exprs = additions::expressions(s);
                let ids = addition_rule_ids(s);
                assert_eq!(exprs.len(), ids.len(), "rule identifiers of the port's additions to {} do not match data/port-patterns.tsv", s.name());
                let rules = exprs
                    .iter()
                    .zip(ids)
                    .map(|(e, id)| (RuleId(id), Ere::new(e, s.case()).unwrap_or_else(|err| panic!("port addition to {}: {err}", s.name()))))
                    .collect();
                Compiled { rules }
            })
            .collect()
    });
    &all[PatternSet::ALL.iter().position(|&s| s == set).expect("set")]
}

/// The rule identifiers of the port's additions to a set, in order.
pub fn addition_rules(set: PatternSet) -> Vec<RuleId> {
    compiled_additions(set).rules.iter().map(|(id, _)| *id).collect()
}

/// Which expressions of a set match `text`, in the set's order (for conformance tests).
pub fn expression_matches(set: PatternSet, text: &str) -> Vec<bool> {
    compiled(set).rules.iter().map(|(_, e)| e.is_match(text)).collect()
}

/// The rule identifiers of a set, in the set's order.
pub fn rules(set: PatternSet) -> Vec<RuleId> {
    compiled(set).rules.iter().map(|(id, _)| *id).collect()
}

/// POSIX shell commands sent to a remote session (`tmux.sh run|start`).
pub mod posix {
    use super::*;

    /// First destructive expression (`DESTRUCTIVE_PATTERNS`, `grep -Eq`) that matches; when none
    /// does, the first of the port's additions that matches.
    ///
    /// Deliberate difference: the additions (`data/port-patterns.tsv`) catch the destructive
    /// commands of the driver's list in the spellings its expressions miss: options in another
    /// order, grouping or long form (`rm -r -f /x`, `rm /x -rf`, `rm --force /x`,
    /// `iptables -t nat -F`, `chmod 777 -R /`), quoted operands (`rm -rf "/x"`) and other names of
    /// the same program (`ip6tables`, `mke2fs`, `deluser`). They are checked after the original
    /// ones, so a text the driver refuses reports the same rule as before. Since the owner's decision of 2026-12-27
    /// (job-8vg.55) they also know commands that the driver does not (`wipefs`, `nft flush ruleset`, `find / … -delete`).
    ///
    /// Deliberate difference: what the driver refuses by accident passes ([`without_harmless`]).
    pub fn destructive_rule(text: &str) -> Option<RuleId> {
        let refused = |text: &str| {
            compiled(PatternSet::TmuxDestructive)
                .first(text)
                .or_else(|| compiled_additions(PatternSet::TmuxDestructive).rules.iter().find(|(id, e)| e.is_match(text) && (id.0 != SQL_TRUNCATE || is_for_a_database(text))).map(|(id, _)| *id))
        };
        let rule = refused(text)?;
        match without_harmless(text) {
            None => Some(rule),
            Some(rest) => refused(&rest),
        }
    }

    /// `TRUNCATE TABLE` means something only to a database: the text names a client of one, or starts with the statement (typed
    /// at the client's prompt).
    fn is_for_a_database(text: &str) -> bool {
        const CLIENTS: [&str; 22] = [
            "mysql", "mariadb", "psql", "sqlcmd", "sqlplus", "isql", "tsql", "bsqldb", "fisql", "usql", "pgcli", "mycli", "mssql-cli", "clickhouse-client", "clickhouse", "cockroach", "duckdb", "impala-shell",
            "beeline", "hive", "snowsql", "trino",
        ];
        text.trim_start().get(..8).is_some_and(|w| w.eq_ignore_ascii_case("truncate")) || text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))).any(|w| CLIENTS.contains(&w))
    }

    /// The text with the names of commands taken out that the driver's expressions take for destructive although they are not;
    /// `None` when there is none. Only the name of the command is replaced (by `_`), so everything else in the text, also another
    /// command on the same line, is still checked as before.
    ///
    /// Deliberate difference from the driver (the owner's decision of 2026-12-27, job-8vg.55). Released are
    /// - a program whose name only ends with `rm` (`perform -f /x`);
    /// - `rm` without a recursive or forced option (`rm bar /x`: the driver takes `bar` for the option, as it has an `r`);
    /// - `git rm --cached`, which changes the index of the repository and no file;
    /// - `dd of=/dev/null`, `/dev/zero`, `/dev/full`, `/dev/stdout` and `/dev/stderr`: no data is there to lose;
    /// - `systemctl is-active stop` and the other reading verbs with a unit that has the name of a verb;
    /// - `wipefs` with `--no-act`.
    ///
    /// Exact, so that a harmless word cannot release the rest: a command is released only when it is written plainly to its end:
    /// without a quote, a variable, a substitution, a backslash or a redirection, any of which could add another word.
    pub fn without_harmless(text: &str) -> Option<String> {
        let t: Vec<char> = text.chars().chain(['\n']).collect();
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        // Where the command being read starts in `out`, whether it is cut off in front, and the quote it stands in.
        let (mut from, mut cut_off, mut quote) = (0, false, None::<char>);
        // Up to where a word in quotes goes that is written plainly (`"/x"`): it is a word like any other.
        let mut word_to = 0;
        for (i, &c) in t.iter().enumerate() {
            let escaped = i > 0 && t[i - 1] == '\\' && quote != Some('\'');
            if i >= word_to && !escaped && quote.is_none() && matches!(c, '"' | '\'') && (i == 0 || t[i - 1].is_whitespace() || t[i - 1] == '=') {
                let end = i + 1 + t[i + 1..].iter().take_while(|&&c| is_plain(c)).count();
                if end > i + 1 && t[end] == c && t[end + 1..].first().is_none_or(|c| c.is_whitespace() || ";&|)".contains(*c)) {
                    word_to = end + 1;
                }
            }
            if i < word_to || escaped || !matches!(c, '\n' | ';' | '&' | '|' | '(' | ')' | '`' | '"' | '\'') {
                out.push(c);
                continue;
            }
            // Whether the command ends here: at a separator, or at the end of a string or a substitution with nothing behind it.
            let ends = match c {
                '\n' | ';' | '&' | '|' => true,
                '(' => false,
                _ if c != ')' && c != '`' && quote != Some(c) => false,
                _ => t[i + 1..].iter().find(|c| !matches!(c, ' ' | '\t')).is_none_or(|c| matches!(c, '\n' | ';' | '&' | '|' | ')')),
            };
            if ends && !cut_off {
                if let Some(rest) = released(&out[from..]) {
                    out.truncate(from);
                    out.push_str(&rest);
                    changed = true;
                }
            }
            if matches!(c, '"' | '\'') {
                quote = match quote {
                    None => Some(c),
                    Some(q) if q == c => None,
                    other => other,
                };
            }
            // Behind the end of a string or of a substitution the outer command goes on.
            cut_off = match c {
                ')' => true,
                '"' | '\'' => quote != Some(c),
                _ => false,
            };
            out.push(c);
            from = out.len();
        }
        out.pop();
        changed.then_some(out)
    }

    /// A character that means only itself to the shell.
    fn is_plain(c: char) -> bool {
        c.is_ascii_alphanumeric() || "_./=:,@%+-".contains(c)
    }

    /// One command, with the name of the harmless one replaced ([`without_harmless`]).
    fn released(command: &str) -> Option<String> {
        // (A name that a `*` stands for could be an option, except behind other characters.)
        let plain = |w: &str| w.chars().enumerate().all(|(i, c)| is_plain(c) || (c == '*' && i > 0));
        let written: Vec<&str> = command.split_whitespace().collect();
        let unquoted: Vec<String> = written.iter().map(|w| w.replace(['"', '\''], "")).collect();
        let words: Vec<&str> = unquoted.iter().map(String::as_str).collect();
        if words.is_empty() || !words.iter().all(|w| plain(w)) {
            return None;
        }
        let names: Vec<&str> = words.iter().map(|w| w.rsplit('/').next().unwrap_or(w)).collect();
        let short = |w: &str, letters: &[char]| w.starts_with('-') && !w.starts_with("--") && w.contains(letters);
        let harmless = |i: usize| -> bool {
            let args = &words[i + 1..];
            if args.is_empty() {
                // `"rm" -rf /x`: the string is only the name.
                return false;
            }
            match names[i] {
                "rm" if i > 0 && names[i - 1] == "git" => args.iter().take_while(|w| **w != "--").any(|w| *w == "--cached"),
                "rm" => !args.iter().any(|w| short(w, &['r', 'R', 'f']) || (w.len() > 2 && ["--recursive", "--force"].iter().any(|o| o.starts_with(w)))),
                "systemctl" => {
                    args.iter().find(|w| !w.starts_with('-')).is_some_and(|verb| {
                        ["is-active", "is-enabled", "is-failed", "status", "show", "cat", "list-units", "list-unit-files", "list-dependencies", "list-timers", "list-sockets", "list-jobs"].contains(verb)
                    })
                }
                "wipefs" => args.iter().take_while(|w| **w != "--").any(|w| *w == "--no-act" || (short(w, &['n']) && w[1..].chars().all(|c| "abfinpqJ".contains(c)))),
                // Another program: `perform`, `confirm`.
                name => name.len() > 2 && name.ends_with("rm") && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !name.starts_with('-'),
            }
        };
        let mut out = String::with_capacity(command.len());
        let (mut rest, mut changed) = (command, false);
        for (i, (word, written)) in words.iter().zip(&written).enumerate() {
            let at = rest.find(written).expect("a word of the command");
            out.push_str(&rest[..at]);
            rest = &rest[at + written.len()..];
            let sink = matches!(*word, "of=/dev/null" | "of=/dev/zero" | "of=/dev/full" | "of=/dev/stdout" | "of=/dev/stderr") && names[..i].contains(&"dd");
            if sink || harmless(i) {
                out.push('_');
                changed = true;
            } else {
                out.push_str(written);
            }
        }
        out.push_str(rest);
        changed.then_some(out)
    }

    /// Irreversible without `--force`.
    pub fn is_destructive(text: &str) -> bool {
        destructive_rule(text).is_some()
    }

    /// `exit`/`logout` that would end the login shell of an interactive SSH session
    /// (`LOGIN_SHELL_PATTERNS`; the driver checks it only for `run`, not for background jobs).
    pub fn is_login_shell_exit(text: &str) -> bool {
        compiled(PatternSet::TmuxLoginShell).any(text)
    }

    /// First secret expression (`SECRET_PATTERNS`, `grep -Eqi`) that matches.
    pub fn secret_hit(text: &str) -> Option<RuleId> {
        compiled(PatternSet::TmuxSecret).first(text)
    }

    /// Every secret expression that matches, in the driver's order.
    pub fn secret_hits(text: &str) -> Vec<RuleId> {
        compiled(PatternSet::TmuxSecret).all(text)
    }
}

/// PowerShell text sent to a remote desktop (`rdp.sh exec|type`).
pub mod powershell {
    use super::*;
    use crate::ps_lex::{braced_variable_at, comment_at, continuation_at, decode_encoded, doubtful, groups, is_space, is_typographic_quote, literal_at, other_reading, outer_commands, plain_dashes, shell_option, ShellOption, typed_lines, without_blocks, words_before_command};

    /// What a destructive expression is about (the `kind` of `RDP_DESTRUCTIVE` in blast-radius).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum DestructiveKind {
        Disk,
        Computer,
        Service,
        Ad,
        Registry,
        Other,
    }

    impl DestructiveKind {
        /// The name blast-radius uses (`ps-<name>` is the risk kind).
        pub fn name(self) -> &'static str {
            match self {
                DestructiveKind::Disk => "disk",
                DestructiveKind::Computer => "computer",
                DestructiveKind::Service => "service",
                DestructiveKind::Ad => "ad",
                DestructiveKind::Registry => "reg",
                DestructiveKind::Other => "other",
            }
        }
    }

    const KINDS: [DestructiveKind; 11] = [
        DestructiveKind::Disk,
        DestructiveKind::Computer,
        DestructiveKind::Service,
        DestructiveKind::Ad,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Registry,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Other,
    ];

    /// First secret expression that matches (`SECRET_PATTERNS` of `rdp.sh`).
    pub fn secret_hit(text: &str) -> Option<RuleId> {
        compiled(PatternSet::RdpSecret).first(text)
    }

    /// Every secret expression that matches, in the driver's order.
    pub fn secret_hits(text: &str) -> Vec<RuleId> {
        compiled(PatternSet::RdpSecret).all(text)
    }

    /// `DESTRUCTIVE_ALLOW`: whether `shutdown /a` or `-WhatIf` occurs in `text`. In the driver a
    /// match releases the whole text from the destructive check; [`destructive_hit`] applies it per
    /// statement instead.
    pub fn is_allowed_exception(text: &str) -> bool {
        compiled(PatternSet::RdpAllow).any(text)
    }

    /// The statements of a PowerShell text as raw text, split where `psScan`/`psStatements` of
    /// blast-radius (`partnerit_classify::powershell::ps_statements`) split them: at a newline (`\n`,
    /// `\r`), `;`, `&&`, `||`, `{` and `}` outside quotes. A pipeline is one statement (`|` stays
    /// inside it, and a line end directly behind it or behind a comma does not end it). Strings, comments, line ends and escapes are read by [`crate::ps_lex`]; strings are kept
    /// as written, comments are left out; leading and
    /// trailing whitespace is trimmed; statements without a word are dropped, as there.
    pub fn statements(text: &str) -> Vec<String> {
        let t: Vec<char> = text.chars().collect();
        let n = t.len();
        let mut out = Vec::new();
        let mut cur = String::new();
        // The statement has a word or a comma (what keeps it in psStatements).
        let mut has_word = false;
        // Inside a word: `#` there is an ordinary character, not a comment.
        let mut in_word = false;
        let finish = |cur: &mut String, has_word: &mut bool, out: &mut Vec<String>| {
            if *has_word {
                out.push(cur.trim_matches(is_space).to_string());
            }
            cur.clear();
            *has_word = false;
        };
        let mut i = 0;
        while i < n {
            let c = t[i];
            if let Some(end) = literal_at(&t, i).map(|string| string.end) {
                has_word = true;
                cur.extend(&t[i..end]);
                i = end;
                continue;
            } else if let Some(end) = braced_variable_at(&t, i) {
                (in_word, has_word) = (true, true);
                cur.extend(&t[i..end]);
                i = end;
                continue;
            } else if let Some(end) = continuation_at(&t, i) {
                in_word = false;
                cur.push(' ');
                i = end;
                continue;
            } else if let Some(end) = comment_at(&t, i, in_word) {
                cur.push(' ');
                i = end;
                continue;
            } else if c == '`' && i + 1 < n {
                // An escaped character separates and opens nothing.
                (in_word, has_word) = (true, true);
                cur.extend([c, t[i + 1]]);
                i += 1;
            } else if matches!(c, '\n' | '\r') && has_word && cur.trim_end_matches(is_space).ends_with(['|', ',']) {
                in_word = false;
                cur.push(' ');
            } else if matches!(c, '\n' | '\r' | ';' | '{' | '}') {
                in_word = false;
                finish(&mut cur, &mut has_word, &mut out);
            } else if (c == '&' && t.get(i + 1) == Some(&'&')) || (c == '|' && t.get(i + 1) == Some(&'|')) {
                in_word = false;
                finish(&mut cur, &mut has_word, &mut out);
                i += 1;
            } else if c == '|' || is_space(c) {
                in_word = false;
                cur.push(c);
            } else if c == ',' {
                in_word = false;
                has_word = true;
                cur.push(c);
            } else {
                // After a parenthesis `#` starts a comment.
                (in_word, has_word) = (!matches!(c, '(' | ')'), true);
                cur.push(c);
            }
            i += 1;
        }
        finish(&mut cur, &mut has_word, &mut out);
        out
    }

    /// `remove_destructive`: a removal behind a pipe, or a removal command together with
    /// `-Recurse`/`-Force` and an absolute target (drive, UNC, registry, `cert:`, `$env:`, glob).
    /// The four expressions are checked over the whole text independently, as the driver does.
    pub fn remove_is_destructive(text: &str) -> bool {
        if compiled(PatternSet::RdpRemovePipe).any(text) {
            return true;
        }
        compiled(PatternSet::RdpRemoveCmd).any(text) && compiled(PatternSet::RdpRemoveFlag).any(text) && compiled(PatternSet::RdpRemoveTarget).any(text)
    }

    /// First expression of `DESTRUCTIVE_PATTERNS` that matches, with its kind.
    pub fn destructive_pattern(text: &str) -> Option<(RuleId, DestructiveKind)> {
        let c = compiled(PatternSet::RdpDestructive);
        c.rules.iter().position(|(_, e)| e.is_match(text)).map(|i| (c.rules[i].0, KINDS[i]))
    }

    /// First expression of `DESTRUCTIVE_PATTERNS` (in order) that matches any of `texts` — the
    /// `RDP_DESTRUCTIVE.find(p => p.re.test(" " + t) || p.re.test(t))` of blast-radius' psClassify.
    pub fn destructive_pattern_any(texts: &[&str]) -> Option<(RuleId, DestructiveKind)> {
        let c = compiled(PatternSet::RdpDestructive);
        c.rules.iter().position(|(_, e)| texts.iter().any(|t| e.is_match(t))).map(|i| (c.rules[i].0, KINDS[i]))
    }

    /// The kinds of the port's own expressions (`data/port-patterns.tsv`), in their order.
    const ADDITION_KINDS: [DestructiveKind; 9] = [
        DestructiveKind::Service,
        DestructiveKind::Service,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Other,
        DestructiveKind::Ad,
        DestructiveKind::Other,
    ];

    /// First of the port's own destructive expressions that matches, with its kind.
    pub fn addition_pattern(text: &str) -> Option<(RuleId, DestructiveKind)> {
        let c = compiled_additions(PatternSet::RdpDestructive);
        c.rules.iter().zip(ADDITION_KINDS).find(|((_, e), _)| e.is_match(text)).map(|((id, _), kind)| (*id, kind))
    }

    /// One command of a PowerShell (or `cmd.exe`) text, as [`commands`] cuts it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Command {
        /// The command as written, without comments, with line continuations (backtick and
        /// newline) joined, backtick escapes outside quotes resolved and every string in `'` or
        /// `"`; trimmed.
        pub text: String,
        /// The same with the contents of quoted strings and of parentheses left out: only the
        /// command's own words, the ones that can be its parameters.
        pub bare: String,
        /// The command reads the output of the one before it (it follows a `|`).
        pub piped: bool,
    }

    /// The commands of a PowerShell text: [`statements`] cut further into pipeline stages (`|`)
    /// and at a single `&` after a command word (PowerShell 7's background operator; in `cmd.exe`
    /// a command separator). A `&` before the command word is the call operator and stays; a `&`
    /// after `>` is part of a redirection (`2>&1`). Also cuts at newlines, `;`, `&&`, `||`, `{`
    /// and `}` outside quotes, like [`statements`]; skips `#` line comments and `<# … #>` block
    /// comments at the start of a word. A line end behind a `|` or a comma goes on with the command. A
    /// variable `${env:TEMP}` is written `$env:TEMP`, so that the expressions know it.
    ///
    /// Port addition: the drivers and the classifier have no such split (see
    /// [`destructive_hit`]). It cuts at least wherever [`statements`] cuts, never less, so a
    /// command never spans two of the classifier's statements.
    pub fn commands(text: &str) -> Vec<Command> {
        /// The command being read.
        #[derive(Default)]
        struct Cut {
            text: String,
            bare: String,
            piped: bool,
            has_word: bool,
            in_word: bool,
            /// Parentheses open in this command: their contents are not the command's own words.
            depth: usize,
            /// After a `<#` that may or may not start a comment.
            doubt: bool,
            /// The open blocks, and whether each is one of `ForEach-Object`, which runs it for what the pipeline gives it.
            blocks: Vec<bool>,
            out: Vec<Command>,
        }
        impl Cut {
            fn own(&mut self, s: &str) {
                self.text.push_str(s);
                if self.depth == 0 && !self.doubt {
                    self.bare.push_str(s);
                }
            }
            /// A string: in `text` with plain quotes, an empty pair of quotes in `bare`.
            fn quoted(&mut self, s: &str, quote: char) {
                self.text.push_str(s);
                if self.depth == 0 {
                    self.bare.push(quote);
                    self.bare.push(quote);
                }
                self.has_word = true;
            }
            /// The command stands in a block of `ForEach-Object` and uses a variable: it gets what the pipeline finds, like one
            /// behind the `|`.
            fn fed(&self) -> bool {
                self.blocks.contains(&true) && self.text.contains('$')
            }
            /// The command in front of a `{` runs the block for each object.
            fn repeats(&self) -> bool {
                let name = split_word(command_start(self.text.trim_matches(is_space))).0.to_ascii_lowercase();
                let name = name.rsplit('\\').next().unwrap_or_default();
                name == "foreach-object" || (self.piped && matches!(name, "%" | "foreach")) || matches!(name, "-process" | "-parallel")
            }
            fn finish(&mut self, next_piped: bool) {
                if self.has_word {
                    self.out.push(Command { text: self.text.trim_matches(is_space).to_string(), bare: self.bare.trim_matches(is_space).to_string(), piped: self.piped || self.fed() });
                }
                self.text.clear();
                self.bare.clear();
                (self.has_word, self.in_word, self.depth, self.doubt, self.piped) = (false, false, 0, false, next_piped);
            }
        }
        let t: Vec<char> = text.chars().collect();
        let n = t.len();
        let mut cut = Cut::default();
        let mut i = 0;
        while i < n {
            let c = t[i];
            if let Some(string) = literal_at(&t, i) {
                cut.quoted(&string.plain, if string.double { '"' } else { '\'' });
                i = string.end;
                continue;
            } else if let Some(end) = braced_variable_at(&t, i) {
                let name = t[i + 2..end - 1].iter().map(|&c| if c.is_alphanumeric() || c == ':' { c } else { '_' }).collect::<String>();
                (cut.in_word, cut.has_word) = (true, true);
                cut.own(&format!("${name}"));
                i = end;
                continue;
            } else if let Some(end) = continuation_at(&t, i) {
                cut.own(" ");
                cut.in_word = false;
                i = end;
                continue;
            } else if let Some(end) = comment_at(&t, i, cut.in_word) {
                cut.own(" ");
                i = end;
                continue;
            } else if c == '`' {
                // Outside quotes a backtick escapes the next character.
                if let Some(&next) = t.get(i + 1) {
                    (cut.in_word, cut.has_word) = (true, true);
                    cut.own(&next.to_string());
                    i += 1;
                }
            } else if c == '<' && t.get(i + 1) == Some(&'#') {
                // In the middle of a word, or without its end: perhaps a comment. What follows stays a part of the
                // command, but does not release it.
                (cut.in_word, cut.has_word) = (true, true);
                cut.own("<");
                cut.doubt = true;
            } else if matches!(c, '\n' | '\r') && ((cut.piped && !cut.has_word) || cut.bare.trim_end_matches(is_space).ends_with(',')) {
                // PowerShell goes on with the pipeline, or with the list, on the next line.
                cut.own(" ");
            } else if matches!(c, '\n' | '\r' | ';' | '{' | '}') {
                let repeats = c == '{' && cut.repeats();
                cut.finish(false);
                match c {
                    '{' => cut.blocks.push(repeats),
                    '}' => drop(cut.blocks.pop()),
                    _ => {}
                }
            } else if (c == '&' && t.get(i + 1) == Some(&'&')) || (c == '|' && t.get(i + 1) == Some(&'|')) {
                cut.finish(false);
                i += 1;
            } else if c == '|' {
                cut.finish(true);
            } else if c == '&' && (!cut.has_word || cut.text.ends_with('>')) {
                // The call operator (`& 'C:\x.exe'`, `& { … }`) or a redirection (`2>&1`).
                cut.in_word = cut.text.ends_with('>');
                cut.own("&");
            } else if c == '&' {
                // After a command word: PowerShell 7 runs the pipeline before it as a background
                // job and goes on with the next one; `cmd.exe` runs the next command.
                cut.finish(false);
            } else if c == '(' {
                cut.in_word = false;
                cut.has_word = true;
                cut.own("(");
                cut.depth += 1;
            } else if c == ')' {
                cut.in_word = false;
                cut.depth = cut.depth.saturating_sub(1);
                cut.own(")");
            } else if is_space(c) || c == ',' {
                cut.in_word = false;
                cut.has_word |= c == ',';
                cut.own(&c.to_string());
                if !c.is_ascii() {
                    // The expressions are grep's, which does not know every space of PowerShell. Only in `text`: a
                    // `-WhatIf` after such a space releases nothing, as in the drivers.
                    cut.text.pop();
                    cut.text.push(' ');
                }
            } else {
                (cut.in_word, cut.has_word) = (true, true);
                cut.own(&c.to_string());
            }
            i += 1;
        }
        cut.finish(false);
        cut.out
    }

    /// What stands before the command word taken off: the call operator `&` and dot-sourcing `.` (each a word of its own), an
    /// assignment (`$null = …`, `[string]$x += …`: its right side is a command), `return`, `throw` and `exit`, and what `cmd.exe`
    /// lets stand before a command (`@`, `call`, `if [not] exist PATH`, `for … do`, `else`). A string behind an assignment or
    /// `return` is a value and no command, so there the text stays whole.
    fn command_start(text: &str) -> &str {
        let mut rest = text;
        loop {
            let behind = rest.trim_start_matches(is_space);
            let of_powershell = text.starts_with(['$', '[']) || ["return", "throw", "exit"].iter().any(|w| split_word(text).0.eq_ignore_ascii_case(w));
            if of_powershell && behind.len() < text.len() && behind.starts_with(['\'', '"']) && !rest_is_called(text, behind) {
                return text;
            }
            rest = behind;
            let (word, tail) = split_word(rest);
            if tail.trim_matches(is_space).is_empty() && !word.starts_with(['$', '[', '@', '(']) {
                return rest;
            }
            // Of `for … in (…) do` only that much is looked at.
            let (mut words, mut left) = (Vec::new(), rest);
            while words.len() < 64 && !left.is_empty() {
                let (word, more) = split_word(left);
                words.push(word);
                left = more.trim_start_matches(is_space);
            }
            let skipped = words_before_command(&words);
            rest = if skipped > 0 && skipped <= words.len() {
                (0..skipped).fold(rest, |t, _| split_word(t).1.trim_start_matches(is_space))
            } else if matches!(word, "&" | ".") {
                tail
            } else if word.starts_with('(') {
                &rest[1..]
            } else if word.starts_with(['$', '[']) {
                match assignment_end(rest) {
                    Some(end) => &rest[end..],
                    None => return rest,
                }
            } else if word.strip_prefix('@').is_some_and(|name| name.starts_with(|c: char| c.is_ascii_alphabetic())) {
                &rest[1..]
            } else {
                return rest;
            };
        }
    }

    /// Whether `rest`, the end of `text`, stands behind a call operator.
    fn rest_is_called(text: &str, rest: &str) -> bool {
        text[..text.len() - rest.len()].trim_end_matches(is_space).ends_with(['&', '.'])
    }

    /// The index after the first `=` outside quotes, when it assigns (`==` does not).
    fn assignment_end(text: &str) -> Option<usize> {
        let mut quote: Option<char> = None;
        for (i, c) in text.char_indices() {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '\'' || c == '"' => quote = Some(c),
                None if c == '=' => return (!text[i + 1..].starts_with('=')).then_some(i + 1),
                None => {}
            }
        }
        None
    }

    /// The command's text with its command word in a plain form: without what may stand before it ([`command_start`]), quotes,
    /// a path (`C:\Windows\System32\shutdown.exe`), a module name (`Microsoft.PowerShell.Management\Remove-Item`)
    /// and `.exe`; after a `|`, with `| ` in front (what the driver's pipe expression looks for).
    fn canonical(command: &Command) -> String {
        let (word, tail) = split_word(command_start(&command.text));
        let word = word.trim_matches(['\'', '"']);
        // `rd/s/q C:\x`: for `cmd.exe` the switches may stand directly behind the name.
        if let Some(name) = word.split('/').next().filter(|name| name.len() < word.len() && is_cmd_removal_name(name)) {
            return format!("{}{name} {}{tail}", if command.piped { "| " } else { "" }, &word[name.len()..]);
        }
        let word = word.rsplit(['\\', '/']).next().unwrap_or(word);
        let word = match word.len().checked_sub(4).and_then(|cut| word.get(cut..).map(|ext| (cut, ext))) {
            Some((cut, ext)) if cut > 0 && ext.eq_ignore_ascii_case(".exe") => &word[..cut],
            _ => word,
        };
        format!("{}{word}{tail}", if command.piped { "| " } else { "" })
    }

    /// Whether the command's own words release it ([`is_allowed_exception`]): `-WhatIf` as a parameter, or `/a` as a switch of
    /// `shutdown`. Deliberate difference: for the driver any word counts. An element of a list (`Stop-Service x, -WhatIf`), a
    /// word behind `--`, and the value of another switch or the target of a redirection (`shutdown /r /c /a`) release nothing.
    fn is_released(bare: &str, canonical: &str) -> bool {
        if !is_allowed_exception(bare) || is_cmd_removal(canonical) {
            return false;
        }
        let spaced = bare.replace(',', " , ");
        let words: Vec<String> = spaced.split(is_space).filter(|w| !w.is_empty()).map(str::to_ascii_lowercase).collect();
        // What `cmd /c` runs is checked on its own.
        // (In the reading for `cmd.exe` a brace is written `?`: `& { shutdown /a }`.)
        let called = canonical.trim_start_matches("| ").trim_start_matches(['?', ' ']);
        let shutdown = ["shutdown", "shutdown.exe"].iter().any(|name| split_word(called).0.eq_ignore_ascii_case(name)) || matches!(inner_text(canonical), Inner::Text(..));
        // A program takes the word for an argument of its own (`psql -c "…" -L -WhatIf`).
        let name = split_word(canonical.trim_start_matches("| ")).0.to_ascii_lowercase();
        let cmdlet = is_cmdlet(&name) || matches!(inner_text(canonical), Inner::Text(..));
        let end = words.iter().position(|w| w == "--").unwrap_or(words.len());
        (0..end).any(|i| {
            let before = i.checked_sub(1).map_or("", |k| words[k].as_str());
            match words[i].as_str() {
                "-whatif" => cmdlet && before != ",",
                "/a" => shutdown && !before.ends_with([',', '>']) && !matches!(before, "/c" | "/d" | "/m" | "/t" | "-c" | "-d" | "-m" | "-t"),
                _ => false,
            }
        })
    }

    /// Whether a command word in lower case is a command of PowerShell, which knows `-WhatIf`: `Verb-Noun`, or an alias of one that
    /// changes something.
    pub fn is_cmdlet(name: &str) -> bool {
        const ALIASES: [&str; 26] = [
            "ri", "rm", "rmdir", "rd", "del", "erase", "rp", "sp", "si", "sc", "clc", "cli", "clp", "ni", "md", "mkdir", "mi", "move", "mv", "rni", "ren", "cp", "copy", "kill", "spps", "spsv",
        ];
        // (In the reading for `cmd.exe` a brace is written `?`: `& { Stop-Service x -WhatIf }`.)
        !name.contains(|c: char| c.is_alphanumeric()) || (name.contains('-') && !name.starts_with('-') && !name.ends_with(".exe")) || ALIASES.contains(&name)
    }

    fn is_cmd_removal_name(name: &str) -> bool {
        ["rd", "rmdir", "del", "erase"].iter().any(|n| name.eq_ignore_ascii_case(n))
    }

    /// `rd /s`, `rmdir /s`, `del /s`, `erase /s`, of a [`canonical`] command: the form of `cmd.exe`, which knows no `-WhatIf`.
    fn is_cmd_removal(canonical: &str) -> bool {
        is_cmd_removal_name(split_word(canonical.trim_start_matches("| ")).0) && compiled_additions(PatternSet::RdpRemoveFlag).any(canonical)
    }

    /// The first word (up to whitespace outside quotes) and the rest.
    fn split_word(s: &str) -> (&str, &str) {
        let mut quote: Option<char> = None;
        for (i, c) in s.char_indices() {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '\'' || c == '"' => quote = Some(c),
                None if is_space(c) => return (&s[..i], &s[i..]),
                None => {}
            }
        }
        (s, "")
    }

    /// What a command hands to another interpreter.
    enum Inner {
        None,
        /// A command text, and whether it was one quoted word.
        Text(String, bool),
        /// `-EncodedCommand` with something that is no Base64 of a text, for example a variable.
        Unread,
    }

    /// A text that a command hands to another interpreter: `cmd /c <text>` (also `/k`, after other
    /// switches), `powershell`/`pwsh` `-Command <text>` (also `-c` and other abbreviations, after options with
    /// and without a value, and without the option), `-EncodedCommand`, and `Invoke-Expression <string>`.
    /// One pair of quotes around the whole text is removed.
    fn inner_text(canonical: &str) -> Inner {
        let (cmd, mut rest) = split_word(canonical.trim_start_matches("| "));
        let cmd = cmd.to_ascii_lowercase();
        let text = |rest: &str| {
            // A quoted first word is the command text; what follows it is appended, as both
            // interpreters join their remaining arguments.
            let (first, after) = split_word(rest.trim_start_matches(is_space));
            let unquoted = [('"', '"'), ('\'', '\'')]
                .iter()
                .find_map(|&(a, b)| first.strip_prefix(a).and_then(|s| s.strip_suffix(b)).filter(|_| first.len() >= 2));
            let inner = match unquoted {
                Some(inner) => format!("{inner}{after}"),
                None => rest.trim_matches(is_space).to_string(),
            };
            // `cmd.exe` takes no typographic character for a quote, so none may hide a command there.
            Inner::Text(if cmd == "cmd" { inner.replace(is_typographic_quote, "?") } else { inner }, unquoted.is_some())
        };
        loop {
            let from = rest.trim_start_matches(is_space);
            let (w, tail) = split_word(from);
            if w.is_empty() {
                return Inner::None;
            }
            let lw = plain_dashes(w).to_ascii_lowercase();
            rest = tail;
            match cmd.as_str() {
                "cmd" => {
                    // `/d /c`, `/d/c`, and the command directly behind the switch: `/crd`.
                    let Some(at) = lw.match_indices('/').map(|(i, _)| i + 1).find(|&i| lw[i..].starts_with(['c', 'k'])) else {
                        if lw.starts_with('/') {
                            continue;
                        }
                        return Inner::None;
                    };
                    if !lw.starts_with('/') {
                        return Inner::None;
                    }
                    return text(&from[at + 1..]);
                }
                "powershell" | "pwsh" => {
                    let Some(name) = lw.strip_prefix(['-', '/']).filter(|n| !n.is_empty()) else {
                        // Windows PowerShell reads the rest as `-Command`, PowerShell 7 as `-File`.
                        return if lw.ends_with(".ps1") { Inner::None } else { text(from) };
                    };
                    match shell_option(name) {
                        ShellOption::Command => return text(rest),
                        ShellOption::Encoded => {
                            let word = split_word(rest.trim_start_matches(is_space)).0.trim_matches(['\'', '"']);
                            return decode_encoded(word).map_or(Inner::Unread, |text| Inner::Text(text, true));
                        }
                        ShellOption::File => return Inner::None,
                        ShellOption::Value => rest = split_word(rest.trim_start_matches(is_space)).1,
                        ShellOption::Switch => {}
                    }
                }
                "iex" | "invoke-expression" => {
                    // `-Command:'…'`
                    if let Some(at) = lw.find(':').filter(|&at| at >= 2 && "-command".starts_with(&lw[..at])) {
                        let value = plain_dashes(from)[at + 1..].to_string();
                        return if value.starts_with(['\'', '"']) { text(&value) } else { Inner::None };
                    }
                    if lw.len() >= 2 && "-command".starts_with(&lw) {
                        continue;
                    }
                    return if w.starts_with(['\'', '"']) { text(from) } else { Inner::None };
                }
                _ => return Inner::None,
            }
        }
    }

    /// The destructive part of `guard_ps` (blocked without `--force`).
    ///
    /// First the driver's own check, unchanged: when the allow list (`shutdown /a`, `-WhatIf`)
    /// matches nowhere in the text, removal, then the expressions, over the whole text. Whatever
    /// the driver refuses is refused, with the same rule.
    ///
    /// Deliberate difference: then every command ([`commands`]) is checked on its own, and the
    /// allow list releases only the command whose own words carry it. In the driver one allow-list
    /// match anywhere releases the whole text, and its expressions read the text as written. That
    /// let through
    /// - another statement or a neighbouring pipeline stage: `shutdown /r; shutdown /a`,
    ///   `Remove-Item C:\x -Recurse -Force | Out-Null -WhatIf`;
    /// - a `-WhatIf` inside a quoted string or a comment of the same statement, or of a command in
    ///   parentheses (`Stop-Service x "-WhatIf"`);
    /// - commands joined by a single `&` (`shutdown /r & shutdown /a`);
    /// - `-Recurse`/`-Force` directly followed by `;` or `|` (`Remove-Item C:\x -Recurse; Get-Item y`),
    ///   which the driver's flag expression does not accept;
    /// - a command word that is quoted, called with `&`, given with its path or module, or with
    ///   `.exe` (`& 'Remove-Item' C:\x -Recurse`, `C:\Windows\System32\shutdown.exe /r`), or
    ///   written with backtick escapes;
    /// - the commands of `cmd /c …`, `powershell -Command …`, `-EncodedCommand …` and `Invoke-Expression '…'`; one that cannot be
    ///   read is refused ([`PS_UNREAD_RULE`]);
    /// - a command behind an assignment or behind `if exist …` ([`command_start`]);
    /// - a command in the block of `ForEach-Object` that uses what the pipeline gives it (`… | % { Remove-Item $_ }`), and the
    ///   words of a command behind a block among its arguments ([`without_blocks`]);
    /// - the forms of the port's own expressions (`data/port-patterns.tsv`: `spsv`,
    ///   `-StartupType:Disabled`, `rd /s`, …).
    ///
    /// `-WhatIf` does not release a command nested in its command either (`Get-Item (Stop-Service x) -WhatIf`): what stands in
    /// parentheses ([`groups`]) is checked as commands of its own, and the command around them with all of its words.
    ///
    /// `-WhatIf` never releases `rd /s`, `rmdir /s`, `del /s` and `erase /s` (job-rfwz): that is the form of `cmd.exe`, which
    /// takes the word for one more name and deletes the folder. The text does not tell which of the two gets it; in PowerShell
    /// these switches do not exist, so nothing that works there is held for it.
    ///
    /// The text may be typed into a window that is not PowerShell's, so its lines are also checked one by one
    /// ([`typed_lines`]). For a text that only PowerShell reads there is [`exec_destructive_hit`].
    ///
    /// A command after a `|` is checked with the `|` in front, so a removal fed by a pipe is still
    /// one. Each command is checked with the driver's removal check and expressions, then the
    /// port's.
    pub fn destructive_hit(text: &str) -> Option<RuleId> {
        exec_destructive_hit(text).or_else(|| typed_lines(text).iter().filter(|line| *line != text).find_map(|line| commands_hit(line, 0)))
    }

    /// [`destructive_hit`] for a text that is handed to PowerShell itself: the lines of a string are text there.
    pub fn exec_destructive_hit(text: &str) -> Option<RuleId> {
        // Deliberate difference: a release in a text that may be read in two ways ([`doubtful`]) counts for nothing.
        if doubtful(text) || !is_allowed_exception(text) {
            // Deliberate difference (the owner's decision of 2026-12-27, job-8vg.55): `shutdown /a; Get-Date` passes. The driver's
            // expression wants a space or the end behind `/a`. Only these words are left out here, the rest is read as before, and
            // every command is still checked on its own below.
            let rest = if doubtful(text) { None } else { without_aborts(text) };
            if let Some(rule) = driver_destructive_hit(rest.as_deref().unwrap_or(text)) {
                return Some(rule);
            }
        }
        // A typographic quote is a quote for PowerShell only; what it runs may hand the text to `cmd.exe`, where a command
        // between two of them runs, so it is also checked with them as ordinary characters.
        commands_hit(text, 0)
            .or_else(|| text.contains(is_typographic_quote).then(|| commands_hit(&text.replace(is_typographic_quote, "?"), 0)).flatten())
            .or_else(|| commands_hit(&other_reading(text)?, 0))
            .or_else(|| commands_hit(&without_blocks(text)?, 0))
    }

    /// The text without each `shutdown /a` (`shutdown.exe /m \\\\server /a`) with what stands behind it; `None` when there is none.
    fn without_aborts(text: &str) -> Option<String> {
        static ABORT: OnceLock<regex::Regex> = OnceLock::new();
        let abort = ABORT.get_or_init(|| regex::Regex::new(r"(?i)\bshutdown(\.exe)?([ \t]+/m[ \t]+\\\\[a-z0-9.-]+)?([ \t]|`\r?\n)+/a([\s;|&)}]|$)").expect("expression"));
        abort.is_match(text).then(|| abort.replace_all(text, "_$4").into_owned())
    }

    /// The commands of a text and those in its parentheses, each with its own words ([`outer_commands`], [`groups`]).
    fn commands_hit(text: &str, nesting: usize) -> Option<RuleId> {
        let nested = groups(text);
        // Too much to read: nothing is released.
        let release = nested.is_some();
        let own = |text: &str| flat_hit(outer_commands(text).as_deref().unwrap_or(text), nesting, release);
        own(text).or_else(|| nested.unwrap_or_default().iter().find_map(|group| own(group)))
    }

    /// Every command of a text on its own. Without `release` the allow list lets none pass.
    fn flat_hit(text: &str, nesting: usize, release: bool) -> Option<RuleId> {
        for command in commands(text) {
            let canon = canonical(&command);
            if !(release && is_released(&command.bare, &canon)) {
                // PowerShell takes other dashes for `-` too. Only here: the allow list above wants the plain one.
                let dashed = plain_dashes(&canon);
                if let Some(rule) = driver_destructive_hit(&dashed).or_else(|| addition_hit(&dashed)) {
                    return Some(rule);
                }
            }
            // Text for another interpreter, checked as its own commands (a bounded depth), also when a word of it looked
            // like a parameter of this command and released it.
            match inner_text(&canon) {
                Inner::None => {}
                Inner::Text(text, _) if nesting >= 4 => return (!text.is_empty()).then_some(PS_UNREAD_RULE),
                Inner::Unread => return Some(PS_UNREAD_RULE),
                Inner::Text(text, whole) => {
                    // A text of several words comes a second time without its quotes: PowerShell takes them off the words
                    // before it starts the program, which joins the words again (`';'` separates two commands there).
                    let bare = text.replace(['\'', '"'], "");
                    let texts = if whole || bare == text { vec![text] } else { vec![text, bare] };
                    if let Some(rule) = texts.iter().find_map(|inner| commands_hit(inner, nesting + 1)) {
                        return Some(rule);
                    }
                }
            }
        }
        None
    }

    /// The port's additions on one command: removal with the `cmd.exe` flag `/s`, then the
    /// destructive expressions.
    fn addition_hit(command: &str) -> Option<RuleId> {
        if compiled(PatternSet::RdpRemoveCmd).any(command) && compiled(PatternSet::RdpRemoveTarget).any(command) {
            if let Some(rule) = compiled_additions(PatternSet::RdpRemoveFlag).first(command) {
                return Some(rule);
            }
        }
        compiled_additions(PatternSet::RdpDestructive).first(command)
    }

    /// `guard_ps` after its allow list: removal, then the expressions.
    fn driver_destructive_hit(text: &str) -> Option<RuleId> {
        if remove_is_destructive(text) {
            return Some(PS_REMOVE_RULE);
        }
        destructive_pattern(text).map(|(id, _)| id)
    }

    pub fn is_destructive(text: &str) -> bool {
        destructive_hit(text).is_some()
    }
}

/// Actions on a remote desktop's GUI.
pub mod gui {
    use super::*;

    /// `LABEL_DESTRUCTIVE` (`grep -Eqi`): a button or element label whose click is irreversible.
    /// The expression contains Polish words because Windows hosts may run with a Polish
    /// interface; GNU grep folds the case of `ń`, `ś`, `ć`, `ł`, `ę`, `ą`, `ó` too, and so does
    /// this matcher.
    pub fn label_is_destructive(label: &str) -> bool {
        compiled(PatternSet::RdpLabel).any(label)
    }

    /// The key check of `cmd_key` (`alt+F4`, `ctrl+alt+Delete`, `super+l`); `keys` is the key
    /// arguments joined with single spaces, as the driver joins them.
    ///
    /// Deliberate difference: the driver compares the text. The clients take other names for the same keys (`win`, `control`,
    /// `f04`) and the modifiers in any order, so each combination is also compared by the keys it presses.
    pub fn keys_are_dangerous(keys: &str) -> bool {
        compiled(PatternSet::RdpKeys).any(keys) || keys.split_whitespace().any(is_dangerous_combination)
    }

    fn is_dangerous_combination(keys: &str) -> bool {
        let keys = keys.to_ascii_lowercase();
        let mut parts: Vec<&str> = keys.split('+').collect();
        let key = parts.pop().unwrap_or_default();
        let mut modifiers: Vec<&str> = parts
            .into_iter()
            .map(|m| match m {
                "control" => "ctrl",
                "win" => "super",
                m => m,
            })
            .collect();
        modifiers.sort_unstable();
        modifiers.dedup();
        let function = key.strip_prefix('f').and_then(|n| n.parse::<u8>().ok());
        match modifiers[..] {
            ["alt"] => function == Some(4),
            ["alt", "ctrl"] => key == "delete" || key == "del" || function == Some(4),
            ["super"] => key == "l",
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_recorded_expression_compiles_and_has_an_identifier() {
        for set in PatternSet::ALL {
            assert_eq!(rules(set).len(), upstream::expressions(set).len(), "{}", set.name());
        }
        assert_eq!(upstream::harness_commit().len(), 40);
    }

    #[test]
    fn identifiers_are_unique() {
        let mut all: Vec<_> = PatternSet::ALL.iter().flat_map(|&s| rules(s).into_iter().chain(addition_rules(s))).collect();
        all.extend([PS_REMOVE_RULE, PS_UNREAD_RULE]);
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n);
    }

    #[test]
    fn examples() {
        assert_eq!(posix::secret_hit("PASSWORD=abc ./x").map(RuleId::as_str), Some("posix.secret.credential-assignment"));
        assert_eq!(posix::secret_hit("password=abc ./x").map(RuleId::as_str), Some("posix.secret.credential-assignment"));
        assert_eq!(posix::secret_hit("PASSWORD=$X ./x"), None);
        assert!(posix::is_destructive("rm -rf /var/www"));
        assert!(!posix::is_destructive("rm -rf build"));
        assert!(posix::is_login_shell_exit("ls; exit 0"));
        assert!(!posix::is_login_shell_exit("echo exit"));
        assert!(powershell::is_destructive("Remove-Item C:\\x -Recurse -Force"));
        assert!(!powershell::is_destructive("Remove-Item C:\\x -Recurse -WhatIf"));
        assert_eq!(powershell::destructive_pattern("Stop-Service W3SVC").map(|(_, k)| k.name()), Some("service"));
        assert!(gui::label_is_destructive("USUŃ"));
        assert!(!gui::label_is_destructive("Zapisz"));
        assert!(gui::keys_are_dangerous("ctrl+alt+Delete"));
        assert!(!gui::keys_are_dangerous("Return"));
    }

    #[test]
    fn additions_compile_have_identifiers_and_stay_out_of_the_imported_sets() {
        for set in PatternSet::ALL {
            assert_eq!(addition_rules(set).len(), additions::expressions(set).len(), "{}", set.name());
            for id in addition_rules(set) {
                assert!(!rules(set).contains(&id));
            }
        }
        assert_eq!(addition_rules(PatternSet::TmuxDestructive).len(), 27);
        assert_eq!(addition_rules(PatternSet::RdpDestructive).len(), 9);
        assert_eq!(addition_rules(PatternSet::RdpRemoveFlag).len(), 1);
        // The imported table holds only the harness expressions.
        assert!(upstream::expressions(PatternSet::TmuxDestructive).iter().all(|e| !e.contains("--")));
    }

    fn rule(text: &str) -> Option<&'static str> {
        posix::destructive_rule(text).map(RuleId::as_str)
    }

    #[test]
    fn rm_options_in_any_order_and_form_before_an_absolute_target() {
        for text in [
            "rm --recursive /x",
            "rm --recursive --force /x",
            "rm --force --recursive /x",
            "rm --force /x",
            "rm --force -r /x",
            "rm -r --force /x",
            "rm -i --recursive /srv/data",
            "rm --rec /x",
            "rm --fo /x",
            "rm --r /x",
            "sudo rm --recursive --force /var/www",
            "rm -rf --no-preserve-root /",
            "rm --no-preserve-root -rf /",
            "rm -rf -- /x",
            "rm --verbose -f /x",
            "rm -R --one-file-system /mnt/x",
            "rm -r -f /x",
            "rm -v -f /x",
            "rm -rf x /y",
            "rm -rf \"/x\"",
            "rm -rf '/x'",
            "\"rm\" -rf /x",
            "/bin/rm -r -f /x",
            "ls; rm -v -f /x",
            "x=$(rm -r -f /x)",
        ] {
            assert_eq!(rule(text), Some("posix.destructive.port.rm-option-before-root"), "{text}");
        }
        for text in ["rm /x -rf", "rm /x -r -f", "rm /x --force", "rm /x y -R"] {
            assert_eq!(rule(text), Some("posix.destructive.port.rm-option-after-root"), "{text}");
        }
        // The original expressions still answer first.
        assert_eq!(rule("rm -rf /x"), Some("posix.destructive.rm-recursive-root"));
        assert_eq!(rule("rm -f /x"), Some("posix.destructive.rm-force-root"));
        // The original refuses a removal without any option when another word contains r or R (its `-?` makes the dash
        // optional), and its `rm` is not anchored at a word start. The port releases both.
        for text in ["rm bar /x", "rm ./bar /x", "perform -f /x"] {
            assert_eq!(rule(text), None, "{text}");
        }
    }

    /// The owner's decision of 2026-12-27 (job-8vg.55): each false alarm passes, and no word of it releases anything else.
    #[test]
    fn false_alarms_are_released_exactly() {
        for text in [
            "rm bar /x",
            "sudo rm -v bar /x",
            "rm -i bar /x; ls",
            "x=$(rm bar /x)",
            "ssh h 'rm bar /x'",
            "perform -f /x",
            "/opt/bin/perform -rf /x && ls",
            "git rm -r --cached /x",
            "git rm --cached -rf /x; git status",
            "dd if=/dev/sda of=/dev/null bs=1M count=100",
            "dd if=x of=/dev/zero",
            "dd if=x of=/dev/stdout | gzip > x.gz",
            "systemctl is-active stop",
            "systemctl --user status mask",
            "wipefs -n -a /dev/sdb",
            "wipefs --no-act --all /dev/sdb",
            "dd if=x of=\"/dev/null\"",
            "rm bar '/x'",
        ] {
            assert_eq!(rule(text), None, "{text}");
        }
        for text in [
            "rm bar /x; rm -rf /x",
            "rm bar /x -rf",
            "rm bar /x $OPTIONS",
            "rm bar /x `cat o`",
            "ssh h \"rm bar /x\" -rf",
            "rm bar /x -f",
            "rm bar /x \\\n -rf",
            "rm bar /x # rm",
            "rm bar \"/x\" \"-rf\"",
            "rm bar /x \"\"-rf",
            "dd of=\"/dev/null\"/../sda",
            "\"rm\" -rf /x; rm bar /x",
            "perform -f /x; rm -f /x",
            "perform rm -rf /x",
            "printf 'ls\\nrm -rf /x' | sh",
            "\\rm -rf /x",
            "-rm -rf /x",
            "git rm -r /x",
            "git rm -r -- --cached /x",
            "git rm -r --cached /x && rm -r /x",
            "git rm -r \"a --cached\" /x",
            "git status; rm -r --cached /x",
            "dd if=x of=/dev/null of=/dev/sda",
            "dd if=x of=/dev/null; dd if=x of=/dev/sda",
            "dd if=x of=/dev/null/../sda",
            "dd of=/dev/sda if=/dev/null",
            "dd if=x of=/dev/stdout > /dev/sda",
            "systemctl is-active x; systemctl stop x",
            "systemctl stop is-active",
            "systemctl --now stop status",
            "wipefs -a /dev/sdb; wipefs -n /dev/sdb",
            "wipefs -a /dev/sdn",
        ] {
            assert!(rule(text).is_some(), "{text}");
        }
    }

    #[test]
    fn the_commands_added_on_2026_12_27() {
        for (id, held, passed) in [
            (
                "nft-flush",
                &["nft flush ruleset", "sudo nft 'flush ruleset'", "nft -a flush table inet filter", "nft delete table ip nat", "nft flush chain inet filter input"][..],
                &["nft list ruleset", "nft list table inet filter", "nft add table inet x", "nft delete rule inet filter input handle 4", "echo nft flush ruleset", "man nft"][..],
            ),
            (
                "find-delete-root",
                &[
                    "find / -delete",
                    "find /var/log -name '*.gz' -delete",
                    "sudo find -L \"/srv\" /x -type f -mtime +7 -delete",
                    "find /x -exec rm {} \\;",
                    "find /x \\( -name a -o -name b \\) -exec /bin/rm -f {} +",
                    "find /x -exec echo {} \\; -delete",
                ],
                &["find /var/log -name '*.gz'", "find . -name x -delete", "find . -path /x -prune", "find /x -name delete", "find /x -exec ls {} \\;", "find /x -exec grep rm {} +", "grep -r 'find / -delete'x /etc"],
            ),
            ("wipefs", &["wipefs -a /dev/sdb", "sudo wipefs -af /dev/sdb", "wipefs --all /dev/sdb", "wipefs -o 0x438 /dev/sdb", "/usr/sbin/wipefs --offset=0x438 /dev/sdb"], &["wipefs /dev/sdb", "wipefs -O UUID,LABEL /dev/sda", "man wipefs", "which wipefs"]),
            ("sgdisk-zap", &["sgdisk -Z /dev/sdb", "sgdisk --zap-all /dev/sdb", "sudo sgdisk -z /dev/sdb", "sgdisk -a 2048 --zap /dev/sdb"], &["sgdisk -p /dev/sdb", "sgdisk --print /dev/sdb", "sgdisk --backup=t /dev/sdb"]),
            ("shred-blkdiscard", &["shred /dev/sdb", "shred -u secrets.txt", "blkdiscard /dev/nvme0n1", "timeout 60 blkdiscard -f /dev/sdb", "env A=1 shred x"], &["shred --help", "blkdiscard --version", "grep -r shred /etc/x", "ls /usr/bin/shred", "cat shred.log", "apt-get install blkdiscard"]),
            (
                "sql-truncate",
                &["mysql -e 'TRUNCATE TABLE users'", "psql -c \"truncate table users\"", "echo 'TRUNCATE TABLE x;' | mariadb app", "psql <<EOF\nTRUNCATE TABLE x;\nEOF", "TRUNCATE TABLE users;"],
                &["grep -r 'truncate table' src", "echo \"how to truncate table rows\"", "psql -c 'select date_trunc(1)'", "mysql -e 'select truncate(1.5, 0)'"],
            ),
            ("kill-every-process", &["kill -9 -1", "kill -- -1", "sudo kill -s KILL -1", "kill -KILL -- -1", "kill 1234 -1", "kill -1 -1"], &["kill 1234", "kill -9 1234", "kill -9 $(cat x.pid)", "kill -1 1234", "kill -9 -1234", "kill -l"]),
            (
                "kill-by-name",
                &["pkill -9 java", "pkill -KILL -f app", "killall -9 node", "killall -s SIGKILL node", "killall --signal=KILL node", "pkill -u bob", "sudo killall -u bob", "killall5 -9"],
                &["pkill -f vite", "killall node", "pkill -HUP nginx", "pgrep -u bob", "pkill -0 x"],
            ),
            ("redirect-to-other-disk", &["cat x > /dev/xvda", "cat x >/dev/hda1", "cat x >| \"/dev/mmcblk0\""], &["cat /dev/xvda > disk.img", "ls /dev/hda", "echo x > /dev/hdmi", "cat x > dev/xvda"]),
            ("init-quoted", &["\"init\" 0", "'/sbin/init' 6"], &["\"init\" 3", "git init 01"]),
            ("service-stop-quoted", &["\"service\" nginx stop", "'service' nginx onestop"], &["\"service\" nginx status"]),
            ("ipfw-flush-quoted", &["\"ipfw\" -q flush"], &["\"ipfw\" list"]),
            ("zfs-destroy-quoted", &["\"zfs\" destroy pool/x", "'zpool' destroy pool"], &["\"zfs\" list"]),
            ("gpart-destroy-quoted", &["\"gpart\" destroy -F ada0"], &["\"gpart\" show"]),
        ] {
            for text in held {
                assert_eq!(rule(text), Some(format!("posix.destructive.port.{id}").as_str()), "{text}");
            }
            for text in passed {
                assert_eq!(rule(text), None, "{text}");
            }
        }
        // The original's device names are still its own rule.
        assert_eq!(rule("cat x > /dev/nvme0n1"), Some("posix.destructive.redirect-to-disk"));
        assert_eq!(rule("dd if=x of=/dev/mmcblk0"), Some("posix.destructive.dd-to-device"));
    }

    #[test]
    fn rm_without_a_recursive_or_forced_absolute_removal_passes() {
        for text in [
            "rm -r --force x",
            "rm --force --recursive x",
            "rm --recursive x",
            "rm --recursive --force ./build",
            "rm --help",
            "rm --interactive file",
            "rm --interactive /etc/x",
            "rm --dir /x",
            "rm --verbose /x",
            "rm -h",
            "rm -i file",
            "rm -i /etc/x",
            "rm -d /x",
            "rm -v /x",
            "rm /x",
            "rm file.txt",
            "rm -f file",
            "rm -rf build",
            "rm -r -f ./x",
            "rm -rf \"$DIR\"/build",
            "rm a; ls -R /",
            "rm -f a && ls -l /tmp",
            "rm -f a | tee /tmp/log",
            "rm --recursively-named /x",
            "echo rm --recursive",
            "confirm --force /x",
            "grep -r -f patterns dir",
            "grep -r -f patterns /etc",
            "farm -v /x",
        ] {
            assert_eq!(rule(text), None, "{text}");
        }
    }

    #[test]
    fn other_destructive_options_in_any_order_and_form() {
        let port = |text: &str, id: &str| assert_eq!(rule(text), Some(id), "{text}");
        for text in ["chmod --recursive 777 /", "chmod --rec 777 /srv", "chmod 777 -R /", "chmod -Rv 777 /", "chmod -R -v 777 /", "chmod -R 0777 /", "chmod -R a=rwx /", "chmod -R 777 \"/\"", "chmod 777 / -R"] {
            port(text, "posix.destructive.port.chmod-recursive-777-root");
        }
        assert_eq!(rule("chmod -R 777 /"), Some("posix.destructive.chmod-777-root"));
        for text in ["chmod --recursive 755 /srv", "chmod --reference=/etc/x 777 y", "chmod -R 777 ./x", "chmod 644 f && chmod -R 777 ./x", "chmod 777 /tmp/x", "chmod -r /x"] {
            assert_eq!(rule(text), None, "{text}");
        }
        for text in ["chown --recursive www /", "chown -Rv www /", "chown -R -h www /", "chown www / -R", "chown -R www \"/\"", "chown -R www /;", "chown -R www //"] {
            port(text, "posix.destructive.port.chown-recursive-root");
        }
        for text in ["chown --recursive www /srv/www", "chown -R www /srv", "chown www /", "chown -R www ./"] {
            assert_eq!(rule(text), None, "{text}");
        }
        for text in ["iptables --flush", "iptables -t nat -F", "iptables -w -F INPUT", "ip6tables -F", "iptables-legacy -F", "sudo iptables -t filter --flush"] {
            port(text, "posix.destructive.port.iptables-flush");
        }
        for text in ["iptables -L | grep -F x", "iptables -L -n", "iptables-save | grep -F x", "ip6tables -L"] {
            assert_eq!(rule(text), None, "{text}");
        }
        for text in ["truncate --size 0 app.log", "truncate --size=0 app.log", "truncate -c -s 0 f", "truncate f -s 0", "truncate -cs0 f", "truncate --si 0 f"] {
            port(text, "posix.destructive.port.truncate-size-zero");
        }
        for text in ["truncate --size 10M app.log", "truncate -s 1G f", "truncate -c f"] {
            assert_eq!(rule(text), None, "{text}");
        }
        for text in ["systemctl --now disable nginx", "systemctl -q stop nginx", "systemctl --user mask x", "systemctl --no-block stop nginx"] {
            port(text, "posix.destructive.port.systemctl-stop");
        }
        for text in ["systemctl status nginx", "systemctl list-unit-files --state=masked", "systemctl start stop-watch", "systemctl status x | grep stop", "systemctl show x -p ExecStop"] {
            assert_eq!(rule(text), None, "{text}");
        }
        port("pfctl -vF all", "posix.destructive.port.pfctl-flush");
        assert_eq!(rule("pfctl -s rules"), None);
        for text in ["dd if=x of=\"/dev/sda\"", "dd of='/dev/sdb' if=x"] {
            port(text, "posix.destructive.port.dd-to-device");
        }
        assert_eq!(rule("dd if=/dev/sda of=disk.img"), None);
        for text in ["cat x >| /dev/sda", "cat x > \"/dev/sda\""] {
            port(text, "posix.destructive.port.redirect-to-disk");
        }
        assert_eq!(rule("cmd >/dev/null 2>&1"), None);
        for text in ["mysql -e 'drop table users'", "mysql -e 'Drop Database app'", "psql -c 'DROP SCHEMA app CASCADE'"] {
            port(text, "posix.destructive.port.sql-drop");
        }
        for text in ["echo backdrop table", "grep -i dropdown table.html"] {
            assert_eq!(rule(text), None, "{text}");
        }
        for text in ["mke2fs -t ext4 /dev/sdb1", "mkdosfs /dev/sdc1", "sudo mkntfs -f /dev/sdb2"] {
            port(text, "posix.destructive.port.mkfs-alias");
        }
        for text in ["deluser bob", "sudo delgroup staff"] {
            port(text, "posix.destructive.port.user-group-delete-alias");
        }
    }

    #[test]
    fn every_powershell_addition_has_a_kind() {
        use powershell::{addition_pattern, DestructiveKind};
        assert_eq!(addition_rules(PatternSet::RdpDestructive).len(), 9);
        assert_eq!(addition_pattern("spsv x").unwrap().1, DestructiveKind::Service);
        assert_eq!(addition_pattern("set-service x -status:stopped").unwrap().1, DestructiveKind::Service);
        assert_eq!(addition_pattern("set-netfirewallprofile -enabled:false").unwrap().1, DestructiveKind::Other);
        assert_eq!(addition_pattern("set-executionpolicy -executionpolicy unrestricted").unwrap().1, DestructiveKind::Other);
    }

    #[test]
    fn statement_splitter() {
        assert_eq!(powershell::statements("a; b && c || d\ne\r\nf { g } h"), ["a", "b", "c", "d", "e", "f", "g", "h"]);
        assert_eq!(powershell::statements("Get-ChildItem C:\\x | Remove-Item -WhatIf"), ["Get-ChildItem C:\\x | Remove-Item -WhatIf"]);
        assert_eq!(powershell::statements("Write-Host 'a; b' \"c `\" ; d\"; e"), ["Write-Host 'a; b' \"c `\" ; d\"", "e"]);
        assert_eq!(powershell::statements("Stop-Service x # -WhatIf; y\nz"), ["Stop-Service x", "z"]);
        assert_eq!(powershell::statements("a#b; c"), ["a#b", "c"]);
        assert_eq!(powershell::statements(" ;; | # c\n"), Vec::<String>::new());
        assert!(powershell::statements("").is_empty());
    }

    #[test]
    fn command_splitter() {
        let cut = |t: &str| powershell::commands(t).into_iter().map(|c| (c.text, c.bare, c.piped)).collect::<Vec<_>>();
        let own = |t: &str, b: &str, p: bool| (t.to_string(), b.to_string(), p);
        assert_eq!(cut("a x | b -y; c"), [own("a x", "a x", false), own("b -y", "b -y", true), own("c", "c", false)]);
        // A single `&` after a command word ends it; before the command word it is the call
        // operator; after `>` it is part of a redirection.
        assert_eq!(cut("shutdown /r & shutdown /a"), [own("shutdown /r", "shutdown /r", false), own("shutdown /a", "shutdown /a", false)]);
        assert_eq!(cut("& 'C:\\x y.exe' -a 2>&1"), [own("& 'C:\\x y.exe' -a 2>&1", "& '' -a 2>&1", false)]);
        // Quoted strings, parentheses and comments are not the command's own words.
        assert_eq!(cut("Stop-Service x \"-WhatIf\""), [own("Stop-Service x \"-WhatIf\"", "Stop-Service x \"\"", false)]);
        assert_eq!(cut("a (b -WhatIf) c"), [own("a (b -WhatIf) c", "a () c", false)]);
        assert_eq!(cut("a <# -WhatIf #> b # -WhatIf"), [own("a   b", "a   b", false)]);
        // Backtick: a line continuation, or an escaped character.
        assert_eq!(cut("Remove-Item C:\\x `\n -Rec`urse"), [own("Remove-Item C:\\x   -Recurse", "Remove-Item C:\\x   -Recurse", false)]);
        // At least as fine as the statements.
        assert_eq!(cut("a 'b;c' \"d`\";e\" # f; g\nh").len(), 2);
        // A command word with multi-byte characters (no panic on a non-character boundary).
        assert!(!powershell::is_destructive("Usuń-Pliki ó.exe żółw"));
        assert!(!powershell::is_destructive("zażółć"));
    }

    /// The commands and statements of a text with here-strings (job-8vg.55): what stands in one is text.
    #[test]
    fn here_strings() {
        for (text, commands) in [
            ("Set-Content x @'\na'; Stop-Service y\n'@; Get-Date", 2),
            ("Set-Content x @\"\nit's; Remove-Item C:\\x -Recurse\n\"@\nGet-Date", 2),
            ("$t = @'\n| Remove-Item\n'@", 1),
        ] {
            assert_eq!(powershell::commands(text).len(), commands, "{text}");
            assert_eq!(powershell::statements(text).len(), commands, "{text}");
        }
        // What follows the string is a command again; `-WhatIf` in it releases nothing.
        for text in ["Set-Content x @'\nit's\n'@; Stop-Service y", "Stop-Service y @'\n -WhatIf \n'@", "$t = @\"\n\"quoted\"\n\"@\nStop-Service y"] {
            assert_eq!(held(text), Some("ps.destructive.service-stop"), "{text}");
        }
    }

    fn held(t: &str) -> Option<&'static str> {
        powershell::destructive_hit(t).map(RuleId::as_str)
    }

    #[test]
    fn allow_list_releases_only_its_own_command() {
        // The allowed command alone passes, as in the driver.
        assert_eq!(held("shutdown /a"), None);
        assert_eq!(held("shutdown /r /t 60 /a"), None);
        assert_eq!(held("Remove-Item C:\\x -Recurse -WhatIf"), None);
        assert_eq!(held("Stop-Service W3SVC -WhatIf"), None);
        assert_eq!(held("Get-ChildItem C:\\x | Remove-Item -WhatIf"), None);
        assert_eq!(held("Remove-Item (Get-ChildItem C:\\x) -Recurse -WhatIf"), None);
        assert_eq!(held("shutdown /a; Remove-Item C:\\x -Recurse -WhatIf"), None);
        // Another statement is not released by it.
        assert_eq!(held("shutdown /r; shutdown /a"), Some("ps.destructive.computer-shutdown"));
        assert_eq!(held("Remove-Item C:\\x -Recurse; Get-Item y -WhatIf"), Some(PS_REMOVE_RULE.as_str()));
        assert_eq!(held("Get-Item y -WhatIf; Remove-Item C:\\x -Recurse"), Some(PS_REMOVE_RULE.as_str()));
        assert_eq!(held("Stop-Service X\nGet-Service Y -WhatIf"), Some("ps.destructive.service-stop"));
        assert_eq!(held("Restart-Service x && shutdown /a"), Some("ps.destructive.service-stop"));
        assert_eq!(held("& { Stop-Service X }; Get-Item y -WhatIf"), Some("ps.destructive.service-stop"));
        // Nor another stage of the same pipeline.
        assert_eq!(held("Remove-Item C:\\x -Recurse -Force | Out-Null -WhatIf"), Some(PS_REMOVE_RULE.as_str()));
        assert_eq!(held("Get-ChildItem C:\\x -WhatIf | Remove-Item"), Some(PS_REMOVE_RULE.as_str()));
        assert_eq!(held("Stop-Service X | Out-Null -WhatIf"), Some("ps.destructive.service-stop"));
        // Nor a command joined by a single `&`.
        assert_eq!(held("shutdown /r & shutdown /a"), Some("ps.destructive.computer-shutdown"));
        assert_eq!(held("net user bob /delete & shutdown /a"), Some("ps.destructive.account-delete"));
        // A `-WhatIf` in a quoted string, a comment or a command in parentheses is not a parameter
        // of the command.
        assert_eq!(held("Stop-Service W3SVC \"-WhatIf\""), Some("ps.destructive.service-stop"));
        assert_eq!(held("Stop-Service W3SVC ' -WhatIf '"), Some("ps.destructive.service-stop"));
        assert_eq!(held("Stop-Service W3SVC # -WhatIf"), Some("ps.destructive.service-stop"));
        assert_eq!(held("Stop-Service W3SVC <# -WhatIf #>"), Some("ps.destructive.service-stop"));
        assert_eq!(held("Remove-Item C:\\x -Recurse -Force (Get-Item y -WhatIf)"), Some(PS_REMOVE_RULE.as_str()));
        assert_eq!(held("shutdown /r \"x /a\""), Some("ps.destructive.computer-shutdown"));
        // `-WhatIf:$false` is not on the allow list (as in the driver).
        assert_eq!(held("Remove-Item C:\\x -Recurse -WhatIf:$false"), Some(PS_REMOVE_RULE.as_str()));
        assert_eq!(held("Stop-Service x -WhatIf:$false"), Some("ps.destructive.service-stop"));
        // The form of `cmd.exe`, which knows no `-WhatIf` (job-rfwz).
        for text in [
            "rd /s /q C:\\x -WhatIf",
            "RMDIR C:\\x /S -WhatIf",
            "del -WhatIf /s C:\\x\\*",
            "erase /f /s /q C:\\x -WhatIf:$true",
            "rd /s/q C:\\x -WhatIf",
            "rd/s/q C:\\x",
            "del /a:h/s C:\\x\\*",
            "cmd /c rd /s /q C:\\x -WhatIf",
            "cmd /c \"rd /s /q C:\\x\" -WhatIf",
            "Get-Item y -WhatIf & rd /s /q C:\\x -WhatIf",
        ] {
            assert!(held(text).is_some(), "{text}");
        }
        for text in ["rd C:\\x -Recurse -WhatIf", "del C:\\x\\* -Force -WhatIf", "Remove-Item C:\\x\\s -Recurse -WhatIf", "rd /s build", "del C:/x/s"] {
            assert_eq!(held(text), None, "{text}");
        }
        // Without an allow-list match, the driver's whole-text check answers first, unchanged.
        assert_eq!(held("Remove-Item C:\\x -Recurse -Force; Get-Item y"), Some(PS_REMOVE_RULE.as_str()));
        // Also across statements, as the driver reads the whole text (here the target is in
        // another statement than the removal).
        assert_eq!(held("Remove-Item .\\x -Recurse -Force; Get-Item C:\\y"), Some(PS_REMOVE_RULE.as_str()));
    }

    #[test]
    fn powershell_spellings_of_destructive_commands() {
        // `-Recurse` directly followed by `;` or `|`, which the driver's flag expression misses.
        for text in ["Remove-Item C:\\x -Recurse; Get-Item y", "Remove-Item C:\\x -Recurse| Out-Null", "Remove-Item C:\\x -Force;"] {
            assert_eq!(held(text), Some(PS_REMOVE_RULE.as_str()), "{text}");
        }
        // The command word quoted, called, with a path, a module, `.exe` or backtick escapes.
        for (text, id) in [
            ("& 'Remove-Item' C:\\x -Recurse", PS_REMOVE_RULE.as_str()),
            ("& \"Remove-Item\" -Path C:\\x -Force", PS_REMOVE_RULE.as_str()),
            ("Microsoft.PowerShell.Management\\Remove-Item C:\\x -Recurse", PS_REMOVE_RULE.as_str()),
            ("Remove-Item C:\\x -Rec`urse", PS_REMOVE_RULE.as_str()),
            ("Remove-Item C:\\x `\n  -Recurse -WhatIf:$false", PS_REMOVE_RULE.as_str()),
            ("C:\\Windows\\System32\\shutdown.exe /r /t 0", "ps.destructive.computer-shutdown"),
            ("& \"shutdown\" /r", "ps.destructive.computer-shutdown"),
            ("net.exe user bob /delete", "ps.destructive.account-delete"),
            ("wevtutil.exe cl System", "ps.destructive.log-registry-delete"),
            ("vssadmin.exe delete shadows /all", "ps.destructive.backup-boot-delete"),
        ] {
            assert_eq!(held(text), Some(id), "{text}");
        }
        // Text for cmd.exe or another PowerShell.
        for (text, id) in [
            ("cmd /c rd /s /q C:\\x", "ps.destructive.port.remove-subdirectories"),
            ("cmd.exe /c \"rd /s /q C:\\x\"", "ps.destructive.port.remove-subdirectories"),
            ("cmd /c del /s /q C:\\x\\*.log", "ps.destructive.port.remove-subdirectories"),
            ("rmdir /s /q \\\\srv\\share\\x", "ps.destructive.port.remove-subdirectories"),
            ("cmd /c \"shutdown /r & shutdown /a\"", "ps.destructive.computer-shutdown"),
            ("powershell -NoProfile -Command \"Stop-Service x -WhatIf:$false\"", "ps.destructive.service-stop"),
            ("pwsh -c 'Get-Item y -WhatIf; Remove-Item C:\\x -Recurse'", PS_REMOVE_RULE.as_str()),
        ] {
            assert_eq!(held(text), Some(id), "{text}");
        }
        // The port's own expressions.
        for (text, id) in [
            ("spsv W3SVC", "ps.destructive.port.service-stop-alias"),
            ("Set-Service W3SVC -StartupType:Disabled", "ps.destructive.port.set-service-value"),
            ("Set-Service W3SVC -Status 'Stopped'", "ps.destructive.port.set-service-value"),
            ("Set-Service W3SVC -StartType Disabled", "ps.destructive.port.set-service-value"),
            ("Set-NetFirewallProfile -All -Enabled:$false", "ps.destructive.port.firewall-off-value"),
            ("Set-ExecutionPolicy -ExecutionPolicy Unrestricted", "ps.destructive.port.execution-policy-value"),
            ("Set-ExecutionPolicy -Scope LocalMachine Unrestricted", "ps.destructive.port.execution-policy-value"),
        ] {
            assert_eq!(held(text), Some(id), "{text}");
        }
        // The commands added by the owner's decision of 2026-12-27 (job-8vg.55), each with a harmless neighbour below.
        for (text, id) in [
            ("Set-ExecutionPolicy Bypass", "ps.destructive.port.execution-policy-bypass"),
            ("Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy:'Bypass' -Force", "ps.destructive.port.execution-policy-bypass"),
            ("Set-ExecutionPolicy byp", "ps.destructive.port.execution-policy-bypass"),
            ("Stop-Process -Name w3wp", "ps.destructive.port.process-stop-by-name"),
            ("spps -Force -ProcessName:w3wp", "ps.destructive.port.process-stop-by-name"),
            ("Get-Process w3wp | Stop-Process -Force", "ps.destructive.port.process-stop-by-name"),
            ("Get-Process | % { kill $_.Id }", "ps.destructive.port.process-stop-by-name"),
            ("taskkill /F /IM w3wp.exe", "ps.destructive.port.taskkill-by-name"),
            ("cmd /c taskkill.exe /im w3wp.exe /t /f", "ps.destructive.port.taskkill-by-name"),
            ("taskkill /f /fi \"USERNAME eq bob\"", "ps.destructive.port.taskkill-by-name"),
            ("net user bob /del", "ps.destructive.port.net-user-delete"),
            ("net.exe users bob /domain /delet", "ps.destructive.port.net-user-delete"),
            ("bcdedit -set testsigning on", "ps.destructive.port.bcdedit-dash"),
            ("bcdedit.exe /store C:\\bcd -delete x", "ps.destructive.port.bcdedit-dash"),
            // The abort in front of a separator releases only itself.
            ("shutdown /a; shutdown /r", "ps.destructive.computer-shutdown"),
            ("shutdown /a;Stop-Service x", "ps.destructive.service-stop"),
            ("shutdown /r /c /a; Get-Date", "ps.destructive.computer-shutdown"),
            ("Write-Host 'shutdown /a;'; Restart-Computer", "ps.destructive.computer-shutdown"),
        ] {
            assert_eq!(held(text), Some(id), "{text}");
        }
        for text in [
            "Set-ExecutionPolicy AllSigned",
            "powershell -ExecutionPolicy Bypass -File x.ps1",
            "Get-ExecutionPolicy",
            "Stop-Process -Id 4120",
            "Stop-Process 4120 -Force",
            "Stop-Process -Name w3wp -WhatIf",
            "Get-Process -Name w3wp | Format-Table",
            "taskkill /PID 4120 /F",
            "taskkill /IM notepad.exe",
            "net user bob /domain",
            "net user bob /active:no",
            "bcdedit",
            "bcdedit /enum",
            "shutdown /a; Get-Date",
            "Get-Date; shutdown.exe /a; Get-Date",
            "shutdown /m \\\\srv1 /a; Get-Date",
            "cmd /c \"shutdown /a& echo x\"",
        ] {
            assert_eq!(held(text), None, "{text}");
        }
        // Harmless look-alikes.
        for text in [
            "Get-ChildItem -Recurse",
            "Get-ChildItem C:\\x -Recurse -Force",
            "Get-ChildItem C:\\x -Recurse | Measure-Object",
            "Remove-Item .\\x",
            "Remove-Item .\\stare -Recurse -WhatIf:$true",
            "Remove-Item C:\\x -WhatIf",
            "Get-Service W3SVC | Format-Table",
            "Set-Service W3SVC -StartupType Manual",
            "Set-Service W3SVC -Status Running",
            "Set-ExecutionPolicy RemoteSigned",
            "Set-NetFirewallProfile -All -Enabled True",
            "cmd /c dir /s C:\\x",
            "cmd /c echo a & echo b",
            "Start-Job { Get-Date } & Get-Job",
            "Get-Date 2>&1 | Out-File C:\\log.txt",
            "& 'C:\\Program Files\\tool\\rm.exe' --help",
            "Write-Host 'Stop-Service x' -WhatIf",
            "shutdown /a",
            "shutdown.exe /a",
            "Get-Process | Where-Object { $_.Name -eq 'rd' }",
        ] {
            assert_eq!(held(text), None, "{text}");
        }
    }
}
