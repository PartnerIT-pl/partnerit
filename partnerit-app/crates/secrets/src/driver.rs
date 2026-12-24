//! Where the secret is that a driver rule of `partnerit-patterns` sees in a command.
//!
//! The drivers refused such a command, so their expressions only say that there is one. Since a command with a secret is
//! sent and recorded (owner's decision, 2026-12-17; `command.rs`), its text goes to the audit log, the approval list and the
//! sessions panel, and the value has to come out of it. This module finds the value of each rule again, in one of three
//! answers:
//!
//! - the places of the values;
//! - no place: the rule saw an option without a literal value, such as `mysql -p"$PW"`, `sshpass -e` or a marker of an earlier
//!   redaction. That is the safer way the application recommends, so it is no secret (the driver refuses it as well);
//! - unknown: the rule still matches when everything this module found is taken out. The caller then withholds the whole text.

use std::ops::Range;
use std::sync::OnceLock;

use partnerit_patterns::RuleId;
use regex::Regex;

use crate::command::CommandShell;

/// What is known about the values behind one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Places {
    /// Every value (none: the command names none).
    At(Vec<Range<usize>>),
    Unknown,
}

/// The expression that finds one rule's values again. Group `v` is the value.
struct Finder {
    rule: &'static str,
    /// The item counts only behind this, on the same line and before `end`.
    head: Option<Regex>,
    end: &'static [char],
    item: Regex,
    /// Every quoted string inside a match of `item` is a value (there is no group `v`).
    quoted: bool,
}

/// A word of a POSIX shell that can be a value, with its quotes.
const WORD: &str = r#"(?:"(?:[^"\\]|\\(?s:.))*"|'[^']*'|\\.|\$\([^()\n]*\)|\$\{[^}\n]*\}|`[^`\n]*`|[^\s"'\\`;|&()])+"#;
/// The same of PowerShell.
const PS_WORD: &str = r#"(?:"(?:[^"`]|`(?s:.)|"")*"|'(?:[^']|'')*'|\$\([^()\n]*\)|\$\{[^}\n]*\}|`.|[^\s"'`;|&()])+"#;

const CREDENTIAL_PARAMETERS: &str = "password|passwd|pass|pwd|passphrase|secret|clientsecret|sharedsecret|presharedkey|apikey|accesskey|secretkey|token|accountpassword|newpassword|oldpassword|securepassword";

fn finders() -> &'static [Finder] {
    static ALL: OnceLock<Vec<Finder>> = OnceLock::new();
    ALL.get_or_init(|| {
        let re = |s: &str, word: &str| Regex::new(&s.replace("{W}", word)).expect("a finder's expression");
        let f = |rule: &'static str, head: Option<&str>, end: &'static [char], item: &str, quoted| {
            let word = if rule.starts_with("posix.") { WORD } else { PS_WORD };
            Finder { rule, head: head.map(|h| re(h, word)), end, item: re(item, word), quoted }
        };
        // `-p` alone gives a password (`-P` is a prompt text, `-f`, `-d` and `-e` name another source).
        let sshpass = r"(?i:sshpass)(?:\s+-(?:[vVhe]+|[Pfd]\s*{W}))*(?:\s+-[vVhe]*p\s*(?P<v>{W}))?";
        let option = r"(?i)--password(?:=|[ ]\s*)(?P<v>{W})?";
        vec![
            f("posix.secret.sshpass", None, &[], sshpass, false),
            f("posix.secret.password-option", None, &[], option, false),
            f("posix.secret.credential-assignment", None, &[], r"(?i)(?:PASSWORD|PASSWD|SECRET|API_?KEY|TOKEN)=(?P<v>{W})?", false),
            f("posix.secret.mysql-password", Some(r"(?i)(?:^|[;&|(\s])(?:mysql|mysqldump|mysqladmin|mariadb)\s"), &[], r"(?i)\s-p(?P<v>{W})", false),
            f("posix.secret.curl-user-password", Some(r"(?i)curl\s"), &[], r"(?i)(?:-u|--user)\s+(?P<v>{W})", false),
            f("ps.secret.sshpass", None, &[], sshpass, false),
            f("ps.secret.password-option", None, &[], option, false),
            f("ps.secret.securestring-literal-before", None, &[], r#"(?i)convertto-securestring(?:[^|;'"\n]|'[^']*'|"[^"]*")*"#, true),
            f("ps.secret.securestring-literal-after", None, &[], r#"(?i)convertto-securestring(?:[^|;'"\n]|'[^']*'|"[^"]*")*"#, true),
            f("ps.secret.credential-parameter", None, &[], &format!(r"(?i)-(?:{CREDENTIAL_PARAMETERS})(?:\s+|:)(?P<v>{{W}})?"), false),
            f("ps.secret.env-credential", None, &[], r"(?i)\$env:[a-z_]*(?:password|passwd|secret|token|key)[a-z_]*\s*=\s*(?P<v>{W})?", false),
            f("ps.secret.password-assignment", None, &[], r"(?i)(?:password|pwd)\s*=\s*(?P<v>{W})?", false),
            f("ps.secret.net-use-password", Some(r"(?i)net\s+use"), &['|'], r"(?i)/user:\S+\s+(?P<v>{W})", false),
            f("ps.secret.net-user-password", None, &[], r"(?i)net\s+user\s+[^\s/]+\s+(?P<v>{W})", false),
            f("ps.secret.tool-password-option", None, &[], r"(?i)/(?:password|pass|rp|p)(?:[:=](?P<v>{W})?)?", false),
            f("ps.secret.tool-password-option", Some(r"(?i)psexec|sqlcmd"), &['|'], r"(?i)\s-p\s*(?P<v>{W})", false),
            f("ps.secret.http-authorization", None, &[], r"(?i)(?:basic|bearer)\s+(?P<v>[a-z0-9+/=._~-]{12,})", false),
        ]
    })
}

fn fired(text: &str, shell: CommandShell) -> Vec<RuleId> {
    match shell {
        CommandShell::Posix => partnerit_patterns::posix::secret_hits(text),
        CommandShell::PowerShell => partnerit_patterns::powershell::secret_hits(text),
    }
}

/// The driver rules of `shell` that match `command`, in their order, with the places of their values.
pub(crate) fn found(command: &str, shell: CommandShell) -> Vec<(RuleId, Places)> {
    fired(command, shell).into_iter().map(|rule| (rule, places(command, shell, rule))).collect()
}

fn places(command: &str, shell: CommandShell, rule: RuleId) -> Places {
    let mut values: Vec<Range<usize>> = Vec::new();
    // What this module understood; the rest has to be silent.
    let mut understood: Vec<Range<usize>> = Vec::new();
    let quotes = quote_changes(command, if shell == CommandShell::Posix { b'\\' } else { b'`' });
    for finder in finders().iter().filter(|f| f.rule == rule.as_str()) {
        let mut look = |part: Range<usize>| {
            for c in finder.item.captures_iter(&command[part.clone()]) {
                let whole = c.get(0).expect("a match");
                let whole = part.start + whole.start()..part.start + whole.end();
                if finder.quoted {
                    values.extend(quoted(command, whole.clone()).filter_map(|q| literal(command, q, rule.as_str())));
                    understood.push(whole);
                    continue;
                }
                match c.name("v") {
                    Some(v) => {
                        let all = part.start + v.start()..part.start + v.end();
                        let word = cut_at_outer_quote(all.clone(), &quotes);
                        // The string around the option ends right behind it, and what stands there may be a value all the same.
                        if word.is_empty() && all.len() > 1 && literal(command, all.start + 1..all.end, rule.as_str()).is_some() {
                            continue;
                        }
                        understood.push(whole.start..word.end.max(whole.start));
                        // An expression in the text (`password=[^ ]*`) is no match of the rule itself.
                        if finder.head.is_some() || fired(&command[whole.start..word.end], shell).contains(&rule) {
                            values.extend(literal(command, word, rule.as_str()));
                        }
                    }
                    // The option is there and what follows could not be read as a value.
                    None if !ends_here(&command[whole.end..], finder.rule) => {}
                    None => understood.push(whole),
                }
            }
        };
        match &finder.head {
            None => look(0..command.len()),
            Some(head) => {
                for h in head.find_iter(command) {
                    // The blank after the program's name belongs to the first option too.
                    let start = h.end() - usize::from(command[..h.end()].ends_with(|c: char| c.is_ascii_whitespace()));
                    let end = command[start + 1..].find(|c| c == '\n' || finder.end.contains(&c)).map_or(command.len(), |i| start + 1 + i);
                    look(start..end);
                }
            }
        }
    }
    if fired(&without(command, &understood), shell).contains(&rule) {
        return Places::Unknown;
    }
    values.sort_by_key(|v| (v.start, v.end));
    values.dedup();
    Places::At(values)
}

/// Whether nothing that could be a value follows an option without one.
fn ends_here(rest: &str, rule: &str) -> bool {
    let line = rest.lines().next().unwrap_or("");
    let next = line.trim_start();
    if rule.ends_with(".sshpass") {
        // Options this module does not know stand between the name and a password (`sshpass $OPTS -p x`).
        return !(next.starts_with(['-', '$']) && next.split_whitespace().take_while(|w| w.starts_with(['-', '$'])).any(|w| w.starts_with('-') && w.contains('p')));
    }
    !next.starts_with(['"', '\'', '`', '\\']) || inside(rest, next)
}

/// Whether `rest` goes on with the quote that closes the string around the option (`"--password "`).
fn inside(rest: &str, next: &str) -> bool {
    next.len() <= 1 || rest.trim_start().chars().nth(1).is_some_and(|c| c.is_whitespace() || ";|&)".contains(c))
}

/// `text` with the parts `r` taken out.
fn without(text: &str, r: &[Range<usize>]) -> String {
    let mut r = r.to_vec();
    r.sort_by_key(|r| (r.start, r.end));
    let (mut out, mut at) = (String::with_capacity(text.len()), 0);
    for r in r {
        if r.start > at {
            out.push_str(&text[at..r.start]);
            out.push(' ');
        }
        at = at.max(r.end);
    }
    out.push_str(&text[at..]);
    out
}

/// The insides of the quoted strings in `part`.
fn quoted(text: &str, part: Range<usize>) -> impl Iterator<Item = Range<usize>> + '_ {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"'[^']*'|"[^"]*""#).expect("quoted strings"));
    re.find_iter(&text[part.clone()]).map(move |m| part.start + m.start()..part.start + m.end())
}

/// Where the open quote of a command changes: the place behind the change, and the quote that is open from there on. A quote inside
/// a string of the other kind (`"it's"`) opens nothing, nor does one behind `escape`.
fn quote_changes(text: &str, escape: u8) -> Vec<(usize, Option<char>)> {
    let mut out = vec![(0, None)];
    let mut open = None;
    let mut bytes = text.bytes().enumerate();
    while let Some((i, c)) = bytes.next() {
        open = match (open, c) {
            (Some('\''), b'\'') | (Some('"'), b'"') => None,
            (None, b'\'' | b'"') => Some(char::from(c)),
            (open, c) => {
                if c == escape && open != Some('\'') {
                    bytes.next();
                }
                continue;
            }
        };
        out.push((i + 1, open));
    }
    out
}

/// The word `v` up to the quote that closes the string it stands in (`bash -c "TOKEN=abc"`).
fn cut_at_outer_quote(v: Range<usize>, quotes: &[(usize, Option<char>)]) -> Range<usize> {
    let next = quotes.partition_point(|(at, _)| *at <= v.start);
    // Only the quote that closes the string: one behind an escape (`` `"value`" ``) belongs to the word.
    match quotes.get(next).map(|(at, _)| at - 1) {
        Some(close) if quotes[next - 1].1.is_some() && close < v.end => v.start..close,
        _ => v,
    }
}

/// Whether the line up to here names a program that takes properties as `/p:Name=Value`.
fn builds(before: &str) -> bool {
    let line = before[before.rfind('\n').map_or(0, |i| i + 1)..].to_ascii_lowercase();
    ["msbuild", "dotnet", "xbuild"].iter().any(|p| line.contains(p))
}

/// The literal value in the word `word`, without its quotes; `None` for a reference, an option or a marker.
fn literal(text: &str, word: Range<usize>, rule: &str) -> Option<Range<usize>> {
    static NONE: OnceLock<Regex> = OnceLock::new();
    let mut r = word;
    let mut single = false;
    for q in ['"', '\''] {
        let w = &text[r.clone()];
        if w.len() >= 2 && w.starts_with(q) && w.ends_with(q) && !w[1..w.len() - 1].contains(q) {
            single = q == '\'';
            r = r.start + 1..r.end - 1;
            break;
        }
    }
    if rule == "posix.secret.curl-user-password" {
        // The user name stays.
        r = r.start + text[r.clone()].find(':')? + 1..r.end;
    }
    let v = &text[r.clone()];
    // A variable or a command that reads the value, a placeholder, a prompt (`*`), an option, a marker.
    let none = NONE.get_or_init(|| {
        Regex::new(r"(?x)^(?: \$\w+ | \$\{\w+\} | \$env:\w+ | \$\((?:[^e)]|e[^c)])*\) | `(?:[^e`]|e[^c`])*` | %\w+% | <[\w\ -]+> | \*+ | --?[A-Za-z][\w-]* | \[REDACTED(?::[^\]]*)?\] )?$")
            .expect("what is no value")
    });
    let reference = none.is_match(v) && !(single && v.starts_with(['$', '`']));
    let other = match rule {
        // `mysql -P3306` is the port: the driver's expression does not see the difference.
        "posix.secret.mysql-password" => text[..r.start].ends_with("-P") && v.bytes().all(|b| b.is_ascii_digit()),
        // `msbuild /p:Configuration=Release`: only of the programs that build, only behind `/p`, and only a name with a value.
        // A password may have a `=` too.
        "ps.secret.tool-password-option" if builds(&text[..r.start]) => {
            let option = text[..r.start].trim_end_matches(['"', '\'']).as_bytes();
            let property = option.len() > 2 && option[option.len() - 3..].eq_ignore_ascii_case(b"/p:") || option.ends_with(b"/p=");
            property && v.split_once('=').is_some_and(|(name, value)| name.starts_with(|c: char| c.is_ascii_alphabetic()) && value.contains(|c| c != '=') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.".contains(&b)) && {
                let name = name.to_ascii_lowercase();
                !["pass", "pwd", "secret", "token", "key"].iter().any(|w| name.contains(w))
            })
        }
        _ => false,
    };
    (!reference && !other && !v.trim().is_empty()).then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_escaped_quote_belongs_to_the_word() {
        for (text, secret) in [("powershell -Command \"Set-Thing -Password `\"Fk9Q`\"\"", "Fk9Q"), ("tool /p:Fake=Fk9Q", "Fk9Q")] {
            let red = crate::redact_command(text, &[CommandShell::PowerShell]);
            assert!(red.withheld || !red.text.contains(secret), "{}", red.text);
        }
        let build = "msbuild shop.sln /p:Configuration=Release";
        assert_eq!(crate::redact_command(build, &[CommandShell::PowerShell]).text, build);
    }

    /// `⟦…⟧` marks the values; the text without the marks is the command.
    fn case(marked: &str, shell: CommandShell) -> (String, Vec<String>) {
        let mut want = Vec::new();
        let mut rest = marked;
        while let Some((_, r)) = rest.split_once('⟦') {
            let (v, r) = r.split_once('⟧').expect("closed");
            want.push(v.to_string());
            rest = r;
        }
        let text = marked.replace(['⟦', '⟧'], "");
        let mut got = Vec::new();
        let all = found(&text, shell);
        assert!(!all.is_empty(), "no driver rule matches {text}");
        for (rule, p) in all {
            match p {
                Places::At(v) => got.extend(v.into_iter().map(|r| (r.start, r.end))),
                Places::Unknown => panic!("{text}: {} has no place", rule.as_str()),
            }
        }
        got.sort_unstable();
        got.dedup();
        assert_eq!(got.iter().map(|&(a, b)| text[a..b].to_string()).collect::<Vec<_>>(), want, "{text}");
        (text, want)
    }

    #[test]
    fn every_posix_rule_has_a_place() {
        for c in [
            "sshpass -p ⟦Fk9Q-EXAMPLE⟧ ssh -p 22 u@h.example.test",
            "sshpass -p'⟦Fk9Q EXAMPLE⟧' ssh u@h.example.test",
            "sshpass -v -P word -p ⟦Fk9Q⟧ scp a b:",
            "tool --password ⟦Fk9Q⟧ --user fake",
            "echo \"don't\"; sshpass -v -p '⟦Fk9Q⟧' ssh u@h.example.test",
            "tool --password=\"⟦Fk9Q;EX⟧\"; next",
            "PASSWORD=⟦Fk9Q⟧ ./x && API_KEY='⟦a b⟧' ./y",
            "bash -c \"TOKEN=⟦Fk9Q⟧ ./x\" \"arg\"",
            "curl -d \"password=⟦Fk9Q⟧\" \"http://h.example.test\"",
            "mysql -u fake -p⟦Fk9Q⟧ -P3306 shop; ls",
            "ls; mysqldump -p'⟦Fk9Q⟧' shop | gzip",
            "curl -u fake:⟦Fk9Q⟧ http://h.example.test/",
            "curl -s --user 'fake:⟦Fk 9Q⟧' http://h.example.test/",
        ] {
            case(c, CommandShell::Posix);
        }
    }

    #[test]
    fn every_powershell_rule_has_a_place() {
        for c in [
            "sshpass -p ⟦Fk9Q⟧ ssh u@h.example.test",
            "tool --password ⟦Fk9Q⟧",
            "$p = ConvertTo-SecureString '⟦Fk9Q⟧' -AsPlainText -Force; dir 'C:\\x'",
            "$p = ConvertTo-SecureString -AsPlainText -Force -String \"⟦Fk9Q⟧\"",
            "Set-Thing -Password ⟦Fk9Q⟧ -Name a",
            "Set-Thing -ApiKey:'⟦Fk9Q⟧'",
            "$env:FAKE_TOKEN = '⟦Fk9Q⟧'; dir",
            "$c = 'Server=db;Password=⟦Fk9Q⟧;Database=x'",
            "net use Z: \\\\srv\\share /user:fake ⟦Fk9Q⟧",
            "net user fake ⟦Fk9Q⟧ /add",
            "psexec \\\\srv -u fake -p ⟦Fk9Q⟧ cmd",
            "sqlcmd -S db -U fake -P ⟦Fk9Q⟧ -Q 'select 1'",
            "cmdkey /add:srv /user:fake /pass:⟦Fk9Q⟧",
            "schtasks /create /rp:⟦Fk9Q⟧ /tn x",
            "schtasks /create /rp:⟦FakeFake1==⟧ /tn x",
            "cmdkey /add:srv /user:fake /pass:⟦Fake=Fk9Q⟧",
            "tool /p:⟦FakeFake1==⟧",
            "sqlcmd -S db -U fake -P ⟦Fake=Fk9Q⟧",
            "Write-Host \"It's ready\"; Set-Thing -NewPassword '⟦Fk9Q-22x⟧'",
            "Write-Host \"5`\" it's\"; Set-Thing -NewPassword '⟦Fk9Q-22x⟧'",
            "Invoke-WebRequest -Headers @{Authorization='Bearer ⟦FaKe0123456789⟧'}",
        ] {
            case(c, CommandShell::PowerShell);
        }
    }

    #[test]
    fn a_reference_is_no_value() {
        for c in [
            "sshpass -e ssh u@h.example.test",
            "sshpass -f /run/pw ssh -p 22 u@h.example.test",
            "sshpass -p \"$PW\" ssh u@h.example.test",
            "apt-get install sshpass -y",
            "tool --password \"$PW\"",
            "tool --password=$(cat /run/pw) --x",
            "tool --password [REDACTED:credential:1]",
            "tool --password --help",
            "mysql -p$PW shop",
            "mysql -P3306 shop",
            "curl -u \"fake:$PW\" http://h.example.test/",
        ] {
            assert_eq!(case(c, CommandShell::Posix).1.len(), 0);
        }
        for c in ["net user fake $pw", "psexec \\\\srv -p $pw cmd", "msbuild x.sln /p:Configuration=Release", "msbuild x.sln /p:\"OutDir=C:\\out\"", "cmdkey /list /pass"] {
            assert_eq!(case(c, CommandShell::PowerShell).1.len(), 0);
        }
    }

    #[test]
    fn what_is_not_understood_is_unknown() {
        for c in ["sshpass $OPTS -p Fk9Q ssh u@h.example.test", "tool --password 'Fk9Q", "mysql -p'Fk9Q shop", "echo don't; sshpass -v -p 'Fk9Q' ssh u@h.example.test"] {
            assert!(found(c, CommandShell::Posix).iter().any(|(_, p)| *p == Places::Unknown), "{c}");
        }
        // The command substitution that writes the value out is the value.
        case("tool --password=⟦$(echo Fk9Q)⟧", CommandShell::Posix);
    }
}
