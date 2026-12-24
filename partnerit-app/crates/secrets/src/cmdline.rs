//! Passwords in command lines whose place only the shape of the command tells (job-0ab0): given to a program on its
//! standard input (`echo … | sudo -S`, `chpasswd <<EOF`), or as an option or argument of a program that has a letter or a
//! place for it (`openssl enc -k …`, `ldapsearch -w …`, `htpasswd -b file user …`).
//!
//! The drivers (`tmux.sh`, `rdp.sh`) know none of these forms. The port goes beyond them because such a password reaches the
//! host's process list and shell history, and the audit log, like the ones they refuse.
//!
//! This is code and not a regular expression because of quoting: a small reader ([`Reader`]) takes words from the command as
//! a shell does, and keeps for every byte its place in the text and whether the shell would have expanded it. It starts at
//! the name of a program, not at the start of the line, so the same code reads a command, a line of a history or of `ps`, a
//! script, a Dockerfile and JSON.
//!
//! # What counts as a password
//!
//! A miss leaks a password, a false alarm stops the agent's work. The line is drawn at what the text shows to be a literal:
//! - Not a value with a variable, a substitution or a template in it, not even next to literal text (`"$PW"`, `$(pass x)`,
//!   `%PW%`, `"x$Y"`); `$$` and a `$` before a sign no shell expands do count.
//! - Not shorter than three characters, and not the words of `placeholder.rs`: `y`, `yes`, `no`, `1`, `YES` answer a question.
//! - Not `PASSWORD`, `PASS` and the like in capitals: usage text. `password` in small letters is a weak password, as everywhere
//!   in this crate.
//! - `su` runs a shell, which reads the same input: what could be a command there (`whoami`, text with spaces) does not count,
//!   so an input in small letters alone counts only with `-c`.
//! - Not a line with a space or `=` for `sudo -S tee`, which is the content of a file.
//!
//! # Limits
//!
//! - Two levels of quotes are read (`ssh h 'bash -c …'` with a third level may be missed), and [`READ`] bytes of a command (a value that
//!   starts there is followed to its end).
//! - A line alone is read by the stream; a here-document and a command continued on the next line only in whole texts
//!   ([`across`]).
//! - Not followed: a password that a function, a file, a variable or `expect` over several lines carries, and
//!   `sudo -S < <(echo …)`.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use regex::bytes::Regex;

use crate::placeholder::{is_placeholder, is_word};

/// The most bytes read of one command, from the program's name on. With it, a line full of names costs linear time.
const READ: usize = 2048;
/// How far behind that a word is followed that starts inside.
const LONGEST: usize = 16 << 10;
/// How many words of a command are looked at to tell what it reads.
const WORDS: usize = 256;
/// The most bytes of a here-document.
const BODY: usize = 16 * 1024;
/// The most bytes a `printf` is followed into.
const RENDERED: usize = 4096;

/// Which of the two rules of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// On the standard input of a program.
    Input,
    /// In an option or argument of a program.
    Argument,
}

/// The values of `form` in one line, or in one command over several lines.
pub(crate) fn line(form: Form, text: &[u8], out: &mut Vec<Range<usize>>) {
    match form {
        Form::Input => input(text, out),
        Form::Argument => arguments(text, out),
    }
}

// ---- words

/// One byte of a word after the quotes are gone.
#[derive(Debug, Clone, Copy)]
struct Ch {
    b: u8,
    at: usize,
    /// Part of something the shell expands.
    live: bool,
}

#[derive(Debug)]
struct Word {
    chars: Vec<Ch>,
    /// With the quotes.
    raw: Range<usize>,
    /// One pair of quotes around all of it.
    quoted: bool,
    /// `$'…'`: `\n` in it is a line break.
    ansi: bool,
}

impl Word {
    fn text(&self) -> Vec<u8> {
        self.chars.iter().map(|c| c.b).collect()
    }
}

#[derive(Debug)]
enum Token {
    Word(Word),
    Pipe,
    /// `;`, `&`, `&&`, `||` or the end of a line.
    Break,
    Close,
    /// A redirection; its target is the next word.
    Redirect { input: bool },
    HereString,
    /// The end of the text or of the quotes around the command, or something this reader does not follow.
    End,
}

/// One character as the shell inside the quotes `outer` gets it.
struct Seen {
    b: u8,
    at: usize,
    next: usize,
    /// The shell outside expands it.
    hot: bool,
}

struct Reader<'t> {
    text: &'t [u8],
    at: usize,
    end: usize,
    /// The quote the command stands in (`ssh h '…'`).
    outer: Option<u8>,
    /// Behind a pipe a line break does not end the command.
    piped: bool,
}

impl<'t> Reader<'t> {
    fn new(text: &'t [u8], at: usize, outer: Option<u8>) -> Reader<'t> {
        Reader { text, at, end: text.len().min(at + READ), outer, piped: false }
    }

    fn peek(&self, at: usize) -> Option<Seen> {
        let rest = self.text.get(at..self.end).filter(|r| !r.is_empty())?;
        let one = |b, skip: usize, len, hot| Some(Seen { b, at: at + skip, next: at + len, hot });
        match (self.outer, rest[0]) {
            (Some(b'\''), b'\'') if rest.starts_with(br"'\''") => one(b'\'', 0, 4, false),
            (Some(b'\''), b'\'') if rest.starts_with(br#"'"'"'"#) => one(b'\'', 0, 5, false),
            (Some(q), c) if q == c => None,
            (Some(b'"'), b'\\') if matches!(rest.get(1), Some(b'"' | b'$' | b'`' | b'\\')) => one(rest[1], 1, 2, false),
            (Some(b'"'), c @ (b'$' | b'`')) => one(c, 0, 1, true),
            (_, c) => one(c, 0, 1, false),
        }
    }

    fn is(&self, at: usize, b: u8) -> bool {
        self.peek(at).is_some_and(|c| c.b == b)
    }

    fn token(&mut self) -> Token {
        loop {
            let Some(c) = self.peek(self.at) else { return Token::End };
            let after = c.next;
            match c.b {
                b' ' | b'\t' | b'\r' => self.at = after,
                b'\\' if self.is(after, b'\n') => self.at = after + 1,
                b'\n' if self.piped => self.at = after,
                _ => break,
            }
        }
        self.piped = false;
        let Some(c) = self.peek(self.at) else { return Token::End };
        let start = self.at;
        self.at = c.next;
        let double = self.is(self.at, c.b);
        match c.b {
            b'\n' | b';' => Token::Break,
            b'|' if double => self.over(Token::Break),
            b'|' => {
                self.piped = true;
                if self.is(self.at, b'&') { self.over(Token::Pipe) } else { Token::Pipe }
            }
            b'&' if self.is(self.at, b'>') => {
                self.at += 1;
                self.redirect(b'>')
            }
            b'&' if double => self.over(Token::Break),
            b'&' => Token::Break,
            b')' => Token::Close,
            b'(' | b'#' => Token::End,
            b'<' | b'>' => self.redirect(c.b),
            _ => {
                self.at = start;
                self.word()
            }
        }
    }

    fn over(&mut self, t: Token) -> Token {
        self.at += 1;
        t
    }

    /// Behind the first sign of a redirection.
    fn redirect(&mut self, sign: u8) -> Token {
        let mut signs = 1;
        while signs < 3 && self.is(self.at, sign) {
            signs += 1;
            self.at += 1;
        }
        if self.is(self.at, b'(') || sign == b'<' && signs == 2 {
            return Token::End;
        }
        if sign == b'<' && signs == 3 {
            return Token::HereString;
        }
        if self.is(self.at, b'&') || self.is(self.at, b'|') {
            self.at += 1;
        }
        Token::Redirect { input: sign == b'<' }
    }

    fn word(&mut self) -> Token {
        let start = self.at;
        let mut w = Word { chars: Vec::new(), raw: start..start, quoted: false, ansi: false };
        // Where quotes opened and closed, to know whether one pair is around all of it.
        let (mut first_open, mut closed_at) = (None, None);
        while let Some(c) = self.peek(self.at) {
            match c.b {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' => break,
                b'<' | b'>' => {
                    if !w.chars.is_empty() && w.chars.iter().all(|c| c.b.is_ascii_digit()) && first_open.is_none() {
                        self.at = c.next;
                        return self.redirect(c.b);
                    }
                    break;
                }
                q @ (b'\'' | b'"') => {
                    let ansi = q == b'\'' && w.chars.last().is_some_and(|c| c.b == b'$' && !c.live);
                    if ansi {
                        w.chars.pop();
                        w.ansi = true;
                    }
                    let before = w.chars.len();
                    if first_open.is_none() {
                        first_open = Some(self.at);
                    }
                    let open = self.at;
                    self.at = c.next;
                    if !self.quoted(q, ansi, &mut w.chars) {
                        // Never closed: the quote belongs to what is around the command.
                        w.chars.truncate(before);
                        self.at = self.end;
                        if w.chars.is_empty() {
                            return Token::End;
                        }
                        w.raw.end = open;
                        return Token::Word(w);
                    }
                    closed_at = closed_at.or(Some(self.at));
                }
                b'\\' => {
                    self.at = c.next;
                    if let Some(n) = self.peek(self.at) {
                        self.at = n.next;
                        if n.b != b'\n' {
                            w.chars.push(Ch { b: n.b, at: n.at, live: false });
                        }
                    }
                }
                b'$' | b'`' => self.expansion(&mut w.chars),
                b => {
                    w.chars.push(Ch { b, at: c.at, live: false });
                    self.at = c.next;
                }
            }
        }
        if self.at >= self.end {
            let more = self.text[self.end..].iter().take(LONGEST);
            let more = more.take_while(|c| !(c.is_ascii_whitespace() || matches!(c, b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' | b'\'' | b'"'))).count();
            self.beyond(self.end + more, &mut w.chars);
        }
        w.raw.end = self.at;
        w.quoted = first_open == Some(start) && closed_at == Some(self.at);
        Token::Word(w)
    }

    /// A word that goes on behind the window ends at `end`: its last character stands for the ones between, so that a value found
    /// in it reaches to its real end.
    fn beyond(&self, end: usize, out: &mut Vec<Ch>) {
        let end = end + self.text[end..].iter().take(3).take_while(|c| **c & 0xc0 == 0x80).count();
        if end > self.end && !out.is_empty() {
            out.push(Ch { b: self.text[end - 1], at: end - 1, live: false });
        }
    }

    /// The text between quotes, behind the opening one. `false` when they are not closed.
    fn quoted(&mut self, q: u8, ansi: bool, out: &mut Vec<Ch>) -> bool {
        while let Some(c) = self.peek(self.at) {
            if c.b == q {
                self.at = c.next;
                return true;
            }
            match c.b {
                b'\\' if ansi || q == b'"' => {
                    let Some(n) = self.peek(c.next) else { return false };
                    self.at = n.next;
                    if !matches!(n.b, b'"' | b'$' | b'`' | b'\\' | b'\'') || q == b'"' && n.b == b'\'' || n.b == b'\\' && self.is(n.next, b'n') {
                        out.push(Ch { b: b'\\', at: c.at, live: false });
                    }
                    out.push(Ch { b: n.b, at: n.at, live: false });
                }
                b'$' | b'`' if q == b'"' || c.hot => self.expansion(out),
                b => {
                    out.push(Ch { b, at: c.at, live: false });
                    self.at = c.next;
                }
            }
        }
        // The window ends inside the quotes: they count when they are closed soon behind it, before the ones around the command.
        if self.at >= self.end && self.end < self.text.len() {
            let more = &self.text[self.end..self.text.len().min(self.end + LONGEST)];
            let close = memchr::memchr2(q, self.outer.unwrap_or(q), more).filter(|i| more[*i] == q && self.outer != Some(q));
            if let Some(i) = close {
                self.beyond(self.end + i, out);
                return true;
            }
        }
        false
    }

    /// `$name`, `${…}`, `$(…)`, `` `…` ``: one live byte for each of it. A `$` that starts nothing is itself.
    fn expansion(&mut self, out: &mut Vec<Ch>) {
        let Some(c) = self.peek(self.at) else { return };
        self.at = c.next;
        let close = if c.b == b'`' {
            Some((b'`', b'`'))
        } else {
            match self.peek(self.at).map(|n| n.b) {
                Some(b'{') => Some((b'{', b'}')),
                Some(b'(') => Some((b'(', b')')),
                Some(b) if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'*' | b'#' | b'?' | b'!') => None,
                Some(b'$') => {
                    let Some(n) = self.peek(self.at) else { return };
                    self.at = n.next;
                    out.extend([c, n].map(|c| Ch { b: b'$', at: c.at, live: false }));
                    return;
                }
                _ => return out.push(Ch { b: b'$', at: c.at, live: false }),
            }
        };
        out.push(Ch { b: c.b, at: c.at, live: true });
        let Some((open, close)) = close else { return };
        let mut depth = usize::from(c.b == b'`');
        while let Some(n) = self.peek(self.at) {
            self.at = n.next;
            out.push(Ch { b: n.b, at: n.at, live: true });
            if n.b == close {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            } else if n.b == open {
                depth += 1;
            }
        }
    }
}

/// Follows the quotes of a line, to tell in which one a command stands. Asked for places in order.
struct Quotes<'t> {
    text: &'t [u8],
    at: usize,
    open: Option<u8>,
}

impl<'t> Quotes<'t> {
    fn new(text: &'t [u8]) -> Quotes<'t> {
        Quotes { text, at: 0, open: None }
    }

    fn at(&mut self, place: usize) -> Option<u8> {
        while self.at < place {
            let c = self.text[self.at];
            match self.open {
                Some(q) if c == q => self.open = None,
                None if matches!(c, b'\'' | b'"') => self.open = Some(c),
                _ => {}
            }
            self.at += if c == b'\\' && self.open != Some(b'\'') { 2 } else { 1 };
        }
        self.open
    }

    /// The readings to try at `place`: in the quotes that are open there, then without them, because an apostrophe of a
    /// sentence in front looks like an open quote.
    fn readings(&mut self, place: usize) -> impl Iterator<Item = Option<u8>> {
        let open = self.at(place);
        std::iter::once(open).chain(open.map(|_| None))
    }
}

/// The name of a program as it is compared: without quotes, directory, `.exe` and capitals.
fn program(word: &[u8]) -> Option<String> {
    let word = std::str::from_utf8(word).ok()?.trim_matches(['"', '\'']);
    let (dir, name) = word.rfind(['/', '\\']).map_or(("", word), |i| (&word[..i], &word[i + 1..]));
    // `/etc/passwd` is no program.
    if dir.starts_with('/') && !dir.ends_with("bin") {
        return None;
    }
    let name = name.to_ascii_lowercase();
    Some(name.strip_suffix(".exe").map(str::to_string).unwrap_or(name))
}

// ---- the value

/// The place of a literal password in the characters, `None` for anything else (module documentation).
fn literal(v: &[Ch]) -> Option<Range<usize>> {
    const USAGE: &[&[u8]] = &[b"PASSWORD", b"PASSWD", b"PASS", b"PWD", b"PASSPHRASE", b"SECRET", b"TOKEN", b"KEY"];
    let mut v = v;
    while let [first, rest @ ..] = v {
        if !first.b.is_ascii_whitespace() {
            break;
        }
        v = rest;
    }
    while let [rest @ .., last] = v {
        if !last.b.is_ascii_whitespace() {
            break;
        }
        v = rest;
    }
    // Quotes of a level that this reader does not know.
    if let [a, inner @ .., b] = v {
        if a.b == b.b && matches!(a.b, b'"' | b'\'') {
            v = inner;
        }
    }
    let text: Vec<u8> = v.iter().map(|c| c.b).collect();
    let template = text.starts_with(b"{") && text.ends_with(b"}") || text.len() > 2 && text.starts_with(b"!") && text.ends_with(b"!");
    // `"echo " + pw + " | sudo -S"`: the text between the two literals of a program.
    let code = [&b"+"[..], b". ", b", ", b"& "].iter().any(|o| text.starts_with(o)) && matches!(text.last(), Some(b'+' | b'.' | b',' | b'&'));
    if text.len() < 3 || v.iter().any(|c| c.live) || is_placeholder(&text) || is_word(&text) || template || code || USAGE.contains(&&text[..]) {
        return None;
    }
    Some(v.iter().map(|c| c.at).min()?..v.iter().map(|c| c.at).max()? + 1)
}

/// What stands behind the first `sign`, with something in front of it.
fn behind(v: &[Ch], sign: u8) -> Option<&[Ch]> {
    let i = v.iter().position(|c| c.b == sign && !c.live)?;
    (i > 0).then(|| &v[i + 1..])
}

// ---- standard input

/// What a program reads from its standard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// A password on the first line; what follows is for another program.
    First,
    /// The same, before a program that writes its input to a file.
    FirstBeforeData,
    /// A password on every line (the new one twice).
    All,
    /// `user:password` lines.
    Accounts,
    /// `sudo -S chpasswd`: a password, then the accounts.
    FirstThenAccounts,
    /// The lines of `/etc/passwd` with a password in the second field (`newusers`).
    Passwd,
    /// `su`: a password, or commands. `true`: the command is named, so the input is hardly one.
    Shell(bool),
}

/// Programs that change nothing that matters here between `echo` and the reader.
const PASSES: &[&str] = &["cat", "tee", "tr", "base64", "iconv", "head"];
/// Words before the program that reads.
const WRAPPERS: &[&str] = &[
    "doas", "env", "nohup", "time", "timeout", "command", "exec", "ssh", "docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "nsenter", "chroot", "stdbuf", "nice",
    "ionice", "setsid", "unbuffer", "bash", "sh", "zsh", "dash", "busybox", "wsl", "sshpass", "systemd-run", "runuser", "if", "then", "do", "else", "while", "!", "{",
];
/// Programs whose arguments are no command: `ssh h grep -r passwd /etc`.
const NO_WRAPPER: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "cat", "tee", "ls", "ll", "less", "more", "awk", "sed", "man", "which", "type", "whereis", "echo", "printf", "getent", "vi", "vim", "nano", "tail",
    "head", "apt", "apt-get", "dnf", "yum", "install", "systemctl", "service", "find", "cut", "sort", "wc", "xargs", "diff", "rpm", "dpkg", "pacman", "git", "test", "[",
];

/// What the command `words` reads. Every word is one argument, or a part of one that holds a command.
fn reads(words: &[String]) -> Option<Reads> {
    // No command is that long in front of the option or the name that says it.
    let words = &words[..words.len().min(WORDS)];
    reads_by_option(words).or_else(|| reads_by_name(words))
}

/// [`reads`] without the options, which were looked for in all the words already. `sudo` and `su` go on here, so that no word
/// is read again for each of them.
fn reads_by_name(words: &[String]) -> Option<Reads> {
    let mut i = 0;
    // Where the command word stands, behind `LC_ALL=C`.
    let mut first = 0;
    while let Some(w) = words.get(i) {
        let rest = &words[i + 1..];
        let name = program(w.as_bytes()).unwrap_or_default();
        let has = |o: &str| rest.iter().any(|r| r == o);
        match name.as_str() {
            "sudo" => return sudo(rest),
            "su" => return su(rest),
            "passwd" | "smbpasswd" | "pdbedit" => {
                let acts = rest.iter().any(|r| matches!(r.as_str(), "-l" | "-u" | "-d" | "-e" | "-S" | "-x" | "--lock" | "--unlock" | "--delete" | "--expire" | "--status"));
                return (name != "passwd" || !acts).then_some(Reads::All);
            }
            "chpasswd" | "chgpasswd" => return Some(Reads::Accounts),
            "newusers" => return Some(Reads::Passwd),
            "cryptsetup" => {
                let acts = ["open", "luksOpen", "plainOpen", "luksFormat", "luksAddKey", "luksRemoveKey", "luksChangeKey", "luksKillSlot", "luksDump", "resize", "reencrypt", "create", "tcryptOpen"];
                return rest.iter().any(|r| acts.contains(&r.as_str())).then_some(Reads::All);
            }
            "kinit" | "ecryptfs-add-passphrase" | "ecryptfs-unwrap-passphrase" | "vncpasswd" | "mkpasswd" | "wpa_passphrase" => return Some(Reads::All),
            "realm" => return has("join").then_some(Reads::First),
            "pass" | "gopass" => return (has("insert") || has("add")).then_some(Reads::All),
            "secret-tool" => return has("store").then_some(Reads::First),
            "zfs" => return (has("load-key") || has("change-key")).then_some(Reads::All),
            "htpasswd" => return rest.iter().any(|r| r.starts_with('-') && !r.starts_with("--") && r.contains('i')).then_some(Reads::First),
            "vault" => return (has("login") && has("-")).then_some(Reads::First),
            "gh" | "wrangler" if has("secret") && (has("set") || has("put")) => return Some(Reads::First),
            "docker" | "podman" if has("secret") && has("create") && has("-") => return Some(Reads::First),
            n if NO_WRAPPER.contains(&n) => return None,
            n if WRAPPERS.contains(&n) || i > first => {}
            _ if w.split_once('=').is_some_and(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) => {
                // `LC_ALL=C sudo …`
                first = i + 1;
            }
            _ => return None,
        }
        i += 1;
    }
    None
}

/// Options that say it whatever the program is.
fn reads_by_option(words: &[String]) -> Option<Reads> {
    const ALONE: &[&str] = &["--password-stdin", "--password-from-stdin", "--pass-stdin", "--passphrase-stdin", "--token-stdin", "--stdin-password", "--with-token", "--stdin-pass"];
    const WITH: &[(&[&str], &[&str])] = &[
        (&["--passphrase-fd", "--pass-fd", "--password-fd"], &["0"]),
        (&["-pass", "-passin", "-passout", "-password"], &["stdin", "fd:0"]),
        (&["--password-file", "--passphrase-file", "--pass-file", "--key-file", "--vault-password-file", "--token-file", "--new-keyfile"], &["-", "/dev/stdin"]),
    ];
    let named = |opts: &[&str], vals: &[&str], o: &str, v: &str| opts.contains(&o) && vals.contains(&v);
    let mut previous = "";
    for w in words {
        let w = w.as_str();
        let (o, v) = w.split_once('=').unwrap_or((previous, w));
        if ALONE.contains(&w) || WITH.iter().any(|(opts, vals)| named(opts, vals, o, v)) {
            return Some(Reads::First);
        }
        previous = w;
    }
    None
}

fn sudo(rest: &[String]) -> Option<Reads> {
    let mut asks = false;
    let mut i = 0;
    while let Some(w) = rest.get(i) {
        if w == "--" {
            i += 1;
            break;
        }
        if let Some(long) = w.strip_prefix("--") {
            asks |= long == "stdin";
            i += if matches!(long, "user" | "group" | "host" | "prompt" | "chdir" | "chroot" | "close-from" | "role" | "type" | "other-user" | "command-timeout") { 2 } else { 1 };
        } else if let Some(short) = w.strip_prefix('-') {
            i += 1;
            for (k, c) in short.char_indices() {
                asks |= c == 'S';
                if matches!(c, 'u' | 'g' | 'h' | 'p' | 'C' | 'r' | 't' | 'T' | 'U' | 'D' | 'R') {
                    i += usize::from(k + 1 == short.len());
                    break;
                }
            }
        } else if w.contains('=') {
            i += 1;
        } else {
            break;
        }
    }
    let command = rest.get(i..).unwrap_or_default();
    let then = reads_by_name(command);
    if !asks {
        return then;
    }
    let data = command.first().and_then(|c| program(c.as_bytes())).is_some_and(|c| matches!(c.as_str(), "tee" | "dd" | "patch" | "crontab" | "sponge"));
    Some(match then {
        Some(Reads::Accounts) => Reads::FirstThenAccounts,
        Some(Reads::All | Reads::First) => Reads::All,
        _ if data => Reads::FirstBeforeData,
        _ => Reads::First,
    })
}

fn su(rest: &[String]) -> Option<Reads> {
    // Programs that read data or commands themselves.
    const READERS: &[&str] = &["psql", "mysql", "mariadb", "sqlplus", "sqlite3", "bash", "sh", "zsh", "tee", "cat", "crontab", "xargs", "python", "python3", "perl", "mail", "dd", "tar", "rman"];
    let Some(c) = rest.iter().position(|r| r == "-c" || r == "--command" || r.starts_with('-') && !r.starts_with("--") && r.ends_with('c')) else {
        return Some(Reads::Shell(false));
    };
    let command = &rest[c + 1..];
    if let Some(r) = reads_by_name(command) {
        return Some(r);
    }
    let reader = command.iter().any(|w| program(w.as_bytes()).is_some_and(|n| READERS.contains(&n.as_str())));
    (!reader).then_some(Reads::Shell(true))
}

/// Adds the passwords in `lines` of input to `out`.
fn take(reads: Reads, lines: &[&[Ch]], out: &mut Vec<Range<usize>>) {
    let accounts = |lines: &[&[Ch]], out: &mut Vec<Range<usize>>| out.extend(lines.iter().filter_map(|l| literal(behind(l, b':')?)));
    let Some(first) = lines.first() else { return };
    match reads {
        Reads::First => out.extend(literal(first)),
        Reads::FirstBeforeData => {
            let data = first.iter().any(|c| c.b.is_ascii_whitespace() || c.b == b'=') || first.windows(3).any(|w| w[0].b == b':' && w[1].b == b'/' && w[2].b == b'/');
            if !data {
                out.extend(literal(first));
            }
        }
        Reads::All => out.extend(lines.iter().take(8).filter_map(|l| literal(l))),
        Reads::Accounts => accounts(lines, out),
        // One line alone is for `chpasswd`: `sudo` had asked before.
        Reads::FirstThenAccounts if lines.len() == 1 && behind(first, b':').is_some() => accounts(lines, out),
        Reads::FirstThenAccounts => {
            out.extend(literal(first));
            accounts(&lines[1..], out);
        }
        Reads::Passwd => {
            out.extend(lines.iter().filter_map(|l| {
                let v = behind(l, b':')?;
                literal(&v[..v.iter().position(|c| c.b == b':')?])
            }));
        }
        Reads::Shell(named) => {
            let space = first.iter().any(|c| c.b.is_ascii_whitespace());
            // `\l` of psql, a path, a statement.
            let command = matches!(first.first().map(|c| c.b), Some(b'\\' | b'/' | b'.' | b'~')) || first.last().is_some_and(|c| c.b == b';');
            let word = first.iter().all(|c| c.b.is_ascii_lowercase() || matches!(c.b, b'-' | b'_' | b'.'));
            if lines.len() == 1 && !space && !command && (named || !word) {
                out.extend(literal(first));
            }
        }
    }
}

fn split_lines(v: &[Ch]) -> Vec<&[Ch]> {
    let mut lines: Vec<&[Ch]> = v.split(|c| c.b == b'\n' && !c.live).collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines
}

/// The words of a command up to its end, and the token that ended it. `None` when its input does not come from the pipe.
fn command_words(r: &mut Reader<'_>) -> Option<(Vec<String>, Token)> {
    let mut words = Vec::new();
    loop {
        match r.token() {
            Token::Word(w) => {
                let text = w.text();
                if text.is_empty() {
                    words.push(String::new());
                }
                // An argument can hold a command (`ssh h 'sudo -S id'`).
                words.extend(text.split(|b| b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'(' | b')')).filter(|p| !p.is_empty()).map(|p| String::from_utf8_lossy(p).into_owned()));
            }
            Token::Redirect { input } => {
                if input {
                    return None;
                }
                r.token();
            }
            Token::HereString => return None,
            t => return Some((words, t)),
        }
    }
}

/// Which program reads from the pipe that was just read.
fn behind_pipe(r: &mut Reader<'_>) -> Option<Reads> {
    for _ in 0..4 {
        let (words, end) = command_words(r)?;
        if let Some(found) = reads(&words) {
            return Some(found);
        }
        let passes = words.first().and_then(|w| program(w.as_bytes())).is_some_and(|p| PASSES.contains(&p.as_str()));
        if !passes || !matches!(end, Token::Pipe) {
            return None;
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Writer {
    Echo,
    Printf,
    /// `Write-Output` of PowerShell.
    Cmdlet,
}

fn writer(name: &[u8]) -> Option<Writer> {
    match name.to_ascii_lowercase().as_slice() {
        b"echo" | b"yes" => Some(Writer::Echo),
        b"printf" => Some(Writer::Printf),
        b"write-output" => Some(Writer::Cmdlet),
        _ => None,
    }
}

/// What the command writes, with the place of every byte.
fn written(how: Writer, mut words: &[Word]) -> Vec<Ch> {
    let mut out: Vec<Ch> = Vec::new();
    let mut escapes = false;
    match how {
        Writer::Echo => {
            while let Some(w) = words.first().filter(|w| !w.quoted && w.chars.len() > 1 && w.chars[0].b == b'-' && w.chars[1..].iter().all(|c| matches!(c.b, b'n' | b'e' | b'E'))) {
                escapes |= w.chars.iter().any(|c| c.b == b'e');
                words = &words[1..];
            }
        }
        Writer::Cmdlet => {
            while words.first().is_some_and(|w| !w.quoted && w.chars.first().is_some_and(|c| c.b == b'-')) {
                words = &words[1..];
            }
        }
        Writer::Printf => {
            if words.first().is_some_and(|w| w.text() == b"--") {
                words = &words[1..];
            }
            return formatted(words);
        }
    }
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            out.push(Ch { b: b' ', at: w.raw.start - 1, live: false });
        }
        if escapes || w.ansi { unescape(&w.chars, &mut out) } else { out.extend(&w.chars) }
    }
    out.push(Ch { b: b'\n', at: 0, live: false });
    out
}

/// `\n` as a line break, in JSON also `\\n`. The other escapes stay: they are part of the place that is shown.
fn unescape(v: &[Ch], out: &mut Vec<Ch>) {
    let mut i = 0;
    while i < v.len() {
        let is = |k: usize, b: u8| v.get(i + k).is_some_and(|c| c.b == b && !c.live);
        let skip = if !is(0, b'\\') { 0 } else if is(1, b'n') || is(1, b'r') { 2 } else if is(1, b'\\') && is(2, b'n') { 3 } else { 0 };
        if skip > 0 {
            if v[i + skip - 1].b == b'n' {
                out.push(Ch { b: b'\n', ..v[i] });
            }
            i += skip;
        } else {
            out.push(v[i]);
            i += 1;
        }
    }
}

/// What `printf` writes.
fn formatted(words: &[Word]) -> Vec<Ch> {
    let mut out = Vec::new();
    let Some((format, mut args)) = words.split_first() else { return out };
    let mut f = Vec::new();
    unescape(&format.chars, &mut f);
    loop {
        let before = args.len();
        let mut i = 0;
        while i < f.len() && out.len() < RENDERED {
            if f[i].b != b'%' || f[i].live {
                out.push(f[i]);
                i += 1;
                continue;
            }
            let flags = f[i + 1..].iter().take_while(|c| matches!(c.b, b'0'..=b'9' | b'-' | b'.' | b'*')).count();
            match f.get(i + 1 + flags).map(|c| c.b) {
                Some(b'%') => out.push(f[i]),
                Some(b's' | b'b' | b'q' | b'd') => {
                    if let Some((a, rest)) = args.split_first() {
                        out.extend(&a.chars);
                        args = rest;
                    }
                }
                _ => {
                    // No conversion: the format as it stands (`%PW%`).
                    out.push(f[i]);
                    i += 1;
                    continue;
                }
            }
            i += flags + 2;
        }
        if args.is_empty() || args.len() == before || out.len() >= RENDERED {
            return out;
        }
    }
}

fn input(text: &[u8], out: &mut Vec<Range<usize>>) {
    static WRITERS: OnceLock<Regex> = OnceLock::new();
    let piped = memchr::memchr(b'|', text).is_some();
    if piped {
        // A program that writes, or the literal alone with which PowerShell does (`'…' | docker login --password-stdin`).
        let re = WRITERS.get_or_init(|| Regex::new(r#"(?i-u)(?:(?:^|[^a-z0-9_.-])(echo|printf|write-output|yes)[ \t]|(?:^|[;&({>="])[ \t]*(["']))"#).expect("writers"));
        let mut quotes = Quotes::new(text);
        let mut from = 0;
        while let Some(c) = re.captures_at(text, from) {
            let found = match (c.get(1), c.get(2)) {
                (Some(name), _) => {
                    from = name.end();
                    quotes.readings(name.start()).find_map(|outer| piped_to(text, name.range(), outer))
                }
                (_, Some(q)) => {
                    // Not behind it: `run("echo …")`, where the name needs a character in front.
                    from = if q.start() > from { q.start() } else { q.end() };
                    quotes.readings(q.start()).find_map(|outer| literal_piped(text, q.start(), outer))
                }
                _ => return,
            };
            out.extend(found.into_iter().flatten());
        }
    }
    let mut quotes = Quotes::new(text);
    let mut from = 0;
    while let Some(i) = memchr::memmem::find(&text[from..], b"<<<") {
        let p = from + i;
        // Not from before another `<<<`: a line full of them would be read again for each.
        let start = command_start(text, p).max(from);
        from = p + 3;
        let found = quotes.readings(p).find_map(|outer| {
            let mut r = Reader::new(text, from, outer);
            let Token::Word(w) = r.token() else { return None };
            let reads = in_front(&text[start..p])?;
            let mut written = Vec::new();
            if w.ansi { unescape(&w.chars, &mut written) } else { written.extend(&w.chars) }
            let mut found = Vec::new();
            take(reads, &split_lines(&written), &mut found);
            Some(found).filter(|f| !f.is_empty())
        });
        out.extend(found.into_iter().flatten());
    }
}

/// The passwords that the program at `name` writes into a pipe.
fn piped_to(text: &[u8], name: Range<usize>, outer: Option<u8>) -> Option<Vec<Range<usize>>> {
    let mut how = writer(&text[name.clone()])?;
    // `{ echo …; echo …; } | passwd`
    let front = text[..name.start].trim_ascii_end().last();
    let group = matches!(front, Some(b'(' | b'{'));
    let mut r = Reader::new(text, name.end, outer);
    let mut lines: Vec<Ch> = Vec::new();
    let mut follows = true;
    'commands: loop {
        let mut words: Vec<Word> = Vec::new();
        let end = loop {
            match r.token() {
                Token::Word(w) if group && !w.quoted && words.is_empty() && w.text() == b"}" => break Token::Close,
                Token::Word(w) => {
                    // The next command of the line reads from here on itself.
                    if !w.quoted && writer(&w.text()).is_some() && !group {
                        return None;
                    }
                    words.push(w);
                }
                Token::Redirect { .. } => {
                    r.token();
                }
                t => break t,
            }
        };
        if follows {
            lines.extend(written(how, &words));
        }
        match end {
            Token::Pipe => break,
            Token::Close if group => {
                if !matches!(r.token(), Token::Pipe) {
                    return None;
                }
                break;
            }
            Token::Break if group => loop {
                match r.token() {
                    Token::Word(w) if w.text() == b"}" => {
                        if !matches!(r.token(), Token::Pipe) {
                            return None;
                        }
                        break 'commands;
                    }
                    Token::Word(w) => {
                        follows = writer(&w.text()).is_some_and(|w| {
                            how = w;
                            true
                        });
                        break;
                    }
                    Token::Break => {}
                    Token::Close => {
                        if !matches!(r.token(), Token::Pipe) {
                            return None;
                        }
                        break 'commands;
                    }
                    _ => return None,
                }
            },
            _ => return None,
        }
        if lines.len() > RENDERED {
            return None;
        }
    }
    let reads = behind_pipe(&mut r)?;
    let mut found = Vec::new();
    take(reads, &split_lines(&lines), &mut found);
    Some(found).filter(|f| !f.is_empty())
}

fn literal_piped(text: &[u8], at: usize, outer: Option<u8>) -> Option<Vec<Range<usize>>> {
    let mut r = Reader::new(text, at, outer);
    let Token::Word(w) = r.token() else { return None };
    // A quoted program (`"/opt/x/get secret" | …`) is no literal.
    if !w.quoted || matches!(w.chars.first().map(|c| c.b), Some(b'/' | b'.' | b'~')) || !matches!(r.token(), Token::Pipe) {
        return None;
    }
    let reads = behind_pipe(&mut r)?;
    let mut found = Vec::new();
    take(reads, &split_lines(&w.chars), &mut found);
    Some(found).filter(|f| !f.is_empty())
}

/// Where the command that stands in front of `at` starts.
fn command_start(text: &[u8], at: usize) -> usize {
    let low = at.saturating_sub(READ);
    text[low..at].iter().rposition(|b| matches!(b, b'|' | b';' | b'&' | b'(' | b'\n')).map_or(low, |i| low + i + 1)
}

/// What the command in front of a `<<` or `<<<` reads. A prompt or the number of a history may stand before it.
fn in_front(command: &[u8]) -> Option<Reads> {
    let words: Vec<String> = command
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty())
        .map(|w| String::from_utf8_lossy(w).trim_matches(['"', '\'', '\\', '`']).to_string())
        .collect();
    for i in 0..words.len().min(6) {
        if let Some(r) = reads(&words[i..]) {
            return Some(r);
        }
        if program(words[i].as_bytes()).is_some_and(|p| NO_WRAPPER.contains(&p.as_str())) {
            return None;
        }
    }
    None
}

// ---- over several lines

/// The values that only more than one line shows: commands continued on the next line, and here-documents.
pub(crate) fn across(text: &[u8], out: &mut Vec<(Form, Range<usize>)>) {
    let has = |n: &[u8]| memchr::memmem::find(text, n).is_some();
    let documents = has(b"<<");
    if !documents && !has(b"\\\n") && !has(b"|\n") {
        return;
    }
    // How far each delimiter was searched for in vain, so that a text full of openings is not read again for each.
    let mut searched: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut at = 0;
    while at < text.len() {
        let mut end = line_end(text, at);
        if documents {
            if let Some((reads, expands, delimiter)) = document(&text[at..end]) {
                if let Some((body, after)) = body(text, end + 1, delimiter, &mut searched) {
                    let chars = plain_chars(text, body, expands);
                    let mut found = Vec::new();
                    take(reads, &split_lines(&chars), &mut found);
                    out.extend(found.into_iter().map(|r| (Form::Input, r)));
                    at = after;
                    continue;
                }
            }
        }
        let first = end;
        while end < text.len() && end - at < READ && continues(&text[at..end]) {
            end = line_end(text, end + 1);
        }
        if end > first {
            for form in [Form::Input, Form::Argument] {
                let mut found = Vec::new();
                line(form, &text[at..end], &mut found);
                out.extend(found.into_iter().map(|r| (form, r.start + at..r.end + at)));
            }
        }
        at = end + 1;
    }
}

fn line_end(text: &[u8], at: usize) -> usize {
    memchr::memchr(b'\n', text.get(at..).unwrap_or_default()).map_or(text.len(), |i| at + i)
}

fn continues(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.ends_with(b"\\") || line.trim_ascii_end().ends_with(b"|") && !line.trim_ascii_end().ends_with(b"||")
}

/// A here-document that a password reader gets: what it reads, whether the shell expands it, and its delimiter.
fn document(line: &[u8]) -> Option<(Reads, bool, &[u8])> {
    let mut p = memchr::memmem::rfind(line, b"<<")?;
    if p > 0 && line[p - 1] == b'<' {
        // `<<<`, and a here-document before it does not count: the last redirection wins.
        return None;
    }
    let front = p;
    p += 2;
    p += usize::from(line.get(p) == Some(&b'-'));
    p += line[p..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    let quoted = line[p..].iter().take_while(|b| matches!(b, b'\'' | b'"' | b'\\')).count();
    p += quoted;
    let length = line[p..].iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')).count();
    if length == 0 {
        return None;
    }
    let delimiter = &line[p..p + length];
    let command = &line[command_start(line, front)..front];
    let passes = command.split(u8::is_ascii_whitespace).rfind(|w| !w.is_empty()).and_then(program).is_some_and(|w| w == "cat");
    let reads = if passes {
        // `cat <<EOF | chpasswd`
        let mut r = Reader::new(line, p + length + quoted, None);
        loop {
            match r.token() {
                Token::Pipe => break behind_pipe(&mut r)?,
                Token::Redirect { .. } => {
                    r.token();
                }
                _ => return None,
            }
        }
    } else {
        in_front(command)?
    };
    Some((reads, quoted == 0, delimiter))
}

/// The body of a here-document from `start` on and where the text goes on behind it. `None` without the delimiter: what
/// follows could be anything.
fn body(text: &[u8], start: usize, delimiter: &[u8], searched: &mut HashMap<Vec<u8>, usize>) -> Option<(Range<usize>, usize)> {
    let mut at = searched.get(delimiter).map_or(start, |s| start.max(*s));
    while at < text.len() && at - start <= BODY {
        let end = line_end(text, at);
        // `ssh h 'chpasswd <<EOF … EOF'`
        if text[at..end].trim_ascii().strip_prefix(delimiter).is_some_and(|r| r.iter().all(|b| matches!(b, b'\'' | b'"' | b')' | b'`' | b';' | b' '))) {
            return Some((start..at, (end + 1).min(text.len())));
        }
        at = end + 1;
    }
    searched.insert(delimiter.to_vec(), at);
    None
}

/// The characters of a text without quotes. `expands`: its variables count as such.
fn plain_chars(text: &[u8], range: Range<usize>, expands: bool) -> Vec<Ch> {
    let mut r = Reader { text, at: range.start, end: range.end, outer: None, piped: false };
    let mut out = Vec::with_capacity(range.len());
    while let Some(c) = r.peek(r.at) {
        if expands && matches!(c.b, b'$' | b'`') {
            r.expansion(&mut out);
        } else {
            out.push(Ch { b: c.b, at: c.at, live: false });
            r.at = c.next;
        }
    }
    out
}

// ---- options and arguments

/// Where a program takes a password.
struct Program {
    names: &'static [&'static str],
    /// A word that must stand before the option, when there is one (`login`).
    needs: &'static str,
    /// Options whose next word is the password.
    next: &'static [&'static str],
    /// Beginnings of options that the password is joined to.
    joined: &'static [&'static str],
    /// Options of Windows programs: capitals do not matter.
    any_case: bool,
}

const fn p(names: &'static [&'static str], needs: &'static str, next: &'static [&'static str], joined: &'static [&'static str]) -> Program {
    Program { names, needs, next, joined, any_case: false }
}

const fn win(names: &'static [&'static str], needs: &'static str, next: &'static [&'static str], joined: &'static [&'static str]) -> Program {
    Program { names, needs, next, joined, any_case: true }
}

/// Programs whose option for a password does not say so by its name (those with `--password` are found by
/// `cmdline.password-option`).
const PROGRAMS: &[Program] = &[
    p(&["ldapsearch", "ldapadd", "ldapmodify", "ldapdelete", "ldapwhoami", "ldapcompare", "ldapmodrdn", "ldapexop"], "", &["-w"], &["-w"]),
    p(&["ldappasswd"], "", &["-w", "-s", "-a"], &["-w"]),
    p(&["ipa-client-install", "ipa-getkeytab", "kadmin"], "", &["-w"], &[]),
    p(&["redis-cli", "valkey-cli"], "", &["-a", "--pass"], &[]),
    p(&["mongo", "mongosh", "mongodump", "mongorestore", "mongoexport", "mongoimport", "mongostat", "mongotop"], "", &["-p"], &[]),
    p(&["docker", "podman", "nerdctl", "buildah", "skopeo", "helm", "oc", "crane", "oras", "az"], "login", &["-p"], &["-p="]),
    p(&["sqlcmd", "osql", "bcp"], "", &["-P"], &["-P"]),
    p(&["ipmitool"], "", &["-P"], &["-P"]),
    p(&["zip", "unzip", "zipcloak"], "", &["-P"], &[]),
    p(&["7z", "7za", "7zz", "7zr"], "", &[], &["-p"]),
    p(&["rar", "unrar"], "", &[], &["-hp", "-p"]),
    p(&["ssh-keygen"], "", &["-N", "-P"], &[]),
    p(&["keytool", "jarsigner"], "", &["-storepass", "-keypass", "-srcstorepass", "-deststorepass", "-srckeypass", "-destkeypass", "-new"], &[]),
    p(&["snmpwalk", "snmpget", "snmpgetnext", "snmpset", "snmpbulkwalk", "snmpbulkget", "snmpstatus", "snmptable", "snmptrap", "snmpdf"], "", &["-A", "-X", "-c"], &[]),
    p(&["rdesktop"], "", &["-p"], &[]),
    p(&["xfreerdp", "xfreerdp3", "wlfreerdp", "wlfreerdp3", "sdl-freerdp", "sdl-freerdp3", "wfreerdp"], "", &[], &["/p:", "/gp:"]),
    // The hash of crypt(3): what `/etc/shadow` holds.
    p(&["useradd", "usermod"], "", &["-p"], &[]),
    p(&["doveadm"], "pw", &["-p"], &[]),
    win(&["psexec", "psexec64", "paexec", "pskill", "pslist", "psservice", "psloggedon", "psinfo"], "", &["-p", "/p"], &[]),
    win(&["schtasks"], "", &["/rp", "/p"], &[]),
    win(&["tasklist", "taskkill", "systeminfo", "gpresult", "getmac", "driverquery", "openfiles", "signtool"], "", &["/p"], &[]),
    win(&["winrs"], "", &[], &["-p:", "/p:", "-password:", "/password:"]),
    win(&["wmic"], "", &[], &["/password:"]),
    win(&["dsadd", "dsmod"], "", &["-pwd"], &[]),
    win(&["netdom"], "", &[], &["/passwordd:", "/passwordo:", "/pd:", "/po:"]),
    win(&["certutil"], "", &["-p"], &[]),
    win(&["reg"], "defaultpassword", &["/d"], &[]),
];

/// Programs with a place for the password that a table does not describe ([`special`]).
const SPECIAL: &[&str] = &[
    "openssl", "mkpasswd", "htpasswd", "nmcli", "wpa_passphrase", "rabbitmqctl", "sqlplus", "expdp", "impdp", "rman", "smbclient", "rpcclient", "smbget", "smbcacls",
    "net", "winexe", "curl", "aws", "nssm", "setx", "autologon",
];

/// The triggers of the rule: every name in [`PROGRAMS`] and [`SPECIAL`] with the space behind it, because `net` or `az` alone
/// stands in too many lines (a test compares them).
pub(crate) const NAMES: &[&str] = &[
    "ldapsearch ", "ldapadd ", "ldapmodify ", "ldapdelete ", "ldapwhoami ", "ldapcompare ", "ldapmodrdn ", "ldapexop ", "ldappasswd ",
    "ipa-client-install ", "ipa-getkeytab ", "kadmin ", "redis-cli ", "valkey-cli ", "mongo ", "mongosh ", "mongodump ", "mongorestore ",
    "mongoexport ", "mongoimport ", "mongostat ", "mongotop ", "docker ", "podman ", "nerdctl ", "buildah ", "skopeo ", "helm ", "oc ", "crane ",
    "oras ", "az ", "sqlcmd ", "osql ", "bcp ", "ipmitool ", "zip ", "unzip ", "zipcloak ", "7z ", "7za ", "7zz ", "7zr ", "rar ", "unrar ",
    "ssh-keygen ", "keytool ", "jarsigner ", "snmpwalk ", "snmpget ", "snmpgetnext ", "snmpset ", "snmpbulkwalk ", "snmpbulkget ", "snmpstatus ",
    "snmptable ", "snmptrap ", "snmpdf ", "rdesktop ", "xfreerdp ", "xfreerdp3 ", "wlfreerdp ", "wlfreerdp3 ", "sdl-freerdp ", "sdl-freerdp3 ",
    "wfreerdp ", "useradd ", "usermod ", "doveadm ", "psexec ", "psexec64 ", "paexec ", "pskill ", "pslist ", "psservice ", "psloggedon ", "psinfo ",
    "schtasks ", "tasklist ", "taskkill ", "systeminfo ", "gpresult ", "getmac ", "driverquery ", "openfiles ", "signtool ", "winrs ", "wmic ",
    "dsadd ", "dsmod ", "netdom ", "certutil ", "reg ", "openssl ", "mkpasswd ", "htpasswd ", "nmcli ", "wpa_passphrase ", "rabbitmqctl ", "sqlplus ",
    "expdp ", "impdp ", "rman ", "smbclient ", "rpcclient ", "smbget ", "smbcacls ", "net ", "winexe ", "curl ", "aws ", "nssm ", "setx ",
    "autologon ", ".exe",
];

fn arguments(text: &[u8], out: &mut Vec<Range<usize>>) {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let re = PATTERN.get_or_init(|| {
        let mut names: Vec<&str> = PROGRAMS.iter().flat_map(|p| p.names).chain(SPECIAL).copied().collect();
        names.sort_by_key(|n| std::cmp::Reverse(n.len()));
        Regex::new(&format!(r#"(?i-u)(?:^|[^a-z0-9_.-])({})(?:\.exe["']?)? "#, names.join("|"))).expect("program names")
    });
    let mut quotes = Quotes::new(text);
    let mut from = 0;
    while let Some(c) = re.captures_at(text, from) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(1)) else { return };
        from = name.end();
        let lower = String::from_utf8_lossy(name.as_bytes()).to_ascii_lowercase();
        let found = quotes.readings(name.start()).find_map(|outer| {
            let words = argument_words(&mut Reader::new(text, whole.end() - 1, outer), re);
            let mut found = Vec::new();
            match PROGRAMS.iter().find(|p| p.names.contains(&lower.as_str())) {
                Some(p) => by_option(p, &words, &mut found),
                None => special(&lower, &words, &mut found),
            }
            Some(found).filter(|f| !f.is_empty())
        });
        out.extend(found.into_iter().flatten());
    }
}

/// The words of a command up to its end or the name of another program, which is read from there on.
fn argument_words(r: &mut Reader<'_>, names: &Regex) -> Vec<(Word, String)> {
    let mut words: Vec<(Word, String)> = Vec::new();
    loop {
        match r.token() {
            Token::Word(w) => {
                let text = String::from_utf8_lossy(&w.text()).into_owned();
                let option = words.last().is_some_and(|(_, t)| t.starts_with(['-', '/']));
                if !option && !w.quoted && names.is_match(format!("{text} ").as_bytes()) {
                    return words;
                }
                words.push((w, text));
            }
            Token::Redirect { .. } => {
                r.token();
            }
            _ => return words,
        }
    }
}

/// [`literal`] for the word behind an option: not the next option.
fn value((w, text): &(Word, String)) -> Option<Range<usize>> {
    if text.starts_with('-') && !w.quoted { None } else { literal(&w.chars) }
}

/// The literal behind the first `n` bytes of a word.
fn tail(w: &Word, n: usize) -> Option<Range<usize>> {
    literal(w.chars.get(n..)?)
}

fn by_option(p: &Program, words: &[(Word, String)], out: &mut Vec<Range<usize>>) {
    let same = |a: &str, b: &str| if p.any_case { a.eq_ignore_ascii_case(b) } else { a == b };
    let mut ready = p.needs.is_empty();
    let mut i = 0;
    while let Some((w, text)) = words.get(i) {
        i += 1;
        if !ready {
            ready = text.eq_ignore_ascii_case(p.needs);
            continue;
        }
        // `zip -rP …`
        let cluster = p.names[0] == "zip" && text.len() > 2 && text.starts_with('-') && text.ends_with('P') && text[1..].bytes().all(|b| b.is_ascii_alphabetic());
        if cluster || p.next.iter().any(|o| same(text, o)) {
            if let Some(v) = words.get(i) {
                // The communities every device answers to in a diagnosis protect nothing.
                if !(text == "-c" && matches!(v.1.as_str(), "public" | "private")) {
                    out.extend(value(v));
                }
                i += usize::from(!v.1.starts_with('-'));
            }
            continue;
        }
        if let Some(o) = p.joined.iter().find(|o| text.len() > o.len() && text.is_char_boundary(o.len()) && same(&text[..o.len()], o)) {
            out.extend(tail(w, o.len()));
        }
    }
}

/// The words that are no options. `with`: options whose next word belongs to them.
fn operands<'w>(words: &'w [(Word, String)], with: &[&str]) -> Vec<&'w (Word, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(w) = words.get(i) {
        if w.0.quoted || !w.1.starts_with('-') || w.1.len() == 1 {
            out.push(w);
        } else if with.contains(&w.1.as_str()) {
            i += 1;
        }
        i += 1;
    }
    out
}

fn special(name: &str, words: &[(Word, String)], out: &mut Vec<Range<usize>>) {
    let text = |i: usize| words.get(i).map_or("", |w| w.1.as_str());
    let after = |i: usize| words.get(i + 1);
    match name {
        "openssl" => openssl(words, out),
        "mkpasswd" => {
            // The `mkpasswd` of expect makes one up, for the user it names.
            let makes = words.iter().any(|w| matches!(w.1.as_str(), "-l" | "-d" | "-C" | "-2"));
            let with = ["-m", "--method", "-S", "--salt", "-R", "--rounds", "-P", "--password-fd"];
            let operands = operands(words, &with);
            // The password and its salt. With more words it is a sentence about the program.
            if !makes && operands.len() <= 2 {
                out.extend(operands.first().and_then(|w| value(w)));
            }
        }
        "htpasswd" => {
            let flags: String = words.iter().filter(|w| w.1.starts_with('-')).map(|w| w.1.as_str()).collect();
            if flags.contains('b') {
                // `-bnBC 10 user password`
                let cost = words.iter().map(|w| w.1.as_str()).find(|w| w.starts_with('-') && w.ends_with('C')).unwrap_or("-C");
                let operands = operands(words, &[cost, "-r"]);
                out.extend(operands.get(if flags.contains('n') { 1 } else { 2 }).and_then(|w| value(w)));
            }
        }
        "wpa_passphrase" if words.len() == 2 => out.extend(value(&words[1])),
        "nmcli" => {
            // Only where a value is set: `nmcli -g 802-11-wireless-security.psk connection show office` prints one.
            let sets = words.iter().position(|w| matches!(w.1.as_str(), "connect" | "hotspot" | "modify" | "mod" | "add")).unwrap_or(words.len());
            for i in sets..words.len() {
                let key = text(i);
                if key == "password" || key.ends_with(".psk") || key.ends_with(".password") || key.contains(".wep-key") || key.ends_with(".leap-password") {
                    out.extend(after(i).and_then(value));
                }
            }
        }
        "rabbitmqctl" => {
            let at = words.iter().position(|w| matches!(w.1.as_str(), "add_user" | "change_password" | "authenticate_user"));
            out.extend(at.and_then(|i| words.get(i + 2)).and_then(value));
        }
        // `user/password@database`
        "sqlplus" | "expdp" | "impdp" | "rman" => {
            for (w, t) in words {
                let Some((user, _)) = t.split_once('/') else { continue };
                if user.starts_with(|c: char| c.is_ascii_alphabetic()) && user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'#')) {
                    let v = w.chars.get(user.len() + 1..).unwrap_or_default();
                    out.extend(literal(&v[..v.iter().rposition(|c| c.b == b'@').unwrap_or(v.len())]));
                    break;
                }
            }
        }
        // `-U user%password`
        "smbclient" | "rpcclient" | "smbget" | "smbcacls" | "net" | "winexe" => {
            for (i, (w, t)) in words.iter().enumerate() {
                let w = match t.as_str() {
                    "-U" | "--user" => after(i).map(|w| &w.0),
                    t if t.starts_with("-U") || t.starts_with("--user=") => Some(w),
                    _ => None,
                };
                out.extend(w.filter(|w| !w.text().starts_with(b"%")).and_then(|w| literal(behind(&w.chars, b'%')?)));
            }
        }
        // `cmdline.curl-user` finds `-u` too, but only on the line of the program's name.
        "curl" => {
            for (i, (w, t)) in words.iter().enumerate() {
                let w = match t.as_str() {
                    "-u" | "--user" | "-U" | "--proxy-user" => after(i).map(|w| &w.0),
                    t if t.starts_with("--proxy-user=") || t.starts_with("--user=") => Some(w),
                    _ => None,
                };
                out.extend(w.and_then(|w| literal(behind(&w.chars, b':')?)));
            }
        }
        "aws" => {
            if let Some(i) = words.windows(2).position(|w| w[0].1 == "configure" && w[1].1 == "set") {
                let key = text(i + 2);
                if key.ends_with("secret_access_key") || key.ends_with("session_token") {
                    out.extend(words.get(i + 3).and_then(value));
                }
            }
        }
        "nssm" => {
            if text(0).eq_ignore_ascii_case("set") && text(2).eq_ignore_ascii_case("ObjectName") {
                out.extend(words.get(4).and_then(value));
            }
        }
        "setx" => {
            let key = text(0).to_ascii_lowercase();
            if ["password", "passwd", "pwd", "_pass", "passphrase", "secret", "token", "api_key", "apikey", "access_key", "secret_key"].iter().any(|e| key.ends_with(e)) {
                out.extend(words.get(1).filter(|w| !w.1.starts_with('/')).and_then(value));
            }
        }
        "autologon" => out.extend(words.iter().filter(|w| !w.1.starts_with('/')).nth(2).and_then(value)),
        _ => {}
    }
}

fn openssl(words: &[(Word, String)], out: &mut Vec<Range<usize>>) {
    let command = words.first().map_or("", |w| w.1.as_str());
    if command == "passwd" {
        // `openssl passwd -6 -salt x <password>`; with `-in` or `-stdin` there is none.
        let operands = operands(&words[1..], &["-salt", "-rand", "-writerand", "-provider"]);
        // More words are a sentence about the command.
        if operands.len() <= 2 && !words.iter().any(|w| matches!(w.1.as_str(), "-in" | "-stdin")) {
            out.extend(operands.iter().filter_map(|w| value(w)));
        }
        return;
    }
    let cipher = command == "enc"
        || ["aes", "des", "bf", "rc2", "rc4", "cast", "camellia", "aria", "sm4", "seed", "idea", "chacha20"].iter().any(|c| command.starts_with(c));
    for (i, (_, option)) in words.iter().enumerate() {
        let Some(next) = words.get(i + 1) else { return };
        match option.trim_start_matches("--") {
            // The password, or the key in hexadecimal.
            "-k" | "-K" if cipher => out.extend(value(next)),
            "-hmac" | "-psk" => out.extend(value(next)),
            "-pass" | "-passin" | "-passout" | "-password" | "-passwd" | "-kdfopt" => {
                if next.1.starts_with("pass:") {
                    out.extend(tail(&next.0, 5));
                }
            }
            "-macopt" | "-pkeyopt" | "-sigopt" => {
                if let Some(k) = ["hexkey:", "key:", "hexpass:", "pass:"].iter().find(|k| next.1.starts_with(**k)) {
                    out.extend(tail(&next.0, k.len()));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "cmdline_tests.rs"]
mod tests;
