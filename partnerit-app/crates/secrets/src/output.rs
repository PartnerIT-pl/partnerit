//! Values that only the command tells (job-cdhm): `kubectl get secret x -o jsonpath={.data.password}` prints a password
//! with no name beside it. `partnerit_classify::secret_output` says what a command line prints; this module finds the values in
//! its output, so that they are replaced and numbered like every other hit.
//!
//! What stays readable, because the agent needs it and it is no secret:
//! - messages of the tools ([`is_message`], by their text and not by their first word alone): an agent that cannot read `Error from server (NotFound)` cannot correct its
//!   command. A message that quotes data is not kept: `kubectl` prints the whole object when a template fails;
//! - the names in an answer: the keys of JSON and YAML, ARNs, versions, dates; for `key: value` and `NAME=value` lines the key;
//! - lines that the command prints itself ([`SecretOutput::literals`]), the lines an agent's CLI adds (`Exit code 1`), certificates,
//!   and what stands for "no value" (`<none>`, `null`).
//!
//! Text with no such sign is hidden. When the line also runs other commands, their output cannot be told apart and is hidden
//! with it. Up to [`LINES`] lines are a value each, so that a value keeps its number when it is seen again; more lines in a
//! row are one value.
//!
//! [`screen`] does the same for a terminal's text, where the commands stand in front of their output.

use std::ops::Range;

use partnerit_classify::{secret_output, Dialect, OutputForm, SecretKind, SecretOutput};

use crate::detect::Hit;
use crate::rules::{Check, Rule, Shape};
use crate::validate::base64url_decode;

const fn rule(id: &'static str, kind: &'static str, description: &'static str) -> Rule {
    Rule { id, kind, description, triggers: &[], shape: Shape::Command, pattern: "", check: Check::None, min_len: 1, trim_comma: false }
}

/// The rules of this module. They are numbered from the top, behind the catalog, so that a rule that recognises the value
/// itself names the hit.
static RULES: [Rule; 4] = [
    rule("text.secret.output.kubernetes", "kubernetes-secret", "A value of a Kubernetes Secret printed by a command that reads it (kubectl get secret … -o jsonpath)."),
    rule("text.secret.output.token", "token", "A token printed by a command that issues it (kubectl create token, aws ecr get-login-password)."),
    rule("text.secret.output.credentials", "credential", "Keys or a password printed by a command that reads them (aws sts assume-role, kubectl config view --raw)."),
    rule("text.secret.output.stored", "secret", "A value printed by a command that reads a secret store (Secrets Manager, Parameter Store, Key Vault, Secret Manager)."),
];

/// The rule with this hit number, if it is one of this module.
pub(crate) fn rule_at(number: u16) -> Option<&'static Rule> {
    RULES.get(usize::from(u16::MAX - number))
}

pub(crate) fn rules() -> &'static [Rule] {
    &RULES
}

fn number(kind: SecretKind) -> u16 {
    u16::MAX
        - match kind {
            SecretKind::Kubernetes => 0,
            SecretKind::Token => 1,
            SecretKind::Credentials => 2,
            SecretKind::Stored => 3,
        }
}

/// The rule and the type of an incident about a value that a command prints, for an output that nobody could check.
pub fn output_rule(of: &SecretOutput) -> (&'static str, &'static str) {
    let r = &RULES[usize::from(u16::MAX - number(of.kind))];
    (r.id, r.kind)
}

/// How many lines of an output are a value each.
const LINES: usize = 8;

/// The values in `text`, the output of a command that prints `of`.
pub(crate) fn hits(text: &str, of: &SecretOutput) -> Vec<Hit> {
    Reader { text, of, found: Vec::new(), lines: Vec::new() }.read()
}

/// The values in the error output of such a command: only what a failed template quotes.
pub(crate) fn error_hits(text: &str, of: &SecretOutput) -> Vec<Hit> {
    if of.errors {
        return hits(text, of);
    }
    lines(text).filter(|l| quotes_object(&text[l.clone()])).map(|l| Hit::new(number(of.kind), trimmed(text, l))).collect()
}

/// The values on a terminal's screen: below each line that shows a prompt and such a command, up to the next prompt.
/// `known` says what a command prints that the text of the command does not tell (a background job's log). `page`: from this
/// byte on a full-screen program shows the output of a command whose line is not on the screen.
pub(crate) fn screen(text: &str, known: &dyn Fn(&str) -> Option<SecretOutput>, page: Option<(usize, &SecretOutput)>) -> Vec<Hit> {
    if let Some((at, of)) = page.filter(|(at, _)| text.is_char_boundary(*at)) {
        let mut out = screen(&text[..at], known, None);
        out.extend(hits(&text[at..], of).into_iter().map(|h| Hit::new(h.rule, h.range.start + at..h.range.end + at)));
        return out;
    }
    let all: Vec<Range<usize>> = lines(text).collect();
    let line = |i: usize| &text[all[i].clone()];
    let mut out = Vec::new();
    let mut i = 0;
    while i < all.len() {
        let shown = prompt(line(i));
        // A prompt of another form (`C:\Users\adm>kubectl …`, `➜  ~ kubectl …`) is known by the command behind it.
        let other = other_prompt(line(i)).filter(|at| shown.is_none_or(|s| s > *at) && secret_output_of(&line(i)[*at..]).is_some());
        let Some(at) = other.or(shown) else {
            i += 1;
            continue;
        };
        let (prompt_text, first) = line(i).split_at(at);
        let mut command = first.to_string();
        let mut next = i + 1;
        while next < all.len() && line(next).starts_with("> ") {
            command.push('\n');
            command.push_str(&line(next)[2..]);
            next += 1;
        }
        let Some(of) = secret_output_of(&command).or_else(|| known(&command)) else {
            i = next;
            continue;
        };
        let end = (next..all.len()).find(|&n| line(n).starts_with("__AIE_") || same_prompt(prompt_text, line(n))).unwrap_or(all.len());
        if next < end {
            let (from, to) = (all[next].start, all[end - 1].end);
            out.extend(hits(&text[from..to], &of).into_iter().map(|h| Hit::new(h.rule, h.range.start + from..h.range.end + from)));
        }
        i = end.max(next);
    }
    out
}

const TOOLS: [&str; 10] = ["kubectl", "oc", "k ", "aws", "az", "gcloud", "helm", "kubelogin", "authenticator", "gke-"];

/// [`secret_output`], for the many lines of a screen that name none of the tools.
fn secret_output_of(command: &str) -> Option<SecretOutput> {
    TOOLS.iter().any(|t| command.contains(t)).then(|| secret_output(command, Dialect::Posix)).flatten()
}

/// Where the command starts on a line that shows a prompt.
fn prompt(line: &str) -> Option<usize> {
    let at = ["$ ", "# ", "% ", "> ", "❯ "].iter().filter_map(|p| line.find(p).map(|i| i + p.len())).min()?;
    (at <= 160 && at < line.len()).then_some(at)
}

/// Where the first of the tools stands as a word of its own behind a text with a sign that ends prompts, but none of [`prompt`].
fn other_prompt(line: &str) -> Option<usize> {
    const SIGNS: [char; 11] = ['>', '»', '➜', '❯', '›', 'λ', '$', '#', '%', '▶', '+'];
    let words = line.char_indices().filter(|(i, c)| !c.is_whitespace() && line[..*i].ends_with(|b: char| b.is_whitespace() || SIGNS.contains(&b)));
    let at = words.map(|(i, _)| i).take_while(|i| *i <= 160).find(|i| TOOLS.iter().any(|t| line[*i..].starts_with(t)))?;
    line[..at].contains(SIGNS).then_some(at)
}

/// Whether `line` starts with the prompt `shown` again, perhaps in another directory. The continuation prompt alone (its
/// first line has left the screen) is not recognised again: the end marker or the end of the text ends the output. Nor is a
/// prompt of `#` and nothing else, the one of a root shell without settings: a line of a secret that starts with it is more often
/// a comment in a file. `$` and `%` start no line of the usual files.
fn same_prompt(shown: &str, line: &str) -> bool {
    if matches!(shown, "> " | "# ") {
        return false;
    }
    let head = shown.split([':', ' ']).next().unwrap_or("");
    // `➜  ~ ` and `C:\Users\adm>`: the same sign or drive in front of another directory.
    let sign = shown.chars().next().filter(|c| matches!(c, '➜' | '»' | '❯' | '›' | 'λ' | '▶'));
    let drive = |s: &str| s.as_bytes().get(..3).is_some_and(|b| b[0].is_ascii_alphabetic() && b[1..] == *b":\\") && s.contains('>');
    if sign.is_some_and(|c| line.starts_with(c)) || drive(shown) && drive(line) {
        return true;
    }
    line.starts_with(shown) || line == shown.trim_end() || (head.len() >= 3 && head.contains('@') && line.strip_prefix(head).is_some_and(|r| r.starts_with([':', ' '])) && line.contains(['$', '#', '%', '>', '❯']))
}

/// The lines of a text, without their ends.
fn lines(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0;
    text.split_inclusive('\n').map(move |l| {
        let start = at;
        at += l.len();
        start..start + l.trim_end_matches(['\n', '\r']).len()
    })
}

/// `range` without white space at its ends.
fn trimmed(text: &str, range: Range<usize>) -> Range<usize> {
    let t = &text[range.clone()];
    let start = range.start + (t.len() - t.trim_start().len());
    start..start + t.trim().len()
}

/// `range` without the comma, the border of a table and the quotes around a value.
fn unquoted(text: &str, range: Range<usize>) -> Range<usize> {
    let mut r = trimmed(text, range);
    for tail in [",", ";", "|"] {
        if r.len() > 1 && text[r.clone()].ends_with(tail) {
            r = trimmed(text, r.start..r.end - 1);
        }
    }
    let t = &text[r.clone()];
    match t.chars().next() {
        Some(q @ ('"' | '\'')) if t.len() > 1 && t.ends_with(q) => r.start + 1..r.end - 1,
        // Cut off before its closing quote.
        Some('"') if t.len() > 1 => r.start + 1..r.end,
        _ => r,
    }
}

struct Reader<'a> {
    text: &'a str,
    of: &'a SecretOutput,
    found: Vec<Range<usize>>,
    /// Whole lines that are values: the number of the line and its text.
    lines: Vec<(usize, Range<usize>)>,
}

impl Reader<'_> {
    fn read(mut self) -> Vec<Hit> {
        let (documents, rest) = self.documents();
        let (kept, rest): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(_, l)| self.is_kept(&self.text[l.clone()]));
        for (_, l) in kept {
            self.found.extend(quoted_words(&self.text[l.clone()]).map(|r| l.start + r.start..l.start + r.end));
        }
        let named = self.shows_names(&documents, &rest);
        for d in &documents {
            match &self.of.form {
                OutputForm::Bare => self.scalars(d, true),
                OutputForm::Fields { .. } if named => self.fields(d),
                OutputForm::Fields { .. } => self.scalars(d, false),
                OutputForm::KubernetesFragment => self.object_data(d),
            }
        }
        match &self.of.form {
            OutputForm::Bare => rest.into_iter().for_each(|l| self.bare(l)),
            OutputForm::Fields { .. } => self.named(rest, !named),
            OutputForm::KubernetesFragment => self.fragment(rest),
        }
        let many = self.lines.len() > LINES;
        let mut last: Option<usize> = None;
        for (n, r) in std::mem::take(&mut self.lines) {
            match self.found.last_mut() {
                Some(run) if many && last == Some(n.wrapping_sub(1)) => run.end = r.end,
                _ => self.found.push(r),
            }
            last = Some(n);
        }
        let rule = number(self.of.kind);
        self.found.sort_by_key(|r| r.start);
        self.found.into_iter().filter(|r| !r.is_empty()).map(|r| Hit::new(rule, r)).collect()
    }

    /// Whether the text shows the names of an answer's fields, so that what is no field with a value may stay. A field of the
    /// answer must be there: names alone prove nothing, because a secret may hold lines such as `NAME=value` itself. The text
    /// format of the AWS CLI puts the fields between tabs on the first line and names none.
    fn shows_names(&self, documents: &[Node], rest: &[(usize, Range<usize>)]) -> bool {
        if matches!(self.of.form, OutputForm::Fields { only: true, .. }) {
            return true;
        }
        let first = rest.first().map_or("", |(_, l)| self.text[l.clone()].trim());
        if first.contains('\t') && !first.starts_with(['{', '[', '"', '|']) && key(first).is_none() {
            return false;
        }
        documents.iter().any(|d| self.has_field(d))
            || rest.iter().any(|(_, l)| {
                let line = &self.text[l.clone()];
                self.held_field(line).is_some() || is_answer_field(line)
            })
    }

    /// Whether a field of an answer stands in `d`.
    fn has_field(&self, d: &Node) -> bool {
        match d {
            Node::Object(fields) => fields.iter().any(|(k, v)| {
                let k = &self.text[k.clone()];
                self.of.form.holds(k) || ANSWER_FIELDS.contains(&k) || self.has_field(v)
            }),
            Node::Array(items) => items.iter().any(|i| self.has_field(i)),
            _ => false,
        }
    }

    /// The JSON documents that start a line, and the other lines with their numbers. Certificates are left out: the armour and
    /// the lines of base64 between it, no other text.
    fn documents(&self) -> (Vec<Node>, Vec<(usize, Range<usize>)>) {
        let (mut documents, mut rest) = (Vec::new(), Vec::new());
        let (mut behind, mut failed) = (0, 0);
        let all: Vec<Range<usize>> = lines(self.text).collect();
        for (n, l) in all.iter().cloned().enumerate() {
            if l.start < behind {
                continue;
            }
            let t = trimmed(self.text, l.clone());
            if &self.text[t.clone()] == BEGIN_CERTIFICATE {
                // Up to the first line that is no base64, so the next armour ends the search of this one.
                let body = |r: &&Range<usize>| {
                    let line = self.text[(*r).clone()].trim();
                    !line.is_empty() && line.bytes().all(is_base64)
                };
                let end = n + 1 + all[n + 1..].iter().take_while(body).count();
                let closed = all.get(end).map(|r| trimmed(self.text, r.clone())).filter(|r| self.text[r.clone()].starts_with(END_CERTIFICATE));
                if let Some(r) = closed {
                    behind = all[end].end + 1;
                    let more = trimmed(self.text, r.start + END_CERTIFICATE.len()..r.end);
                    if !more.is_empty() {
                        rest.push((end, more));
                    }
                }
                continue;
            }
            if failed < 32 && self.text[t.clone()].starts_with(['{', '[']) {
                let mut json = Json { text: self.text.as_bytes(), at: t.start };
                match json.value(0) {
                    Some(d) if self.text[json.at..].split('\n').next().is_none_or(|r| r.trim().is_empty()) => {
                        behind = json.at;
                        documents.push(d);
                        continue;
                    }
                    _ => failed += 1,
                }
            }
            rest.push((n, l));
        }
        (documents, rest)
    }

    fn is_kept(&self, line: &str) -> bool {
        let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        line.trim().is_empty() || is_message(line) || is_frame(line) || self.of.literals.iter().any(|l| words(l) == words(line))
    }

    /// A value, unless it is none.
    fn value(&mut self, r: Range<usize>) {
        let v = &self.text[r.clone()];
        if !(v.is_empty() || is_nothing(v) || is_certificate(v)) {
            self.found.push(r);
        }
    }

    /// The scalars below `d`; with `names` those under the name of a harmless field stay.
    fn scalars(&mut self, d: &Node, names: bool) {
        match d {
            Node::Object(fields) => {
                for (k, v) in fields {
                    if !(names && matches!(v, Node::String(_) | Node::Other(_)) && is_harmless(&self.text[k.clone()])) {
                        self.scalars(v, names);
                    }
                }
            }
            Node::Array(items) => items.iter().for_each(|i| self.scalars(i, names)),
            Node::String(r) => self.value(r.clone()),
            Node::Other(r) if !matches!(&self.text[r.clone()], "true" | "false" | "null") => self.value(r.clone()),
            Node::Other(_) => {}
        }
    }

    /// The fields of an answer that hold a value.
    fn fields(&mut self, d: &Node) {
        match d {
            Node::Object(fields) => {
                // Parameter Store decrypts only a `SecureString`; the others are plain configuration.
                let plain = fields.iter().any(|(k, v)| &self.text[k.clone()] == "Type" && matches!(v, Node::String(t) if matches!(&self.text[t.clone()], "String" | "StringList")));
                for (k, v) in fields {
                    let k = &self.text[k.clone()];
                    if self.of.form.holds(k) && !(plain && k == "Value") {
                        self.scalars(v, false);
                    } else {
                        self.fields(v);
                    }
                }
            }
            Node::Array(items) => items.iter().for_each(|i| self.fields(i)),
            _ => {}
        }
    }

    /// The values below `data` and `stringData`.
    fn object_data(&mut self, d: &Node) {
        match d {
            Node::Object(fields) => {
                for (k, v) in fields {
                    if matches!(&self.text[k.clone()], "data" | "stringData") {
                        self.scalars(v, false);
                    } else {
                        self.object_data(v);
                    }
                }
            }
            Node::Array(items) => items.iter().for_each(|i| self.object_data(i)),
            _ => {}
        }
    }

    /// A line of values: all of it, or what stands behind a key.
    fn bare(&mut self, (n, l): (usize, Range<usize>)) {
        let line = &self.text[l.clone()];
        if is_bracket(line) {
            return;
        }
        match key(line) {
            Some(at) => self.value(unquoted(self.text, l.start + at..l.end)),
            None => {
                let r = unquoted(self.text, l);
                let v = &self.text[r.clone()];
                if !(is_nothing(v) || is_certificate(v)) {
                    self.lines.push((n, r));
                }
            }
        }
    }

    /// The lines of an answer with names: YAML, `export NAME=value`, a table, JSON that was cut. `unnamed`: the text shows no
    /// names, so every line may be a value.
    fn named(&mut self, rest: Vec<(usize, Range<usize>)>, unnamed: bool) {
        // The indentation of a field whose value is on the lines below it.
        let mut below: Option<usize> = None;
        // In a row of a table whose last cell goes on: up to the line that ends with its border.
        let mut cell = false;
        for (n, l) in rest {
            let line = &self.text[l.clone()];
            let indent = line.len() - line.trim_start().len();
            if cell {
                cell = !line.trim_end().ends_with('|');
                self.lines.push((n, unquoted(self.text, l)));
                continue;
            }
            if below.is_some_and(|b| indent > b) {
                self.bare((n, l));
                continue;
            }
            below = None;
            if let Some(at) = self.held_field(line) {
                let r = unquoted(self.text, l.start + at..l.end);
                // A block, or a quoted or plain text, goes on in the deeper lines below.
                below = Some(indent);
                cell = line.trim_start().starts_with('|') && !line.trim_end().ends_with('|');
                if !matches!(&self.text[r.clone()], "" | "|" | "|-" | "|+" | ">" | ">-") {
                    self.value(r);
                }
            } else if unnamed {
                self.bare((n, l));
            }
        }
    }

    /// Where the value of a field that holds one starts in `line`.
    fn held_field(&self, line: &str) -> Option<usize> {
        let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        let mut at = 0;
        while at < line.len() {
            let rest = &line[at..];
            let start = at + rest.find(word)?;
            let end = line[start..].find(|c| !word(c)).map_or(line.len(), |e| start + e);
            let separator = line[end..].trim_start_matches(['"', '\'', ' ', '\t']);
            if self.of.form.holds(&line[start..end]) && separator.starts_with([':', '=', '|']) {
                return Some(line.len() - separator.len() + 1);
            }
            at = end;
        }
        None
    }

    /// Lines of `Secret` objects, whole or cut.
    fn fragment(&mut self, rest: Vec<(usize, Range<usize>)>) {
        let header = |line: &str| {
            let name = line.trim().trim_start_matches("- ").trim_end_matches('{').trim_end();
            matches!(name, "data:" | "stringData:" | "\"data\":" | "\"stringData\":")
        };
        // The text may start in the middle of an object's data: up to its first line that belongs to the object itself, every line
        // may be a value, whatever stands further down.
        let object = |line: &str| header(line) || ["apiVersion", "kind", "metadata"].iter().any(|k| line.trim().trim_start_matches(['-', ' ', '"']).strip_prefix(k).is_some_and(|r| r.starts_with([':', '"'])));
        let first = rest.iter().position(|(_, l)| object(&self.text[l.clone()])).unwrap_or(usize::MAX);
        let headers = rest.iter().any(|(_, l)| header(&self.text[l.clone()]));
        let mut below: Option<usize> = None;
        for (i, (n, l)) in rest.into_iter().enumerate() {
            let line = &self.text[l.clone()];
            let indent = line.len() - line.trim_start().len();
            if header(line) {
                below = Some(indent);
                continue;
            }
            if below.is_some_and(|b| indent <= b) {
                below = None;
            }
            // Behind a header only what is below it holds values; without one the line may come from anywhere.
            if quotes_object(line) || below.is_some() || ((!headers || i < first) && !is_object_field(line)) {
                self.bare((n, l));
            }
        }
    }
}

/// Where the value starts in a line with a key: `key: value`, `"key": "value",`, `export NAME=value`. Only `NAME` in capitals or
/// with an underscore counts before `=`: base64 ends in `=`, and a password may hold one.
fn key(line: &str) -> Option<usize> {
    let start = line.len() - line.trim_start().len();
    let body = line[start..].strip_prefix("export ").unwrap_or(&line[start..]);
    let start = line.len() - body.len();
    let (quoted, name) = match body.strip_prefix('"') {
        Some(b) => (1, b.split('"').next()?),
        None => (0, body.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))).next()?),
    };
    if name.is_empty() || name.contains(char::is_whitespace) || (quoted == 0 && !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')) {
        return None;
    }
    let end = start + name.len() + 2 * quoted;
    let rest = line.get(end..)?;
    if rest.starts_with(':') && (rest.len() == 1 || rest[1..].starts_with([' ', '\t'])) {
        return Some(end + 1);
    }
    let variable = quoted == 0
        && name.len() > 2
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && (name.contains('_') || !name.chars().any(|c| c.is_ascii_lowercase()))
        && (name.chars().all(|c| !c.is_ascii_uppercase()) || name.chars().all(|c| !c.is_ascii_lowercase()));
    (variable && rest.starts_with('=') && !rest.trim_matches('=').trim().is_empty()).then_some(end + 1)
}

fn is_bracket(line: &str) -> bool {
    let t = line.trim();
    // `--` stands between the matches of `grep -A`, `---` between the documents of YAML.
    (!t.is_empty() && t.chars().all(|c| matches!(c, '{' | '}' | '[' | ']' | ','))) || matches!(t, "--" | "---")
}

/// What a tool prints for a value that is not there, or that it has masked itself.
fn is_nothing(v: &str) -> bool {
    matches!(v, "<none>" | "<no value>" | "<nil>" | "<unknown>" | "null" | "None" | "REDACTED" | "DATA+OMITTED") || v.chars().all(|c| c == '*')
}

const BEGIN_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";
const END_CERTIFICATE: &str = "-----END CERTIFICATE-----";

fn is_base64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
}

/// Certificates, which are public, as PEM or as base64 of it, and nothing else beside them: not a key behind one, no other text.
fn is_certificate(v: &str) -> bool {
    // The line ends of PEM, also as JSON writes them.
    fn line_ends(mut t: &str) -> &str {
        while let Some(r) = t.strip_prefix(['\n', '\r', ' ']).or_else(|| t.strip_prefix("\\n")).or_else(|| t.strip_prefix("\\r")) {
            t = r;
        }
        t
    }
    fn public(t: &str) -> bool {
        let mut rest = t;
        while let Some(body) = rest.strip_prefix(BEGIN_CERTIFICATE) {
            let Some((body, behind)) = body.split_once(END_CERTIFICATE) else { return false };
            if !body.bytes().all(|c| is_base64(c) || matches!(c, b'\n' | b'\r' | b' ' | b'\\')) {
                return false;
            }
            rest = line_ends(behind);
        }
        rest.is_empty() && !t.is_empty()
    }
    public(v)
        || (v.starts_with("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0")
            && base64url_decode(v.trim_end_matches('=').as_bytes()).is_some_and(|t| std::str::from_utf8(&t).is_ok_and(public)))
}

/// Fields that the answers of these commands hold beside the value, as the tools write them ([`Reader::shows_names`]).
const ANSWER_FIELDS: [&str; 28] = [
    "ARN", "Arn", "Name", "VersionId", "VersionStages", "CreatedDate", "LastModifiedDate", "DataType", "Expiration", "AccessKeyId", "KeyId", "Selector", "Parameters",
    "Parameter", "Credentials", "AssumedRoleUser", "SecretValues", "apiVersion", "clusters", "contexts", "users", "current-context", "creationTime", "keyName", "permissions",
    "contentType", "createTime", "expirationTimestamp",
];

/// A line that starts with the name of one of those fields: `ARN: …`, `"ARN": "…"`, `|  ARN  |  … |`.
fn is_answer_field(line: &str) -> bool {
    let t = line.trim_start().trim_start_matches(['|', '-', ' ', '"']);
    ANSWER_FIELDS.iter().any(|f| t.strip_prefix(f).is_some_and(|r| r.trim_start_matches(['"', ' ']).starts_with([':', '|'])))
}

/// Fields that say what a secret is, not what it holds.
fn is_harmless(name: &str) -> bool {
    const NAMES: [&str; 17] = [
        "arn", "name", "namespace", "kind", "apiversion", "type", "datatype", "versionid", "versionstages", "version", "createddate", "lastmodifieddate", "expiration",
        "accesskeyid", "keyid", "region", "selector",
    ];
    NAMES.contains(&name.to_ascii_lowercase().as_str())
}

/// A line of a `Secret` object outside its data: the fields of the object and its metadata, and labels (a key with `/`, which
/// the data cannot have).
fn is_object_field(line: &str) -> bool {
    const NAMES: [&str; 20] = [
        "apiVersion", "kind", "type", "immutable", "metadata", "name", "namespace", "uid", "resourceVersion", "generation", "creationTimestamp", "labels", "annotations",
        "managedFields", "manager", "operation", "time", "ownerReferences", "controller", "blockOwnerDeletion",
    ];
    if is_bracket(line) {
        return true;
    }
    let name = line.trim().trim_start_matches("- ").trim_start_matches('"');
    let name = name.split(['"', ':']).next().unwrap_or("");
    key(line.trim().trim_start_matches("- ")).is_some() && (NAMES.contains(&name) || name.contains('/'))
}

/// An object as Go prints it (`map[apiVersion:v1 data:map[…]]`): `kubectl` shows one when a template fails.
fn quotes_object(line: &str) -> bool {
    line.contains("map[") || (line.contains("\"data\":") && line.contains("\"kind\":"))
}

/// A message of the command or of the shell, not a value. One that quotes a value (`jq: error: string ("…") cannot be …`) is
/// none of these. Some start with a word that a name or a label may be too (`error: `, `base64: `): behind it the text must read
/// like a message ([`reads_like_a_message`]).
fn is_message(line: &str) -> bool {
    const STARTS: [&str; 34] = [
        "error from server", "error executing", "fatal error:", "unable to connect to the server", "unable to locate credentials",
        "the connection to the server", "you must be logged in to the server", "no resources found", "no context exists", "usage: ", "aws <command>", "aws help",
        "to see help text", "invalid choice", "unknown options", "the following arguments are required", "see 'kubectl", "use \"kubectl", "run 'kubectl", "template was:", "raw data was:",
        "object given to", "an error occurred (", "could not connect to the endpoint", "the config profile (", "you must specify a region", "partial credentials found",
        "jq: error", "jq: parse error", "parse error: ", "yq: error", "please run 'az login'", "error: error executing", "warning: skipping",
    ];
    const LABELS: [&str; 14] =
        ["error:", "error ", "fatal:", "warning:", "warning ", "aws: ", "aws:error", "base64: ", "bash: ", "sh: ", "zsh: ", "-bash: ", "kubectl: ", "/bin/sh: "];
    let t = line.trim().to_ascii_lowercase();
    if t.contains("(\"") || t.contains("map[") || t.contains("\"data\":") {
        return false;
    }
    // klog: `E1216 10:00:00.000000    1234 memcache.go:265] couldn't get …`.
    let b = t.as_bytes();
    let klog = b.len() > 10 && matches!(b[0], b'i' | b'w' | b'e' | b'f') && b[1..5].iter().all(u8::is_ascii_digit) && b[5] == b' ' && t.contains(".go:");
    klog || STARTS.iter().any(|s| t.starts_with(s))
        || t.contains("token has expired") && reads_like_a_message(line)
        || ABOUT_WORDS.iter().any(|s| t.contains(s)) && reads_like_a_message(line)
        || LABELS.iter().any(|s| t.starts_with(s)) && reads_like_a_message(line)
}

/// Messages of a shell or a program about a word that it was given: a value may have been that word (`$(kubectl get secret …)`).
const ABOUT_WORDS: [&str; 3] = ["command not found", "no such file or directory", "permission denied"];

/// The word that such a message is about (`cat: Winter2026: No such file or directory`), unless it is a path or a known program.
fn quoted_words(line: &str) -> Option<Range<usize>> {
    const PROGRAMS: [&str; 34] = [
        "kubectl", "oc", "k", "aws", "az", "gcloud", "helm", "jq", "yq", "base64", "cat", "grep", "sed", "awk", "xargs", "tee", "openssl", "python", "python3", "bash", "sh",
        "zsh", "-bash", "sudo", "tr", "cut", "head", "tail", "less", "echo", "pbcopy", "xclip", "error", "warning",
    ];
    let end = ABOUT_WORDS.iter().find_map(|m| line.to_ascii_lowercase().find(m))?;
    let r = trimmed(line, 0..line[..end].trim_end().trim_end_matches(':').len());
    let start = line[r.clone()].rfind(": ").map_or(r.start, |i| r.start + i + 2);
    let r = trimmed(line, start..r.end);
    let word = line[r.clone()].trim_matches(['\'', '"', '`']);
    let path = ["/", "./", "../", "~/"].iter().any(|p| word.starts_with(p)) && !crate::validate::random_word(word.as_bytes());
    let place = word.strip_prefix("line ").is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
    (!(word.is_empty() || path || place || PROGRAMS.contains(&word))).then_some(r)
}

/// Two words or more, one of them such as programs use to say what went wrong, and none that looks random.
fn reads_like_a_message(line: &str) -> bool {
    const WORDS: [&str; 45] = [
        "not", "no", "invalid", "unknown", "cannot", "can't", "couldn't", "could", "failed", "failure", "unable", "must", "required", "requires", "unexpected", "denied",
        "missing", "expected", "unrecognized", "illegal", "found", "exist", "exists", "deprecated", "ignored", "ignoring", "unsupported", "refused", "timeout", "timed", "expired",
        "syntax", "argument", "arguments", "option", "flag", "unauthorized", "forbidden", "executing", "specified", "unset", "status", "signal", "server", "extra",
    ];
    let words: Vec<&str> = line.split_whitespace().skip(1).collect();
    words.len() >= 2
        && words.iter().any(|w| WORDS.contains(&w.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_ascii_lowercase().as_str()))
        && !words.iter().any(|w| crate::validate::random_word(w.trim_matches(['"', '\'', ',', '.', '(', ')', ':']).as_bytes()))
}

/// A line that the CLI of an agent or the terminal protocol puts around an output.
fn is_frame(line: &str) -> bool {
    let t = line.trim();
    let count = |prefix: &str| t.strip_prefix(prefix).is_some_and(|r| !r.is_empty() && r.trim_end_matches('>').bytes().all(|c| c.is_ascii_digit() || c == b'-'));
    ["Exit code ", "Exit code: ", "Process exited with code ", "Command exited with code ", "<exited with exit code ", "Original token count: ", "Process running with session ID "].iter().any(|p| count(p))
        || t.starts_with("--- status: ")
        || ["Chunk ID: ", "Wall time: ", "<shellId: ", "<command with shellId: ", "__AIB_", "__AIE_"].iter().any(|p| t.starts_with(p))
        || matches!(t, "Output:" | "(no output)")
        // What a terminal shows for Ctrl-C.
        || matches!(t.as_bytes(), [b'^', b'A'..=b'Z' | b'\\'])
}

// ---- JSON with places ---------------------------------------------------------------------------

/// A JSON value with the place of every scalar (of a string: between its quotes).
enum Node {
    Object(Vec<(Range<usize>, Node)>),
    Array(Vec<Node>),
    String(Range<usize>),
    Other(Range<usize>),
}

struct Json<'a> {
    text: &'a [u8],
    at: usize,
}

impl Json<'_> {
    fn space(&mut self) -> Option<u8> {
        while self.text.get(self.at)?.is_ascii_whitespace() {
            self.at += 1;
        }
        self.text.get(self.at).copied()
    }

    fn take(&mut self, c: u8) -> Option<()> {
        (self.space()? == c).then(|| self.at += 1)
    }

    fn string(&mut self) -> Option<Range<usize>> {
        self.take(b'"')?;
        let start = self.at;
        loop {
            match *self.text.get(self.at)? {
                b'"' => break,
                b'\\' => self.at += 2,
                b'\n' => return None,
                _ => self.at += 1,
            }
        }
        self.at += 1;
        Some(start..self.at - 1)
    }

    fn value(&mut self, depth: usize) -> Option<Node> {
        if depth > 64 {
            return None;
        }
        match self.space()? {
            b'{' => {
                self.at += 1;
                let mut fields = Vec::new();
                if self.space()? == b'}' {
                    self.at += 1;
                    return Some(Node::Object(fields));
                }
                loop {
                    let name = self.string()?;
                    self.take(b':')?;
                    fields.push((name, self.value(depth + 1)?));
                    match self.space()? {
                        b',' => self.at += 1,
                        b'}' => break,
                        _ => return None,
                    }
                    self.space()?;
                }
                self.at += 1;
                Some(Node::Object(fields))
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if self.space()? == b']' {
                    self.at += 1;
                    return Some(Node::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.space()? {
                        b',' => self.at += 1,
                        b']' => break,
                        _ => return None,
                    }
                }
                self.at += 1;
                Some(Node::Array(items))
            }
            b'"' => self.string().map(Node::String),
            _ => {
                let start = self.at;
                while self.text.get(self.at).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'+')) {
                    self.at += 1;
                }
                let word = &self.text[start..self.at];
                (matches!(word, b"true" | b"false" | b"null") || word.first().is_some_and(|c| c.is_ascii_digit() || *c == b'-')).then_some(Node::Other(start..self.at))
            }
        }
    }
}

// ---- seen again ---------------------------------------------------------------------------------

/// Whether a value can be looked for in later text: one that stands for something else too (`admin`, `postgres`,
/// `db.example.test`) would hide ordinary words.
pub(crate) fn can_be_told(v: &[u8]) -> bool {
    let has = |f: fn(&u8) -> bool| v.iter().any(f);
    let letters = has(u8::is_ascii_alphabetic);
    let host = v.contains(&b'.') && v.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b':'));
    (8..=8192).contains(&v.len())
        && !v.iter().any(u8::is_ascii_whitespace)
        && letters
        && (v.len() >= 12 && has(|c| c.is_ascii_punctuation() && !b"-_.:/,".contains(c)) || has(u8::is_ascii_digit) || (has(u8::is_ascii_lowercase) && v[1..].iter().any(u8::is_ascii_uppercase)))
        && !host
        && !v.starts_with(b"arn:")
        && !(v.starts_with(b"/") && v[1..].contains(&b'/') && !v.contains(&b'+') && !v.contains(&b'='))
        && memchr::memmem::find(v, b"://").is_none()
}

/// The other form of a value: what base64 holds, or the base64 of it. A `Secret` is read in one and used in the other.
pub(crate) fn other_forms(v: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![base64(v)];
    let digits = v.strip_suffix(b"==").or(v.strip_suffix(b"=")).unwrap_or(v);
    if v.len() % 4 == 0 {
        if let Some(inner) = base64url_decode(digits) {
            let inner = inner.trim_ascii().to_vec();
            if !inner.is_empty() && inner.iter().all(|c| c.is_ascii_graphic()) {
                out.push(inner);
            }
        }
    }
    out
}

fn base64(v: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(v.len().div_ceil(3) * 4);
    for c in v.chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        out.extend((0..4).map(|i| if i <= c.len() { DIGITS[(n >> (18 - 6 * i)) as usize & 63] } else { b'=' }));
    }
    out
}

/// The parts of a text that may be a value standing alone or behind a name: each run without white space, without the marks
/// around it, and what follows `=`, `:` or stands before `@`.
pub(crate) fn candidates(text: &[u8], mut take: impl FnMut(Range<usize>)) {
    let split = |r: Range<usize>, is: fn(&u8) -> bool| {
        let mut out = Vec::new();
        let mut start = r.start;
        for i in r.clone() {
            if is(&text[i]) {
                out.push(start..i);
                start = i + 1;
            }
        }
        out.push(start..r.end);
        out
    };
    for run in split(0..text.len(), u8::is_ascii_whitespace).into_iter().filter(|r| !r.is_empty()) {
        take(run.clone());
        for part in split(run, |c| matches!(c, b'"' | b'\'' | b'`' | b',' | b';' | b'(' | b')' | b'{' | b'}' | b'<' | b'>' | b'[' | b']' | b'\\')) {
            if part.is_empty() {
                continue;
            }
            take(part.clone());
            let behind = |r: &Range<usize>, c: u8| text[r.clone()].iter().position(|x| *x == c).map(|i| r.start + i + 1..r.end);
            let mut rest = behind(&part, b'=').into_iter().chain(behind(&part, b':')).collect::<Vec<_>>();
            // `scheme://user:password@host`
            if let Some(at) = text[part.clone()].iter().rposition(|c| *c == b'@') {
                let user = part.start..part.start + at;
                if let Some(colon) = text[user.clone()].iter().rposition(|c| *c == b':') {
                    rest.push(user.start + colon + 1..user.end);
                }
            }
            rest.into_iter().filter(|r| !r.is_empty()).for_each(&mut take);
        }
    }
}
