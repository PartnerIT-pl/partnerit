//! The rule table for free text and command output.
//!
//! The order of [`RULES`] is the priority used when hits overlap (see `detect::merge`): specific formats first, the
//! generic keyword rules last. The justification of each rule is in the table of the crate documentation.
//!
//! How a rule is written:
//!
//! - A **line** rule is a regular expression applied to one line at a time (the line without its `\n`), only to the
//!   lines that contain one of its triggers (ASCII, compared without case). Every possible match must contain one of
//!   the triggers; the test `prefilter_finds_what_a_full_scan_finds` checks this on the corpora. A line rule without
//!   triggers runs over the whole text and must not match a newline (its classes exclude `\n`).
//! - A **block** rule may span lines. Its trigger is the literal start of the match; the expression starts with `\A`
//!   and is applied to the text from the trigger on. Every block expression bounds its own extent (a body that stops
//!   at `--`, base64-only lines, the next `<`), so a search never runs to the end of a large text.
//! - A **words** rule is code (`cmdline.rs`) that reads a command word by word. It has triggers like a line rule and runs on
//!   the same lines; whole texts are also read across lines.
//! - The **Kubernetes** rule is code (`k8s.rs`): it needs the structure of the YAML or JSON document.
//!
//! The secret is the first participating capture group whose name is not `k`; a rule without groups hides its whole
//! match. A group named `k` captures what the rule's check needs besides the value, mostly the key of an assignment.
//! Only the value is hidden: the key of an assignment, the user of a URL and the public prefix of a vendor token (`ghp_`, `xoxb-`, `sk_live_`)
//! stay readable, which says no more than the marker's type. When a generic rule also covers the prefix (for example
//! `GITHUB_TOKEN=ghp_…`), the merged hit is the union and hides the prefix too.

/// How a rule finds its matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    /// One line at a time, on the lines that contain a trigger (or every line when there are no triggers).
    Line,
    /// Anchored at a trigger, may span lines. `word_start`: the trigger must not follow a letter, digit or `_`.
    Block { word_start: bool },
    /// One line at a time, like [`Shape::Line`], read by `cmdline.rs` instead of an expression.
    Words(crate::cmdline::Form),
    /// The structural rule for Kubernetes `Secret` objects.
    Kubernetes,
    /// Found by the command that printed it (`output.rs`). Not in [`RULES`]; it has no expression.
    Command,
    /// A rule of the Kingfisher catalog (`catalog/mod.rs`). Not in [`RULES`]; its expression is in the catalog.
    Catalog,
}

/// An extra test of the captured value, after the placeholder test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    None,
    /// At least one ASCII letter and one digit.
    LetterAndDigit,
    /// Upper case, lower case and a digit.
    MixedCase,
    /// A JSON Web Token: the first part decodes (base64url) to a JSON object with `"alg"` or `"typ"`.
    Jwt,
    /// [`Check::MixedCase`], and not the body of an Anthropic key (`sk-ant-…`, which its own rule reports).
    OpenAiKey,
    /// High entropy of the group `k` (see `validate::high_entropy`).
    Entropy,
    // The assignment checks drop a bare value that has the shape of source code (see `validate::source_code`).
    /// A password assignment: not an `nsswitch.conf` source (`passwd: files`), not a `NOPASSWD:` tag of sudoers, not a
    /// path of the system, not a name or usage text (see `validate::no_value`).
    ConfigPassword,
    /// A secret or token assignment: not a reference to a file or key object, not a key that names another object
    /// (`existingSecret`, `ImportCredential`), not a name or usage text (see `validate::no_value`).
    ConfigReference,
    /// The password of a connection string: not a path or another reference, not the name in a template's braces (see
    /// `validate::braced_name`).
    ConnectionString,
    /// A `.pgpass` password: not the tail of a colon-separated hex fingerprint (`AB:12:CD:…`, a public value).
    Pgpass,
    /// A literal in an administrator's command or device configuration: not prose around the command, not a variable of
    /// PowerShell, not code that builds the statement, and not the words `username and password` read as a command
    /// (see `validate::admin_literal`).
    AdminLiteral,
    /// [`Check::AdminLiteral`] in a command of Windows: not any expression of PowerShell either (`$args[0]`).
    PowerShellLiteral,
    /// A token of an HTTP header: behind the word `bearer` alone letters and digits; behind the name of the header see
    /// `validate::header_token`.
    HttpToken,
    /// The value of an option for a password: not where openssl finds it (`-password env:PW`, `file:`, `fd:`).
    OptionPassword,
    /// [`Check::AdminLiteral`], and not a prompt or the name of the setting (see `validate::redis_prompt_or_name`).
    RedisAnswer,
}

/// One rule: a stable identifier, the type shown in markers, a short description for the incident view.
#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    pub(crate) id: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) description: &'static str,
    pub(crate) triggers: &'static [&'static str],
    pub(crate) shape: Shape,
    pub(crate) pattern: &'static str,
    pub(crate) check: Check,
    /// Shortest value that counts (bytes, after trimming).
    pub(crate) min_len: usize,
    /// Drop one trailing `,` from the value (bare values in JSON-like and YAML flow text).
    pub(crate) trim_comma: bool,
}

impl Rule {
    /// This crate's own rules, in priority order.
    pub fn all() -> &'static [Rule] {
        RULES
    }

    /// The rules of the Kingfisher catalog that can be reported, in priority order. Only whole texts are checked with them.
    pub fn catalog() -> impl Iterator<Item = &'static Rule> {
        crate::catalog::catalog().reported()
    }

    /// The rules for the output of commands that print a secret ([`crate::RedactionContext::redact_output`]).
    pub fn output() -> &'static [Rule] {
        crate::output::rules()
    }

    /// The rule with this identifier.
    pub fn by_id(id: &str) -> Option<&'static Rule> {
        if id.starts_with(CATALOG_PREFIX) {
            return Rule::catalog().find(|r| r.id == id);
        }
        RULES.iter().chain(Rule::output()).find(|r| r.id == id)
    }

    /// Stable identifier: `text.secret.<kind>.<variant>`, or `text.secret.catalog.<Kingfisher's identifier>` (there with a
    /// dot for a slash). Safe to log: it never contains matched text.
    pub fn id(&self) -> &'static str {
        self.id
    }

    /// The type shown in the marker `[REDACTED:<type>:<n>]`.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// A short English description for the incident view.
    pub fn description(&self) -> &'static str {
        self.description
    }
}

/// Start of the identifiers of catalog rules.
pub(crate) const CATALOG_PREFIX: &str = "text.secret.catalog.";

const fn line(
    id: &'static str,
    kind: &'static str,
    description: &'static str,
    triggers: &'static [&'static str],
    pattern: &'static str,
    check: Check,
) -> Rule {
    Rule { id, kind, description, triggers, shape: Shape::Line, pattern, check, min_len: 3, trim_comma: false }
}

impl Rule {
    /// Whether the rule also reads the parts of a substitution of `sed` ([`crate::sed`]).
    pub(crate) fn in_sed(&self) -> bool {
        matches!(self.id, "text.secret.config.password" | "text.secret.config.secret" | "text.secret.config.token")
    }
}

const fn words(id: &'static str, description: &'static str, triggers: &'static [&'static str], form: crate::cmdline::Form) -> Rule {
    Rule { id, kind: "password", description, triggers, shape: Shape::Words(form), pattern: "", check: Check::AdminLiteral, min_len: 3, trim_comma: false }
}

const fn block(
    id: &'static str,
    kind: &'static str,
    description: &'static str,
    triggers: &'static [&'static str],
    word_start: bool,
    pattern: &'static str,
) -> Rule {
    Rule { id, kind, description, triggers, shape: Shape::Block { word_start }, pattern, check: Check::None, min_len: 3, trim_comma: false }
}

const fn with_min(mut r: Rule, min_len: usize) -> Rule {
    r.min_len = min_len;
    r
}

const fn with_check(mut r: Rule, check: Check) -> Rule {
    r.check = check;
    r
}

const fn with_comma(mut r: Rule) -> Rule {
    r.trim_comma = true;
    r
}

/// The value part of an assignment, shared by the `config.*` rules. After `=`, `:=` or `=>`: a quoted value or a
/// bare value up to whitespace, a quote or `;` (at the start of a line the word may go on behind these: `detect::word_end`). In double
/// quotes `\"` is a quote of the value; a value that ends in a backslash is read by the second form. After `:` (YAML, JSON, HTTP headers): a quoted value, or a bare value
/// that is the only word left on the line, also with a quote or a `;` inside it (an optional `#` comment after it), so that prose such as
/// `passwd: all authentication tokens updated successfully` is not taken for an assignment. An expression of a template or a
/// shell in it is one word with its spaces. A second `:` right after the
/// first one is a scope of C++, Rust or Perl (`HtmlToken::name`), not a value. A literal inside the constructors of source
/// code (`password = Some(String::from("…"))`) counts as the quoted value of the assignment.
///
/// A bare value before `\n"` ends there: that is the last line of a text in a JSON string (a container's log). A `\n` with
/// more text behind it does not end the value, so the marker then also covers the next line up to its first space. The
/// backslash may belong to the password (`ab\nc` in an INI file), and a cut there would show the rest of it.
///
/// After `=` and `:=` also the literals of source code ([`string_prefix`], backticks), and before `=` a type
/// ([`declared_type`]); there only the quoted literal counts. Not after `=>`: in the cargo registry every `… => b"…"` behind a
/// credential word (33 places) is an arm of a `match` that names a label (`MasterSecret => b"exp master"`). Backticks
/// ([`backticks`]) count after `=>` too; after `:` only without white space and before `,`, a closing bracket or the end of
/// the line, because Markdown writes "the token: `name` is …".
macro_rules! assignment_value {
    () => {
        concat!(
            r#"["']?\s*(?:(?::=|(?:"#,
            declared_type!(),
            r"\s*)?=)\s*(?:",
            constructor!(),
            "*",
            double_quoted!(),
            "|",
            single_quoted!(),
            "|",
            backticks!(),
            r")|(?::=|=>|=)\s*(?:",
            constructor!(),
            r#"+(?:"((?:[^"\\]|\\.)*)"|"([^"]*)")|"((?:[^"\\]|\\.)*)"|"([^"]*)"|'((?:[^']|'')*)'|"#,
            backticks!(),
            r#"|([^\s"';\\]+)(?:\\r)?\\n"|([^\s"';]+))|:(?:\s*(?:"#,
            double_quoted!(),
            "|",
            single_quoted!(),
            r#"|`([^`\s]+)`\s*(?:[,})\]]|$))|(?:\s+((?:\$?\{\{[^{}]*\}\}|\{%[^{}]*%\}|\$\([^()]*\)|[^\s"';])+(?:["';]+[^\s"';]*[a-z0-9][^\s"';]*)*)|([^\s"';:][^\s"';]*))\s*(?:#.*)?$))"#
        )
    };
}

/// What stands between backticks, as a whole: a literal of JavaScript or Go, a template, or a command of a shell, Perl, PHP or
/// Ruby. `validate::spaced_literal` tells them apart where white space is in it. One that ends on a later line counts up to
/// the end of this one. The character behind the backtick keeps the text between two pieces of Markdown out
/// ("`token=`, then `x`").
macro_rules! backticks {
    () => {
        r"`([^`\s.,;:)\]][^`]*)`|`([^`\s.,;:)\]][^`]*\s[^`]*)$"
    };
}

/// A constructor of source code around a literal: `Some(`, `String::from(`, Go's conversion `[]byte(`.
macro_rules! constructor {
    () => {
        r"(?:(?:(?:[a-z_][a-z0-9_]*(?:::|\.))*(?:new|from|from_str|from_static|some|ok)|\[\]byte)\(\s*)"
    };
}

/// The prefix of a string literal: Rust (`b`, `c`, `r`, `br`), Python (`b`, `r`, `u`, `f` and their pairs), C and C++ (`L`,
/// `u8`), C# and Objective-C (`@`, `$`, `$@`), a shell's `$'…'`.
macro_rules! string_prefix {
    () => {
        r"(?:u8|[bcf]?r|r[bf]|[bcful]|\$@?|@\$?)?"
    };
}

/// `"…"` with its prefix, or a raw string of Rust. Up to four quotes may stand inside a raw string: with no limit, text
/// full of openings without an end would take quadratic time.
macro_rules! double_quoted {
    () => {
        concat!(r##"(?:[bc]?r#+"([^"]*(?:"[^"#]*){0,4})"#|"##, string_prefix!(), r#""(?:((?:[^"\\]|\\.)*)"|([^"]*)"))"#)
    };
}

/// `'…'` with its prefix. A doubled quote is one of the text's own (YAML, PowerShell), or the seam of two pieces in a shell.
macro_rules! single_quoted {
    () => {
        concat!(string_prefix!(), "'((?:[^']|'')*)'")
    };
}

/// What source code puts between a name and its `=`: a type behind `:` (`&'static str`, `[u8; 4]`, `Optional[str]`,
/// `string | null`, `String?`), the brackets of a C array, or a type behind the name (Go, Visual Basic).
///
/// A `,` may stand only inside the brackets of a type and a single `:` nowhere, so that the default value of the next
/// parameter (`token: Optional[str], mode: Optional[str] = "fast"`) is not taken for this one's. Behind a name only the types
/// of strings count: Go writes `Token Kind = "token"` for the members of an enumeration.
macro_rules! declared_type {
    () => {
        concat!(
            r"(?:[?!]?\s*:(?:[&*?\s]|'[a-z_]+\s|\[[a-z0-9_]*\]|(?:mut|const)\s)*",
            r"(?:[a-z_][a-z0-9_]*(?:(?:::|\.)[a-z_][a-z0-9_]*)*(?:[<\[](?-u:[a-z0-9_&*.,;<>\[\]|?' ]|::){0,60}[>\]])?|\[[a-z0-9_; ]+\])[?!]?",
            r"(?:\s*\|\s*[a-z_][a-z0-9_.]*)*",
            r"|(?:\[[a-z0-9_ +*]*\]\s*){1,2}",
            r"|\s+(?:string|\[\]byte|as\s+string))"
        )
    };
}

/// The keywords of a declaration in front of the key, or also its name, when the key is the type: `let token: Token = parser`
/// has no match at `token`, because only a quoted literal counts behind a type, and without the declaration in `k` the check
/// would take `Token = parser` for an assignment. Go writes the type behind the name without a colon (`var token Token =
/// parser`, job-txin); the third alternative takes that form, and the check reads it as `token: Token = parser`.
macro_rules! declaration {
    () => {
        r"(?:(?:(?:let|const|var|val|mut|static|pub)\s+)*|(?:(?:let|const|var|val|mut|static|pub)\s+)+[a-z_][a-z0-9_]*\s*:\s*(?:[&*]|'[a-z_]+\s+|mut\s+|dyn\s+|[a-z_][a-z0-9_]*::)*|(?:var|const)\s+[a-z_][a-z0-9_]*\s+(?:\*|\[\]|[a-z_][a-z0-9_]*\.)*)"
    };
}

/// What may stand right before the key of an assignment: start of line, whitespace, a quote, `{ , ; ( [ $ = :`.
/// Not `?`, `&`, `/`, `.` or `-`: query strings and command-line options have their own rules. At the start of the line also the
/// path of a file, which `grep` puts in front of a line of context (`/etc/shop.conf-password=…`); a name without a directory
/// reads as a part of the key.
///
/// Behind it opens the group `k`, which holds the whole assignment up to the end of the value, so that the check sees the
/// key, whether the value is quoted, and the keyword of a declaration in front of the key (`let token = …`). See
/// [`declaration`].
macro_rules! assignment_start {
    () => {
        concat!(r#"(?:^(?:[^\s:=]*/[^\s:=/]*-)?|[\s"'{,;(\[$=:])(?P<k>\*?"#, declaration!())
    };
}

/// The name of an HTTP header with credentials and what joins it to its value: `:` in a header, `=`, `=>` or `,` with
/// a quote in source code (`headers.set("Authorization", "…")`), with the quotes of JSON and of code, also behind the backslash of JSON in a string.
/// The value may be the first of a list, as Go keeps headers (`map[Authorization:[Basic …]]`, `"Authorization":["Basic …"]`), and
/// name and value may be two fields of an object on one line (`{"name":"Authorization","value":"Basic …"}`, a HAR file).
macro_rules! authorization {
    () => {
        r#"authorization\\?["'`]?\]?\s*(?:(?:=>|[:=])\s*(?:(?:[\[(]\s*)?[bfr]?\\?["'`]|\[)?|,\s*(?:\\?["']value\\?["']\s*:\s*)?(?:[\[(]\s*)?[bfr]?\\?["'`])\s*"#
    };
}

/// What `grep` puts in front of a line: the file, the number of the line, or both, with `:` behind them where the line matched and
/// `-` where it is one of the context (`-A`, `-B`, `-C`). In front of a `-` only a name with a `.` or a directory counts as a file:
/// `- enable password login` is an item of a list, and `re-enable password login` is prose.
macro_rules! grep_prefix {
    () => {
        r"(?:[^\s:]+:|[^\s:]*[./][^\s:]*-)?(?:[0-9]+[:-])?"
    };
}

/// What stands in front of a line of a key in the output of `git diff`, `grep`, `cat -n` or a reading tool (`1. text`, `1→text`), or in an indented block.
macro_rules! key_line_prefix {
    () => {
        concat!(grep_prefix!(), r"(?:[ \t]*[0-9]+(?:\t|→|\. ))?[+-]?[ \t]*")
    };
}

/// The start of a device configuration command: the start of the line, optionally after a [`grep_prefix`], or right after a
/// prompt (`sw1(config)#`) or an opening quote (`echo "enable secret …"`).
macro_rules! command_start {
    () => {
        concat!("(?:^", grep_prefix!(), r#"\s*|[#>"']\s*)(?:no )?"#)
    };
}

/// An untyped device password: quoted, or a bare word followed by the end of the line, a closing quote, or a keyword
/// that continues the command. Anything else is prose ("enable secret is set").
macro_rules! device_value {
    () => {
        r#"(?:"([^"]+)"|([^\s"']+)(?:\s*$|["']|\s+(?:encrypted|pbkdf2|mschap|nt-encrypted|privilege|level|role|expire|timeout|retransmit|port|authentication|accounting)\b))"#
    };
}

/// A string literal of an SQL statement. The first two forms are the quotes as a shell command carries them
/// (`'\''x'\''` inside single quotes, `\"x\"` inside double quotes); then `'x'` (with `''` and `\'` inside) and
/// `"x"`. `N'…'` and `E'…'` are the prefixed literals of SQL Server and PostgreSQL.
macro_rules! sql_string {
    () => {
        r#"[NE]?(?:'\\''([^'\\]+)'\\''|\\"([^"\\]+)\\"|'((?:[^'\\]|''|\\.)*)'|"([^"\\]*)")"#
    };
}

/// The rules in priority order.
pub(crate) static RULES: &[Rule] = &[
    // --- Private keys -------------------------------------------------------------------------------------------
    block(
        "text.secret.private-key.pem",
        "private-key",
        "A PEM private key block (RSA, EC, DSA, PKCS#8, encrypted PKCS#8, OpenSSH, PGP), also with JSON-escaped line breaks.",
        &["-----BEGIN "],
        false,
        // With an END line: the body up to the first `--`. Without one (a truncated key): the header lines, blank
        // lines and lines of base64 only, each to its end of line, so text after the key is not swallowed; also base64
        // that follows the header on its own line.
        // `git diff`, `grep -A`, `cat -n` and an indentation put something in front of each line; there only a long run of base64
        // (or one with its padding) counts. No header holds five dashes: with them, every header line `X: -----BEGIN …` would read the rest.
        concat!(r#"(?m)\A-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:(?:[^-]|-[^-])*-?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|[A-Za-z0-9+/=]*(?:\r?\n(?:"#,
            key_line_prefix!(),
            r#")?[A-Za-z][A-Za-z-]*: (?:[^\n-]|-{1,4}[^\n-])*-{0,4}$|\r?\n[ \t\r]*$|\r?\n[A-Za-z0-9+/=]+[ \t\r]*$|\r?\n(?:"#,
            key_line_prefix!(),
            r#")(?:[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]+={1,2})?[ \t\r]*$|\\r?\\n[A-Za-z0-9+/=]*)*)"#
        ),
    ),
    block(
        "text.secret.private-key.putty",
        "private-key",
        "The private lines of a PuTTY .ppk key file.",
        &["Private-Lines:"],
        true,
        r#"(?m)\APrivate-Lines:[ \t]*[0-9]+[ \t\r]*\r?\n([A-Za-z0-9+/=]+(?:[ \t\r]*\r?\n[A-Za-z0-9+/=]+)*)[ \t\r]*$"#,
    ),
    Rule {
        id: "text.secret.kubernetes.secret-data",
        kind: "kubernetes-secret",
        description: "A value under data or stringData of a Kubernetes Secret object (YAML or JSON).",
        triggers: &[],
        shape: Shape::Kubernetes,
        pattern: "",
        check: Check::None,
        min_len: 1,
        trim_comma: false,
    },
    // --- Cloud and service credentials ------------------------------------------------------------------------
    with_min(
        line(
            "text.secret.aws.key-pair",
            "aws-secret-key",
            "An AWS secret access key on the same line as its access key id (credentials CSV, CLI output).",
            &["AKIA", "ASIA"],
            r#"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b.{0,80}?[^A-Za-z0-9/+]([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"#,
            Check::MixedCase,
        ),
        40,
    ),
    with_min(
        line(
            "text.secret.aws.secret-access-key",
            "aws-secret-key",
            "An AWS secret access key assigned to aws_secret_access_key or SecretAccessKey.",
            &["secret_access_key", "secretaccesskey", "secret-access-key"],
            r#"(?i)secret[_-]?access[_-]?key["']?\s*(?::|=|=>)\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"#,
            Check::None,
        ),
        40,
    ),
    line(
        "text.secret.gcp.private-key-id",
        "gcp-key-id",
        "The private_key_id of a Google Cloud service-account JSON key.",
        &["private_key_id"],
        r#""private_key_id"\s*:\s*"([0-9a-f]{40})""#,
        Check::None,
    ),
    line(
        "text.secret.gcp.api-key",
        "api-key",
        "A Google API key (AIza…).",
        &["AIza"],
        r#"\bAIza([0-9A-Za-z_-]{35})"#,
        Check::None,
    ),
    line(
        "text.secret.azure.storage-key",
        "azure-key",
        "An Azure storage account key or shared access key in a connection string.",
        &["accountkey", "sharedaccesskey"],
        r#"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/]{20,}={0,2})"#,
        Check::None,
    ),
    line(
        "text.secret.azure.sas-signature",
        "azure-sas",
        "The signature (sig=) of an Azure shared access signature URL.",
        &["sig="],
        r#"[?&]sig=([A-Za-z0-9%+/]{40,}(?:%3[Dd]|=){0,2})"#,
        Check::None,
    ),
    line(
        "text.secret.github.token",
        "github-token",
        "A GitHub personal, OAuth, user-to-server, server-to-server or refresh token.",
        &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        // Since 2026-04-27 an installation token (also the GITHUB_TOKEN of Actions) is `ghs_<app id>_<JWT>`, about 520
        // characters and of no fixed length (GitHub's changelog, 2026-04-24); user-to-server tokens are to follow, so every
        // prefix may have it. The dots are optional for a token that a log has cut off.
        r#"\bgh[pousr]_(?:([A-Za-z0-9]{1,40}_eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){0,2})|([A-Za-z0-9]{36,255})\b)"#,
        Check::None,
    ),
    line(
        "text.secret.github.fine-grained-token",
        "github-token",
        "A GitHub fine-grained personal access token.",
        &["github_pat_"],
        r#"\bgithub_pat_([A-Za-z0-9_]{22,255})"#,
        Check::None,
    ),
    line(
        "text.secret.gitlab.token",
        "gitlab-token",
        "A GitLab personal, project, deploy, runner or CI token.",
        &["glpat-", "glptt-", "gldt-", "glrt-", "glcbt-", "glft-"],
        // A routable token goes on behind its payload of up to 300 characters: `.<version>.<length and checksum>`.
        r#"\b(?:glpat|glptt|gldt|glrt|glcbt|glft)-([A-Za-z0-9_-]{20,}(?:\.[0-9a-z]{2,}){0,2})"#,
        Check::None,
    ),
    line(
        "text.secret.slack.token",
        "slack-token",
        "A Slack bot, user, app or refresh token (xox…).",
        &["xoxa-", "xoxb-", "xoxe-", "xoxp-", "xoxr-", "xoxs-"],
        r#"\bxox[abeprs]-([A-Za-z0-9-]{10,})"#,
        Check::None,
    ),
    line(
        "text.secret.slack.webhook",
        "slack-webhook",
        "The secret path of a Slack incoming webhook URL.",
        &["hooks.slack.com/"],
        r#"hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9/+_-]{20,})"#,
        Check::None,
    ),
    line(
        "text.secret.stripe.key",
        "stripe-key",
        "A Stripe secret or restricted API key, or a webhook signing secret.",
        &["sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_"],
        r#"\b(?:[sr]k_(?:live|test)_([A-Za-z0-9]{16,247})|whsec_([A-Za-z0-9]{24,247}))\b"#,
        Check::None,
    ),
    line(
        "text.secret.npm.token",
        "npm-token",
        "An npm access token.",
        &["npm_"],
        r#"\bnpm_([A-Za-z0-9]{36})\b"#,
        Check::None,
    ),
    line(
        "text.secret.anthropic.api-key",
        "api-key",
        "An Anthropic API or admin key (sk-ant-…).",
        &["sk-ant-"],
        r#"\bsk-ant-[a-z]{2,8}[0-9]{2}-([A-Za-z0-9_-]{20,})"#,
        Check::None,
    ),
    line(
        "text.secret.openai.api-key",
        "api-key",
        "An OpenAI-style API key (sk-…, sk-proj-…), with mixed case and digits.",
        &["sk-"],
        r#"\bsk-(?:proj-|svcacct-|admin-)?([A-Za-z0-9_-]{20,})"#,
        Check::OpenAiKey,
    ),
    // --- Tokens in HTTP and JWT ---------------------------------------------------------------------------------
    line(
        "text.secret.jwt.token",
        "jwt",
        "A JSON Web Token: three base64url parts, the first a JSON header.",
        &["eyJ"],
        r#"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*"#,
        Check::Jwt,
    ),
    line(
        "text.secret.http.basic",
        "basic-auth",
        "The credentials of an HTTP Authorization: Basic header.",
        &["authorization"],
        concat!("(?i)", authorization!(), r#"basic\s+([A-Za-z0-9+/_-]{4,}={0,2})"#),
        Check::None,
    ),
    with_min(
        line(
            "text.secret.http.bearer",
            "bearer-token",
            "A token in an HTTP Authorization header, or behind the word Bearer (curl argument, log line).",
            &["bearer", "authorization"],
            // Wider than the header's grammar (RFC 6750): tokens such as `<id>|<secret>`, `<id>:<secret>` or base64 parts
            // joined after their `=` are sent all the same, and whatever is left out of the match stays readable.
            // The name of the header says what the value is, with a scheme (`Bearer`, `Token`, `SSWS` …) or none; there the value
            // ends the line or the quotes, and the check reads the name and the scheme in `k`.
            concat!(
                "(?i)(?:(?P<k>", authorization!(), r#"(?:[a-z][a-z0-9_-]*\s+)?)([A-Za-z0-9._~+/-][A-Za-z0-9._~+/=:|%@$!-]{7,})(?:\\?["'`]|\s*[,;)}\]]|\s*$)"#,
                r#"|\bbearer\s+([A-Za-z0-9._~+/-][A-Za-z0-9._~+/=:|%@$!-]{11,}))"#
            ),
            Check::HttpToken,
        ),
        8,
    ),
    // --- Connection strings and URLs ----------------------------------------------------------------------------
    line(
        "text.secret.url.password",
        "password",
        "The password of a URL with credentials (scheme://user:password@host).",
        &["://"],
        // The name may be empty: `redis://:password@host`. Up to the last `@` before the path: a password with an unescaped `@` is invalid in a URL but common.
        r#"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/?#@"'<>]*:([^\s/?#"'<>]+)@"#,
        Check::None,
    ),
    line(
        "text.secret.connection-string.password",
        "password",
        "Password= or Pwd= of an ADO.NET, ODBC or JDBC connection string.",
        &["password", "pwd"],
        // Braces quote a value in ODBC. Around letters and digits alone they also are a placeholder to `placeholder.rs`, so
        // there the value is captured without them, and the check looks in `k`, the whole match, for a template's name.
        concat!(r#"(?i)(?P<k>;\s*(?:pwd|password)\s*=\s*(?:\{([a-z0-9_.|]+)\}|(\{[^}]*\})|"([^"]*)"|'([^']*)'|([^;"'{\s][^;"']*))|(?:^|[\s"'])"#, declaration!(), r#"(?:pwd|password)\s*=\s*(?:\{([a-z0-9_.|]+)\}|(\{[^}]*\})|"([^"]*)"|'([^']*)'|([^;"'{\s][^;"'\s]*))\s*;)"#),
        // Not a path: sudo's journal lines read `TTY=pts/0 ; PWD=/home/user ; USER=root`.
        Check::ConnectionString,
    ),
    line(
        "text.secret.url.query-password",
        "password",
        "A password parameter in a URL query string.",
        &["password=", "passwd=", "pwd=", "pass="],
        r#"(?i)[?&](?:password|passwd|pwd|pass)=([^&\s#"'<>]+)"#,
        Check::None,
    ),
    with_min(
        line(
            "text.secret.url.query-token",
            "token",
            "A token, key or secret parameter in a URL query string.",
            &["token=", "secret=", "key=", "auth=", "signature="],
            r#"(?i)[?&](?:[a-z_]*token|[a-z_]*secret|api[_-]?key|key|auth|signature)=([^&\s#"'<>]+)"#,
            Check::None,
        ),
        8,
    ),
    // --- Configuration files ------------------------------------------------------------------------------------
    with_min(
        line(
            "text.secret.config.docker-auth",
            "basic-auth",
            "The base64 user:password of a Docker config.json auths entry.",
            &["\"auth\""],
            r#"(?i)"auth"\s*:\s*"([A-Za-z0-9+/]{8,}={0,2})""#,
            Check::None,
        ),
        8,
    ),
    line(
        "text.secret.config.wp-config",
        "secret",
        "DB_PASSWORD and the authentication keys and salts defined in a WordPress wp-config.php.",
        &["define"],
        r#"(?i)\bdefine\s*\(\s*['"](?:DB_PASSWORD|(?:SECURE_)?AUTH_(?:KEY|SALT)|LOGGED_IN_(?:KEY|SALT)|NONCE_(?:KEY|SALT))['"]\s*,\s*(?:'([^']*)'|"([^"]*)")"#,
        Check::None,
    ),
    block(
        "text.secret.config.netrc",
        "password",
        "The password of a .netrc / _netrc entry (machine … login … password …), on one line or several.",
        &["machine", "default"],
        true,
        r#"\A(?:machine[ \t]+\S+|default)(?:\s+(?:login|account|port)[ \t]+\S+){0,8}\s+password[ \t]+(\S+)"#,
    ),
    Rule {
        id: "text.secret.config.pgpass",
        kind: "password",
        description: "The password field of a PostgreSQL .pgpass line (host:port:database:user:password).",
        triggers: &[],
        shape: Shape::Line,
        // The database and user fields must contain a non-digit (or be `*`), so `/etc/shadow` lines
        // (`daemon:*:19700:0:99999:7:::`) do not look like .pgpass lines.
        pattern: r#"(?m)^[A-Za-z0-9_.*\[\]-]+:(?:[0-9]{1,5}|\*):[^:\s]*[^:\s0-9][^:\s]*:[^:\s]*[^:\s0-9][^:\s]*:([^\n]*[^\s])[ \t\r]*$"#,
        check: Check::Pgpass,
        min_len: 3,
        trim_comma: false,
    },
    line(
        "text.secret.shadow.hash",
        "password-hash",
        "A crypt(3) password hash in /etc/shadow, /etc/master.passwd or an htpasswd file.",
        &[":$"],
        // Also behind the `file:` or `12:` of `grep`, and the `file-` or `12-` of its context lines.
        r#"^(?:[^\s:]*[:/-])?(?:[0-9]+[:-])?[A-Za-z_][A-Za-z0-9_.-]*\$?:(\$(?:1|2[abxy]|5|6|7|y|gy|sha1|md5|apr1|argon2(?:id|i|d))\$[^:\s]+)(?::|\s*$)"#,
        Check::None,
    ),
    // --- Network devices ----------------------------------------------------------------------------------------
    line(
        "text.secret.cisco.typed-password",
        "password",
        "A Cisco (or Arista) password with its encoding type: password 7 …, secret 5 $1$…, secret 9 $9$….",
        // Single spaces, as the devices print them: `password` alone would run this rule on every login log line.
        &[
            "password 4 ", "password 5 ", "password 6 ", "password 7 ", "password 8 ", "password 9 ", "password 10 ", "password sha512 ",
            "secret 4 ", "secret 5 ", "secret 6 ", "secret 7 ", "secret 8 ", "secret 9 ", "secret 10 ", "secret sha512 ",
            "password level ", "secret level ",
            "key-string 6 ", "key-string 7 ", "authentication-key 7 ",
        ],
        // The value must have the shape of its type, so "password 7 characters long" is prose. Type 7 (reversible): two
        // decimal digits and pairs of hex digits. Types 5, 8, 9, 10: a crypt string. Type 4: 43 characters. Type 6
        // (AES, reversible): one long word at the end of the line with upper-case letters (checked in `validate.rs`).
        r#"(?:(?i:(?:password|secret)(?: level [0-9]+)?|key-string|authentication-key) 7 "?([0-5][0-9](?:[0-9A-Fa-f]{2}){2,})(?:[^0-9A-Za-z]|$)|(?i:(?:password|secret)(?: level [0-9]+)?) (?:5|8|9|10|(?i:sha512)) "?(\$[0-9a-z]+\$[^\s"']+)|(?i:password|secret) 4 ([A-Za-z0-9./]{43})(?:[^A-Za-z0-9./]|$)|(?i:password|secret|key-string) (?P<k>6) ([^\s"']+)\s*$)"#,
        Check::AdminLiteral,
    ),
    line(
        "text.secret.cisco.account-password",
        "password",
        "A plain-text password of a Cisco enable or username command (enable secret …, username … password 0 …).",
        &["enable secret ", "enable password ", "username "],
        concat!(
            command_start!(),
            r#"(?P<k>enable (?:secret|password)(?: level [0-9]+)?|username \S+(?: privilege [0-9]+| role \S+)* (?:password|secret))\s+(?:0\s+)?"#,
            device_value!()
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.cisco.server-key",
        "password",
        "The shared key of a TACACS+ or RADIUS server in a Cisco configuration.",
        &["tacacs-server", "radius-server", "server-private", "server-key", "key 6 ", "key 7 "],
        // Inside a `tacacs server NAME` block the key stands alone on its line; there only the typed forms are
        // unambiguous (`key cisco` could be a line of anything).
        concat!(
            r#"(?:(?i:(?:(?:tacacs|radius)-server|server-private)\s(?:[^\n]*?\s)?key|\bserver-key)\s+(?:[0678]\s+)?"#,
            device_value!(),
            "|^", grep_prefix!(), r#"\s*key 7 "?([0-5][0-9](?:[0-9A-Fa-f]{2}){2,})"?\s*$|^"#, grep_prefix!(), r#"\s*key (?P<k>6) "?([^\s"]+)"?\s*$)"#
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.cisco.snmp-community",
        "snmp-community",
        "An SNMP community string of a Cisco configuration (snmp-server community …, snmp-server host … version 2c …).",
        &["snmp-server"],
        r#"(?i)\bsnmp-server\s+(?:community\s+(?:[078]\s+)?|host\s[^\n]*?\sversion\s+(?:1|2c)\s+)(?:"([^"]+)"|([^\s"']+))"#,
        Check::AdminLiteral,
    ),
    line(
        "text.secret.snmp.community",
        "snmp-community",
        "An SNMP community string of net-snmp's snmpd.conf (rocommunity, rwcommunity, com2sec and their IPv6 forms).",
        &["rocommunity", "rwcommunity", "com2sec"],
        // The directive starts the line and only its own arguments may follow: the source, then an OID or `-V <view>`
        // (and a context). Otherwise it is a sentence about it. The last form is a line written by `echo '…'` or `sed`.
        concat!(
            r#"(?i)(?:^"#, grep_prefix!(), r#"\s*(?:ro|rw)community6?\s+(?:"([^"]+)"|'([^']+)'|([^\s"']+))"#,
            r#"(?:\s+[^\s#]\S*(?:\s+(?:-V\s+\S+|\.?[0-9][0-9.]*|\.?iso\S*|\S+::\S+)(?:\s+[^\s#]\S*)?)?)?\s*(?:#.*)?$"#,
            r#"|["'/](?:ro|rw)community6?\s+([^\s"'/][^\s"']*?)(?:\s[^"'\n]*?)?/?["']"#,
            // `com2sec [-Cn <context>] <security name> <source> <community>`: the community is the last argument.
            r#"|^"#, grep_prefix!(), r#"\s*com2sec(?:6|unix)?\s+(?:-Cn\s+\S+\s+)?[^\s#]\S*\s+[^\s#]\S*\s+(?:"([^"]+)"|'([^']+)'|([^\s"'#][^\s"']*))\s*(?:#.*)?$"#,
            r#"|["'/]com2sec(?:6|unix)?\s+(?:-Cn\s+\S+\s+)?[^\s"'#]+\s+[^\s"'#]+\s+([^\s"'/#][^\s"']*?)\s*/?["'])"#
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.keepalived.auth-pass",
        "password",
        "The VRRP password of keepalived.conf (auth_pass …).",
        &["auth_pass"],
        // The directive starts the line or stands in the braces of its block, and its argument ends the line or the block.
        // The last form is a line written by `echo '…'` or `sed`. `auth_pass = …` is an assignment (`config.password`).
        concat!(
            r#"(?:(?:^"#, grep_prefix!(), r#"|[{]|\sauth_type\s+\S+)\s*auth_pass\s+(?:"([^"]+)"|'([^']+)'|([^\s"'=:#!}][^\s"'}]*))\s*(?:[}#!].*)?$"#,
            r#"|["'/]\s*auth_pass\s+([^\s"'/=:][^\s"']*?)/?["'])"#
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.juniper.encoded-secret",
        "password",
        "A Juniper $9$ secret (reversible encoding of the plain password).",
        &["$9$"],
        // A Cisco type 9 hash also starts with `$9$` but has another `$` after its salt; its own rule reports it.
        r#"(\$9\$[A-Za-z0-9./-]{6,})(?:[^A-Za-z0-9./$-]|$)"#,
        Check::None,
    ),
    line(
        "text.secret.juniper.encrypted-password",
        "password-hash",
        "The password hash of a Juniper encrypted-password statement (also in the XML output).",
        &["encrypted-password"],
        r#"(?i)\bencrypted-password(?:\s+(?:"([^"]+)"|(\$[^\s";]+))|>([^<]+)<)"#,
        Check::None,
    ),
    // --- SQL and Redis ------------------------------------------------------------------------------------------
    line(
        "text.secret.sql.identified-by",
        "password",
        "The password or hash of IDENTIFIED BY in SQL (MySQL, MariaDB, ClickHouse, Oracle).",
        &["identified"],
        // "identified by" is also prose, so the words of the statement must stand before it on the line, or the line
        // must start with it (a statement over several lines). Exactly one account name may stand between, so
        // "the create user form is identified by 'x'" is prose. `*` and 40 hex digits is MySQL's stored hash; the
        // value starts after the `*`, because a value that starts with `*` counts as a mask.
        concat!(
            r#"(?i)(?:(?:\b(?:create (?:or replace )?|alter )(?:user|role)(?: if (?:not )?exists)?|\bgrant\s[^;]*?\sto|\bconnect to|,)\s*\S+(?:\s+on cluster \S+)?\s+|^\s*(?:->\s*|[0-9]+\s+)?)identified\s+"#,
            r#"(?:(?:(?:with|via)\s+\S+\s+(?:by|as|using)|by)\s+(?:password\s*\(?\s*|values\s+)?(?:'\*([0-9a-f]{40})'|"#,
            sql_string!(),
            // Oracle's unquoted password, followed by the end of the statement or its next clause.
            r#")|by\s+([a-z0-9_][^\s;"'`,()]*)(?:\s*(?:[;"'`]|$)|\s+(?:default|temporary|quota|account|profile|container|password|replace|using)\b))"#
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.sql.role-password",
        "password",
        "The password of CREATE / ALTER USER, ROLE or LOGIN … PASSWORD '…' in SQL (PostgreSQL, SQL Server).",
        &[
            "create user", "create role", "create group", "create login", "alter user", "alter role", "alter group", "alter login",
            "password '", "password = n'", "password=n'",
        ],
        concat!(
            r#"(?i)(?:\b(?:create|alter) (?:user|role|group|login)\b[^;]*?\spassword(?:\s*=\s*|\s+)"#,
            sql_string!(),
            // The clause alone on its line, in a statement over several lines.
            r#"|^\s*(?:with\s+)?(?:encrypted\s+)?password (?:= ?n)?'((?:[^'\\]|'')+)'\s*(?:[;,]|valid\b|$)|^\s*(?:with\s+)?password=n'((?:[^'\\]|'')+)')"#
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.sql.set-password",
        "password",
        "The password of SET PASSWORD FOR … = '…' or SET PASSWORD = PASSWORD('…') in MySQL and MariaDB.",
        &["set password"],
        // `SET PASSWORD = '…'` alone is an ordinary assignment and stays with `config.password`.
        concat!(
            r#"(?i)\bset password(?:\s+for\s[^=;]*=\s*(?:(?:old_)?password\s*\(\s*)?|\s*=\s*(?:old_)?password\s*\(\s*)(?:'\*([0-9a-f]{40})'|"#,
            sql_string!(),
            ")"
        ),
        Check::AdminLiteral,
    ),
    line(
        "text.secret.redis.password",
        "password",
        "The password of Redis: requirepass or masterauth in redis.conf, in CONFIG SET or as a server option, and auth-pass of Sentinel.",
        &["requirepass", "masterauth", "auth-pass"],
        // In a file the directive starts the line and takes one argument that ends it, so `grep requirepass redis.conf`
        // and "requirepass is not set" do not match. The last form is a line written by `echo '…'` or `sed 's/…/…/'`.
        concat!(
            r#"(?i)(?:^"#, grep_prefix!(), r#"\s*(?:requirepass|masterauth)\s+(?:"([^"]+)"|'([^']+)'|([^\s"']+))\s*$"#,
            r#"|\bconfig\s+set\s+(?:requirepass|masterauth)\s+(?:\\?"([^"\\]+)\\?"|'([^']+)'|([^\s"';|&)]+)(?:\s*$|\s*["';|&)>]))"#,
            r#"|\s--(?:requirepass|masterauth)(?:\s+|=)(?:"([^"]+)"|'([^']+)'|([^\s"'-][^\s"']*))"#,
            r#"|["'/](?:requirepass|masterauth)\s+([^\s"'/][^\s"']*?)/?["']"#,
            // The answer of CONFIG GET as a map (RESP3): `1# "requirepass" => "…"`.
            r#"|"(?:requirepass|masterauth)"\s*=>\s*"((?:[^"\\]|\\.)+)""#,
            // Sentinel: `sentinel auth-pass <master> <password>` in its file, `SENTINEL SET <master> … auth-pass <password>`.
            r#"|(?:^"#, grep_prefix!(), r#"\s*|["'/])sentinel\s+auth-pass\s+[^\s"']+\s+(?:"([^"]+)"|'([^']+)'|([^\s"']+?))(?:\s*$|/?["'])"#,
            r#"|\bsentinel\s+set\s+\S+\s+(?:[^\n]*?\s)?auth-pass\s+(?:\\?"([^"\\]+)\\?"|'([^']+)'|([^\s"';|&)]+)))"#
        ),
        Check::AdminLiteral,
    ),
    with_check(
        block(
            "text.secret.redis.config-get",
            "password",
            "The password in the answer of Redis to CONFIG GET requirepass or masterauth, on the line after the name.",
            &["requirepass", "masterauth"],
            true,
            // In a terminal `1) "requirepass"` and `2) "…"`, in a pipe the bare name and the bare value. The value of the
            // bare form is the only word of its line; the check drops a shell or Redis prompt and the name itself (the
            // first line of the answer, behind the command that ends with the same word).
            r#"(?im)\A(?:requirepass|masterauth)(?:"[ \t\r]*\n[ \t]*[0-9]+\)[ \t]*"((?:[^"\\\n]|\\[^\n])+)"|[ \t\r]*\n([^\s"]+)[ \t\r]*$)"#,
        ),
        Check::RedisAnswer,
    ),
    // --- Windows ------------------------------------------------------------------------------------------------
    block(
        "text.secret.windows.unattend",
        "password",
        "A password in a Windows unattend / autounattend.xml answer file (Password, AdministratorPassword).",
        &["<password>", "<administratorpassword>"],
        false,
        r#"(?i)\A<(?:Administrator)?Password>(?:\s*<Value>([^<]*)</Value>|([^<]*)</Password>)"#,
    ),
    line(
        "text.secret.windows.net-use",
        "password",
        "The password argument of net use … /user:… (scripts, doskey history).",
        &["net use", "net.exe use"],
        r#"(?i)\bnet(?:\.exe)? use [^\n|]*?/u(?:ser)?:\S+\s+(?:"([^"]+)"|([^\s/*"][^\s]*))"#,
        // As for `net user`: `$cred.Password` and the words of a sentence are no password.
        Check::PowerShellLiteral,
    ),
    line(
        "text.secret.windows.net-use-share",
        "password",
        "The password argument of net use behind the share: net use [Z:] \\\\server\\share <password> /user:….",
        &["net use", "net  use", "net.exe use"],
        // The next word that is no option. Not one expression with the rule above: the search for `/user:` in the rest of the
        // line would start again behind every match of this form.
        concat!(
            r#"(?i)\bnet(?:\.exe)? {1,2}use\s+(?:(?:[a-z]:|\*)\s+)?(?:"\\\\[^"\n]+"|'\\\\[^'\n]+'|\\\\[^\s"']+)"#,
            r#"(?:\s+/[^\s"]+)*\s+(?:"([^"]+)"|'([^']+)'|([^\s/*"'|&;<>()][^\s"'|&;<>]*))"#
        ),
        Check::PowerShellLiteral,
    ),
    line(
        "text.secret.windows.net-user",
        "password",
        "The password argument of net user <name> <password>.",
        &["net user", "net  user", "net.exe user", "net1 user"],
        // net.exe takes options (`/add`, `/domain`, `/comment:"…"`) in any place, also before the name and the password.
        // `|`, `&`, `>` and `<` end the command.
        r#"(?i)\bnet1?(?:\.exe)? {1,2}user(?:\s+/[a-z]+(?::(?:"[^"]*"|[^\s"]*))?)*\s+(?:"[^"]+"|[^\s/"|&<>][^\s"|&<>]*)(?:\s+/[a-z]+(?::(?:"[^"]*"|[^\s"]*))?)*\s+(?:"([^"]+)"|([^\s/*"|&<>][^\s]*))"#,
        Check::PowerShellLiteral,
    ),
    line(
        "text.secret.windows.secure-string",
        "password",
        "The plain-text literal of PowerShell's ConvertTo-SecureString … -AsPlainText.",
        &["convertto-securestring"],
        // The literal before -AsPlainText, after it, or piped in; parameter names may be shortened (`-AsPlain`). Without
        // -AsPlainText the string is already encrypted for one user and machine. A bare word counts only where
        // PowerShell takes it as the string.
        concat!(
            r#"(?i)(?:convertto-securestring(?:\s+-f[a-z]*)?(?:\s+-s[a-z]*(?::\s*|\s+)|\s+)(?:'((?:[^']|'')+)'|"((?:[^"`]|`.|"")+)"|\\"([^"\\]+)\\"|([^\s"'$(@{|;,&<>`\\-][^\s"'|;,)]*))(?:\s+-f[a-z]*)?\s+-asp[a-z]*"#,
            r#"|convertto-securestring(?:\s+-f[a-z]*)?\s+-asp[a-z]*(?::\$true)?(?:\s+-f[a-z]*)?(?:(?:\s+-s[a-z]*(?::\s*|\s+)|\s+)(?:'((?:[^']|'')+)'|"((?:[^"`]|`.|"")+)")|\s+-s[a-z]*(?::\s*|\s+)([^\s"'$(@{|;,&<>`-][^\s"'|;,)]*))"#,
            r#"|(?:'((?:[^']|'')+)'|"((?:[^"`]|`.|"")+)")\s*\|\s*convertto-securestring(?:\s+-f[a-z]*)?\s+-asp)"#
        ),
        Check::PowerShellLiteral,
    ),
    line(
        "text.secret.windows.cmdkey",
        "password",
        "The /pass: password of cmdkey (Windows Credential Manager).",
        &["cmdkey"],
        r#"(?i)\bcmdkey(?:\.exe)?["']?\s[^\n|]*?[/-]p(?:ass)?:(?:"([^"]+)"|'([^']+)'|([^\s"'|&;]+))"#,
        Check::PowerShellLiteral,
    ),
    line(
        "text.secret.windows.set-password",
        "password",
        "The literal password in a call of SetPassword (ADSI) or of the constructor NetworkCredential (.NET).",
        &["setpassword", "networkcredential"],
        concat!(
            r#"(?i)(?:\.setpassword\(\s*(?:'([^']+)'|"([^"$]+)")\s*\)|["']setpassword["']\s*,\s*@?\(?\s*(?:'([^']+)'|"([^"$]+)")"#,
            r#"|\bnetworkcredential(?:\(|\s*-argumentlist\s+|\]::new\()\s*(?:'[^']*'|"[^"]*"|[^\s,"'()]+)\s*,\s*(?:'([^']+)'|"([^"$]+)"))"#
        ),
        Check::PowerShellLiteral,
    ),
    // --- Command lines seen in output (ps, history, scripts, crontab) ------------------------------------------
    line(
        "text.secret.cmdline.sshpass",
        "password",
        "The -p password of sshpass.",
        &["sshpass"],
        r#"\bsshpass\s+-p\s*(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))"#,
        Check::None,
    ),
    line(
        "text.secret.cmdline.mysql",
        "password",
        "The -p<password> option of mysql, mysqldump, mysqladmin, mariadb and their other tools.",
        &["mysql", "mariadb"],
        r#"(?:^|[\s;&|(/\\"'])(?:mysql(?:dump|admin|check|import|show|binlog|slap|pump)?|mariadb(?:-(?:dump|admin|check|import|show|binlog|slap))?)(?:\.exe)?["']?\s(?:[^\n]*?\s)?-p(?:"([^"]+)"|'([^']+)'|([^\s"']+))"#,
        Check::None,
    ),
    line(
        "text.secret.cmdline.curl-user",
        "password",
        "The password of curl -u / --user user:password, also for a proxy (-U, --proxy-user).",
        &["curl"],
        // The short option may stand behind others that take no value (`-sku`), and its value right behind it.
        r#"\bcurl(?:\.exe)?["']?\s(?:[^\n]*?\s)?(?:-[sSkLvfiIgGjJlnNOqRa#0-6]*[uU]\s*=?|--(?:proxy-)?user(?:\s+|=))(?:"[^\s:"']*:([^"]+)"|'[^\s:"']*:([^']+)'|[^\s:"']*:([^\s"']+))"#,
        Check::None,
    ),
    line(
        "text.secret.cmdline.password-option",
        "password",
        "The value of a --password / -Password / --db-password option, -pw (PuTTY tools) or openssl -passin pass:.",
        &["password", "passwd", "passphrase", "-pw", "pass:"],
        r#"(?i)(?:(?:^|\s)--?(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase)(?:=|\s+)(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))|(?:^|\s)-pw\s+(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))|-pass(?:in|out)?\s+pass:([^\s"']+))"#,
        Check::OptionPassword,
    ),
    line(
        "text.secret.cmdline.token-option",
        "token",
        "The value of a --token, --api-key, --client-secret, --secret-key or --access-key option.",
        &["token", "key", "secret"],
        r#"(?i)(?:^|\s)--?(?:[a-z0-9]+[-_])*(?:token|api[-_]?key|secret[-_]?key|access[-_]?key|client[-_]?secret|auth[-_]?key)(?:=|\s+)(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))"#,
        Check::ConfigReference,
    ),
    words(
        "text.secret.cmdline.stdin-password",
        "A password written on the command line and given to a program on its standard input (echo … | sudo -S, chpasswd, passwd --stdin, docker login --password-stdin).",
        // The programs that write it, the here-string, and the two readers behind a bare literal of PowerShell.
        &["echo", "printf", "write-output", "yes", "<<<", "stdin", "sudo"],
        crate::cmdline::Form::Input,
    ),
    words(
        "text.secret.cmdline.program-password",
        "A password in an option or argument of a program that its name does not give away (openssl -k, ldapsearch -w, htpasswd -b, psexec -p, schtasks /rp).",
        crate::cmdline::NAMES,
        crate::cmdline::Form::Argument,
    ),
    line(
        "text.secret.cmdline.expect-send",
        "password",
        "The password an expect script sends after the prompt for it, on one line.",
        &["assword", "assphrase"],
        r#"(?i)ass(?:word|phrase)[^\n]{0,60}?\bsend(?:\s+--)?\s+\\?["{]([^"${}\[\]\\]+)\\{1,2}[rn]"#,
        Check::AdminLiteral,
    ),
    line(
        "text.secret.config.directory-password",
        "password",
        "The password of a directive bindpw or rootpw (LDAP clients, slapd.conf, kickstart files).",
        &["bindpw", "rootpw"],
        concat!(
            r#"(?i)^"#, grep_prefix!(),
            r#"[+-]?\s*(?:bindpw|rootpw)\s+(?:--(?:plaintext|iscrypted)\s+)?(?:"([^"]+)"|'([^']+)'|([^\s"'=:#-][^\s"']*))\s*(?:#.*)?$"#
        ),
        Check::AdminLiteral,
    ),
    with_check(
        block(
            "text.secret.config.named-value",
            "password",
            "A password or token in a pair of a name and a value, on one line or two (env of a container, <add key=… value=…>, <property>).",
            &["name:", "name\":", "name=", "name>", "key:", "key\":", "key=", "key>"],
            true,
            // The name is limited: a text of nothing but names would be read to its end from each of them.
            concat!(
                r#"(?i)\A(?:name|key)["']?\s*[:=>]\s*["']?(?:[a-z0-9_.:-]{0,100}(?:password|passwd|passphrase|pwd|[_.-]pass|(?-i:[a-z0-9]Pass)|secret|token|credentials?"#,
                r#"|(?:api|access|secret|private|auth|encryption|signing|master)[_.-]?key)|pass)"#,
                r#"(?:["']?(?:[ \t]*,|[ \t]*</(?:name|key)>|[ \t\r]*\n|[ \t])\s*(?:[+-][ \t]*)?["'<]?value["']?\s*[:=>]\s*"#,
                r#"(?:"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)'|([^\s"'<>,}][^\s"',}<]*))|["']\s*>([^<\s][^<\n]{0,1024})</)"#
            ),
        ),
        Check::ConfigPassword,
    ),
    // --- Generic assignments (last: specific formats above win an overlap) -------------------------------------
    with_comma(line(
        "text.secret.config.password",
        "password",
        "A password assigned in a configuration file, environment, YAML, JSON, PHP or INI (password=…, DB_PASS: …).",
        &["pass", "pwd", "bindpw", "rootpw", "authtok"],
        // `PWD` and `OLDPWD` alone are directories (`validate.rs` also reads the value behind the longer names).
        concat!(
            "(?i)",
            assignment_start!(),
            r#"(?:[a-z0-9_.-]*(?:password|passwd|passphrase|[_.-]pass|[_.-]pwd|(?-i:[a-z0-9]P(?:wd|ass))|authtok)|pass|sshpass|bindpw|rootpw)"#,
            assignment_value!(),
            ")"
        ),
        Check::ConfigPassword,
    )),
    with_comma(line(
        "text.secret.config.secret",
        "secret",
        "A secret assigned in configuration (secret_key=…, client_secret: …, private_key=…, client-key-data: …).",
        &["secret", "private_key", "private-key", "privatekey", "signing", "encryption", "master", "key-data", "key_data", "keydata", "credential"],
        concat!(
            "(?i)",
            assignment_start!(),
            r#"(?:[a-z0-9_.-]*(?:secret|secret[_-]?key|secret[_-]?key[_-]?base|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|client[_-]?key[_-]?data|credentials?))"#,
            assignment_value!(),
            ")"
        ),
        Check::ConfigReference,
    )),
    with_comma(line(
        "text.secret.config.token",
        "token",
        "A token or API key assigned in configuration (TOKEN=…, api_key: …, _authToken=…, X-Auth-Token: …).",
        &["token", "apikey", "api_key", "api-key", "access_key", "accesskey", "access-key", "auth_key", "authkey", "auth-key"],
        concat!(
            "(?i)",
            // `pkcs11:…;token=NAME` names a token device; the whole prefix goes to `k`, so that the check sees it.
            assignment_start!(),
            r#"(?:pkcs11:[^\s"'?]*?\btoken|[a-z0-9_.-]*(?:token|api[_-]?key|access[_-]?key|auth[_-]?key))"#,
            assignment_value!(),
            ")"
        ),
        Check::ConfigReference,
    )),
    with_min(
        line(
            "text.secret.keyword.high-entropy",
            "token",
            "A random-looking string of 20 or more characters right after a credential keyword (never entropy alone).",
            &["pass", "secret", "token", "key", "credential"],
            // The check looks at the first run (`k`) alone; parts joined to it (`<id>:<secret>`) are hidden with it. Not
            // `@` and `&`: behind them stand the host of a URL and the next parameter of a query.
            r#"(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|auth[_-]?key|credentials?)[a-z0-9_-]{0,20}["']?(?:\s*[:=]\s*|\s+)["']?((?P<k>[A-Za-z0-9+/_.~=-]{20,})(?:[:|%$!]+[A-Za-z0-9+/_.~=-]+)*)"#,
            Check::Entropy,
        ),
        20,
    ),
];
