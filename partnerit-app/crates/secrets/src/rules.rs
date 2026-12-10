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
//! - The **Kubernetes** rule is code (`k8s.rs`): it needs the structure of the YAML or JSON document.
//!
//! The secret is the first participating capture group whose name is not `k`; a rule without groups hides its whole
//! match. A group named `k` captures the key of an assignment for the rule's check. Only the value is hidden: the
//! key of an assignment, the user of a URL and the public prefix of a vendor token (`ghp_`, `xoxb-`, `sk_live_`)
//! stay readable, which says no more than the marker's type. When a generic rule also covers the prefix (for example
//! `GITHUB_TOKEN=ghp_…`), the merged hit is the union and hides the prefix too.

/// How a rule finds its matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    /// One line at a time, on the lines that contain a trigger (or every line when there are no triggers).
    Line,
    /// Anchored at a trigger, may span lines. `word_start`: the trigger must not follow a letter, digit or `_`.
    Block { word_start: bool },
    /// The structural rule for Kubernetes `Secret` objects.
    Kubernetes,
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
    /// High entropy (see `validate::high_entropy`).
    Entropy,
    /// A password assignment: not an `nsswitch.conf` source (`passwd: files`).
    ConfigPassword,
    /// A secret or token assignment: not a file path, and not a key that names another object (`existingSecret`).
    ConfigReference,
    /// A `.pgpass` password: not the tail of a colon-separated hex fingerprint (`AB:12:CD:…`, a public value).
    Pgpass,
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
    /// All rules, in priority order.
    pub fn all() -> &'static [Rule] {
        RULES
    }

    /// The rule with this identifier.
    pub fn by_id(id: &str) -> Option<&'static Rule> {
        RULES.iter().find(|r| r.id == id)
    }

    /// Stable identifier, `text.secret.<kind>.<variant>`. Safe to log: it never contains matched text.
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

const fn with_comma(mut r: Rule) -> Rule {
    r.trim_comma = true;
    r
}

/// The value part of an assignment, shared by the `config.*` rules. After `=`, `:=` or `=>`: a quoted value or a
/// bare value up to whitespace, a quote or `;`. After `:` (YAML, JSON, HTTP headers): a quoted value, or a bare value
/// that is the only word left on the line (an optional `#` comment after it), so that prose such as
/// `passwd: all authentication tokens updated successfully` is not taken for an assignment.
macro_rules! assignment_value {
    () => {
        r#"["']?\s*(?:(?::=|=>|=)\s*(?:"([^"]*)"|'([^']*)'|([^\s"';]+))|:\s*(?:"([^"]*)"|'([^']*)'|([^\s"';]+)\s*(?:#.*)?$))"#
    };
}

/// What may stand right before the key of an assignment: start of line, whitespace, a quote, `{ , ; ( [ $ = :`.
/// Not `?`, `&`, `/`, `.` or `-`: query strings and command-line options have their own rules.
macro_rules! key_boundary {
    () => {
        r#"(?:^|[\s"'{,;(\[$=:])"#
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
        // lines and lines of base64 only, each to its end of line, so text after the key is not swallowed.
        r#"(?m)\A-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:(?:[^-]|-[^-])*-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|(?:\r?\n[A-Za-z][A-Za-z-]*: [^\n]*$|\r?\n[ \t\r]*$|\r?\n[A-Za-z0-9+/=]+[ \t\r]*$|\\r?\\n[A-Za-z0-9+/=]*)*)"#,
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
        r#"\bgh[pousr]_([A-Za-z0-9]{36,255})\b"#,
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
        r#"\b(?:glpat|glptt|gldt|glrt|glcbt|glft)-([A-Za-z0-9_-]{20,255})"#,
        Check::None,
    ),
    line(
        "text.secret.slack.token",
        "slack-token",
        "A Slack bot, user, app or refresh token (xox…).",
        &["xoxa-", "xoxb-", "xoxe-", "xoxp-", "xoxr-", "xoxs-"],
        r#"\bxox[abeprs]-([A-Za-z0-9-]{10,255})"#,
        Check::None,
    ),
    line(
        "text.secret.slack.webhook",
        "slack-webhook",
        "The secret path of a Slack incoming webhook URL.",
        &["hooks.slack.com/"],
        r#"hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9/_-]{20,})"#,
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
        r#"(?i)\bauthorization\s*:\s*basic\s+([A-Za-z0-9+/]{4,}={0,2})"#,
        Check::None,
    ),
    with_min(
        line(
            "text.secret.http.bearer",
            "bearer-token",
            "A Bearer token (HTTP header, curl argument, log line).",
            &["bearer"],
            r#"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{12,}=*)"#,
            Check::LetterAndDigit,
        ),
        12,
    ),
    // --- Connection strings and URLs ----------------------------------------------------------------------------
    line(
        "text.secret.url.password",
        "password",
        "The password of a URL with credentials (scheme://user:password@host).",
        &["://"],
        r#"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/?#@"'<>]+:([^\s/?#@"'<>]+)@"#,
        Check::None,
    ),
    line(
        "text.secret.connection-string.password",
        "password",
        "Password= or Pwd= of an ADO.NET, ODBC or JDBC connection string.",
        &["password", "pwd"],
        r#"(?i)(?:;\s*(?:pwd|password)\s*=\s*(?:(\{[^}]*\})|"([^"]*)"|'([^']*)'|([^;"'{\s][^;"']*))|(?:^|[\s"'])(?:pwd|password)\s*=\s*(?:(\{[^}]*\})|"([^"]*)"|'([^']*)'|([^;"'{\s][^;"'\s]*))\s*;)"#,
        // Not a path: sudo's journal lines read `TTY=pts/0 ; PWD=/home/user ; USER=root`.
        Check::ConfigReference,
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
        r#"\A(?:machine[ \t]+\S+|default)(?:\s+(?:login|account|port)[ \t]+\S+)*\s+password[ \t]+(\S+)"#,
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
        r#"^[A-Za-z_][A-Za-z0-9_.-]*\$?:(\$(?:1|2[abxy]|5|6|7|y|gy|sha1|md5|apr1|argon2(?:id|i|d))\$[^:\s]+)(?::|\s*$)"#,
        Check::None,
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
        Check::None,
    ),
    line(
        "text.secret.windows.net-user",
        "password",
        "The password argument of net user <name> <password>.",
        &["net user", "net.exe user"],
        r#"(?i)\bnet(?:\.exe)? user\s+(?:"[^"]+"|[^\s/"]+)\s+(?:"([^"]+)"|([^\s/*"][^\s]*))"#,
        Check::None,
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
        "The -p<password> option of mysql, mysqldump, mysqladmin or mariadb.",
        &["mysql", "mariadb"],
        r#"(?:^|[\s;&|(/])(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\s(?:[^\n]*?\s)?-p(?:"([^"]+)"|'([^']+)'|([^\s"']+))"#,
        Check::None,
    ),
    line(
        "text.secret.cmdline.curl-user",
        "password",
        "The password of curl -u / --user user:password.",
        &["curl"],
        r#"\bcurl\s[^\n]*?(?:-u|--user)(?:\s+|=)["']?[^\s:"']+:([^\s"']+)"#,
        Check::None,
    ),
    line(
        "text.secret.cmdline.password-option",
        "password",
        "The value of a --password / -Password / --db-password option, -pw (PuTTY tools) or openssl -passin pass:.",
        &["password", "passwd", "passphrase", "-pw", "pass:"],
        r#"(?i)(?:(?:^|\s)--?(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase)(?:=|\s+)(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))|(?:^|\s)-pw\s+(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))|-pass(?:in|out)?\s+pass:([^\s"']+))"#,
        Check::None,
    ),
    line(
        "text.secret.cmdline.token-option",
        "token",
        "The value of a --token, --api-key, --client-secret, --secret-key or --access-key option.",
        &["token", "key", "secret"],
        r#"(?i)(?:^|\s)--?(?:[a-z0-9]+[-_])*(?:token|api[-_]?key|secret[-_]?key|access[-_]?key|client[-_]?secret|auth[-_]?key)(?:=|\s+)(?:"([^"]*)"|'([^']*)'|([^\s"'-][^\s"']*))"#,
        Check::ConfigReference,
    ),
    // --- Generic assignments (last: specific formats above win an overlap) -------------------------------------
    with_comma(line(
        "text.secret.config.password",
        "password",
        "A password assigned in a configuration file, environment, YAML, JSON, PHP or INI (password=…, DB_PASS: …).",
        &["pass"],
        concat!(
            "(?i)",
            key_boundary!(),
            r#"(?P<k>[a-z0-9_.-]*(?:password|passwd|passphrase|[_.-]pass)|pass)"#,
            assignment_value!()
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
            key_boundary!(),
            r#"(?P<k>[a-z0-9_.-]*(?:secret|secret[_-]?key|secret[_-]?key[_-]?base|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|client[_-]?key[_-]?data|credentials?))"#,
            assignment_value!()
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
            key_boundary!(),
            r#"(?P<k>[a-z0-9_.-]*(?:token|api[_-]?key|access[_-]?key|auth[_-]?key))"#,
            assignment_value!()
        ),
        Check::ConfigReference,
    )),
    with_min(
        line(
            "text.secret.keyword.high-entropy",
            "token",
            "A random-looking string of 20 or more characters right after a credential keyword (never entropy alone).",
            &["pass", "secret", "token", "key", "credential"],
            r#"(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|auth[_-]?key|credentials?)[a-z0-9_-]{0,20}["']?(?:\s*[:=]\s*|\s+)["']?([A-Za-z0-9+/_.~=-]{20,})"#,
            Check::Entropy,
        ),
        20,
    ),
];
