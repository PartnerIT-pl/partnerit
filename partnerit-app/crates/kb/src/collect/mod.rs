//! Collectors as data: the table of read-only commands per platform, the plan of what to run, and the parsers
//! from raw output to facts. The library runs nothing; the caller sends each planned command through the guarded
//! channel (SSH or RDP session, visible in the terminal and in the audit log) and hands the output to
//! [`parse`] or to [`crate::Kb::record_run`].
//!
//! Rules every command follows (the guard test `tests/collectors_guard.rs` checks the first three with the same
//! classification the SSH and RDP tools use):
//! - read-only: no command writes, changes a setting, starts or stops anything;
//! - no secret on the command line, and no read of a file that usually holds credentials (the `partnerit-secrets`
//!   credential-file list: private keys, `.env`, `/etc/shadow`, `master.passwd`, `.netrc`, `.pgpass`, cloud and
//!   kube configs, keyrings);
//! - nothing that prints environment variables, full process command lines, shell history, crontabs or key
//!   material. Where a useful source can hold secrets, only its safe part is read: the program name of a listening
//!   process (`/proc/<pid>/comm`, `sockstat`'s command column, `Get-Process`' name), never its arguments; unit and
//!   service names, never their definitions (which can hold connection strings); counts of accounts and of the
//!   members of administrator groups, never the names; container names, images and states, never `inspect` (which
//!   prints environment variables);
//! - POSIX commands print sections headed `== <name>` and end with `== end`, so a cut or interrupted output is
//!   recognised; PowerShell commands print one JSON document (`ConvertTo-Json`).
//!
//! A run is *complete* when the exit code is 0 (or unknown), the output is below the collector's bound, the end
//! mark (or valid JSON) is there, and the parser found nothing that makes the output untrustworthy (for example
//! "permission denied" from the container tool). Only a complete run marks keys gone ([`crate::Kb::record_run`]).

mod access;
mod freebsd;
pub mod aws;
pub mod azure;
pub mod gcp;
pub mod kubernetes;
mod linux;
mod util;
mod windows;
pub use windows::{SSH_HOST_KEYS_KEY, SSH_HOST_KEYS_COLLECTOR};

use std::sync::OnceLock;

use partnerit_secrets::{RedactionContext, SecretFormat};
use serde::{Deserialize, Serialize};

use crate::model::{Confidence, Value};

/// The operating system family a collector is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    Freebsd,
    Windows,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::Freebsd => "freebsd",
            Platform::Windows => "windows",
        }
    }

    /// The shell the commands of this platform are written for.
    pub fn shell(self) -> Shell {
        match self {
            Platform::Windows => Shell::PowerShell,
            _ => Shell::Posix,
        }
    }
}

/// The language of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Shell {
    /// A POSIX shell (`sh`, `bash`); one line.
    Posix,
    /// PowerShell 5.1 or later; one line.
    PowerShell,
}

/// One collector definition.
pub struct Collector {
    /// `<platform>.<topic>`, stable: facts carry it.
    pub id: &'static str,
    pub platform: Platform,
    /// One English sentence for the user: what the collector reads.
    pub purpose: &'static str,
    /// The exact command, one line.
    pub command: String,
    /// Needs root (Linux, FreeBSD) or an elevated administrator (Windows) to give a useful answer. Skipped by
    /// [`plan`] unless the caller says such rights are available.
    pub privileged: bool,
    pub timeout_secs: u32,
    /// Output above this many bytes is cut by the caller; a cut output is not complete.
    pub max_output_bytes: usize,
    pub(crate) parser: fn(&str, &mut Out),
}

impl std::fmt::Debug for Collector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Collector").field("id", &self.id).field("platform", &self.platform).finish_non_exhaustive()
    }
}

/// A command to run, as [`plan`] gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorCommand {
    pub collector: String,
    pub platform: Platform,
    pub shell: Shell,
    pub purpose: String,
    pub command: String,
    pub privileged: bool,
    pub timeout_secs: u32,
    pub max_output_bytes: usize,
}

/// What [`plan`] takes into account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanOptions {
    /// The session has root (or an elevated administrator): privileged collectors are included.
    pub privileged: bool,
    /// Collector identifiers switched off for the system (by the user); unknown identifiers are ignored.
    pub disabled: Vec<String>,
}

/// One fact as a parser gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedFact {
    pub key: String,
    pub value: Value,
    pub confidence: Confidence,
}

/// A part of the output that gave no fact, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unparsed {
    /// The section or field (`== df`, `disks`), never the raw output.
    pub part: String,
    pub reason: String,
}

/// A secret the detector found in an output or a value. What is serialised is the rule and the fact key, never the text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHit {
    /// `partnerit-secrets` rule identifier (`text.secret.…`).
    pub rule: String,
    /// The type in the marker (`token`, `password`, …).
    pub kind: String,
    /// The fact whose value carried it, when the secret landed in one.
    pub key: Option<String>,
    /// Whether the value can be a real token of its type.
    #[serde(default)]
    pub format: SecretFormat,
    /// What a person can be shown of it, for the incident; in memory only.
    #[serde(skip)]
    pub shown: Option<partnerit_secrets::Shown>,
}

impl SecretHit {
    pub(crate) fn of(hit: &partnerit_secrets::RedactedHit, key: Option<String>) -> SecretHit {
        SecretHit { rule: hit.rule.id().into(), kind: hit.rule.kind().into(), key, format: hit.format, shown: hit.shown.clone() }
    }
}

/// What [`parse`] gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseResult {
    pub collector: String,
    /// Values are already redacted: a secret is replaced by its `[REDACTED:<type>:<n>]` marker.
    pub facts: Vec<ParsedFact>,
    pub unparsed: Vec<Unparsed>,
    /// See the module documentation.
    pub complete: bool,
    pub secrets: Vec<SecretHit>,
}

/// The parser's output while it works.
#[derive(Default)]
pub(crate) struct Out {
    facts: Vec<ParsedFact>,
    unparsed: Vec<Unparsed>,
    incomplete: Option<String>,
}

impl Out {
    pub(crate) fn read(&mut self, key: impl Into<String>, value: Value) {
        self.push(key.into(), value, Confidence::Read);
    }

    pub(crate) fn unsure(&mut self, key: impl Into<String>, value: Value) {
        self.push(key.into(), value, Confidence::ToConfirm);
    }

    fn push(&mut self, key: String, value: Value, confidence: Confidence) {
        let empty = match &value {
            Value::Text(s) => s.trim().is_empty(),
            Value::List(l) => l.is_empty(),
            _ => false,
        };
        if !empty && !key.is_empty() {
            self.facts.push(ParsedFact { key, value, confidence });
        }
    }

    pub(crate) fn unparsed(&mut self, part: impl Into<String>, reason: impl Into<String>) {
        self.unparsed.push(Unparsed { part: part.into(), reason: reason.into() });
    }

    /// The output cannot be trusted to be whole: no key of this run is marked gone.
    pub(crate) fn incomplete(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if self.incomplete.is_none() {
            self.incomplete = Some(reason.clone());
        }
        self.unparsed("(output)", reason);
    }
}

/// The read-only PowerShell probe run before the Windows collectors: prints `True` when the session's account runs
/// with an administrator's rights (the privileged collectors need them), `False` otherwise. Windows has no `uname`; the
/// platform of an RDP session is Windows by its protocol.
pub const WINDOWS_ADMIN_PROBE: &str = "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)";

/// All collector definitions.
pub fn collectors() -> &'static [Collector] {
    static TABLE: OnceLock<Vec<Collector>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = linux::collectors();
        t.extend(freebsd::collectors());
        t.extend(windows::collectors());
        t
    })
}

/// The definition with this identifier.
pub fn collector(id: &str) -> Option<&'static Collector> {
    collectors().iter().find(|c| c.id == id)
}

/// The collector of a cloud account, of any provider.
pub fn account_collector(id: &str) -> Option<&'static aws::AccountCollector> {
    aws::account_collector(id).or_else(|| azure::account_collector(id)).or_else(|| gcp::account_collector(id))
}

/// The identifier and the command of a collector of a host or of a cluster, as facts and runs carry them.
pub(crate) fn definition(id: &str) -> Option<(&'static str, &'static str)> {
    collector(id).map(|c| (c.id, c.command.as_str())).or_else(|| kubernetes::cluster_collector(id).map(|c| (c.id, c.command)))
        .or_else(|| account_collector(id).map(|c| (c.id, c.command)))
}

/// The commands to run on a host of `platform`, in table order: privileged collectors only with
/// `options.privileged`, and none of `options.disabled`.
pub fn plan(platform: Platform, options: &PlanOptions) -> Vec<CollectorCommand> {
    collectors()
        .iter()
        .filter(|c| c.platform == platform && (options.privileged || !c.privileged) && !options.disabled.iter().any(|d| d == c.id))
        .map(|c| CollectorCommand {
            collector: c.id.to_string(),
            platform: c.platform,
            shell: c.platform.shell(),
            purpose: c.purpose.to_string(),
            command: c.command.clone(),
            privileged: c.privileged,
            timeout_secs: c.timeout_secs,
            max_output_bytes: c.max_output_bytes,
        })
        .collect()
}

/// Turns the raw output of a collector into facts. Never panics: an unknown collector, an empty, cut, binary or
/// unexpected output gives fewer facts (possibly none), `to_confirm` facts where the meaning is unsure, and the
/// reasons in `unparsed`.
///
/// The output passes the secret detector first (a fresh redaction context per output, so the same output gives
/// the same markers); the parser sees only the redacted text, and every hit is returned with the key of the fact
/// it landed in.
pub fn parse(collector_id: &str, output: &str, exit_code: Option<i32>) -> ParseResult {
    let Some(c) = collector(collector_id) else {
        return ParseResult {
            collector: collector_id.chars().take(80).collect(),
            facts: Vec::new(),
            unparsed: vec![Unparsed { part: "(collector)".into(), reason: "unknown collector".into() }],
            complete: false,
            secrets: Vec::new(),
        };
    };
    let redaction = RedactionContext::new().redact(output);
    let text = util::normalize(&redaction.text);
    let mut out = Out::default();
    if output.len() >= c.max_output_bytes {
        out.incomplete(format!("the output reached the bound of {} bytes and was probably cut", c.max_output_bytes));
    }
    if let Some(code) = exit_code.filter(|c| *c != 0) {
        out.incomplete(format!("the command ended with exit code {code}"));
    }
    if text.trim().is_empty() {
        out.incomplete("the output is empty");
    } else {
        (c.parser)(&text, &mut out);
    }
    let places = marker_places(&out.facts);
    let secrets = redaction.hits.iter().map(|hit| SecretHit::of(hit, places.get(hit.marker().as_str()).map(|k| k.to_string()))).collect();
    ParseResult { collector: c.id.to_string(), complete: out.incomplete.is_none(), facts: out.facts, unparsed: out.unparsed, secrets }
}

/// The key of the first fact with each marker of a secret, read in one pass: an output can hold thousands of both.
fn marker_places(facts: &[ParsedFact]) -> std::collections::HashMap<&str, &str> {
    const START: &str = "[REDACTED:";
    let mut out = std::collections::HashMap::new();
    for f in facts {
        let texts: &[String] = match &f.value {
            Value::Text(s) => std::slice::from_ref(s),
            Value::List(l) => l,
            _ => &[],
        };
        for text in texts {
            for (at, _) in text.match_indices(START) {
                if let Some(end) = text[at..].bytes().take(200).position(|b| b == b']') {
                    out.entry(&text[at..=at + end]).or_insert(f.key.as_str());
                }
            }
        }
    }
    out
}
