//! The incident of a command, or of typed text, in which the agent sent a secret.
//!
//! Since 2026-12-17 (owner's decision) a secret does not stop a command: it runs, waits for approval or is refused as it
//! would without the secret, and one incident says which. [`SecretCommand`] follows one tool call from before its checks to
//! its answer, so a call that ends early (no lease, a busy terminal) is recorded too: the model had the value before any
//! check. The call says [`SecretCommand::held`] and [`SecretCommand::ran`]; everything else is a refusal.
//!
//! One command is one incident. The call that repeats a held command, with its approval or while it waits, belongs to the
//! incident of the hold, and a secret of the command that a tool result shows again is not reported a second time
//! ([`CommandLog::known`]).

use partnerit_audit::{Reach, Reached};
use partnerit_identity::ConversationId;
use partnerit_secrets::{incident_id, redact_command, secret_note, CommandOutcome, CommandSecret, CommandShell, CorrelationKey, Detected, Occurrence, Route, Where, Who};
use serde_json::{json, Value};
use regex::Regex;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use crate::recent::Recent;
use crate::shield::{origin, subject, ShieldCtx, SinkSlot, ToolFail};

/// What a session remembers about the commands with a secret: keyed digests only.
#[derive(Default)]
pub struct CommandLog {
    /// Held commands.
    held: Mutex<Recent<CorrelationKey>>,
    /// The values that a command of the session reported already. Without their rules: another rule can find a value in a
    /// terminal's screen than the one that found it in the command.
    known: Mutex<Recent<CorrelationKey>>,
}

impl CommandLog {
    /// Whether a command with this value is an incident already.
    pub fn known(&self, key: &CorrelationKey) -> bool {
        self.known.lock().unwrap_or_else(|p| p.into_inner()).contains(key)
    }

    fn knows(&self, key: CorrelationKey) {
        self.known.lock().unwrap_or_else(|p| p.into_inner()).insert(key);
    }

    fn was_held(&self, key: &CorrelationKey) -> bool {
        self.held.lock().unwrap_or_else(|p| p.into_inner()).contains(key)
    }
}

/// What a session gives the incidents of its commands.
pub trait CommandCtx: ShieldCtx {
    fn command_log(&self) -> &CommandLog;
    fn correlation_of(&self, text: &str, range: Range<usize>) -> Option<CorrelationKey>;
    fn parties(&self, who: Option<&ConversationId>) -> (Who, Where);
}

/// The text a tool call sends.
pub struct Sent<'a> {
    /// `tmux_ssh_run`
    pub tool: &'a str,
    /// The argument: `command`, `text`, `keys`.
    pub field: &'a str,
    pub text: &'a str,
    /// The conversation that calls (the session's holder can be another one until the lease is taken).
    pub who: Option<&'a ConversationId>,
    /// The call carries an approval.
    pub approved: bool,
}

/// One call that sends a secret (module documentation).
pub struct SecretCommand<C: CommandCtx> {
    ctx: Arc<C>,
    sink: Arc<SinkSlot>,
    rule: String,
    /// Taken when it is recorded; `None` when the command's incident exists.
    incident: Mutex<Option<Detected>>,
    /// The digest of the whole text.
    whole: Option<CorrelationKey>,
    held: AtomicBool,
    /// Set by whoever sees the text leave ([`SecretCommand::sent_flag`]).
    sent: Arc<AtomicBool>,
}

impl<C: CommandCtx> SecretCommand<C> {
    /// `None` without a secret.
    pub fn watch(ctx: &Arc<C>, sink: &Arc<SinkSlot>, call: Sent<'_>, secret: Option<CommandSecret>) -> Option<SecretCommand<C>> {
        let secret = secret?;
        let whole = ctx.correlation_of(call.text, 0..call.text.len());
        let log = ctx.command_log();
        let same = call.approved && whole.as_ref().is_some_and(|k| log.was_held(k));
        for h in ctx.redact(call.text).hits {
            // Both records: the one of a session that reports each secret once, and the one for the results.
            let _ = ctx.first_report(h.rule.id(), &h.correlation);
            log.knows(h.correlation);
        }
        // What only the drivers' rules know.
        for m in redact_command(call.text, &[CommandShell::Posix, CommandShell::PowerShell]).secrets {
            if let Some(k) = ctx.correlation_of(call.text, m.original) {
                log.knows(k);
            }
        }
        let incident = (!same).then(|| detected(&**ctx, &call, &secret));
        Some(SecretCommand { ctx: ctx.clone(), sink: sink.clone(), rule: secret.rule, incident: Mutex::new(incident), whole, held: AtomicBool::new(false), sent: Arc::default() })
    }

    /// The whole command also stands somewhere in this form (base64), which a rule decodes and reports as one value.
    pub fn also_as(&self, form: &str) {
        if let Some(k) = self.ctx.correlation_of(form, 0..form.len()) {
            self.ctx.command_log().knows(k);
        }
    }

    /// For the hold of this command (`HoldSpec::incident`).
    pub fn incident_id(&self) -> Option<String> {
        self.incident.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|d| d.incident.id.clone())
    }

    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// The command waits for approval; `again`: it already did, and the first call made the incident.
    pub fn held(&self, again: bool) {
        self.held.store(true, Ordering::SeqCst);
        if let Some(k) = self.whole.clone() {
            let log = self.ctx.command_log();
            if again && log.was_held(&k) {
                *self.incident.lock().unwrap_or_else(|p| p.into_inner()) = None;
            } else {
                log.held.lock().unwrap_or_else(|p| p.into_inner()).insert(k);
            }
        }
    }

    /// The text was sent.
    pub fn ran(&self) {
        self.sent.store(true, Ordering::SeqCst);
    }

    /// The flag of [`SecretCommand::ran`], for an observer of the session's sends.
    pub fn sent_flag(&self) -> Arc<AtomicBool> {
        self.sent.clone()
    }

    /// Records the incident and adds the note for the agent to the call's result or error.
    pub fn answer<F: ToolFail>(this: Option<SecretCommand<C>>, mut r: Result<Value, F>) -> Result<Value, F> {
        let Some(this) = this else { return r };
        let note = secret_note(&this.rule);
        match &mut r {
            Ok(v) => match v.get_mut("notes").and_then(Value::as_array_mut) {
                Some(n) => n.push(json!(note)),
                None => v["notes"] = json!([note]),
            },
            Err(f) => {
                let (message, _) = f.parts_mut();
                message.push('\n');
                message.push_str(&note);
            }
        }
        r
    }
}

impl<C: CommandCtx> Drop for SecretCommand<C> {
    fn drop(&mut self) {
        let outcome = match (self.sent.load(Ordering::SeqCst), self.held.load(Ordering::SeqCst)) {
            (true, _) => CommandOutcome::Ran,
            (false, true) => CommandOutcome::Held,
            (false, false) => CommandOutcome::Refused,
        };
        if let Some(d) = self.incident.get_mut().unwrap_or_else(|p| p.into_inner()).take() {
            self.sink.record(d.with_outcome(outcome));
        }
    }
}

fn detected<C: CommandCtx + ?Sized>(ctx: &C, call: &Sent<'_>, secret: &CommandSecret) -> Detected {
    let correlation = secret.range.clone().and_then(|r| ctx.correlation_of(call.text, r));
    let (who, where_) = ctx.parties(call.who);
    Detected::from_command(
        secret,
        call.text,
        correlation,
        Occurrence {
            id: incident_id(),
            who,
            where_,
            at: time::OffsetDateTime::now_utc(),
            route: Route::Command,
            origin: origin(call.tool),
            field: Some(call.field.to_string()),
            reached: REFUSED_REACH,
        },
    )
    .about(subject())
}

/// A secret in a text that was refused because of it (a purpose, the clipboard, a password prompt): the model wrote it,
/// nothing was typed or stored.
pub const REFUSED_REACH: Reached = Reached { model: Reach::Yes, host: Reach::No, disk: Reach::No };

/// The incident of a text that is refused because of its secret.
pub fn refused<C: CommandCtx + ?Sized>(ctx: &C, sink: &SinkSlot, call: Sent<'_>, secret: &CommandSecret) {
    let mut d = detected(ctx, &call, secret);
    d.incident.command = Some(CommandOutcome::Refused);
    sink.record(d);
}

const PASSWORD_WORDS: &str = r"(password|passwort|has[łl][oa]|passphrase|passcode|\bpin\b|verification code|one-?time|\botp\b|2fa|\btoken\b)";

/// Whether the last line of a terminal asks for a password, a passphrase or a one-time code. A shell's prompt with such a word in
/// its path does not.
pub fn asks_for_password(line: &str) -> bool {
    static ASKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i){PASSWORD_WORDS}[^$#%>]*[:?]\s*$|^[^$#%>]*{PASSWORD_WORDS}\s*>?\s*$")).expect("password prompts"));
    ASKS.is_match(line)
}

/// Whether the question of a web page's script dialog names one of them, wherever it stands: a dialog has no form of its own for
/// it.
pub fn names_a_password(question: &str) -> bool {
    static NAMES: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("(?i){PASSWORD_WORDS}")).expect("password words"));
    NAMES.is_match(question)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_secrets::{command_secret, Incident, IncidentSink, Redaction, RedactionContext};

    struct Ctx(Mutex<RedactionContext>, CommandLog);
    impl ShieldCtx for Ctx {
        fn redact(&self, text: &str) -> Redaction {
            self.0.lock().unwrap().redact(text)
        }
        fn first_report(&self, _rule: &str, key: &CorrelationKey) -> bool {
            !self.1.known(key)
        }
    }
    impl CommandCtx for Ctx {
        fn command_log(&self) -> &CommandLog {
            &self.1
        }
        fn correlation_of(&self, text: &str, range: Range<usize>) -> Option<CorrelationKey> {
            self.0.lock().unwrap().correlation_of(text, range)
        }
        fn parties(&self, _who: Option<&ConversationId>) -> (Who, Where) {
            Default::default()
        }
    }
    #[derive(Default)]
    struct Sink(Mutex<Vec<Incident>>);
    impl IncidentSink for Sink {
        fn record(&self, i: Incident) {
            self.0.lock().unwrap().push(i);
        }
    }
    #[derive(Debug)]
    struct Fail(String, Value);
    impl ToolFail for Fail {
        fn parts_mut(&mut self) -> (&mut String, &mut Value) {
            (&mut self.0, &mut self.1)
        }
    }

    const CMD: &str = "mysql -pFk9Q-EXAMPLE shop";

    #[test]
    fn one_command_is_one_incident_with_its_outcome() {
        let ctx = Arc::new(Ctx(Mutex::new(RedactionContext::new()), CommandLog::default()));
        let sink = Arc::new(Sink::default());
        let slot = SinkSlot::new(sink.clone());
        let watch = |approved| {
            SecretCommand::watch(&ctx, &slot, Sent { tool: "tmux_x_run", field: "command", text: CMD, who: None, approved }, command_secret(CMD, CommandShell::Posix)).expect("a secret")
        };
        // Held, asked again, approved: one.
        let w = watch(false);
        let id = w.incident_id();
        w.held(false);
        let f = SecretCommand::answer::<Fail>(Some(w), Err(Fail("held".into(), json!({})))).unwrap_err();
        assert!(f.0.starts_with("held\nNOTE: ") && !f.0.contains("Fk9Q"), "{}", f.0);
        let w = watch(false);
        w.held(true);
        drop(w);
        let w = watch(true);
        w.ran();
        let v = SecretCommand::answer::<Fail>(Some(w), Ok(json!({"notes": ["x"]}))).unwrap();
        assert_eq!(v["notes"].as_array().unwrap().len(), 2);
        {
            let got = sink.0.lock().unwrap();
            assert_eq!(got.len(), 1, "{got:?}");
            assert_eq!((Some(got[0].id.clone()), got[0].command), (id, Some(CommandOutcome::Held)));
            assert!(!serde_json::to_string(&*got).unwrap().contains("Fk9Q"));
        }
        // Another command that runs, and one that ends before it is sent.
        let w = watch(false);
        w.ran();
        drop(w);
        drop(watch(false));
        let got = sink.0.lock().unwrap();
        assert_eq!(got[1..].iter().map(|i| (i.command.unwrap(), i.reached.host)).collect::<Vec<_>>(), [(CommandOutcome::Ran, Reach::Yes), (CommandOutcome::Refused, Reach::No)]);
        assert!(SecretCommand::watch(&ctx, &slot, Sent { tool: "t", field: "command", text: "ls", who: None, approved: false }, None).is_none());
    }

    #[test]
    fn password_prompts_are_recognised() {
        for l in ["[sudo] password for fake: ", "Password:", "Enter passphrase for key '/h/k': ", "Hasło: ", "Verification code: ", "? Paste your authentication token:", "Enter password", "token> "] {
            assert!(asks_for_password(l), "{l}");
        }
        for l in ["fake@web01:~/password$ ", "fake@web01:/srv/token# ", "Continue? [y/N] ", "passwords changed", "me@web:~$ vault login token", ""] {
            assert!(!asks_for_password(l), "{l}");
        }
        assert!(names_a_password("Your password for #1 (100%)") && !names_a_password("Name of the new folder?"));
    }
}
