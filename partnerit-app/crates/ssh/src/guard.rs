//! The guards of the SSH tools: port of `guard` of `tmux.sh` (780-873) through `partnerit-classify`, as the
//! [`PreSendCheck`] of each session.
//!
//! What is refused (nothing is typed, the refusal is recorded in the audit log):
//! - `run`: a command that would end the login shell (`exit`, `logout`): it would disconnect the session;
//! - `run`, `start`, `keys`, `send_raw`: a credential on the command line (`PASSWORD=…`, `sshpass`, `mysql -p…`, …),
//!   and since work package 6.2 also a secret the text rules of `partnerit-secrets` find in it (a pasted private key, token
//!   or JWT: [`partnerit_secrets::command_secret`]). Only the rule's identifier is recorded, never the text, and the refusal
//!   is an incident (route `command`) through the manager's incident sink;
//! - `run`, `start`: a command the guard assesses as destructive (the original's destructive patterns) or risky (the
//!   blast-radius classification: `rm -r`, `git reset --hard`, migrations, …), unless the user approved exactly this
//!   text through the approval gate;
//! - `keys`, `send_raw`: typed text with a destructive pattern or a risk (blast-radius holds those for a decision,
//!   `assessTmux`), with the same exception.
//!
//! The approval itself happens before the guard, in the manager ([`crate::manager`]): a command that needs it is held,
//! measured and decided by the user (`partnerit-approvals`); after the agent repeats the call with the approval id and the
//! gate redeems it, the manager leaves a one-shot permit for exactly that send kind and text, which this guard consumes.
//! The guard stays the backstop: without the permit it refuses, fail closed, and a secret or the login-shell exit is
//! refused whatever the permit says.
//!
//! Deliberate differences from the original:
//! - there is no `force`: in the original a destructive command passed with `--force` and blast-radius held every
//!   forced command for the human's approval. Here the approval id is the only way through;
//! - a refusal message names the rule, never the command text: it reaches the agent, the observer and the audit log;
//! - a secret the driver's patterns do not know (a bare token, a pasted key) is refused too ([`partnerit_secrets`]'s text
//!   rules); the original sent it. Marked as a deliberate difference in the differential test.

use partnerit_audit::{Context, Event, Reach, Reached, Writer};
use partnerit_classify::guard::{assess_posix, assess_typed_text, Assessment, Context as GuardContext, Refusal};
use partnerit_secrets::{command_secret, incident_id, CommandSecret, CommandShell, Detected, Occurrence, Route, SecretFormat};
use partnerit_term_proto::{PreSendCheck, SendKind, SendRequest};
use serde_json::json;
use std::sync::Arc;

use crate::audit::SessionCtx;
use crate::shield::{origin, subject, SinkSlot};

/// Every refusal reason of this guard starts with this text, so the session's observer can tell a guard refusal
/// (already recorded here, with its rule) from other refusals.
pub const GUARD_PREFIX: &str = "(guard) ";

/// Why the guard refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A credential on the command line: the rule identifier only.
    Secret(String),
    /// `exit`/`logout` in the login shell.
    LoginShellExit(String),
    /// Destructive or risky: it needs the owner's approval, which is not available yet.
    NeedsApproval {
        /// The destructive pattern's rule, when one matched.
        rule: Option<String>,
        /// The risk kinds the classifier found (`remove`, `git-reset`, ...).
        risks: Vec<String>,
    },
}

impl Block {
    /// `secret`, `login_shell_exit`, `needs_approval`.
    pub fn category(&self) -> &'static str {
        match self {
            Block::Secret(_) => "secret",
            Block::LoginShellExit(_) => "login_shell_exit",
            Block::NeedsApproval { .. } => "needs_approval",
        }
    }

    /// The message for the agent (English). Never contains the command.
    pub fn message(&self) -> String {
        match self {
            Block::Secret(rule) => format!(
                "{GUARD_PREFIX}secret on the command line (rule {rule}). Nothing was sent: the text would land in the \
                 terminal's scrollback and in the server's shell history. Credentials are typed only by the user, in the \
                 application's password window or in the session's terminal; ask the user. (If this is not a secret but \
                 a sed/grep pattern that masks one, write the value as a regular expression, for example \
                 password=[^ ]* ; a literal after '=' always blocks.)"
            ),
            Block::LoginShellExit(rule) => format!(
                "{GUARD_PREFIX}this command would end the login shell and so disconnect the SSH session (rule {rule}). \
                 Nothing was sent. To end a script, run it in the background with tmux_ssh_start; to close the session, \
                 use tmux_ssh_disconnect."
            ),
            Block::NeedsApproval { rule, risks } => {
                let mut why = Vec::new();
                if let Some(r) = rule {
                    why.push(format!("destructive pattern {r}"));
                }
                if !risks.is_empty() {
                    why.push(format!("risks: {}", risks.join(", ")));
                }
                format!(
                    "{GUARD_PREFIX}the guard assesses this command as destructive or risky ({}). It needs the approval \
                     of the user in the application, and the application's approval gate is not available, so the \
                     command was refused and nothing was sent. Do not retry it in another form; tell the user what you \
                     wanted to run and why.",
                    why.join("; ")
                )
            }
        }
    }
}

/// The guard's decision for text about to be sent; `None` lets it through. `force` does not exist (see the module).
pub fn decide(kind: SendKind, text: &str) -> Option<Block> {
    // The driver's secret rules first (inside `assess_*`, so a refusal names the same rule as before), then the text
    // rules of `partnerit-secrets`. A secret wins over everything else: the record of a destructive command carries its text.
    let text_secret = || command_secret(text, CommandShell::Posix).map(|c| Block::Secret(c.rule));
    match kind {
        SendKind::Run | SendKind::Start => {
            let ctx = if kind == SendKind::Run { GuardContext::Interactive } else { GuardContext::Job };
            let assessed = assess_posix(text, ctx, false);
            if !matches!(assessed, Assessment::Refused(Refusal::Secret(_))) {
                if let Some(b) = text_secret() {
                    return Some(b);
                }
            }
            match assessed {
                Assessment::Pass => None,
                Assessment::Refused(Refusal::Secret(r)) => Some(Block::Secret(r.as_str().to_string())),
                Assessment::Refused(Refusal::LoginShellExit(r)) => Some(Block::LoginShellExit(r.as_str().to_string())),
                Assessment::Refused(r) => Some(Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() }),
                Assessment::Hold { risks, .. } => {
                    Some(Block::NeedsApproval { rule: None, risks: risks.iter().map(|r| r.kind().to_string()).collect() })
                }
            }
        }
        SendKind::Keys | SendKind::Raw => {
            let t = assess_typed_text(text);
            if let Some(r) = t.secret {
                return Some(Block::Secret(r.as_str().to_string()));
            }
            if let Some(b) = text_secret() {
                return Some(b);
            }
            if t.destructive.is_some() || !t.risks.is_empty() {
                return Some(Block::NeedsApproval {
                    rule: t.destructive.map(|r| r.as_str().to_string()),
                    risks: t.risks.iter().map(|r| r.kind().to_string()).collect(),
                });
            }
            None
        }
    }
}

pub(crate) fn kind_name(kind: SendKind) -> &'static str {
    match kind {
        SendKind::Run => "run",
        SendKind::Start => "start",
        SendKind::Keys => "keys",
        SendKind::Raw => "send_raw",
    }
}

/// The [`PreSendCheck`] of one SSH session: decides, records the refusal in the audit log, refuses.
pub struct SshGuard {
    pub(crate) audit: Arc<Writer>,
    pub(crate) ctx: Arc<SessionCtx>,
    pub(crate) incidents: Arc<SinkSlot>,
}

/// A secret in text the agent sent: it reached the model (the agent wrote it), not the host (nothing was typed), not
/// a disk (only the rule is recorded).
pub(crate) const COMMAND_REACH: Reached = Reached { model: Reach::Yes, host: Reach::No, disk: Reach::No };

/// The incident of a refused text (`field`: `command`, `keys`, `text`, `purpose`). The rule's range, when the text
/// rules give one, becomes the correlation key in the session's context; the text itself is not kept.
pub(crate) fn command_incident(ctx: &SessionCtx, rule: &str, text: &str, field: &str, tool: &str) -> Detected {
    let found = command_secret(text, CommandShell::Posix).filter(|c| c.rule == rule);
    let secret = found.unwrap_or_else(|| CommandSecret { rule: rule.to_string(), kind: "credential".into(), range: None, format: SecretFormat::Unknown });
    let correlation = secret.range.clone().and_then(|r| ctx.correlation_of(text, r));
    let (who, where_) = ctx.incident_parties(None);
    Detected::from_command(
        &secret,
        text,
        correlation,
        Occurrence {
            id: incident_id(),
            who,
            where_,
            at: time::OffsetDateTime::now_utc(),
            route: Route::Command,
            origin: origin(tool),
            field: Some(field.to_string()),
            reached: COMMAND_REACH,
        },
    )
    .about(subject())
}

impl SshGuard {
    pub(crate) fn record(audit: &Writer, ctx: &Context, session: &str, kind: SendKind, text: &str, b: &Block) {
        let mut data = json!({"session": session, "send": kind_name(kind), "category": b.category()});
        match b {
            Block::Secret(rule) => {
                // The rule only: the text would put the secret into the log (the original's rule, `guard`). The
                // `secret_detected` record is the incident's (`SshGuard::check`).
                data["rule"] = json!(rule);
            }
            Block::LoginShellExit(rule) => {
                data["rule"] = json!(rule);
                data["command"] = json!(text);
            }
            Block::NeedsApproval { rule, risks } => {
                data["rule"] = json!(rule);
                data["risks"] = json!(risks);
                // Free text: the writer redacts it.
                data["command"] = json!(text);
            }
        }
        let _ = audit.append(ctx, Event::Unknown { kind: "ssh_command_blocked".into(), data });
    }
}

impl PreSendCheck for SshGuard {
    fn check(&self, req: &SendRequest<'_>) -> Result<(), String> {
        match decide(req.kind, req.text) {
            None => Ok(()),
            // Approved by the user for exactly this text: the permit is used up here.
            Some(Block::NeedsApproval { .. }) if self.ctx.take_permit(req.kind, req.text) => Ok(()),
            Some(b) => {
                if let Block::Secret(rule) = &b {
                    let field = match req.kind {
                        SendKind::Run | SendKind::Start => "command",
                        SendKind::Keys => "keys",
                        SendKind::Raw => "text",
                    };
                    let tool = format!("tmux_ssh_{}", kind_name(req.kind));
                    self.incidents.record(command_incident(&self.ctx, rule, req.text, field, &tool));
                }
                Self::record(&self.audit, &self.ctx.audit_context(), &self.ctx.name(), req.kind, req.text, &b);
                Err(b.message())
            }
        }
    }
}

/// The audit summary of a tool's arguments (see `partnerit_mcp::ArgSummary`): the arguments as JSON, but a command or text the
/// guard refuses for a secret is replaced by the rule's identifier, because the record is written before the tool runs.
pub fn summarise_args(args: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut a = args.clone();
    for (key, kind) in [("command", SendKind::Run), ("text", SendKind::Raw), ("purpose", SendKind::Raw)] {
        // The secret rules are the same for `run` and `start`.
        if let Some(t) = a.get(key).and_then(|v| v.as_str()) {
            if let Some(Block::Secret(rule)) = decide(kind, t) {
                a.insert(key.into(), json!(format!("[withheld: secret, rule {rule}]")));
            }
        }
    }
    if let Some(keys) = a.get("keys").and_then(|v| v.as_array()) {
        let joined = keys.iter().filter_map(|k| k.as_str()).collect::<Vec<_>>().join(" ");
        if let Some(Block::Secret(rule)) = decide(SendKind::Keys, &joined) {
            a.insert("keys".into(), json!(format!("[withheld: secret, rule {rule}]")));
        }
    }
    let mut s = serde_json::Value::Object(a).to_string();
    if s.len() > 512 {
        let mut cut = 509;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_and_start_follow_the_original() {
        assert_eq!(decide(SendKind::Run, "uptime"), None);
        assert_eq!(decide(SendKind::Run, "ls -la; df -h"), None);
        assert!(matches!(decide(SendKind::Run, "exit"), Some(Block::LoginShellExit(_))));
        assert_eq!(decide(SendKind::Start, "exit 3"), None, "exit is harmless in a background job");
        assert!(matches!(decide(SendKind::Run, "rm -rf /var/x"), Some(Block::NeedsApproval { rule: Some(_), .. })));
        assert!(matches!(decide(SendKind::Start, "systemctl stop nginx"), Some(Block::NeedsApproval { .. })));
        // Not a destructive pattern of tmux.sh, but blast-radius holds it: refused until the gate exists.
        assert!(matches!(decide(SendKind::Run, "rm -rf build"), Some(Block::NeedsApproval { rule: None, .. })));
        let s = decide(SendKind::Run, "PASSWORD=fake-not-secret-1 ./deploy").unwrap();
        assert!(matches!(&s, Block::Secret(r) if r == "posix.secret.credential-assignment"), "{s:?}");
        assert!(!s.message().contains("fake-not-secret-1"));
        assert!(s.message().starts_with(GUARD_PREFIX));
        // The word alone is not a secret.
        assert_eq!(decide(SendKind::Run, "grep -c password /etc/app.conf"), None);
    }

    /// Cluster and cloud commands (job-iwj4.2) need the approval on every way into the session; reading does not.
    #[test]
    fn dangerous_cloud_commands_need_approval() {
        for cmd in ["kubectl delete namespace shop", "helm uninstall shop", "aws s3 rb s3://x --force", "aws ec2 terminate-instances --instance-ids i-1", "sudo k3s kubectl drain node-1"] {
            for kind in [SendKind::Run, SendKind::Start, SendKind::Raw] {
                assert!(matches!(decide(kind, cmd), Some(Block::NeedsApproval { .. })), "{kind:?}: {cmd}");
            }
        }
        for cmd in ["kubectl get pods -A", "kubectl apply -f app.yaml", "helm uninstall shop --dry-run", "aws s3 ls", "grep 'kubectl delete' notes"] {
            assert_eq!(decide(SendKind::Run, cmd), None, "{cmd}");
        }
    }

    #[test]
    fn a_secret_wins_over_a_destructive_command() {
        // The audit record of a destructive command carries its text; a secret in it must be caught first.
        for cmd in ["PASSWORD=fake-not-secret-5 rm -rf /var/x", "rm -rf /var/x; export API_TOKEN=fake-not-secret-5", "systemctl stop x && TOKEN=fake-not-secret-5 ./y"] {
            let b = decide(SendKind::Run, cmd);
            assert!(matches!(b, Some(Block::Secret(_))), "{cmd}: {b:?}");
            let s = summarise_args(&json!({"command": cmd}).as_object().unwrap().clone());
            assert!(!s.contains("fake-not-secret-5"), "{s}");
        }
    }

    #[test]
    fn typed_text_is_checked() {
        assert_eq!(decide(SendKind::Raw, "yes"), None);
        assert_eq!(decide(SendKind::Keys, "C-c"), None);
        assert!(matches!(decide(SendKind::Raw, "TOKEN=fake-not-secret-2"), Some(Block::Secret(_))));
        assert!(matches!(decide(SendKind::Raw, "rm -rf /"), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide(SendKind::Raw, "git reset --hard"), Some(Block::NeedsApproval { .. })));
    }

    /// A visibly fake token, built from parts so that the source holds no secret-shaped literal.
    fn fake_token() -> String {
        ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
    }

    #[test]
    fn a_pasted_token_is_refused_on_every_send_kind() {
        let t = fake_token();
        for (kind, text) in [
            (SendKind::Run, format!("echo {t}")),
            (SendKind::Start, format!("curl -s https://example.invalid/?x={t}")),
            (SendKind::Keys, format!("echo {t}")),
            (SendKind::Raw, t.clone()),
        ] {
            let b = decide(kind, &text);
            assert!(matches!(&b, Some(Block::Secret(r)) if r == "text.secret.github.token"), "{kind:?}: {b:?}");
            assert!(!b.unwrap().message().contains(&t));
        }
        // The driver's rule still names the refusal when both match.
        let b = decide(SendKind::Run, &format!("TOKEN={t} ./x"));
        assert!(matches!(&b, Some(Block::Secret(r)) if r.starts_with("posix.secret.")), "{b:?}");
        let s = summarise_args(&json!({"command": format!("echo {t}"), "purpose": t.clone()}).as_object().unwrap().clone());
        assert!(!s.contains(&t), "{s}");
    }

    /// job-0ab0: the refusal has the form of every other one and never the value; without a literal nothing is refused.
    #[test]
    fn a_password_for_a_program_is_refused_on_every_send_kind() {
        for (cmd, rule) in [
            ("echo fake-not-secret-5 | sudo -S id", "text.secret.cmdline.stdin-password"),
            ("chpasswd <<EOF\nfake:fake-not-secret-5\nEOF", "text.secret.cmdline.stdin-password"),
            ("openssl enc -aes-256-cbc -k fake-not-secret-5 -in a", "text.secret.cmdline.program-password"),
        ] {
            for kind in [SendKind::Run, SendKind::Start, SendKind::Keys, SendKind::Raw] {
                let b = decide(kind, cmd);
                assert!(matches!(&b, Some(Block::Secret(r)) if r == rule), "{kind:?}: {b:?}");
                assert!(!b.unwrap().message().contains("fake-not-secret-5"));
            }
            assert!(!summarise_args(&json!({"command": cmd}).as_object().unwrap().clone()).contains("fake-not-secret-5"));
        }
        for cmd in ["echo \"$PW\" | sudo -S id", "echo y | sudo -S apt-get install nginx", "sudo chpasswd < accounts.txt", "openssl enc -aes-256-cbc -pass file:/run/pw -in a"] {
            assert!(!matches!(decide(SendKind::Run, cmd), Some(Block::Secret(_))), "{cmd}");
        }
    }

    /// The approval gate types its measurement lines through this guard: none of them may look like a secret.
    #[tokio::test]
    async fn the_gates_measurement_lines_pass() {
        use partnerit_gate::exec::BoxFuture;
        use partnerit_gate::{measure_all, Executors, HoldItem, PosixExecutor, PowerShellExecutor, RemotePosixExecutor, SessionLineRunner};
        struct Lines(std::sync::Mutex<Vec<String>>);
        impl SessionLineRunner for Lines {
            fn run_line<'a>(&'a self, line: &'a str, _t: std::time::Duration) -> BoxFuture<'a, Result<String, String>> {
                self.0.lock().unwrap().push(line.to_string());
                Box::pin(async { Ok("__BRHOST__ h:/tmp\n".to_string()) })
            }
        }
        struct Shared(Arc<Lines>);
        struct Ex(RemotePosixExecutor<Shared>);
        impl Executors for Ex {
            fn local(&self) -> Option<&dyn PosixExecutor> {
                None
            }
            fn remote_posix(&self, _s: &str) -> Option<&dyn PosixExecutor> {
                Some(&self.0)
            }
            fn remote_powershell(&self, _s: &str) -> Option<&dyn PowerShellExecutor> {
                None
            }
        }
        impl SessionLineRunner for Shared {
            fn run_line<'a>(&'a self, line: &'a str, t: std::time::Duration) -> BoxFuture<'a, Result<String, String>> {
                self.0.run_line(line, t)
            }
        }
        let lines = Arc::new(Lines(std::sync::Mutex::new(Vec::new())));
        let ex = Ex(RemotePosixExecutor::new(Shared(lines.clone())));
        for cmd in ["rm -rf build", "git reset --hard", "git clean -fdx", "rm -rf /var/x", "git push --force origin main", "npx prisma migrate deploy"] {
            let Assessment::Hold { forced, risks } = (match assess_posix(cmd, GuardContext::Interactive, false) {
                Assessment::Refused(Refusal::Destructive(_)) => assess_posix(cmd, GuardContext::Interactive, true),
                a => a,
            }) else {
                continue;
            };
            let item = HoldItem::RemotePosix { session: "ai-t".into(), origin: "ssh run".into(), command: cmd.into(), forced, risks };
            let _ = measure_all(std::slice::from_ref(&item), &ex, &partnerit_gate::Limits::default()).await;
        }
        let seen = lines.0.lock().unwrap().clone();
        assert!(!seen.is_empty());
        for l in &seen {
            assert_eq!(decide(SendKind::Run, l), None, "a measurement line is refused: {l}");
        }
    }

    #[test]
    fn summary_withholds_secrets_only() {
        let m = |v: serde_json::Value| v.as_object().unwrap().clone();
        let s = summarise_args(&m(json!({"command": "PASSWORD=fake-not-secret-3 ./x", "session": "ai-a"})));
        assert!(!s.contains("fake-not-secret-3") && s.contains("withheld") && s.contains("ai-a"), "{s}");
        let s = summarise_args(&m(json!({"text": "TOKEN=fake-not-secret-4"})));
        assert!(!s.contains("fake-not-secret-4"), "{s}");
        let s = summarise_args(&m(json!({"command": "uptime"})));
        assert_eq!(s, r#"{"command":"uptime"}"#);
        let long = "x".repeat(2000);
        assert!(summarise_args(&m(json!({"command": long}))).len() <= 512);
    }
}
