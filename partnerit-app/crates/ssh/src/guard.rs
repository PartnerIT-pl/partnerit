//! The guards of the SSH tools: port of `guard` of `tmux.sh` (780-873) through `partnerit-classify`, as the
//! [`PreSendCheck`] of each session.
//!
//! What is refused (nothing is typed, the refusal is recorded in the audit log):
//! - `run`: a command that would end the login shell (`exit`, `logout`): it would disconnect the session;
//! - `run`, `start`: a command the guard assesses as destructive (the original's destructive patterns) or risky (the
//!   blast-radius classification: `rm -r`, `git reset --hard`, migrations, …), unless the user approved exactly this
//!   text through the approval gate;
//! - `keys`, `send_raw`: typed text with a destructive pattern or a risk (blast-radius holds those for a decision,
//!   `assessTmux`), with the same exception. Judged is what the terminal receives, together with the unfinished line it
//!   continues ([`decide_typed`]).
//!
//! The approval itself happens before the guard, in the manager ([`crate::manager`]): a command that needs it is held,
//! measured and decided by the user (`partnerit-approvals`); after the agent repeats the call with the approval id and the
//! gate redeems it, the manager leaves a one-shot permit for exactly that send kind and text, which this guard consumes.
//! The guard stays the backstop: without the permit it refuses, fail closed, and the login-shell exit is refused whatever
//! the permit says.
//!
//! Deliberate differences from the original:
//! - a command with a secret on it is not refused (owner's decision, 2026-12-17; the original's "block, not redact"). It
//!   is judged as if the secret were not there, and one incident records it ([`partnerit_tool_common::command`]). The original's
//!   secret patterns and the text rules of `partnerit-secrets` ([`partnerit_secrets::command_secret`]) find it. Whatever keeps the
//!   command's text gets it through [`written`], which takes the value out. Still refused for a secret: text typed while the
//!   terminal asks for a password (that comes from the person's window only, [`partnerit_tool_common::command::asks_for_password`]), the purpose of `su`, and
//!   a command of the application's own collectors;
//! - `keys` and `send_raw` are judged as the terminal receives them ([`partnerit_term_proto::typed`], job-dgyu); the original
//!   joined the key names with spaces and looked at one call at a time;
//! - there is no `force`: in the original a destructive command passed with `--force` and blast-radius held every
//!   forced command for the human's approval. Here the approval id is the only way through;
//! - a refusal message names the rule, never the command text: it reaches the agent, the observer and the audit log.

use partnerit_audit::{Context, Event, HeldMenu, Writer};
use partnerit_classify::guard::{assess_posix, assess_typed_text, Assessment, Context as GuardContext, Refusal};
use partnerit_secrets::{command_secret, redact_command, CommandSecret, CommandShell};
use partnerit_term_proto::{keys::keys_bytes, Before, PreSendCheck, SendKind, SendRequest, TypedInput};
use serde_json::json;
use std::sync::Arc;

use crate::audit::SessionCtx;

/// Every refusal reason of this guard starts with this text, so the session's observer can tell a guard refusal
/// (already recorded here, with its rule) from other refusals.
pub const GUARD_PREFIX: &str = "(guard) ";

/// Why the guard refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A credential where none may be sent: the rule identifier only (module documentation). [`decide`] never says it.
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
                "{GUARD_PREFIX}a secret (rule {rule}) cannot be sent here. Nothing was sent. Passwords that a program in the \
                 terminal asks for are typed only by the user, in the application's password window or in the session's \
                 terminal; ask the user to type it there, and do not ask for the value."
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
                     of the user in the application, and there is none for exactly this input, so the \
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
    match kind {
        SendKind::Run | SendKind::Start => {
            let ctx = if kind == SendKind::Run { GuardContext::Interactive } else { GuardContext::Job };
            let assessed = assess_posix(text, ctx, false);
            match assessed {
                Assessment::Pass => None,
                Assessment::Refused(Refusal::LoginShellExit(r)) => Some(Block::LoginShellExit(r.as_str().to_string())),
                Assessment::Refused(r) => Some(Block::NeedsApproval { rule: Some(r.rule().as_str().to_string()), risks: Vec::new() }),
                Assessment::Hold { risks, .. } => {
                    Some(Block::NeedsApproval { rule: None, risks: risks.iter().map(|r| r.kind().to_string()).collect() })
                }
            }
        }
        SendKind::Keys | SendKind::Raw => {
            let t = assess_typed_text(text);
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

/// [`decide`] for `keys` and `send_raw`: the first way of reading the input that needs approval, and what stands before the
/// input then. The input alone comes first, so an approval names an earlier part of the line only when that part matters.
pub fn decide_typed(kind: SendKind, typed: &TypedInput) -> (Option<Block>, Before) {
    let found = typed.readings().iter().find_map(|r| decide(kind, &r.text).map(|b| (b, r.before.clone())));
    match found {
        // The unfinished line belongs to it also when the new text alone is what needs the approval: the start may name
        // another host or directory (`ssh db-01 `, `cd /srv && `).
        Some((b, Before::Nothing | Before::Typed(_))) if typed.continues_line() => (Some(b), Before::Typed(typed.pending().to_string())),
        Some((b, before)) => (Some(b), before),
        None => (None, Before::Nothing),
    }
}

/// What the guard says about typed input on this session's screen.
pub(crate) struct Judged {
    pub block: Option<Block>,
    /// What the approval is bound to.
    pub exact: String,
    /// For people and records.
    pub text: String,
    /// The risky entry of a menu that the input selects.
    pub menu: Option<HeldMenu>,
}

/// [`decide_typed`], and the entry of a menu on the screen that the input selects (`partnerit_tool_common::menu`). Its words belong to what the
/// approval is for: the same number in another menu needs another one.
pub(crate) fn judge(ctx: &SessionCtx, kind: SendKind, typed: &TypedInput) -> Judged {
    let (mut block, before) = decide_typed(kind, typed);
    let (mut exact, text) = (typed.exact_after(&before), typed.shown_after(&before));
    let mut menu = None;
    if let Some(entry) = ctx.selects(typed) {
        exact.push_str(&format!("\n[{}]", entry.says));
        let held = entry.held(|t| ctx.redact(t).text);
        let says = held.says.clone();
        menu = Some(held);
        match &mut block {
            Some(Block::NeedsApproval { risks, .. }) => risks.push(says),
            Some(_) => {}
            None => block = Some(Block::NeedsApproval { rule: None, risks: vec![says] }),
        }
    }
    Judged { block, exact, text, menu }
}

/// The text in which a secret of `keys` or `send_raw` is found: the input, or the line it completes.
pub(crate) fn secret_text(typed: &TypedInput) -> String {
    match typed.continued() {
        Some(line) if secret_in(typed.shown()).is_none() && secret_in(&line).is_some() => line,
        _ => typed.shown().to_string(),
    }
}

/// The form of typed text for the records. `line`: the unfinished line it completes; a value whose first part an earlier
/// call typed is not recognised in the rest alone, so the rest is withheld.
pub(crate) fn written_input(text: &str, line: Option<&str>) -> String {
    match line.filter(|_| secret_in(text).is_none()).and_then(secret_in) {
        Some(s) => completes(&s.rule),
        None => written(text),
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

/// The secret in a text for an SSH session.
pub(crate) fn secret_in(text: &str) -> Option<CommandSecret> {
    command_secret(text, CommandShell::Posix)
}

/// The form of a command that is written anywhere (the audit log, the approval list, the sessions panel): its secrets
/// replaced, also those only the drivers' rules know.
pub(crate) fn written(text: &str) -> String {
    redact_command(text, &[CommandShell::Posix]).text
}

/// The [`PreSendCheck`] of one SSH session: decides, records the refusal in the audit log, refuses.
pub struct SshGuard {
    pub(crate) audit: Arc<Writer>,
    pub(crate) ctx: Arc<SessionCtx>,
}

impl SshGuard {
    pub(crate) fn record(audit: &Writer, ctx: &Context, session: &str, kind: SendKind, text: &str, b: &Block, menu: Option<&HeldMenu>) {
        let mut data = json!({"session": session, "send": kind_name(kind), "category": b.category()});
        match b {
            Block::Secret(rule) => {
                // The rule only. The `secret_detected` record is the incident's.
                data["rule"] = json!(rule);
            }
            Block::LoginShellExit(rule) => {
                data["rule"] = json!(rule);
                data["command"] = json!(written(text));
            }
            Block::NeedsApproval { rule, risks } => {
                data["rule"] = json!(rule);
                data["risks"] = json!(risks);
                data["command"] = json!(written(text));
                if let Some(menu) = menu {
                    data["menu"] = json!(menu);
                }
            }
        }
        let _ = audit.append(ctx, Event::Unknown { kind: "ssh_command_blocked".into(), data });
    }
}

impl PreSendCheck for SshGuard {
    fn check(&self, req: &SendRequest<'_>) -> Result<(), String> {
        // `exact`: what the manager's gate bound the approval to. `text`: for the record.
        let (block, exact, text, menu) = match req.typed {
            None => (decide(req.kind, req.text), req.text.to_string(), req.text.to_string(), None),
            Some(t) => {
                let j = judge(&self.ctx, req.kind, t);
                (j.block, j.exact, j.text, j.menu)
            }
        };
        match block {
            None => Ok(()),
            // Approved by the user for exactly this text: the permit is used up here.
            Some(Block::NeedsApproval { .. }) if self.ctx.take_permit(req.kind, &exact) => Ok(()),
            Some(b) => {
                Self::record(&self.audit, &self.ctx.audit_context(), &self.ctx.name(), req.kind, &text, &b, menu.as_ref());
                Err(b.message())
            }
        }
    }
}

/// The audit summary of a tool's arguments (see `partnerit_mcp::ArgSummary`): the arguments as JSON, but a command or text with a
/// secret in it is replaced by the rule's identifier: the record is cut, and a cut could leave half a value.
///
/// It sees one call; for `keys` and `send_raw` there is [`summarise_typed`].
pub fn summarise_args(args: &serde_json::Map<String, serde_json::Value>) -> String {
    summarise_typed(args, None)
}

/// What the records have instead of an input that completes a secret.
fn completes(rule: &str) -> String {
    format!("[withheld: completes a line with a secret, rule {rule}]")
}

/// [`summarise_args`] for a call of `keys` or `send_raw`. `completed`: the rule of the secret that the input completes on the
/// line which earlier calls began ([`crate::SshManager::completed_secret`]). The input alone does not look like one, so it
/// is withheld as a whole, as in the record of what was sent ([`written_input`]; job-j0yr).
pub(crate) fn summarise_typed(args: &serde_json::Map<String, serde_json::Value>, completed: Option<&str>) -> String {
    let mut a = args.clone();
    if let Some(rule) = completed {
        for key in ["text", "keys"] {
            if let Some(v) = a.get_mut(key) {
                *v = json!(completes(rule));
            }
        }
    }
    let withheld = |t: &str| secret_in(t).map(|s| json!(format!("[withheld: secret, rule {}]", s.rule)));
    for key in ["command", "text", "purpose"] {
        if let Some(w) = a.get(key).and_then(|v| v.as_str()).and_then(withheld) {
            a.insert(key.into(), w);
        }
    }
    if let Some(keys) = a.get("keys").and_then(|v| v.as_array()) {
        // As the terminal receives them: a value may be split over several keys.
        let names: Vec<&str> = keys.iter().filter_map(|k| k.as_str()).collect();
        let typed = String::from_utf8_lossy(&keys_bytes(&names, false)).replace('\r', "\n");
        if let Some(w) = withheld(&typed) {
            a.insert("keys".into(), w);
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
        assert!(decide(SendKind::Run, "rm -rf /var/x").unwrap().message().starts_with(GUARD_PREFIX));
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

    /// Owner's decision, 2026-12-17: a secret changes no decision, and the copies of the command do not have it.
    #[test]
    fn a_secret_neither_refuses_nor_hides_another_reason() {
        let pw = "fake-not-secret-5";
        for kind in [SendKind::Run, SendKind::Start, SendKind::Keys, SendKind::Raw] {
            for cmd in [format!("PASSWORD={pw} ./deploy"), format!("mysql -p{pw} shop"), format!("echo {pw} | sudo -S id"), format!("echo {}", fake_token())] {
                assert_eq!(decide(kind, &cmd), None, "{kind:?}: {cmd}");
                assert!(secret_in(&cmd).is_some(), "{cmd}");
            }
            for cmd in [format!("PASSWORD={pw} rm -rf /var/x"), format!("rm -rf /var/x; export API_TOKEN={pw}"), format!("git reset --hard; curl -u u:{pw} http://h.example.test")] {
                assert!(matches!(decide(kind, &cmd), Some(Block::NeedsApproval { .. })), "{kind:?}: {cmd}");
            }
        }
        assert!(matches!(decide(SendKind::Run, &format!("TOKEN={pw} ./x; exit")), Some(Block::LoginShellExit(_))));
        for cmd in [format!("mysql -p{pw} shop; rm -rf /var/x"), format!("sshpass -p {pw} ssh h"), format!("curl -u u:{pw} http://h.example.test"), format!("echo {}", fake_token())] {
            let w = written(&cmd);
            assert!(!w.contains(pw) && !w.contains(&fake_token()) && w.contains("[REDACTED:"), "{w}");
            let s = summarise_args(&json!({"command": cmd, "purpose": cmd, "keys": [cmd]}).as_object().unwrap().clone());
            assert!(!s.contains(pw) && !s.contains(&fake_token()), "{s}");
        }
        assert!(secret_in("mysql -p\"$PW\" shop").is_none(), "the safer way is no incident");
    }

    #[test]
    fn typed_text_is_checked() {
        assert_eq!(decide(SendKind::Raw, "yes"), None);
        assert_eq!(decide(SendKind::Keys, "C-c"), None);
        assert!(matches!(decide(SendKind::Raw, "rm -rf /"), Some(Block::NeedsApproval { .. })));
        assert!(matches!(decide(SendKind::Raw, "git reset --hard"), Some(Block::NeedsApproval { .. })));
    }

    /// A visibly fake token, built from parts so that the source holds no secret-shaped literal.
    fn fake_token() -> String {
        ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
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
            assert!(secret_in(l).is_none(), "a measurement line looks like a secret: {l}");
        }
    }

    #[test]
    fn summary_withholds_secrets_only() {
        let m = |v: serde_json::Value| v.as_object().unwrap().clone();
        let s = summarise_args(&m(json!({"command": "PASSWORD=fake-not-secret-3 ./x", "session": "ai-a"})));
        assert!(!s.contains("fake-not-secret-3") && s.contains("withheld") && s.contains("ai-a"), "{s}");
        let s = summarise_args(&m(json!({"text": "TOKEN=fake-not-secret-4"})));
        assert!(!s.contains("fake-not-secret-4"), "{s}");
        let s = summarise_args(&m(json!({"keys": ["TOK", "EN=", "fake-not", "-secret-4", "Enter"]})));
        assert!(!s.contains("fake-not") && s.contains("withheld"), "{s}");
        for args in [json!({"keys": ["-secret-4"], "session": "ai-a"}), json!({"text": "-secret-4", "session": "ai-a"})] {
            let s = summarise_typed(&m(args), Some("fake-rule"));
            assert!(!s.contains("-secret-4") && s.contains("completes a line with a secret, rule fake-rule") && s.contains("ai-a"), "{s}");
        }
        let s = summarise_args(&m(json!({"command": "uptime"})));
        assert_eq!(s, r#"{"command":"uptime"}"#);
        let long = "x".repeat(2000);
        assert!(summarise_args(&m(json!({"command": long}))).len() <= 512);
    }
}
