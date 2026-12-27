//! Guard decisions for text about to be sent to a remote session, built on `partnerit-patterns`.
//!
//! Port of the drivers' guards (`guard` in `tmux.sh`, `guard_ps`, `guard_label` and the key check
//! of `cmd_key` in `rdp.sh`) and of blast-radius' mirror of them (`tmuxDriverBlocks`,
//! `rdpDriverBlocks`, `rdpDestructive`, `blast-radius.mjs:491-523`), plus the approval part of
//! `assessTmux`/`assessRdp` (`586-712`) for text that arrives as a tool argument.
//!
//! What `force` changes, as in the drivers: it lifts the destructive checks only. An
//! `exit`/`logout` of the login shell is refused even with force (an interactive command).
//!
//! Deliberate difference since 2026-12-17 (owner's decision): the drivers refuse a command with a
//! secret on it, these guards do not look for one. The command is judged as if the secret were not
//! there, and the caller records it as an incident (`partnerit_secrets::command_secret`). In the
//! drivers the secret check also stood in front of the destructive one and hid its answer.

use partnerit_patterns::ps_lex::typed_lines;
use partnerit_patterns::{gui, posix, powershell, RuleId};

use crate::cloud::cloud_risks_read;
use crate::detect::{detect_risks, Dialect};
use crate::indirect::indirect_risks;
use crate::posix::{classify_line, PosixRisk, READ_ONLY};
use crate::powershell::{ps_classify, PsRisk};
use crate::shell::{segments, shell_scan};
use crate::windows_local::carried_risks;
use std::cell::Cell;

/// Where a POSIX command runs: `tmux.sh run` (the interactive login shell of the SSH session) or
/// `tmux.sh start` (a background job in its own shell).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    Interactive,
    Job,
}

/// Why a guard refuses text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Would end the login shell and so the SSH session (interactive commands only).
    LoginShellExit(RuleId),
    /// Irreversible; allowed with `force`.
    Destructive(RuleId),
    /// A GUI element whose label looks irreversible; allowed with `force`.
    DestructiveLabel(RuleId),
    /// `alt+F4`, `ctrl+alt+Delete`, `super+l`; allowed with `force`.
    DangerousKeys(RuleId),
}

impl Refusal {
    /// Whether repeating with `force` would pass this guard.
    pub fn force_overrides(self) -> bool {
        matches!(self, Refusal::Destructive(_) | Refusal::DestructiveLabel(_) | Refusal::DangerousKeys(_))
    }

    pub fn rule(self) -> RuleId {
        match self {
            Refusal::LoginShellExit(r) | Refusal::Destructive(r) | Refusal::DestructiveLabel(r) | Refusal::DangerousKeys(r) => r,
        }
    }
}

/// `guard` of `tmux.sh` for `run` (`Context::Interactive`) and `start` (`Context::Job`).
///
/// Deliberate difference: the destructive check also knows the commands of the driver's list in
/// the spellings its expressions miss: options in any order, grouping or long form
/// (`rm -r -f /x`, `rm /x -rf`, `rm --force /x`, `iptables -t nat -F`), quoted operands and other
/// names of the same program, further commands of the same effect, and it lets the driver's false alarms pass
/// (`partnerit_patterns::posix::destructive_rule`, `without_harmless`).
pub fn posix_guard(command: &str, context: Context, force: bool) -> Result<(), Refusal> {
    if context == Context::Interactive && posix::is_login_shell_exit(command) {
        return Err(Refusal::LoginShellExit(partnerit_patterns::rules(partnerit_patterns::upstream::PatternSet::TmuxLoginShell)[0]));
    }
    if force {
        return Ok(());
    }
    match destructive_rule(command) {
        Some(rule) => Err(Refusal::Destructive(rule)),
        None => Ok(()),
    }
}

/// The rule of `partnerit_patterns::posix::destructive_rule` that the text matches as it is written, or that one of the commands
/// it runs matches when its words are put together as the shell does it: `X=systemctl; $X stop nginx`, `systemctl "stop" nginx`,
/// `$'systemctl' stop nginx`. A command is refused only when the rule matches its command word, not for a word among its arguments.
fn destructive_rule(text: &str) -> Option<RuleId> {
    posix::destructive_rule(text).or_else(|| {
        let found = Cell::new(None);
        detect_risks(text, Dialect::Posix, &|words| {
            let name = words[0].rsplit('/').next().unwrap_or_default();
            if found.get().is_none() && !name.is_empty() && !READ_ONLY.contains(&name) {
                let one_word = |w: &&str| w.replace(|c: char| c.is_whitespace() || ";&|()<>'\"`".contains(c), "_");
                let args = words[1..].iter().map(one_word).collect::<Vec<_>>().join(" ");
                let rule = posix::destructive_rule(&format!("{} {args}", one_word(&words[0])));
                // (`systemctl reboot` does what its argument names.)
                found.set(rule.filter(|_| name == "systemctl" || posix::destructive_rule(&format!("_ {args}")).is_none()));
            }
            None
        });
        found.get()
    })
}

/// `tmuxDriverBlocks(sub, inner, force)`: whether `tmux.sh <sub>` would refuse (`run` is the
/// interactive context, anything else a job), its secret check included.
pub fn tmux_driver_blocks(sub: &str, inner: &str, force: bool) -> bool {
    let context = if sub == "run" { Context::Interactive } else { Context::Job };
    posix::secret_hit(inner).is_some() || posix_guard(inner, context, force).is_err()
}

/// `guard_ps` of `rdp.sh` (for `exec` and `type`).
///
/// Deliberate difference: every command is also checked on its own, and the allow list
/// (`shutdown /a`, `-WhatIf`) releases only the command whose own words carry it, not the whole
/// text, another pipeline stage, or a command after a single `&`
/// (`partnerit_patterns::powershell::destructive_hit`).
pub fn powershell_guard(text: &str, force: bool) -> Result<(), Refusal> {
    powershell_guard_for(text, force, Reader::Any)
}

/// Who reads a PowerShell text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// PowerShell itself (`exec`).
    PowerShell,
    /// Whatever has the keyboard of the desktop: perhaps `cmd.exe`, which knows no string of several lines.
    Any,
}

fn powershell_guard_for(text: &str, force: bool, reader: Reader) -> Result<(), Refusal> {
    if force {
        return Ok(());
    }
    let hit = match reader {
        Reader::PowerShell => powershell::exec_destructive_hit(text),
        Reader::Any => powershell::destructive_hit(text),
    };
    match hit {
        Some(rule) => Err(Refusal::Destructive(rule)),
        None => Ok(()),
    }
}

/// `rdpDriverBlocks(text, force)`, the driver's secret check included.
pub fn rdp_driver_blocks(text: &str, force: bool) -> bool {
    powershell::secret_hit(text).is_some() || powershell_guard(text, force).is_err()
}

/// `rdpDestructive(text)`: the "irreversible without --force" part of `guard_ps`.
pub fn rdp_destructive(text: &str) -> bool {
    powershell::is_destructive(text)
}

/// `guard_label` of `rdp.sh`: an empty label always passes.
pub fn label_guard(label: &str, force: bool) -> Result<(), Refusal> {
    if force || label.is_empty() || !gui::label_is_destructive(label) {
        return Ok(());
    }
    Err(Refusal::DestructiveLabel(partnerit_patterns::rules(partnerit_patterns::upstream::PatternSet::RdpLabel)[0]))
}

/// The key check of `cmd_key`: the keys are joined with single spaces, as the driver does.
pub fn keys_guard(keys: &[&str], force: bool) -> Result<(), Refusal> {
    if force || !gui::keys_are_dangerous(&keys.join(" ")) {
        return Ok(());
    }
    Err(Refusal::DangerousKeys(partnerit_patterns::rules(partnerit_patterns::upstream::PatternSet::RdpKeys)[0]))
}

/// What to do with a command sent through a remote tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assessment<R> {
    /// The guard refuses it (the agent may repeat with force when `force_overrides()`).
    Refused(Refusal),
    /// It needs a person's decision: because it was forced, or because it contains risks the
    /// classifier recognises (which the gate measures read-only).
    Hold { forced: bool, risks: Vec<R> },
    /// Nothing to hold.
    Pass,
}

/// `assessTmux` for `run`/`start` with the inner command as an argument.
pub fn assess_posix(command: &str, context: Context, force: bool) -> Assessment<PosixRisk> {
    if let Err(refusal) = posix_guard(command, context, force) {
        return Assessment::Refused(refusal);
    }
    // The inner text of a driver call is classified with heredocs kept (`shellScan(inner, false)`).
    let risks = classify_line_code(command);
    if force || !risks.is_empty() {
        Assessment::Hold { forced: force, risks }
    } else {
        Assessment::Pass
    }
}

/// `assessRdp` for `exec`/`type` with the PowerShell text as an argument.
///
/// Deliberate difference: the text may be typed into any window, so it is also read line by line, where a here-string or
/// another string of several lines is no string (`partnerit_patterns::ps_lex::typed_lines`). A caller that hands the text
/// to PowerShell itself uses [`assess_powershell_exec`].
pub fn assess_powershell(text: &str, force: bool) -> Assessment<PsRisk> {
    assess_powershell_for(text, force, Reader::Any)
}

/// [`assess_powershell`] for a text that only PowerShell reads.
pub fn assess_powershell_exec(text: &str, force: bool) -> Assessment<PsRisk> {
    assess_powershell_for(text, force, Reader::PowerShell)
}

fn assess_powershell_for(text: &str, force: bool, reader: Reader) -> Assessment<PsRisk> {
    if text.is_empty() {
        return Assessment::Pass;
    }
    if let Err(refusal) = powershell_guard_for(text, force, reader) {
        return Assessment::Refused(refusal);
    }
    let classify = |text: &str| {
        let mut risks = ps_classify(text);
        // Deliberate difference: the commands inside `powershell -Command …`, `cmd /c …`, `Start-Process …` too, which the
        // original does not read. One that the expressions describe was refused above already.
        let (carried, mut unread) = carried_risks(text, &risks);
        for risk in carried {
            if risks.iter().all(|known| known.kind() != risk.kind()) {
                risks.push(risk);
            }
        }
        // Deliberate difference: the original knows no cluster or cloud command (`crate::cloud`).
        let (cloud, more) = cloud_risks_read(text, Dialect::Windows);
        risks.extend(cloud.into_iter().map(PsRisk::Cloud));
        unread |= more;
        // Deliberate difference: a part that is not read is held, as on a POSIX line.
        if unread {
            risks.push(PsRisk::unread());
        }
        risks
    };
    let mut risks = classify(text);
    if reader == Reader::Any {
        for risk in typed_lines(text).iter().filter(|line| *line != text).flat_map(|line| classify(line)) {
            // Most were found above already.
            if risks.iter().all(|known| known.kind() != risk.kind()) {
                risks.push(risk);
            }
        }
    }
    if force || !risks.is_empty() {
        Assessment::Hold { forced: force, risks }
    } else {
        Assessment::Pass
    }
}

/// Text typed into a terminal as it is (`tmux.sh send-raw`, the text of `keys`): the driver has
/// no guard there, so the original holds it for a decision instead of refusing (`assessTmux`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedText {
    pub destructive: Option<RuleId>,
    pub risks: Vec<PosixRisk>,
}

impl TypedText {
    pub fn needs_decision(&self) -> bool {
        self.destructive.is_some() || !self.risks.is_empty()
    }
}

pub fn assess_typed_text(text: &str) -> TypedText {
    TypedText { destructive: destructive_rule(text), risks: classify_line_code(text) }
}

fn classify_line_code(text: &str) -> Vec<PosixRisk> {
    with_ports_own(crate::posix::classify_segments(&segments(&shell_scan(text, false))), text, Dialect::Posix)
}

/// Deliberate differences, added after the risks the original finds: a risk in a command that another one carries
/// ([`crate::indirect`]), and the cluster and cloud commands ([`crate::cloud`]), which the original does not know.
fn with_ports_own(mut risks: Vec<PosixRisk>, text: &str, dialect: Dialect) -> Vec<PosixRisk> {
    let carried = indirect_risks(text, &mut risks);
    risks.extend(carried);
    if dialect == Dialect::Windows {
        crate::windows_local::add_windows_risks(&mut risks, text);
    }
    let (cloud, unread) = cloud_risks_read(text, dialect);
    risks.extend(cloud.into_iter().map(PosixRisk::Cloud));
    if unread && !risks.contains(&PosixRisk::Unread) {
        risks.push(PosixRisk::Unread);
    }
    risks
}

/// Risks of a local command line (the agent's own shell), for the local hook.
pub fn assess_local(command: &str) -> Vec<PosixRisk> {
    assess_local_in(command, Dialect::Posix)
}

/// [`assess_local`] for the shells of `dialect`. On Windows the line is also read as PowerShell and `cmd`
/// (`crate::windows_local`, and the cloud commands), next to the POSIX reading, which Git Bash would give it.
///
/// Everything found here is held for approval. Nothing is refused, also not what [`powershell_guard`] refuses over RDP: the
/// POSIX risks of the agent's own shell are not refused either.
pub fn assess_local_in(command: &str, dialect: Dialect) -> Vec<PosixRisk> {
    with_ports_own(classify_line(command), command, dialect)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ported from blast-radius.test.ts, "tmux: blokady drivera przechodzą, --force zawsze czeka,
    // sekret ukryty" — the inner commands, without the `tmux.sh` invocation around them.
    #[test]
    fn tmux_guard_and_hold() {
        assert!(matches!(assess_posix("rm -rf /var/x", Context::Interactive, false), Assessment::Refused(Refusal::Destructive(_))));
        assert!(matches!(assess_posix("systemctl stop nginx", Context::Interactive, false), Assessment::Refused(Refusal::Destructive(_))));
        assert!(matches!(assess_posix("exit", Context::Interactive, false), Assessment::Refused(Refusal::LoginShellExit(_))));
        assert!(matches!(assess_posix("exit", Context::Job, false), Assessment::Pass));
        assert_eq!(assess_posix("ls -la; df -h", Context::Interactive, false), Assessment::Pass);
        assert_eq!(assess_posix("systemctl restart nginx", Context::Interactive, true), Assessment::Hold { forced: true, risks: vec![] });
        match assess_posix("rm -rf /var/x", Context::Interactive, true) {
            Assessment::Hold { forced: true, risks } => assert!(matches!(&risks[0], PosixRisk::Remove { targets, .. } if targets == &["/var/x"])),
            other => panic!("{other:?}"),
        }
        // A secret changes nothing (deliberate difference), and it hides nothing either.
        assert_eq!(assess_posix("PASSWORD=tajne1 ./deploy", Context::Interactive, false), Assessment::Pass);
        assert!(matches!(assess_posix("PASSWORD=tajne1 rm -rf /var/x", Context::Interactive, false), Assessment::Refused(Refusal::Destructive(_))));
        assert!(matches!(assess_posix("PASSWORD=tajne1 ./x; exit", Context::Interactive, false), Assessment::Refused(Refusal::LoginShellExit(_))));
        assert!(matches!(assess_posix("TOKEN=tajne1 git reset --hard", Context::Interactive, false), Assessment::Hold { forced: false, .. }));
        assert!(tmux_driver_blocks("run", "PASSWORD=tajne1 ./deploy", true), "the original refuses it");
        assert!(matches!(assess_posix("rm -rf build", Context::Interactive, false), Assessment::Hold { forced: false, .. }));
    }

    // A refused command stays refused in another spelling of its words (job-v05g, job-6o14).
    #[test]
    fn refused_commands_in_other_spellings() {
        for line in [
            "X=systemctl; $X stop nginx",
            "A=stop; systemctl $A nginx",
            "systemctl \"stop\" nginx",
            "sudo $'systemctl' stop nginx",
            "$SYSTEMCTL stop nginx",
            "$(which systemctl) stop nginx",
            "D=/var/x; rm -rf $D",
        ] {
            assert!(matches!(assess_posix(line, Context::Job, false), Assessment::Refused(Refusal::Destructive(_))), "{line}");
            assert!(assess_typed_text(line).destructive.is_some(), "{line}");
        }
        for line in ["X=status; systemctl $X nginx", "echo \"systemctl\\\" stop\"", "$TOOL stop nginx"] {
            assert_eq!(assess_posix(line, Context::Job, false), Assessment::Pass, "{line}");
        }
    }

    // Ported from "tmux: send-raw i keys wpisują tekst bez strażnika — ryzykowny tekst czeka".
    #[test]
    fn typed_text() {
        assert!(!assess_typed_text("yes").needs_decision());
        assert!(assess_typed_text("rm -rf dane").needs_decision());
        assert!(assess_typed_text("rm -rf /").destructive.is_some());
        assert_eq!(assess_typed_text("git reset --hard").risks[0].kind(), "git-reset");
        assert!(!assess_typed_text("TOKEN=abc123").needs_decision());
        assert!(assess_typed_text("TOKEN=abc123 rm -rf dane").needs_decision());
    }

    // Ported from "rdp: exec/type zbieżne z guard_ps" and "rdp: click, key i inne --force".
    #[test]
    fn rdp_guard_and_hold() {
        assert!(matches!(assess_powershell("Remove-Item C:\\temp\\x -Recurse -Force", false), Assessment::Refused(Refusal::Destructive(r)) if r == partnerit_patterns::PS_REMOVE_RULE));
        assert!(matches!(assess_powershell("Stop-Service W3SVC", false), Assessment::Refused(_)));
        assert_eq!(assess_powershell("Get-Service W3SVC | Format-Table", false), Assessment::Pass);
        assert!(matches!(assess_powershell("Remove-Item .\\stare -Recurse -WhatIf:$false", false), Assessment::Hold { .. }));
        assert_eq!(assess_powershell("Remove-Item .\\stare -Recurse -WhatIf:$true", false), Assessment::Pass);
        assert_eq!(assess_powershell("Remove-Item C:\\x -Recurse -WhatIf", false), Assessment::Pass);
        // Deliberate difference: the original holds this for a decision (the driver's allow list
        // releases the whole text, the classifier finds the removal); here the guard applies the
        // allow list per statement too, so the removal is refused (see `destructive_hit`).
        assert!(matches!(
            assess_powershell("Get-ChildItem C:\\x -WhatIf; Remove-Item C:\\y -Recurse -Force", false),
            Assessment::Refused(Refusal::Destructive(r)) if r == partnerit_patterns::PS_REMOVE_RULE
        ));
        match assess_powershell("Get-ChildItem C:\\x -WhatIf; Remove-Item C:\\y -Recurse -Force", true) {
            Assessment::Hold { forced: true, risks } => assert_eq!(risks.iter().map(PsRisk::kind).collect::<Vec<_>>(), ["ps-remove"]),
            other => panic!("{other:?}"),
        }
        match assess_powershell("Stop-Service W3SVC -Force", true) {
            Assessment::Hold { forced: true, risks } => assert_eq!(risks[0].kind(), "ps-service"),
            other => panic!("{other:?}"),
        }
        assert_eq!(assess_powershell("Get-Date", true), Assessment::Hold { forced: true, risks: vec![] });
        assert_eq!(assess_powershell("net user bob Tajne123", false), Assessment::Pass);
        assert!(matches!(assess_powershell("net user bob Tajne123; Stop-Service W3SVC", false), Assessment::Refused(Refusal::Destructive(_))));
        assert!(rdp_driver_blocks("net user bob Tajne123", true), "the original refuses it");
        assert!(label_guard("Usuń", false).is_err());
        assert!(label_guard("Usuń", true).is_ok());
        assert!(label_guard("OK", false).is_ok());
        assert!(label_guard("", false).is_ok());
        assert!(keys_guard(&["alt+F4"], false).unwrap_err().force_overrides());
        assert!(keys_guard(&["Return"], false).is_ok());
        assert!(keys_guard(&["ctrl+alt+Delete"], true).is_ok());
        assert!(!Refusal::LoginShellExit(partnerit_patterns::PS_REMOVE_RULE).force_overrides());
    }

    fn refused_destructive<R>(a: &Assessment<R>) -> bool {
        matches!(a, Assessment::Refused(Refusal::Destructive(_)))
    }

    // Deliberate differences from the drivers (gaps of the original patterns, closed in partnerit-patterns).
    #[test]
    fn posix_long_options_are_refused_like_short_ones() {
        for text in ["rm --recursive /x", "rm --recursive --force /x", "rm -rf --no-preserve-root /", "chmod --recursive 777 /", "iptables --flush"] {
            assert!(refused_destructive(&assess_posix(text, Context::Interactive, false)), "{text}");
            assert!(refused_destructive(&assess_posix(text, Context::Job, false)), "{text}");
            assert!(matches!(assess_posix(text, Context::Interactive, true), Assessment::Hold { forced: true, .. }), "{text}");
            assert!(assess_typed_text(text).destructive.is_some(), "{text}");
        }
        // A relative target: the guard passes it, like `rm -r -f x`, and the classifier holds it
        // for a decision, as it holds `rm -rf build`.
        for (long, short) in [("rm -r --force x", "rm -r -f x"), ("rm --force --recursive x", "rm -f -r x")] {
            assert!(posix_guard(short, Context::Interactive, false).is_ok(), "{short}");
            assert!(posix_guard(long, Context::Interactive, false).is_ok(), "{long}");
            match assess_posix(long, Context::Interactive, false) {
                Assessment::Hold { forced: false, risks } => assert!(matches!(&risks[0], PosixRisk::Remove { targets, .. } if targets == &["x"]), "{long}"),
                other => panic!("{long}: {other:?}"),
            }
        }
        // Harmless: not refused, nothing to hold, as for `rm -h` and `rm -i file`.
        for (long, short) in [("rm --help", "rm -h"), ("rm --interactive file", "rm -i file")] {
            assert_eq!(assess_posix(short, Context::Interactive, false), Assessment::Pass, "{short}");
            assert_eq!(assess_posix(long, Context::Interactive, false), Assessment::Pass, "{long}");
        }
    }

    #[test]
    fn powershell_allow_list_per_statement() {
        let refused = |t: &str| refused_destructive(&assess_powershell(t, false));
        assert!(refused("shutdown /r; shutdown /a"));
        // `shutdown /a` alone passes the guard, and the classifier no longer holds it either
        // (deliberate difference: the original's abort expression `^\s*shutdown(\.exe)?\s.*\s\/a`
        // needs a word between `shutdown` and `/a`, so the two layers disagreed).
        assert!(powershell_guard("shutdown /a", false).is_ok());
        assert_eq!(assess_powershell("shutdown /a", false), Assessment::Pass);
        assert_eq!(assess_powershell("shutdown /r /t 60 /a", false), Assessment::Pass);
        assert!(refused("Remove-Item C:\\x -Recurse; Get-Item y -WhatIf"));
        assert_eq!(assess_powershell("Remove-Item C:\\x -Recurse -WhatIf", false), Assessment::Pass);
        assert!(refused("Remove-Item C:\\x -Recurse -WhatIf:$false"));
        assert!(refused("Stop-Service x -WhatIf:$false"));
        // A newline separates statements like `;`.
        assert!(refused("Remove-Item C:\\x -Recurse\nGet-Item y -WhatIf"));
        assert!(refused("shutdown /r /t 0\nshutdown /a"));
        // A `-WhatIf` releases only the pipeline stage it is a parameter of (deliberate
        // difference: in the driver and the original classifier it released the whole pipeline).
        assert_eq!(assess_powershell("Get-ChildItem C:\\x | Remove-Item -WhatIf", false), Assessment::Pass);
        assert!(refused("Get-ChildItem C:\\x -WhatIf | Remove-Item"));
        // The same through the driver-shaped functions.
        assert!(rdp_driver_blocks("shutdown /r; shutdown /a", false));
        assert!(!rdp_driver_blocks("shutdown /r; shutdown /a", true));
        assert!(rdp_destructive("Remove-Item C:\\x -Recurse; Get-Item y -WhatIf"));
        assert!(!rdp_destructive("shutdown /a"));
    }

    // The gaps of job-8vg.30 and job-8vg.31: refused without force; with force held, and the
    // classifier shows what would happen.
    #[test]
    fn closed_gaps_are_refused_and_forced_holds_show_the_risk() {
        for (text, kind) in [
            ("rm -r -f /x", "rm"),
            ("rm -v -f /x", "rm"),
            ("rm /x -rf", "rm"),
            ("rm -rf \"/x\"", "rm"),
        ] {
            assert!(refused_destructive(&assess_posix(text, Context::Interactive, false)), "{text}");
            match assess_posix(text, Context::Interactive, true) {
                Assessment::Hold { forced: true, risks } => assert_eq!(risks.iter().map(PosixRisk::kind).collect::<Vec<_>>(), [kind], "{text}"),
                other => panic!("{text}: {other:?}"),
            }
        }
        // Not in the classifier's list: held because forced, with no measured risk.
        for text in ["iptables -t nat -F", "chmod 777 -R /", "systemctl --now disable nginx"] {
            assert!(refused_destructive(&assess_posix(text, Context::Job, false)), "{text}");
            assert!(matches!(assess_posix(text, Context::Job, true), Assessment::Hold { forced: true, .. }), "{text}");
        }
        for (text, kind) in [
            ("Remove-Item C:\\x -Recurse -Force | Out-Null -WhatIf", "ps-remove"),
            ("Remove-Item C:\\x -Recurse -Force \"-WhatIf\"", "ps-remove"),
            ("shutdown /r & shutdown /a", "ps-computer"),
            ("Remove-Item C:\\x -Recurse; Get-Item y", "ps-remove"),
            ("Stop-Service W3SVC <# -WhatIf #>", "ps-service"),
        ] {
            assert!(refused_destructive(&assess_powershell(text, false)), "{text}");
            match assess_powershell(text, true) {
                Assessment::Hold { forced: true, risks } => assert!(risks.iter().any(|r| r.kind() == kind), "{text}: {risks:?}"),
                other => panic!("{text}: {other:?}"),
            }
        }
        // Harmless look-alikes are not refused (the classifier still holds a removal such as
        // `rm -f file` for a decision, as the original does).
        for text in ["rm file.txt", "rm -f file", "grep -r -f patterns dir", "iptables -L | grep -F x", "rm a; ls -R /", "chmod 644 f && chmod -R 777 ./x"] {
            assert!(posix_guard(text, Context::Interactive, false).is_ok(), "{text}");
        }
        for text in ["Get-ChildItem -Recurse", "Get-ChildItem C:\\x -Recurse | Measure-Object", "shutdown /a", "Set-Service W3SVC -StartupType Manual"] {
            assert_eq!(assess_powershell(text, false), Assessment::Pass, "{text}");
        }
    }
}
