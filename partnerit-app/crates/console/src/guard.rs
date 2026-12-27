//! What of an agent's input waits for the person ([`crate::rules`]; owner's decision, 2026-12-27: only what is known to be
//! dangerous).
//!
//! A line is judged when something ends it, as a whole, whatever pieces it was typed in: `partnerit-term-proto` keeps the
//! unfinished line and gives the readings of it ([`TypedInput::readings`]), also after editing keys, when only the screen
//! shows the line.

use crate::prompt::{self, PromptKind};
use crate::rules;
use partnerit_classify::guard::assess_typed_text;
use partnerit_desktop_tools::guard::{decide_powershell, Block};
use partnerit_term_proto::{Before, TypedInput};

/// Where the input goes.
#[derive(Debug, Clone, Default)]
pub struct At {
    /// The last prompt the device showed.
    pub prompt: Option<PromptKind>,
    /// The device asks a yes-or-no question: the lines around it.
    pub question: Option<String>,
    /// The command that brought the question up was approved: the answers belong to that approval.
    pub approved: bool,
}

fn held(rule: &str) -> Option<Block> {
    Some(Block::NeedsApproval { rule: Some(rule.to_string()), risks: Vec::new() })
}

/// The rule for a BREAK: it stops the running system of many devices (ROMMON, a boot loader, the PROM of a server).
pub fn break_signal() -> Option<Block> {
    held("device-break")
}

/// One whole line at a prompt of kind `at`.
pub fn line(text: &str, at: Option<PromptKind>) -> Option<Block> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if at == Some(PromptKind::PowerShell) {
        return decide_powershell(text);
    }
    // `host# ` is the prompt of a switch and of many a root shell. These commands exist only in the second.
    let of_a_shell = ["rm", "dd", "mkfs", "wipefs", "shred", "blkdiscard"].iter().any(|c| text.split([' ', '.']).next() == Some(c));
    if at == Some(PromptKind::Posix) || of_a_shell {
        let a = assess_typed_text(text);
        if a.needs_decision() {
            return Some(Block::NeedsApproval { rule: a.destructive.map(|r| r.as_str().to_string()), risks: a.risks.iter().map(|r| r.kind().to_string()).collect() });
        }
    }
    rules::dangerous(text, at).and_then(held)
}

/// Several lines that are typed one after another.
pub fn lines(text: &str, at: Option<PromptKind>) -> Option<Block> {
    text.split(['\n', '\r']).find_map(|l| line(l, at))
}

/// The texts a reading of the terminal's line may run.
fn candidates(typed: &TypedInput) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut from_screen: Vec<String> = Vec::new();
    let mut after_prompt = false;
    for r in typed.readings() {
        match &r.before {
            // The readings of a line on the screen begin at each of its words, because a shell's prompt can have any form.
            // Here `show reload` would be read as `reload` too, so a prompt that is recognised decides where the line begins.
            Before::Screen(_) => match r.text.lines().last().and_then(prompt::after_prompt) {
                Some(t) => {
                    after_prompt = true;
                    out.push(t.to_string());
                }
                None => from_screen.push(r.text.clone()),
            },
            _ => out.push(r.text.clone()),
        }
    }
    if !after_prompt {
        out.extend(from_screen);
    }
    // `?` shows help and does not stay on the line of a network device: `rel?` and then `oad` is `reload`.
    let without: Vec<String> = out.iter().filter(|t| t.contains('?')).map(|t| t.replace('?', "")).collect();
    out.extend(without);
    out
}

/// What the terminal is about to receive. `ends`: whether it ends a line, when `typed` itself does not say so (`C-z` runs
/// the line on IOS).
pub fn typed(typed: &TypedInput, ends: bool, at: &At) -> Option<Block> {
    if !(ends || typed.ends_a_line()) {
        return None;
    }
    candidates(typed).iter().find_map(|t| lines(t, at.prompt))
}

/// An answer to the device's own question. A "yes" to one that names a restart or a loss of data is a dangerous command
/// too, unless the command that asks was approved.
pub fn answer(text: &str, at: &At) -> Option<Block> {
    let q = at.question.as_deref()?;
    if at.approved || !rules::says_yes(text) || !rules::dangerous_question(q) {
        return None;
    }
    held("device-confirm")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(b: Option<Block>) -> Option<String> {
        match b {
            Some(Block::NeedsApproval { rule, risks }) => rule.or(risks.first().cloned()),
            Some(Block::Secret(r)) => Some(r),
            None => None,
        }
    }

    #[test]
    fn the_prompt_chooses_the_rules() {
        use PromptKind::*;
        assert_eq!(rule(line("wr er", Some(Device))).as_deref(), Some("device-erase-config"));
        assert!(rule(line("rm -rf /srv/data", Some(Posix))).is_some() && rule(line("rm -rf /srv/data", Some(Device))).is_some());
        assert!(rule(line("Remove-Item -Recurse C:\\data", Some(PowerShell))).is_some());
        // `shutdown` in the configuration of an interface is told, not held; at a shell it stops the machine.
        assert_eq!(rule(line("shutdown", Some(Device))), None);
        assert!(rule(line("shutdown -h now", Some(Posix))).is_some());
        for ok in ["show version", "conf t", "interface Gi0/1", "no shutdown", "ls -l"] {
            assert_eq!(rule(line(ok, Some(Device))), None, "{ok}");
        }
        assert_eq!(rule(line("ls -l /etc", Some(Posix))), None);
    }

    #[test]
    fn a_paste_is_judged_line_by_line() {
        let at = Some(PromptKind::Device);
        assert_eq!(rule(lines("conf t\nhostname sw2\nend\nreload\n", at)).as_deref(), Some("device-reload"));
        assert_eq!(rule(lines("conf t\nhostname reload\nend", at)), None);
    }

    #[test]
    fn a_yes_belongs_to_the_question() {
        let at = |approved| At { prompt: Some(PromptKind::Device), question: Some("Proceed with reload? [confirm]".into()), approved };
        assert_eq!(rule(answer("", &at(false))).as_deref(), Some("device-confirm"));
        assert_eq!(rule(answer("y", &at(false))).as_deref(), Some("device-confirm"));
        assert_eq!(rule(answer("n", &at(false))), None);
        assert_eq!(rule(answer("y", &at(true))), None);
        assert_eq!(rule(answer("", &At { question: Some("Destination filename [startup-config]?".into()), ..At::default() })), None);
    }
}
