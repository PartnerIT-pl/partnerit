//! What of an agent's input waits for the person ([`crate::rules`]; owner's decision, 2026-12-27: only what is known to be
//! dangerous).
//!
//! A line is judged when something ends it, as a whole, whatever pieces it was typed in: `partnerit-term-proto` keeps the
//! unfinished line and gives the readings of it ([`TypedInput::readings`]), also after editing keys, when only the screen
//! shows the line.

use crate::prompt::{self, PromptKind};
use crate::rules;
use partnerit_classify::guard::{assess_powershell, assess_typed_text, Assessment};
use partnerit_classify::posix::PosixRisk;
use partnerit_classify::{detect_with, Detection, PsRisk};
use partnerit_desktop_tools::guard::{decide_powershell, Block};
use partnerit_term_proto::{Before, TypedInput};

/// Where the input goes.
#[derive(Debug, Clone, Default)]
pub struct At {
    /// The last prompt the device showed.
    pub prompt: Option<PromptKind>,
    /// Something else than that prompt stands there now, and it is not recognised: maybe the prompt of a shell.
    pub unrecognised: bool,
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

/// What the rules of the shells say of `text`.
fn shell(text: &str) -> Option<Block> {
    let a = assess_typed_text(text);
    a.needs_decision().then(|| Block::NeedsApproval { rule: a.destructive.map(|r| r.as_str().to_string()), risks: a.risks.iter().map(|r| r.kind().to_string()).collect() })
}

/// The commands of a line, as far as a device and a shell separate them alike.
fn commands(text: &str) -> impl Iterator<Item = &str> {
    text.split([';', '&', '|']).map(str::trim)
}

/// Whether a line has a command that exists only in a shell, whatever the prompt looks like ([`only_in_a_shell`]). It is found
/// behind a backslash, quotes, assignments and the programs that carry another command (`env`, `nohup`, `timeout`, `sh -c`), as
/// `partnerit-classify` reads a line of a shell; what that cannot read is not known, and passes.
fn of_a_shell(text: &str) -> bool {
    let runs = |line: &str, first: Option<&str>| matches!(detect_with(line, &|words: &[&str]| only_in_a_shell(words, first).then(String::new)), Detection::Runs(_));
    // A device cuts its line at another place than a shell, for example inside a quote that is none to it.
    runs(text, None) || commands(text).any(|c| runs(c, c.split_whitespace().next()))
}

/// `sudo` and `doas`, a program that destroys data, also with its path, `shutdown` with an option or a time (alone, or with a VLAN, it
/// is the command of a switch), and what restarts a machine in a spelling that no device has. `first`: the first word of the command that
/// carries this one, when it is known (`include reboot|shutdown` of a device has none).
fn only_in_a_shell(words: &[&str], first: Option<&str>) -> bool {
    let (Some(command), args) = (words.first(), words.get(1..).unwrap_or_default()) else { return false };
    let (dir, name) = command.rsplit_once('/').unwrap_or(("", command));
    let arg = args.first().copied().unwrap_or("");
    match name.split('.').next().unwrap_or("") {
        "sudo" | "doas" | "rm" | "dd" | "mkfs" | "wipefs" | "shred" | "blkdiscard" => true,
        "busybox" | "toybox" => only_in_a_shell(args, first),
        "shutdown" if arg == "now" || arg.starts_with(['-', '+', '/']) || arg.contains(':') => true,
        // `/sbin/reboot`, `nohup reboot`. The bare words are for the rules of the devices, also behind the `do` of IOS and the
        // `exec` of FortiOS, and `/system/reboot` is a menu of RouterOS.
        "reboot" | "poweroff" | "halt" | "shutdown" => dir.ends_with("bin") || dir.is_empty() && first.is_some_and(|f| f != *command && !matches!(f, "do" | "exec")),
        "systemctl" => args.iter().find(|a| !a.starts_with('-')).is_some_and(|verb| matches!(*verb, "reboot" | "poweroff" | "halt")),
        "init" | "telinit" => matches!(arg, "0" | "6"),
        _ => false,
    }
}

/// At a prompt that is not recognised: the rules of the shells, without what they say of the words of a device (`no shutdown`,
/// `show reboot`) or of a line they cannot read. Only what is known to be dangerous is held.
fn maybe_a_shell(text: &str) -> Option<Block> {
    std::iter::once(text).chain(commands(text)).find_map(|c| {
        let a = assess_typed_text(c);
        let known = a.destructive.is_some_and(|r| r.as_str() != "posix.destructive.shutdown") || a.risks.iter().any(|r| *r != PosixRisk::Unread);
        known.then(|| shell(c)).flatten()
    })
}

/// One whole line at the prompt of `at`.
pub fn line(text: &str, at: &At) -> Option<Block> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let powershell = at.prompt == Some(PromptKind::PowerShell);
    if powershell && !at.unrecognised {
        return decide_powershell(text);
    }
    // `host# ` is the prompt of a switch and of many a root shell.
    let by_shell = if at.prompt == Some(PromptKind::Posix) || of_a_shell(text) {
        shell(text)
    } else if at.unrecognised || at.prompt.is_none() {
        maybe_a_shell(text)
    } else {
        None
    };
    by_shell.or_else(|| rules::dangerous(text, at.prompt).and_then(held)).or_else(|| if powershell { maybe_powershell(text) } else { None })
}

/// At a prompt that is not recognised, after one of PowerShell: it may still be PowerShell (a prompt of the person's own), so what its
/// rules know as dangerous is held beside what the other rules hold. As in [`maybe_a_shell`], not what they say of the `shutdown`
/// of a device or of a line that they cannot read.
fn maybe_powershell(text: &str) -> Option<Block> {
    const UNREAD: &str = "ps.destructive.port.unread-command";
    let known = match assess_powershell(text, false) {
        Assessment::Pass => false,
        Assessment::Refused(r) => match r.rule().as_str() {
            "ps.destructive.computer-shutdown" => text.to_ascii_lowercase().contains("-computer"),
            rule => rule != UNREAD,
        },
        Assessment::Hold { risks, .. } => risks.iter().any(|r| !matches!(r, PsRisk::Destructive { rule, .. } if rule.as_str() == UNREAD)),
    };
    known.then(|| decide_powershell(text)).flatten()
}

/// Several lines that are typed one after another.
pub fn lines(text: &str, at: &At) -> Option<Block> {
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
    candidates(typed).iter().find_map(|t| lines(t, at))
}

/// An answer to the device's own question, as the bytes that are sent. Anything but a no to one that names a restart or a loss of
/// data is a dangerous command too, unless the command that asks was approved.
pub fn answer(text: &str, at: &At) -> Option<Block> {
    let q = at.question.as_deref()?;
    if at.approved || rules::says_no(text, q) || !rules::dangerous_question(q) {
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

    fn line(text: &str, at: Option<PromptKind>) -> Option<Block> {
        super::line(text, &At { prompt: at, ..At::default() })
    }

    fn lines(text: &str, at: Option<PromptKind>) -> Option<Block> {
        super::lines(text, &At { prompt: at, ..At::default() })
    }

    /// `host# `, `root@host# ` and `[root@host]# ` are shells whose prompt does not say so.
    #[test]
    fn a_shell_behind_another_prompt() {
        use PromptKind::*;
        for held in ["sudo rm -rf /srv", "doas rm -rf /srv", "/bin/rm -rf /srv", "/sbin/mkfs.ext4 /dev/sda1", "shutdown -h now", "shutdown now", "shutdown +5", "shutdown 22:00", "sudo shutdown now", "cd /srv && rm -rf data", "sudo systemctl stop nginx"] {
            for at in [Some(Device), Some(Boot), None] {
                assert!(line(held, at).is_some(), "{held} at {at:?}");
            }
        }
        // Another prompt than the last one, for example of the system that the boot loader started.
        let after_boot = At { prompt: Some(Boot), unrecognised: true, ..At::default() };
        for held in ["systemctl stop nginx", "echo x > /dev/sda", "zpool destroy tank", "git clean -fdx", "no shutdown; systemctl stop nginx"] {
            assert!(line(held, None).is_some() && super::line(held, &after_boot).is_some(), "{held}");
        }
        assert_eq!(rule(super::line("boot", &after_boot)).as_deref(), Some("device-boot"));
        for free in ["shutdown", "no shutdown", "shutdown vlan 10", "interface Gi0/1", "show reboot history", "show run | include shutdown", "description reboot \"x", "sudo ls /srv", "banner motd ^ call 555 ^", "ls -l"] {
            for at in [Some(Device), None] {
                assert_eq!(rule(line(free, at)), None, "{free} at {at:?}");
            }
        }
    }

    /// The usual spellings of a shell's dangerous commands, and what a device's own lines look like beside them.
    #[test]
    fn a_shells_command_in_another_spelling() {
        use PromptKind::*;
        let unknown = |prompt| At { prompt, unrecognised: true, ..At::default() };
        let places = [At { prompt: Some(Device), ..At::default() }, At { prompt: Some(Boot), ..At::default() }, At::default(), unknown(Some(Device)), unknown(Some(Boot)), unknown(Some(PowerShell))];
        for held in [
            "\\rm -rf /srv", "'rm' -rf /srv", "env rm -rf /srv", "env -i A=b rm -rf /srv", "nohup rm -rf /srv &", "LC_ALL=C rm -rf /srv", "A=b nohup nice -n 5 rm -rf /srv", "exec rm -rf /srv", "command rm -rf /srv", "time rm -rf /srv", "timeout 60 rm -rf /srv",
            "busybox rm -rf /srv", "cd /srv; env dd if=/dev/zero of=/dev/sda", "systemctl reboot", "systemctl poweroff", "systemctl halt", "systemctl --force reboot", "/usr/bin/systemctl reboot", "init 0", "init 6", "/sbin/init 0", "/sbin/reboot", "/usr/sbin/poweroff", "/sbin/halt -p",
            "rm -rf \"/srv", "sudo rm -rf $(cat /srv/list", "/bin/rm -rf '/srv", "(rm -rf /srv)", "/sbin/shutdown", "nohup reboot", "\\reboot", "env shutdown -h now", "LC_ALL=C shutdown now", "sudo systemctl reboot", "sync && systemctl reboot",
        ] {
            for at in &places {
                assert!(super::line(held, at).is_some(), "{held} at {at:?}");
            }
        }
        for free in [
            "shutdown", "no shutdown", "do shutdown", "shutdown vlan 10", "undo shutdown", "show reboot history", "show reload", "show env", "show init 0", "description env rm", "description \\rm \"x", "logging host 192.0.2.1", "exec-timeout 0 0", "time-range fake", "env print", "show system init",
            "systemctl status reboot.target", "init 3", "banner motd ^ nohup reboot ^", "ls /sbin/reboot", "env", "interface Gi0/1", "show run | include reboot|shutdown", "show run | include reboot | shutdown", "reboot cancel", "clock timezone CET 1",
        ] {
            for at in &places {
                assert_eq!(rule(super::line(free, at)), None, "{free} at {at:?}");
            }
        }
    }

    /// The rules of PowerShell alone count only at its prompt; behind it may be a switch again, or PowerShell with a prompt of its own.
    #[test]
    fn after_powershell() {
        let at = |unrecognised| At { prompt: Some(PromptKind::PowerShell), unrecognised, ..At::default() };
        assert_eq!(rule(super::line("reload", &at(true))).as_deref(), Some("device-reload"));
        for held in ["rm -rf /srv", "write erase", "systemctl stop nginx", "Remove-Item -Recurse C:\\data", "Stop-Computer", "Restart-Computer -Force", "shutdown /r /t 0"] {
            assert!(super::line(held, &at(true)).is_some(), "{held}");
        }
        for (line, held) in [("Remove-Item -Recurse C:\\data", true), ("shutdown /r /t 0", true), ("Get-ChildItem", false), ("reload", false)] {
            assert_eq!(super::line(line, &at(false)).is_some(), held, "{line}");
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
        let at = |approved| At { prompt: Some(PromptKind::Device), question: Some("Proceed with reload? [confirm]".into()), approved, ..At::default() };
        assert_eq!(rule(answer("", &at(false))).as_deref(), Some("device-confirm"));
        assert_eq!(rule(answer("y", &at(false))).as_deref(), Some("device-confirm"));
        assert_eq!(rule(answer("n", &at(false))), None);
        assert_eq!(rule(answer("yes", &At { question: Some("Reboot the system ? [yes,no] (no) ".into()), ..At::default() })).as_deref(), Some("device-confirm"));
        assert_eq!(rule(answer("y", &at(true))), None);
        assert_eq!(rule(answer("", &At { question: Some("Destination filename [startup-config]?".into()), ..At::default() })), None);
    }
}
