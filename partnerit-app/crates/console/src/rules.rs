//! The dangerous commands of devices that have a console: switches, routers, firewalls, boot loaders, management boards.
//!
//! Owner's decision, 2026-12-27: only what is known to be dangerous waits for the person's approval; an unknown command
//! passes. So this is a list, and a command that is not on it is not "safe", only not known.
//!
//! The command lines of these systems accept the beginning of a word when it is the only one that fits (`rel`, `wr er`,
//! `del /f /r`). [`is`] compares words that way, from the shortest beginning that is no other command of the systems below.
//!
//! What cuts the console's own path (an interface or a VLAN that goes down) is not held: the application does not know which
//! interface the console uses. [`may_cut_the_path`] only lets the result say so.
//!
//! The rules of shells are not here: at a shell's prompt behind a console `partnerit-classify` decides
//! ([`crate::guard`]).

use crate::prompt::{PromptKind, Waits};
use regex::Regex;
use std::sync::LazyLock;

/// Whether `word` is `full` or a beginning of it with at least `least` characters.
fn is(word: &str, full: &str, least: usize) -> bool {
    word.len() >= least && full.starts_with(word)
}

/// The words of one command, as the rules compare them.
fn words(command: &str) -> Vec<String> {
    let c = command.trim().to_ascii_lowercase();
    // MikroTik: `/system/reboot` and `/system reboot` are one command; the options of IOS (`/force`) keep their stroke.
    let path = c.starts_with('/') || c.starts_with(':');
    let mut out: Vec<String> = Vec::new();
    for w in c.split_whitespace() {
        if path && !w.contains(':') && !w.contains('=') {
            out.extend(w.split('/').filter(|p| !p.is_empty()).map(str::to_string));
        } else {
            out.push(w.trim_start_matches(':').to_string());
        }
    }
    // `do` runs an EXEC command from the configuration mode (IOS), `run` an operational one (Junos).
    while out.len() > 1 && matches!(out[0].as_str(), "do" | "run") {
        out.remove(0);
    }
    out
}

/// Whether an argument names files of the device: a file system, or a file the system starts with.
fn names_files(w: &str) -> bool {
    const STORES: [&str; 20] = [
        "flash", "bootflash", "nvram", "disk0", "disk1", "slot0", "slot1", "usbflash0", "usb0", "harddisk", "sup-bootflash", "volatile", "cfcard", "crashinfo", "stby-", "sda", "cfa0", "usba0", "logflash",
        "system",
    ];
    const FILES: [&str; 15] = [".bin", ".cfg", ".cc", ".pat", ".spa", ".pkg", ".img", ".swi", ".tgz", ".tar", ".ipe", ".zip", ".dat", "startup-config", "config.text"];
    w.split_once(':').is_some_and(|(store, _)| STORES.iter().any(|s| store.starts_with(s))) || FILES.iter().any(|f| w.ends_with(f)) || matches!(w, "/f" | "/r" | "/force" | "/recursive" | "/unreserved" | "/all")
}

/// The rule that knows `command` as dangerous at a prompt of kind `at`; `None` for everything else.
fn one(command: &str, at: Option<PromptKind>) -> Option<&'static str> {
    let w = words(command);
    let t = |i: usize| w.get(i).map(String::as_str).unwrap_or("");
    let any = |full: &str, least: usize| w.iter().skip(1).any(|x| is(x, full, least));
    let boot = at == Some(PromptKind::Boot);
    if w.is_empty() {
        return None;
    }

    // ---- restarts
    if is(t(0), "reload", 3) && !is(t(1), "cancel", 3) {
        return Some("device-reload");
    }
    if is(t(0), "reboot", 3) && !is(t(1), "cancel", 3) {
        return Some("device-reboot");
    }
    // Junos, PAN-OS.
    if is(t(0), "request", 3) {
        if is(t(1), "system", 3) || is(t(1), "vmhost", 2) {
            if is(t(2), "zeroize", 1) || is(t(2), "private-data-reset", 4) {
                return Some("device-factory-reset");
            }
            if is(t(2), "reboot", 1) || is(t(2), "halt", 1) || is(t(2), "power-off", 1) || is(t(2), "power-cycle", 7) || w.iter().skip(3).any(|x| x == "reboot") {
                return Some("device-reboot");
            }
        }
        if (is(t(1), "restart", 4) || is(t(1), "shutdown", 2)) && is(t(2), "system", 3) {
            return Some("device-reboot");
        }
    }
    // MikroTik.
    if is(t(0), "system", 3) {
        if is(t(1), "reset-configuration", 5) {
            return Some("device-factory-reset");
        }
        if is(t(1), "reboot", 3) || is(t(1), "shutdown", 2) || (t(1) == "node" && matches!(t(2), "halt" | "reboot")) {
            return Some("device-reboot");
        }
        if is(t(1), "switchover", 6) {
            return Some("device-switchover");
        }
    }
    if t(0).len() > 5 && is(t(0), "reset-configuration", 7) {
        return Some("device-factory-reset");
    }
    // Fortinet.
    if is(t(0), "execute", 3) {
        if t(1).starts_with("factoryreset") || is(t(1), "factoryreset", 3) {
            return Some("device-factory-reset");
        }
        if is(t(1), "reboot", 3) || is(t(1), "shutdown", 2) || is(t(1), "restore", 4) {
            return Some("device-reboot");
        }
        if is(t(1), "formatlogdisk", 6) || is(t(1), "erase-disk", 5) || (t(1) == "disk" && is(t(2), "format", 4)) {
            return Some("device-format");
        }
    }
    // Comware and VRP.
    if is(t(0), "schedule", 4) && is(t(1), "reboot", 3) {
        return Some("device-reboot");
    }
    // Management boards: iDRAC, ILOM, iLO.
    if t(0) == "racadm" {
        if matches!(t(1), "racresetcfg" | "systemerase") {
            return Some("device-factory-reset");
        }
        if t(1) == "serveraction" && !matches!(t(2), "powerstatus" | "powerup" | "") {
            return Some("device-power");
        }
    }
    if matches!(t(0), "reset" | "stop") && w.iter().skip(1).any(|x| x.starts_with("/sys") || x == "system1") {
        return Some("device-power");
    }
    if (t(0) == "power" && matches!(t(1), "off" | "reset" | "cycle" | "warm")) || matches!(t(0), "poweroff" | "power-off" | "halt") {
        return Some("device-power");
    }
    if is(t(0), "hw-module", 2) && (any("reload", 3) || any("reset", 3) || any("power-cycle", 6)) {
        return Some("device-reload");
    }
    if is(t(0), "redundancy", 3) && is(t(1), "force-switchover", 5) {
        return Some("device-switchover");
    }
    if w.iter().skip(1).any(|x| x == "/reload") {
        return Some("device-reload");
    }

    // ---- the configuration and the file systems
    if is(t(0), "write", 2) && is(t(1), "erase", 1) {
        return Some("device-erase-config");
    }
    if is(t(0), "erase", 2) && w.len() > 1 {
        let config = is(t(1), "startup-config", 2) || t(1).starts_with("nvram") || is(t(1), "all", 3);
        return Some(if config { "device-erase-config" } else { "device-erase-storage" });
    }
    if is(t(0), "format", 2) && w.len() > 1 {
        return Some("device-format");
    }
    if is(t(0), "squeeze", 2) && w.len() > 1 {
        return Some("device-erase-storage");
    }
    // Junos edits its candidate configuration with `delete interfaces …`: nothing happens before the commit.
    if is(t(0), "delete", 3) && w.iter().skip(1).any(|x| names_files(x)) {
        return Some("device-delete-file");
    }
    if is(t(0), "file", 3) && (is(t(1), "delete", 3) || is(t(1), "remove", 3)) {
        return Some("device-delete-file");
    }
    if is(t(0), "disk", 4) && is(t(1), "format-drive", 6) {
        return Some("device-format");
    }
    // VRP, Comware, IOS XE, NX-OS, ASA, Junos.
    if is(t(0), "reset", 3) {
        if is(t(1), "saved-configuration", 2) {
            return Some("device-erase-config");
        }
        if is(t(1), "factory-configuration", 3) {
            return Some("device-factory-reset");
        }
        if is(t(1), "recycle-bin", 3) {
            return Some("device-delete-file");
        }
    }
    if is(t(0), "factory-reset", 4) || (is(t(0), "restore", 4) && is(t(1), "factory-default", 3)) || (is(t(0), "load", 2) && is(t(1), "factory-default", 3)) || (is(t(0), "configure", 4) && is(t(1), "factory-default", 1)) {
        return Some("device-factory-reset");
    }
    if is(t(0), "clear", 2) && is(t(1), "configure", 4) && (w.len() == 2 || is(t(2), "all", 1) || is(t(2), "primary", 3)) {
        return Some("device-erase-config");
    }
    // The device's own key goes, and with it every way in over SSH.
    if is(t(0), "crypto", 3) && t(1) == "key" && is(t(2), "zeroize", 1) {
        return Some("device-key-zeroize");
    }

    // ---- what makes a running device stop answering
    if is(t(0), "debug", 3) && t(1) == "all" {
        return Some("device-debug-all");
    }
    if t(0) == "test" && t(1) == "crash" {
        return Some("device-reload");
    }

    // ---- boot loaders
    if matches!(t(0), "nand" | "sf" | "mmc" | "ubi" | "flash" | "onenand" | "scsi" | "usb" | "nvme") {
        if matches!(t(1), "erase" | "scrub" | "remove" | "wipe") || t(1).starts_with("erase.") || t(1).starts_with("scrub.") {
            return Some("device-erase-storage");
        }
        if matches!(t(1), "write" | "update") || t(1).starts_with("write.") {
            return Some("device-write-storage");
        }
    }
    if t(0) == "env" && matches!(t(1), "default" | "erase") {
        return Some("device-erase-config");
    }
    if boot && (t(0).starts_with("boot") || matches!(t(0), "reset" | "go")) {
        return Some("device-boot");
    }
    // HPE ProCurve and Aruba switches: `boot` restarts at once. In the configuration mode of others `boot system …` only
    // names the next image.
    if t(0) == "boot" && at != Some(PromptKind::Boot) && (w.len() == 1 || is(t(1), "active", 3) || is(t(1), "standby", 3) || is(t(1), "member", 3) || (is(t(1), "system", 3) && matches!(t(2), "primary" | "secondary") || (is(t(1), "system", 3) && is(t(2), "flash", 2) && matches!(t(3), "primary" | "secondary")))) {
        return Some("device-boot");
    }
    None
}

/// The rule for one line, which may hold several commands (`;` on MikroTik, NX-OS and U-Boot, `&&` on U-Boot).
pub fn dangerous(line: &str, at: Option<PromptKind>) -> Option<&'static str> {
    line.split([';', '&', '{', '}']).find_map(|c| {
        // What follows a pipe filters the output.
        one(c.split('|').next().unwrap_or(""), at)
    })
}

/// Whether the line may take down an interface, an address or a VLAN: over a network the console could be on it.
pub fn may_cut_the_path(line: &str) -> bool {
    line.split([';', '&']).any(|c| {
        let w = words(c);
        let t = |i: usize| w.get(i).map(String::as_str).unwrap_or("");
        let removes = matches!(t(0), "no" | "undo" | "default" | "clear");
        (is(t(0), "shutdown", 4) && w.len() == 1)
            || (removes && (is(t(1), "interface", 3) || t(1) == "vlan" || (t(1) == "ip" && (is(t(2), "address", 3) || is(t(2), "routing", 4) || t(2) == "route"))))
            || (matches!(t(0), "set" | "delete" | "deactivate" | "interface" | "ip") && w.iter().skip(1).any(|x| matches!(x.as_str(), "disable" | "disabled=yes" | "down")))
            || (matches!(t(0), "delete" | "deactivate") && t(1) == "interfaces")
    })
}

/// Whether the text around a confirmation names a restart or a loss of data, so that a "yes" is a dangerous command too.
/// Only for a question that no approved command brought up ([`crate::manager`]).
pub fn dangerous_question(text: &str) -> bool {
    static WORDS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(reload|reboot|restart(ing)? the (system|device|switch|router)|power(ed|ing)?[ -]?(off|down|cycle)|eras(e|ed|es|ing)|format(ted|ting)?\b.{0,40}\b(flash|disk|drive|partition|all)|factory|zeroi[sz]e|wip(e|ed|es|ing)|all (data|files|configuration)|(reset|remove|delete|destroy)\b.{0,40}\b(system|device|switch|router|configuration|config|settings|flash|image|default|all))\b").expect("a pattern of this module")
    });
    WORDS.is_match(text)
}

/// Whether what the keys send (`answer`, control characters included) is clearly a no to `question`: the word, with or without
/// Enter, on a line that `C-u` may have cleared, or nothing but `C-c`, `C-z` and Escape. Everything else may be a yes: which keys a
/// device takes as one is not known, Enter alone is one for `[confirm]`, and an editing key can leave another answer than the letters
/// say.
///
/// At a question that asks for a key ([`any_key_is_a_yes`]) `n`, `q` and Escape are keys like any other, so only `C-c` is a no, and a
/// key that the question itself names as the way out: `Press any key to continue (Q to quit)` stands under the pages of some
/// switches, and leaving such a page is no yes.
pub fn says_no(answer: &str, question: &str) -> bool {
    let word = answer.trim_start_matches('\u{15}').trim_end_matches(['\r', '\n']).to_ascii_lowercase();
    if any_key_is_a_yes(question) {
        return !answer.is_empty() && answer.chars().all(|c| c == '\u{3}') || leaves_by(&word, last_line(question));
    }
    matches!(word.as_str(), "n" | "no" | "q") || !answer.is_empty() && answer.chars().all(|c| matches!(c, '\u{3}' | '\u{1a}' | '\u{1b}'))
}

/// The line the cursor stands at: the last one of what is around a question.
fn last_line(question: &str) -> &str {
    question.trim_end().lines().last().unwrap_or("")
}

/// Whether the question asks for a key or Enter and not for a word: `Press any key to continue`, `Hit <Enter> to erase`. One that
/// offers yes and no (`[y/n]`) is answered with these.
fn any_key_is_a_yes(question: &str) -> bool {
    static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bany key\b|\b(press|hit|strike|push)\s+(the\s+)?[\[<('\x22]?(enter|return)\b").expect("a pattern of this module"));
    static CHOICE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)[\[(]\s*(y(es)?|no?)\s*[/|,]\s*(y(es)?|no?)\b").expect("a pattern of this module"));
    let line = last_line(question);
    KEY.is_match(line) && !CHOICE.is_match(line)
}

/// Whether `line` names the key `word` as the one that leaves: `Q to quit`, `or ESC to cancel`.
fn leaves_by(word: &str, line: &str) -> bool {
    static WAY_OUT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(q|n|no|esc|escape)\b['\x22\])>]*\s*(key\s+)?(to|=|:|-)\s*(quit|exit|abort|cancel|stop)\b").expect("a pattern of this module"));
    let key = if word == "\u{1b}" { "esc" } else { word };
    !key.is_empty() && WAY_OUT.captures_iter(line).any(|c| c[1].to_ascii_lowercase().replace("escape", "esc") == key)
}

/// The prompt kind of what the device waits for.
pub fn kind_of(waits: &Waits) -> Option<PromptKind> {
    match waits {
        Waits::Prompt(k) => Some(*k),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each rule with commands it holds and harmless neighbours that look like them.
    #[test]
    fn the_corpus() {
        let dev = Some(PromptKind::Device);
        let boot = Some(PromptKind::Boot);
        type Case = (&'static str, Option<PromptKind>, &'static [&'static str], &'static [&'static str]);
        let corpus: &[Case] = &[
            (
                "device-reload",
                dev,
                &["reload", "rel", "relo in 5", "RELOAD", "do reload", "reload in 10 reason fake", "reload module 3", "hw-module module 3 reset", "hw subslot 0/1 reload", "archive download-sw /reload tftp://192.0.2.1/x.tar", "test crash"],
                &["reload cancel", "show reload", "sh rel", "release dhcp Vlan1", "description reload me", "banner motd ^ reload ^", "show hw-module module 3", "show log | include reload", "test cable-diagnostics tdr interface Gi1/0/1"],
            ),
            (
                "device-reboot",
                dev,
                &["reboot", "reb", "reboot fast", "request system reboot", "req sys reb", "request system power-off", "request system halt", "run request system reboot", "request vmhost reboot", "request system software add /var/tmp/x.tgz reboot", "request restart system", "/system reboot", "/system/reboot", "/sys reb", ":delay 5; /system reboot", "/system shutdown", "execute reboot", "exec reboot", "execute shutdown", "execute restore config tftp x.conf 192.0.2.1", "schedule reboot at 22:00", "system node reboot -node n1"],
                &["show reboot history", "request system configuration rescue save", "request system snapshot", "/system resource print", "/system clock print", "execute ping 192.0.2.1", "get system status", "execute backup config tftp x 192.0.2.1", "schedule job x", "system health status show", "display reboot-info"],
            ),
            ("device-erase-config", dev, &["write erase", "wr er", "wr e", "erase startup-config", "erase start", "era sta", "erase nvram:", "erase all", "reset saved-configuration", "res sav", "clear configure all", "cl conf all", "env default -a", "do wr er"], &["write memory", "wr", "wr mem", "wr t", "write terminal", "show startup-config", "display saved-configuration", "clear counters", "clear logging", "clear configure access-list fake", "reset counters interface", "erase"]),
            ("device-erase-storage", dev, &["erase flash:", "squeeze flash:", "nand erase 0 100000", "nand erase.chip", "nand scrub 0 1000", "sf erase 0 10000", "mmc erase 0 10", "ubi remove rootfs", "setenv a b; nand erase 0 10"], &["nand info", "nand bad", "nand read 82000000 0 1000", "sf probe 0", "mmc list", "mmc read 82000000 0 10", "show flash:", "usb start"]),
            ("device-write-storage", boot, &["nand write 82000000 0 10000", "nand write.i 82000000 0 10000", "sf update 82000000 0 1000", "mmc write 82000000 0 10"], &["nand dump 0", "tftpboot2 82000000 image", "md 82000000"]),
            ("device-format", dev, &["format flash:", "for flash:", "format cfcard:/", "execute formatlogdisk", "execute disk format 1", "/disk format-drive usb1"], &["show format", "terminal length 0", "forwarding-options sampling", "/disk print", "execute disk list"]),
            ("device-delete-file", dev, &["delete flash:/c2960.bin", "del /f /r flash:/old", "delete /force /recursive bootflash:x", "delete nvram:startup-config", "delete vlan.dat", "delete /unreserved flash:/x.cc", "file delete /var/tmp/x.tgz", "/file remove backup.rsc", "reset recycle-bin"], &["delete interfaces ge-0/0/1 disable", "delete vlans fake-vlan", "del", "dir flash:", "file list /var/tmp", "/file print", "undelete 3", "more flash:x.cfg"]),
            ("device-factory-reset", dev, &["factory-reset all", "fact all", "factory-reset", "request system zeroize", "req sys z", "request system private-data-reset", "/system reset-configuration", "/system reset-configuration no-defaults=yes", "/sys reset", "/system/reset-configuration", "reset-configuration", "execute factoryreset", "exe factoryreset2", "exec fac", "restore factory-default", "reset factory-configuration", "configure factory-default", "load factory-default", "racadm racresetcfg"], &["show factory-reset", "configure terminal", "conf t", "load merge terminal", "restore-archive print", "/system routerboard print", "racadm getsysinfo", "display factory-configuration"]),
            ("device-key-zeroize", dev, &["crypto key zeroize rsa", "cry key z"], &["crypto key generate rsa", "show crypto key mypubkey rsa"]),
            ("device-debug-all", dev, &["debug all", "deb all"], &["undebug all", "no debug all", "debug ip icmp"]),
            ("device-power", dev, &["reset /SYS", "stop /SYS", "stop -force /SYS", "power off", "power reset", "poweroff", "halt", "racadm serveraction powercycle"], &["show /SYS", "start /SP/console", "power inline auto", "show power", "racadm serveraction powerstatus", "start /SYS"]),
            ("device-switchover", dev, &["redundancy force-switchover", "red force", "system switchover"], &["show redundancy", "redundancy reload-status"]),
            ("device-boot", boot, &["boot", "bootm 82000000", "bootd", "reset", "boot flash:x.bin", "tftp 82000000 uImage && bootm 82000000"], &["printenv", "help", "version", "setenv bootdelay 5", "ping 192.0.2.1", "dir flash:", "saveenv"]),
            ("device-boot", dev, &["boot", "boot system flash primary", "boot system secondary"], &["boot system flash:/c2960.bin", "boot config-file flash:x", "show boot", "boot-end-marker"]),
        ];
        for (rule, at, held, pass) in corpus {
            for c in *held {
                assert_eq!(dangerous(c, *at), Some(*rule), "held: {c}");
            }
            for c in *pass {
                assert_eq!(dangerous(c, *at), None, "passes: {c} (neighbour of {rule})");
            }
        }
    }

    #[test]
    fn a_line_that_may_cut_the_path_is_only_told() {
        for c in ["shutdown", "shut", "no ip address", "undo ip address", "no interface Vlan10", "no vlan 10", "set interfaces ge-0/0/1 disable", "/interface disable ether1", "delete interfaces ge-0/0/1", "ip link set eth0 down"] {
            assert!(may_cut_the_path(c) && dangerous(c, Some(PromptKind::Device)).is_none(), "{c}");
        }
        for c in ["no shutdown", "show interfaces", "interface Vlan10", "ip address 192.0.2.1 255.255.255.0", "vlan 10"] {
            assert!(!may_cut_the_path(c), "{c}");
        }
    }

    #[test]
    fn questions_that_name_a_loss() {
        for q in ["Proceed with reload? [confirm]", "This command will erase the startup-configuration. Do you wish to proceed anyway? (y/n)", "Erase all partitions? [yes,no]", "Dangerous! Reset configuration anyway? [y/N]:", "The system will be rebooted! (y/n) reboot", "This operation will reset the system to factory default!"] {
            assert!(dangerous_question(q), "{q}");
        }
        for q in ["Destination filename [startup-config]? ", "Do you want to log the session (y/n)? ", "Overwrite file? [confirm]", "Clear counters on all interfaces [confirm]"] {
            assert!(!dangerous_question(q), "{q}");
        }
        let yes_or_no = "Erase flash:? [y/n]";
        for no in ["n", "No", "q", "n\r", "\u{15}no\r", "\u{3}", "\u{1b}", "\u{1a}"] {
            assert!(says_no(no, yes_or_no) && says_no(no, "Proceed with reload? [confirm]"), "{no:?}");
        }
        for other in ["", "\r", "\n", "y", "Y\r", "\u{15}y\r", "n\u{7f}\r", "n\u{8}y", "\u{3}\r", "n\ry", " ", "ok", "startup-config"] {
            assert!(!says_no(other, yes_or_no), "{other:?}");
        }
    }

    /// Where any key is the yes, `n` is one too.
    #[test]
    fn a_question_that_asks_for_a_key_knows_only_one_no() {
        for q in ["All data will be erased.\nPress any key to continue", "Press Enter to reboot", "The system will reboot. Hit <Enter> to continue", "Erase all [y/n]\nPress the RETURN key to erase the disk", "Strike any key when ready to format"] {
            for yes in ["n", "n\r", "no", "q", "\u{1b}", "\u{1a}", "\r", " ", "\u{3}n", ""] {
                assert!(!says_no(yes, q), "{yes:?} at {q}");
            }
            assert!(says_no("\u{3}", q) && says_no("\u{3}\u{3}", q), "{q}");
        }
        // The last line decides, and one that offers yes and no is answered with these.
        for q in ["Press any key to stop\nErase all data? [y/n]", "Erase all data? Press Enter after your answer [yes/no]"] {
            assert!(says_no("n", q) && says_no("q", q), "{q}");
        }
        // The question's own way out.
        let page = "reload reason: fake\nPress any key to continue (Q to quit)";
        assert!(says_no("q", page) && says_no("Q", page) && !says_no("n", page) && !says_no("\u{1b}", page));
        assert!(says_no("\u{1b}", "Press any key to erase, or <Esc> to cancel") && !says_no("q", "Press any key to erase, or <Esc> to cancel"));
    }
}
