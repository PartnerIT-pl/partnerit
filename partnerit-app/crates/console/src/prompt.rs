//! What a device waits for, read off the last line of its console.
//!
//! A device's console has no shell integration and no marker that can be wrapped around a command, so this is reading a
//! screen: a recognised line is a good guess, never a proof. The callers say "uncertain" where it matters
//! ([`crate::manager`]).

use regex::Regex;
use std::sync::LazyLock;

/// What the last line looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waits {
    /// A command may be typed.
    Prompt(PromptKind),
    /// The rest of a long answer: `--More--`.
    Pager,
    /// The device wants `y`, `yes`, `n` or Enter.
    Question,
    /// It asks for an account name.
    Login,
    /// It asks for a password or another secret: only the person answers.
    Password,
    /// Nothing recognised: the device still works, or its prompt has an unknown form.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKind {
    /// The command line of a network device or of anything else that is no shell.
    Device,
    /// U-Boot, ROMMON and other boot loaders.
    Boot,
    Posix,
    PowerShell,
}

impl Waits {
    /// The word of the tools' results.
    pub fn as_str(&self) -> &'static str {
        match self {
            Waits::Prompt(_) => "prompt",
            Waits::Pager => "pager",
            Waits::Question => "question",
            Waits::Login => "login",
            Waits::Password => "password",
            Waits::Unknown => "unknown",
        }
    }
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a pattern of this module")
}

static PAGER: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(-{2,} ?\(?more\b.*-{0,}|<-+ ?more ?-+>|^\s*more:|\bpress any key to continue\b|\(END\)\s*$|lines \d+-\d+|press (the )?(space|q)\b.*(quit|continue|next)|-- \[q quit\|d dump\|(up\||down\||right\|)*)")
});
/// A line that ends with the request for a secret. The colon (or its like) has to be there: `password` in a listing of the
/// configuration is no question.
static PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\b(pass ?word|passphrase|passcode|secret|pass|pin( code)?|token( code)?|verification code|one-?time (password|code)|otp|hasło)\b[^:?>=]{0,60}[:?>]\s*$")
});
static LOGIN: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)(^|[\s\]\)])(user ?name|login|user|account|log ?in as|[\w.-]+ login)\s*:\s*$"));
static QUESTION: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?ix)
        ( [\[(] \s* (y(es)?|n(o)?) \s* [/|,] \s* (y(es)?|n(o)?) ( [/|,] [^\])]{0,20} )? \s* [\])] ( \s* [\[(] \s* (y(es)?|n(o)?) \s* [\])] )?
        | \[ \s* (confirm|yes|no|y|n|ok|enter) \s* \]
        | \? \s* ( [\[(] [^\])]{0,40} [\])] )?
        | press \s+ (enter|return|any\ key|\[enter\]|<enter>) .{0,40}
        | \b(are\ you\ sure|do\ you\ want|proceed|continue) \b .{0,60}
        ) \s* [:?>]? \s* $")
});
/// The part of [`PAGER`] that a device also writes in front of something that is no page.
static ANY_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bpress (any key|(the )?(space|q)\b)"));
static BOOT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^\s*(=>|u-?boot\S*\s*(=>|[>#])|rommon(\s+\S+)?\s*>|switch:|loader>|grub>|ok|cfe>|redboot>|barebox\S*\s*[>:]?.*[$>]|marvell>>|bootrom>|\S*boot(loader|rom)?\S*[>#])\s*$"));
static POWERSHELL: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(\[[^\]]+\]:\s*)?PS( [A-Za-z]:\\| [\w:\\/.~-]+|)[^>]*>\s*$"));
/// The shapes of the usual shell prompts: `admin@host:~$`, `[root@host ~]#`, `~ #`, `/ #`, `bash-5.1$`, `root@fw:RE:0%`.
static POSIX: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^\s*(\([^()\s]+\) ?)*([\w.+-]+@[\w.-]+:[^>]*[#$%]|\[[\w.+-]+@[\w.-]+ [^\]]*\]\s?[#$%]|([\w.-]+:)?[~/][\w./~-]*\s?[#$%]|(ba|z|k|da|a|c|tc)?sh(-[\d.]+)?[#$%]|[#$%])\s*$")
});
/// Everything else that ends like a prompt: `Router>`, `Router(config-if)#`, `<Huawei>`, `[Huawei-ui]`, `user@junos>`,
/// `[admin@MikroTik] /ip>`, `FGT60F (global) #`. One line of a table can look the same; the callers wait for silence too.
static DEVICE: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(\{[^}]+\}\s*)?([^\s<>\[\]#]{1,64}(\s?\([^)]{1,64}\))?\s?[#>$%]|<[^<>\s]{1,64}>|\[[~*]?[\w./:~*-]{1,64}\]|\[[^\]\s]+@[^\]]+\]\s?(/?[\w /-]{0,64})?>|[\w.+-]+@[\w.():-]+\s?[>#])\s*$"));
/// A result in brackets on its own line is no prompt: `[OK]`, `[confirm]`.
static RESULT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^\s*\[\s*(ok|done|fail(ed)?|confirm|yes|no|y|n|warn(ing)?|info|error|\d+%?)\s*\]\s*$"));

/// Reads the last line that is not blank.
pub fn read(line: &str) -> Waits {
    // A device can send a line without end; its end is what counts.
    let line = match line.char_indices().rev().nth(400) {
        Some((i, _)) => &line[i..],
        None => line,
    };
    let kind = prompt_kind(line);
    // An ordinary prompt first: a device or an account may be called `token-srv` or `login`.
    if matches!(kind, Some(PromptKind::Posix | PromptKind::PowerShell)) {
        return Waits::Prompt(kind.expect("matched"));
    }
    if PAGER.is_match(line) {
        return Waits::Pager;
    }
    if PASSWORD.is_match(line) {
        return Waits::Password;
    }
    if LOGIN.is_match(line) {
        return Waits::Login;
    }
    if RESULT.is_match(line) && !line.to_ascii_lowercase().contains("confirm") {
        return Waits::Unknown;
    }
    match kind {
        Some(k) if !QUESTION.is_match(line) || k == PromptKind::Boot => Waits::Prompt(k),
        _ if QUESTION.is_match(line) => Waits::Question,
        _ => Waits::Unknown,
    }
}

fn prompt_kind(line: &str) -> Option<PromptKind> {
    if POWERSHELL.is_match(line) {
        Some(PromptKind::PowerShell)
    } else if BOOT.is_match(line) {
        Some(PromptKind::Boot)
    } else if POSIX.is_match(line) {
        Some(PromptKind::Posix)
    } else if DEVICE.is_match(line) {
        Some(PromptKind::Device)
    } else {
        None
    }
}

/// Whether a [`Waits::Pager`] line only asks for a key: `Press any key to continue` may stand below a warning as well as below a page.
pub fn asks_for_a_key(line: &str) -> bool {
    ANY_KEY.is_match(line)
}

/// The name part of a prompt, which stays the same when the mode changes: `Router` of `Router(config-if)#`.
pub fn stem(line: &str) -> String {
    let t = line.trim().trim_start_matches(['<', '[', '~', '*']);
    t.chars().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '@')).collect()
}

/// The text right of the prompt on a line the screen shows (`Router#reload` has no blank between the two).
pub fn after_prompt(line: &str) -> Option<&str> {
    // The shortest beginning that is a prompt.
    line.char_indices().filter(|(_, c)| matches!(c, '#' | '>' | '$' | '%' | ']' | ':')).take(16).map(|(i, c)| i + c.len_utf8()).find(|i| prompt_kind(&line[..*i]).is_some()).map(|i| line[i..].trim_start())
}

#[cfg(test)]
mod tests {
    use super::*;
    use PromptKind::*;

    #[test]
    fn prompts() {
        for (line, kind) in [
            ("Router>", Device),
            ("Router#", Device),
            ("sw-core-01(config-if)#", Device),
            ("RP/0/RSP0/CPU0:edge#", Device),
            ("ciscoasa(config)# ", Device),
            ("<HUAWEI>", Device),
            ("[HUAWEI-GigabitEthernet0/0/1]", Device),
            ("[~CE6800]", Device),
            ("[admin@MikroTik] > ", Device),
            ("[admin@MikroTik] /ip/address> ", Device),
            ("admin@srx-fake> ", Device),
            ("admin@srx-fake# ", Device),
            ("FGT60F-fake # ", Device),
            ("FGT60F-fake (global) # ", Device),
            ("HP-2530-24G# ", Device),
            ("login# ", Device),
            ("=> ", Boot),
            ("U-Boot> ", Boot),
            ("rommon 1 > ", Boot),
            ("switch: ", Boot),
            ("root@fw:RE:0% ", Posix),
            ("admin@srv01:~$ ", Posix),
            ("[root@token-srv ~]# ", Posix),
            ("~ # ", Posix),
            ("/ # ", Posix),
            ("bash-5.1$ ", Posix),
            ("# ", Posix),
            ("PS C:\\Users\\Administrator> ", PowerShell),
        ] {
            assert_eq!(read(line), Waits::Prompt(kind), "{line:?}");
        }
    }

    #[test]
    fn questions_pagers_and_logins() {
        for (line, waits) in [
            (" --More-- ", Waits::Pager),
            ("--More-- (32% of 4096 bytes)", Waits::Pager),
            ("  ---- More ----", Waits::Pager),
            ("<--- More --->", Waits::Pager),
            ("-- MORE --, next page: Space, next line: Enter, quit: Control-C", Waits::Pager),
            ("---(more 45%)---", Waits::Pager),
            ("-- [Q quit|D dump|down]", Waits::Pager),
            ("Password: ", Waits::Password),
            ("Enter Password:", Waits::Password),
            ("Enable secret: ", Waits::Password),
            ("admin@srv01's password: ", Waits::Password),
            ("[sudo] password for admin: ", Waits::Password),
            ("Hasło:", Waits::Password),
            ("Enter PASSCODE: ", Waits::Password),
            ("Username: ", Waits::Login),
            ("sw01 login: ", Waits::Login),
            ("Login:", Waits::Login),
            ("Proceed with reload? [confirm]", Waits::Question),
            ("Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]", Waits::Question),
            ("Delete flash:/x.bin? [confirm]", Waits::Question),
            ("[confirm]", Waits::Question),
            ("Do you want to continue? (y/n) ", Waits::Question),
            ("Do you want to continue? (y/n)", Waits::Question),
            ("Do you want to log the session (y/n)? ", Waits::Question),
            ("Are you sure? [Y/N]:", Waits::Question),
            ("Dangerous! Reset anyway? [y/N]: ", Waits::Question),
            ("Destination filename [startup-config]? ", Waits::Question),
            ("Press RETURN to get started!", Waits::Question),
            // Junos: the answer that Enter alone gives stands behind the two.
            ("Reboot the system ? [yes,no] (no) ", Waits::Question),
            ("Zeroize the system ? [yes,no] (no) ", Waits::Question),
            ("Building configuration...", Waits::Unknown),
            ("[OK]", Waits::Unknown),
            ("  5 minute input rate 0 bits/sec, 0 packets/sec", Waits::Unknown),
            ("enable secret 9 $9$fake", Waits::Unknown),
            ("", Waits::Unknown),
        ] {
            assert_eq!(read(line), waits, "{line:?}");
        }
    }

    #[test]
    fn the_name_and_the_text_of_a_line() {
        assert_eq!(stem("Router(config-if)# "), "Router");
        assert_eq!(stem("<HUAWEI>"), stem("[HUAWEI-ui-vty0]"));
        assert_eq!(after_prompt("Router#reload in 5"), Some("reload in 5"));
        assert_eq!(after_prompt("sw(config-if)# shutdown"), Some("shutdown"));
        assert_eq!(after_prompt("[admin@MikroTik] > /system reboot"), Some("/system reboot"));
        assert_eq!(after_prompt("<HUAWEI>reboot"), Some("reboot"));
        assert_eq!(after_prompt("=> nand erase"), Some("nand erase"));
        assert_eq!(after_prompt("just some text"), None);
    }

    #[test]
    fn a_line_without_end_is_read_by_its_end() {
        let long = "x".repeat(2_000_000) + " Password:";
        assert_eq!(read(&long), Waits::Password);
    }
}
