//! Shell detection: port of `shell_key`, `cached_shell`, `detect_shell`, `silence_history` and
//! `note_shell_change` (`tmux.sh:1009-1101`). The probing itself runs in [`crate::session`]; this module holds the
//! texts and the parsing.
//!
//! Supported: bash, zsh and POSIX sh (dash, FreeBSD sh). fish does not understand the protocol's syntax; for it the probe gets
//! no answer and the session refuses instead of hanging the terminal. In csh and tcsh a plain `/bin/sh` is started
//! (`proof.rs`).

/// The probe typed through the normal protocol (`detect_shell`, `tmux.sh:1042`). Its first line is the version; the
/// shell's name comes from the end marker. Added to the original's (job-8wgj): the directory and the home, by which the form of
/// an unusual prompt is known ([`crate::PromptForm`]).
pub const PROBE: &str = r#"printf "%s\n" "${ZSH_VERSION:-${BASH_VERSION:-$(ps -p $$ -o comm= 2>/dev/null)}}" "$PWD" "$HOME""#;

/// Typed once after detection in bash and zsh (`silence_history`): the agent's commands are long marker-wrapped
/// lines that would make the user's `~/.bash_history` / `~/.zsh_history` unreadable.
pub const SILENCE_HISTORY: &str = "unset HISTFILE";

/// What ran the command, from the end marker's shell field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    Zsh,
    /// POSIX sh: the end marker's shell field was empty.
    Sh,
    Other(String),
}

impl ShellKind {
    pub fn from_marker(name: &str) -> ShellKind {
        match name {
            "bash" => ShellKind::Bash,
            "zsh" => ShellKind::Zsh,
            "" | "sh" => ShellKind::Sh,
            o => ShellKind::Other(o.to_string()),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            ShellKind::Bash => "bash",
            ShellKind::Zsh => "zsh",
            ShellKind::Sh => "sh",
            ShellKind::Other(s) => s,
        }
    }

    /// Only bash and zsh write `HISTFILE`.
    pub fn has_histfile(&self) -> bool {
        matches!(self, ShellKind::Bash | ShellKind::Zsh)
    }
}

/// The detected shell of one terminal instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellInfo {
    pub kind: ShellKind,
    /// `5.3.3(1)-release`, `5.9`, `dash`, or `-` when unknown (after a change of shell during the session).
    pub version: String,
}

impl ShellInfo {
    /// `<shell>-<version>` as `status` showed it (`powłoka=zsh-5.9`), without a trailing `-`.
    pub fn label(&self) -> String {
        if self.version.is_empty() || self.version == "-" {
            self.kind.name().to_string()
        } else {
            format!("{}-{}", self.kind.name(), self.version)
        }
    }
}

/// The version from the probe's first output line: `head -1 | tr -d '\r' | sed 's/^-//'` (a login shell's
/// `comm` is `-sh`).
pub fn parse_version(probe_output: &str) -> String {
    let first = probe_output.lines().next().unwrap_or("").replace('\r', "");
    first.strip_prefix('-').unwrap_or(&first).to_string()
}

/// Port of `shell_key`: what identifies "one shell" so a cached detection is not reused for another.
///
/// The original combined the tmux session's creation time with the PID of the pane's child process (the `ssh`),
/// so a new `ssh` in the same tmux session meant a new detection. Here the terminal's own address, its creation
/// time and the PID of its program play those roles: a new program in the terminal means a new detection.
pub fn shell_key(address: &str, created_ms: u64, pid: Option<u32>) -> String {
    format!("{address}:{created_ms}:{}", pid.map(|p| p.to_string()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("5.3.3(1)-release\n"), "5.3.3(1)-release");
        assert_eq!(parse_version("-sh\r\n"), "sh");
        assert_eq!(parse_version("dash"), "dash");
        assert_eq!(parse_version(""), "");
    }

    #[test]
    fn kinds_and_labels() {
        assert_eq!(ShellKind::from_marker(""), ShellKind::Sh);
        assert_eq!(ShellKind::from_marker("zsh"), ShellKind::Zsh);
        assert!(ShellKind::Bash.has_histfile() && !ShellKind::Sh.has_histfile());
        assert_eq!(ShellInfo { kind: ShellKind::Zsh, version: "5.9".into() }.label(), "zsh-5.9");
        assert_eq!(ShellInfo { kind: ShellKind::Bash, version: "-".into() }.label(), "bash");
    }

    #[test]
    fn keys_differ_by_program() {
        assert_ne!(shell_key("t1", 10, Some(5)), shell_key("t1", 10, Some(6)));
    }
}
