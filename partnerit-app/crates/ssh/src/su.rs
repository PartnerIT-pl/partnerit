//! Which program `tmux_ssh_su` starts, and the line that starts it (job-5duc).
//!
//! The original typed `su - <account>`. The shell looks such a name up among its aliases, functions and `PATH`, all of
//! which the session's account (and so an agent working in the session) can change; the person's password then goes to
//! whatever that finds. Deliberate difference: the program is one of three fixed paths that only the system's
//! administrator can write to ([`PROGRAMS`]), it is checked first, and the line names it in a form that aliases and
//! functions do not take over ([`line`]).
//!
//! The probe runs in the same shell, so its answer can be false. That is why it only chooses among the fixed paths and
//! never supplies one: a false answer ends in a path that does not exist, or in a refusal.
//!
//! What remains possible, because it runs with the rights of the session's own account: code the shell executes around
//! every command (a `DEBUG` trap, `preexec`, a rebound Enter key), a bash whose `exec` was disabled with `enable -n` and
//! replaced by a function while `type` was replaced too, a shell that is itself a replaced program or runs under one that
//! records the terminal, and a program that draws a password question of its own. This check is against a changed
//! environment, by mistake or by a careless command; it does not make a session trustworthy that somebody with the
//! account's rights prepared. A new connection as the other account does not pass through that session at all.

use partnerit_term_proto::ShellKind;

/// Where systems keep `su`: NixOS (the setuid wrapper), Linux and FreeBSD, and BusyBox or an unmerged `/usr`.
const PROGRAMS: [&str; 3] = ["/run/wrappers/bin/su", "/usr/bin/su", "/bin/su"];

/// Read-only. One line per program that exists, `su-program <path> <flags>`: `x`, `s` for setuid, `w` when the session's
/// account owns it or can write to it or to its directory. In bash also what `exec` is, because [`line`] uses it: with a
/// function of that name the built-in would still win there unless it was disabled, which the probe does not tell apart.
pub(crate) fn probe() -> String {
    format!(
        "(for p in {}; do if [ -x \"$p\" ]; then f=x; if [ -u \"$p\" ]; then f=${{f}}s; fi; \
         if [ -O \"$p\" ] || [ -w \"$p\" ] || [ -O \"${{p%/*}}\" ] || [ -w \"${{p%/*}}\" ]; then f=${{f}}w; fi; echo \"su-program $p $f\"; fi; done; \
         if [ -n \"${{BASH_VERSION-}}\" ]; then echo \"su-exec $(type -t exec)\"; fi)",
        PROGRAMS.join(" ")
    )
}

/// Why `su` is not started.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Untrusted {
    /// None of [`PROGRAMS`] exists.
    Missing,
    /// The session's account can change this one.
    Writable(&'static str),
    /// The shell's own `exec` is replaced.
    Exec,
}

impl Untrusted {
    pub(crate) fn message(&self) -> String {
        match self {
            Untrusted::Missing => format!("no su program was found in the system's places ({}).", PROGRAMS.join(", ")),
            Untrusted::Writable(p) => format!("{p} can be changed by the session's own account, so it is not certain that it is the system's su."),
            Untrusted::Exec => "this shell has something else in place of its built-in `exec`, so it is not certain which program would run.".into(),
        }
    }
}

/// The program to start, from the output of [`probe`]. `root`: the session is uid 0, which owns every program.
pub(crate) fn choose(output: &str, root: bool) -> Result<&'static str, Untrusted> {
    let mut found: Vec<(&'static str, &str)> = Vec::new();
    for l in output.lines() {
        match l.split_whitespace().collect::<Vec<_>>()[..] {
            ["su-exec", what] if what != "builtin" => return Err(Untrusted::Exec),
            ["su-exec"] => return Err(Untrusted::Exec),
            ["su-program", path, flags] => {
                if let Some(p) = PROGRAMS.iter().find(|p| **p == path) {
                    found.push((p, flags));
                }
            }
            _ => {}
        }
    }
    let trusted = || found.iter().filter(|(_, f)| root || !f.contains('w'));
    match trusted().find(|(_, f)| f.contains('s')).or_else(|| trusted().next()) {
        Some((p, _)) => Ok(p),
        None => Err(found.first().map_or(Untrusted::Missing, |(p, _)| Untrusted::Writable(p))),
    }
}

/// The line that starts `program` for `account` (both from a closed set of characters). Each form first makes sure that
/// it runs in the shell it is for; in another one it ends with an error before anything asks for a password.
///
/// - sh (dash, ksh, mksh, BusyBox ash): a name with a slash is never a function or an alias there. `exec` would be the
///   worse choice: BusyBox lets a function take its place.
/// - bash: a function may have a slash in its name, so the program is started by `exec`, which in POSIX mode is found
///   before functions; `SHELLOPTS` (read-only) shows that the mode is really on.
/// - zsh: a function may have any name. An entry in `dis_functions` disables the one with the program's path; the check
///   before it shows that the array is still the shell's own.
///
/// The quotes keep aliases away, the subshell keeps the changes out of the session.
pub(crate) fn line(shell: &ShellKind, program: &str, account: &str) -> String {
    match shell {
        ShellKind::Bash => format!(
            "(POSIXLY_CORRECT=1 && P=${{zsh_eval_context:+x}}${{SHELLOPTS:+${{SHELLOPTS##*posix*}}}} && P=${{P:+$((1/0))}} && \\exec '{program}' '-' '{account}')"
        ),
        ShellKind::Zsh => format!("(_=${{${{(M)${{(t)dis_functions}}:#*special*}}:?}} && dis_functions[{program}]=: && '{program}' '-' '{account}')"),
        _ => format!("(P=${{zsh_eval_context:+x}}${{SHELLOPTS:+x}} && P=${{P:+$((1/0))}} && '{program}' '-' '{account}')"),
    }
}

/// Whether `last`, the line at the cursor, is still the typed [`line`] and not a prompt.
pub(crate) fn is_line(last: &str, account: &str) -> bool {
    last.trim_end().ends_with(&format!("'-' '{account}')"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_term_proto::SendKind;

    #[test]
    fn the_program_is_the_systems_or_none() {
        assert_eq!(choose("su-program /usr/bin/su xs\nsu-program /bin/su xs\nsu-exec builtin\n", false), Ok("/usr/bin/su"));
        // The setuid one first (NixOS has both).
        assert_eq!(choose("su-program /usr/bin/su x\nsu-program /bin/su xs\n", false), Ok("/bin/su"));
        assert_eq!(choose("su-program /bin/su x\n", false), Ok("/bin/su"));
        assert_eq!(choose("su-program /usr/bin/su xsw\n", false), Err(Untrusted::Writable("/usr/bin/su")));
        assert_eq!(choose("su-program /usr/bin/su xsw\nsu-program /bin/su xs\n", false), Ok("/bin/su"));
        assert_eq!(choose("su-program /usr/bin/su xsw\n", true), Ok("/usr/bin/su"));
        // A path the probe may not name.
        assert_eq!(choose("su-program /home/tester/bin/su xs\n", false), Err(Untrusted::Missing));
        assert_eq!(choose("", false), Err(Untrusted::Missing));
        for exec in ["su-exec function", "su-exec"] {
            assert_eq!(choose(&format!("su-program /usr/bin/su xs\n{exec}\n"), true), Err(Untrusted::Exec));
        }
    }

    #[test]
    fn the_probe_passes_the_sessions_own_guard() {
        assert_eq!(crate::guard::decide(SendKind::Run, &probe()), None);
        assert!(crate::guard::secret_in(&probe()).is_none());
    }

    #[test]
    fn the_typed_line_is_not_taken_for_a_prompt() {
        for k in [ShellKind::Bash, ShellKind::Zsh, ShellKind::Sh] {
            let l = line(&k, "/usr/bin/su", "root");
            assert!(is_line(&format!("$ {l} "), "root"), "{l}");
            assert!(!is_line("$ ", "root"));
        }
    }
}
