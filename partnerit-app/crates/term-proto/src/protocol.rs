//! The marker protocol: port of the core of `pane_exec` (`tmux.sh:875-965`).
//!
//! A command is typed wrapped between two markers with a random identifier. The start marker
//! `__AIB_<id>__` is printed on a line of its own before the command; the end marker
//! `__AIE_<id>__ <rc> <uid>:<user>@<host> <shell>` after it. The output is everything between them. The end
//! marker carries the exit code, the identity read in the shell itself (for the prompt shown to the human), and the
//! name of the shell that ran the command (empty for POSIX sh), so a change of shell during the session is noticed.
//!
//! Rules kept from the original, with the incidents behind them:
//! * the end marker always starts with `\n`: output without a trailing newline (`printf abc`) would otherwise
//!   share the line with the marker, the marker would not be found and the run would time out; the one empty line
//!   this adds is removed again by [`extract`];
//! * the command runs inside a function, so in zsh `emulate -L sh` gives POSIX/bash semantics for that call only
//!   (word splitting of `$K`, arrays from 0, no `nomatch` error) and the user's options return afterwards;
//! * a newline before `}` keeps a command that ends with a comment or `&` from swallowing the closing brace;
//! * `$?` comes before the `$(...)` substitutions, so the exit code is read before `id` overwrites it;
//! * an end marker without a start marker means the shell ate the beginning of the line: the output would be
//!   silently empty, so it is reported as a protocol failure instead.

use regex::Regex;

/// Prefixes of the markers. Typed lines contain them only inside quotes, so they never start a line.
pub const BEGIN_PREFIX: &str = "__AIB_";
pub const END_PREFIX: &str = "__AIE_";

/// A fresh marker identifier: 8 random hex digits and the process id, as `new_id` (`od -N4 /dev/urandom` and `$$`).
pub fn new_id() -> String {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    format!("{:08x}{}", u32::from_le_bytes(b), std::process::id())
}

pub fn begin_marker(id: &str) -> String {
    format!("{BEGIN_PREFIX}{id}__")
}

pub fn end_marker(id: &str) -> String {
    format!("{END_PREFIX}{id}__")
}

/// The text typed into the terminal for `cmd` (without the final Enter).
///
/// Deliberate difference from the original, for the human watching the terminal: the original typed the
/// command at the end of the first line, after the marker `printf` and the function header, where it was hard to
/// spot. Here the command stands on a line of its own, so the terminal shows it after the shell's continuation
/// prompt (`> echo hello`).
///
/// The first line ends with `; \` (a backslash before the newline): POSIX shells, bash and zsh join the two lines, so
/// for them it is the original's `emulate -L sh; <cmd>`. The join matters in shells that do not understand the
/// protocol: tcsh executes every typed line on its own, so a command on a line by itself would run there (after
/// `exec tcsh` in a session detected as bash), while the original's single line was one syntax error. csh and fish
/// join a backslash-newline too, and the joined line fails as the original's did (`tests/shells.rs`,
/// `command_typed_into_tcsh_or_fish_does_not_run`).
pub fn wrap_command(cmd: &str, id: &str) -> String {
    format!(
        "printf '\\n%s\\n' '{begin}'; __ai_tmux_cmd() {{ [ -n \"${{ZSH_VERSION-}}\" ] && emulate -L sh; \\\n{cmd}\n}} ; __ai_tmux_cmd ; printf '\\n%s %s %s %s\\n' '{end}' $? \"$(id -u 2>/dev/null):$(id -un 2>/dev/null)@$(uname -n 2>/dev/null)\" \"${{ZSH_VERSION:+zsh}}${{BASH_VERSION:+bash}}\"",
        begin = begin_marker(id),
        end = end_marker(id),
    )
}

/// The original's expressions for the two marker lines (`^__AIB_<id>__$`, `^__AIE_<id>__ [0-9]+ [^ ]*( [a-z]*)?$`).
#[derive(Debug, Clone)]
pub struct Markers {
    pub id: String,
    begin: String,
    end: Regex,
}

impl Markers {
    pub fn new(id: &str) -> Markers {
        let end = Regex::new(&format!("^{}{} [0-9]+ [^ ]*( [a-z]*)?$", regex::escape(END_PREFIX), regex::escape(&format!("{id}__"))))
            .expect("marker expression");
        Markers { id: id.to_string(), begin: begin_marker(id), end }
    }

    pub fn is_begin(&self, line: &str) -> bool {
        line == self.begin
    }

    pub fn is_end(&self, line: &str) -> bool {
        line.starts_with(END_PREFIX) && self.end.is_match(line)
    }
}

/// What the end marker and the lines between the markers say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// Each output line followed by `\n`, as `cat "$WORK/out"` printed it.
    pub output: String,
    pub lines: usize,
    pub exit_code: i32,
    /// `bash`, `zsh`, or `sh` when the end marker's shell field was empty.
    pub shell: String,
    /// `<uid>:<user>@<host>` as read in the shell.
    pub identity: String,
}

/// Why the lines could not be read as a complete exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoError {
    /// No end marker yet (the command still runs, or it never printed one).
    NoEnd,
    /// The end marker is there, the start marker is not: the output cannot be trusted (`PROTO`).
    NoBegin,
}

/// Port of the extraction in `pane_exec` (`tmux.sh:947-963`): checks for both markers in `lines` (the captured
/// history and screen), then takes the lines between them.
///
/// The awk program of the original prints each line one step late, so that at the end marker the empty line
/// added by its own `printf '\n...'` can be dropped: exactly one empty line directly before the marker.
pub fn extract(lines: &[String], m: &Markers) -> Result<Parsed, ProtoError> {
    let end_line = lines.iter().rev().find(|l| m.is_end(l)).ok_or(ProtoError::NoEnd)?;
    if !lines.iter().any(|l| m.is_begin(l)) {
        return Err(ProtoError::NoBegin);
    }
    // awk: $0 ~ e { if (infl && have && prev != "") print prev; infl=0; have=0 }
    //      infl   { if (have) print prev; prev=$0; have=1 }
    //      $0 ~ b { infl=1; have=0 }
    let mut out: Vec<&str> = Vec::new();
    let (mut infl, mut have) = (false, false);
    let mut prev: &str = "";
    for l in lines {
        if m.is_end(l) {
            if infl && have && !prev.is_empty() {
                out.push(prev);
            }
            infl = false;
            have = false;
        }
        if infl {
            if have {
                out.push(prev);
            }
            prev = l;
            have = true;
        }
        if m.is_begin(l) {
            infl = true;
            have = false;
        }
    }
    // awk '{print "OK", $2, ($4 == "" ? "sh" : $4), $3}': fields split on blanks.
    let f: Vec<&str> = end_line.split_whitespace().collect();
    let exit_code = f.get(1).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let shell = f.get(3).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| "sh".into());
    let identity = f.get(2).map(|s| s.to_string()).unwrap_or_default();
    let mut output = String::new();
    for l in &out {
        output.push_str(l);
        output.push('\n');
    }
    Ok(Parsed { output, lines: out.len(), exit_code, shell, identity })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    const ID: &str = "1a2b3c4d4242";

    fn exchange(output: &[&str], end_tail: &str) -> Vec<String> {
        let mut v = vec![
            "bash-5.3$ printf '\\n%s\\n' '__AIB_1a2b3c4d4242__'; __ai_tmux_cmd() { [ -n \"${ZSH_VERSION-}\" ] && emulate -L sh".to_string(),
            "> echo".to_string(),
            "> } ; __ai_tmux_cmd ; printf '\\n%s %s %s %s\\n' '__AIE_1a2b3c4d4242__' $? \"$(id -u 2>/dev/null):...\"".to_string(),
            "".to_string(),
            "__AIB_1a2b3c4d4242__".to_string(),
        ];
        v.extend(output.iter().map(|s| s.to_string()));
        v.push(format!("__AIE_1a2b3c4d4242__ {end_tail}"));
        v.push("bash-5.3$ ".to_string());
        v
    }

    #[test]
    fn plain_output_and_exit_code() {
        let m = Markers::new(ID);
        let p = extract(&exchange(&["hello", ""], "0 1000:u@h bash"), &m).unwrap();
        assert_eq!(p.output, "hello\n");
        assert_eq!((p.exit_code, p.shell.as_str(), p.identity.as_str()), (0, "bash", "1000:u@h"));
        let p = extract(&exchange(&["a", "b", "", "c", ""], "3 0:root@db zsh"), &m).unwrap();
        assert_eq!(p.output, "a\nb\n\nc\n");
        assert_eq!(p.exit_code, 3);
        assert_eq!(p.lines, 4);
    }

    #[test]
    fn output_without_trailing_newline() {
        // `printf abc`: the marker's own leading newline ends the line, no empty line before the marker.
        let p = extract(&exchange(&["abc"], "0 1000:u@h bash"), &Markers::new(ID)).unwrap();
        assert_eq!(p.output, "abc\n");
    }

    #[test]
    fn empty_output_and_only_one_empty_line_dropped() {
        let m = Markers::new(ID);
        assert_eq!(extract(&exchange(&[""], "0 1000:u@h bash"), &m).unwrap().output, "");
        // Output ending in an empty line: only the marker's own empty line goes.
        assert_eq!(extract(&exchange(&["x", "", ""], "0 1000:u@h bash"), &m).unwrap().output, "x\n\n");
    }

    #[test]
    fn posix_sh_has_an_empty_shell_field() {
        // `printf '\n%s %s %s %s\n' ... ""` leaves a trailing space; dash and FreeBSD sh print it so.
        let m = Markers::new(ID);
        let p = extract(&exchange(&["x", ""], "0 1000:u@h "), &m).unwrap();
        assert_eq!(p.shell, "sh");
        let p = extract(&exchange(&["x", ""], "0 1000:u@h"), &m).unwrap();
        assert_eq!(p.shell, "sh");
    }

    #[test]
    fn marker_like_text_in_the_output_is_output() {
        let m = Markers::new(ID);
        let out = [
            "__AIE_ffffffff1__ 0 1000:u@h bash",
            "__AIB_ffffffff1__",
            "__AIB_1a2b3c4d4242__ trailing text",
            " __AIE_1a2b3c4d4242__ 0 x bash",
            "",
        ];
        let p = extract(&exchange(&out, "0 1000:u@h bash"), &m).unwrap();
        assert_eq!(p.output, out[..4].iter().map(|l| format!("{l}\n")).collect::<String>());
    }

    #[test]
    fn typed_lines_never_look_like_markers() {
        let m = Markers::new(ID);
        let typed = wrap_command("echo hi", ID);
        for l in typed.lines() {
            assert!(!m.is_begin(l) && !m.is_end(l), "{l}");
            assert!(!m.is_begin(&format!("> {l}")) && !m.is_end(&format!("> {l}")));
        }
        assert_eq!(typed.lines().nth(1), Some("echo hi"), "the command stands on its own line");
    }

    #[test]
    fn missing_start_marker_is_a_protocol_failure() {
        let m = Markers::new(ID);
        let v = lines(&["bash-5.3$ garbage", "__AIE_1a2b3c4d4242__ 0 1000:u@h bash", "bash-5.3$ "]);
        assert_eq!(extract(&v, &m), Err(ProtoError::NoBegin));
    }

    #[test]
    fn no_end_marker_yet() {
        let m = Markers::new(ID);
        let mut v = exchange(&["partial"], "0 1000:u@h bash");
        v.truncate(v.len() - 2);
        assert_eq!(extract(&v, &m), Err(ProtoError::NoEnd));
        // An end line of another run does not count.
        v.push("__AIE_99999999__ 0 1000:u@h bash".into());
        assert_eq!(extract(&v, &m), Err(ProtoError::NoEnd));
    }

    #[test]
    fn ids_are_unique_hex() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(a.len() > 8);
    }
}
