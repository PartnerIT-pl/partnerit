//! The script one SSH login of an installation runs (`core_install`): the plan's steps, each between marker lines the
//! window reads, the root steps under one `sudo`.
//!
//! The protocol on the session's streams:
//! - standard output carries the steps' output (their error output merged into it) and the marker lines
//!   `@@PIT-<nonce> <word> ...`: `user` (the login worked), `root` (root was reached), `step <n> begin|skipped|end <rc>`,
//!   `receive` (the computer waits for the file on standard input);
//! - `sudo`'s prompt is the nonce prompt `@@PIT-<nonce>-sudo:` on the error output; the window writes the password
//!   only when it sees it, and only once (a second prompt means the password was wrong);
//! - the window writes the file only after `receive`, and closes the standard input after it.
//!
//! Every command of the script reads `/dev/null`, not the session's standard input: the outer script and the root
//! script move it to descriptor 3 first, so neither a stray read nor a command that did not expect it can take the
//! password or the file.

use super::plan::{sq, Place, Step};
use base64::Engine as _;

/// One line any login shell (sh, bash, zsh, fish, csh) passes to `sh` unchanged: the script in base64, decoded and
/// run by `sh`. No quotes, backslashes or `!` of the script reach the login shell.
pub fn wrap(script: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(script.as_bytes());
    format!("sh -c 'eval \"$(printf %s {b64} | base64 -d)\"'")
}

/// A line of `ssh`'s error output as the page may show it: trimmed and bounded.
pub fn marker_free_line(l: &str) -> String {
    l.trim().chars().take(300).collect()
}

/// The marker words of one run.
#[derive(Clone, Debug)]
pub struct Markers {
    pub nonce: String,
}

impl Markers {
    pub fn new() -> Markers {
        let mut b = [0u8; 8];
        getrandom_fill(&mut b);
        Markers { nonce: b.iter().map(|x| format!("{x:02x}")).collect() }
    }

    pub fn prefix(&self) -> String {
        format!("@@PIT-{} ", self.nonce)
    }

    pub fn sudo_prompt(&self) -> String {
        format!("@@PIT-{}-sudo:", self.nonce)
    }

    fn line(&self, words: &str) -> String {
        format!("printf '%s\\n' {}", sq(&format!("{}{words}", self.prefix())))
    }
}

fn getrandom_fill(b: &mut [u8]) {
    // The nonce only keeps a command's output from looking like a marker by chance; it guards no secret.
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut x = t ^ ((std::process::id() as u128) << 64) ^ (b.as_ptr() as u128);
    for v in b.iter_mut() {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *v = (x >> 57) as u8 ^ (x >> 33) as u8;
    }
}

/// What a marker line said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Marker {
    User,
    /// `su` is about to ask for root's password (`Root::Su`): the window answers its prompt from here until `Root`.
    Su,
    Root,
    Begin(usize),
    Skipped(usize),
    End(usize, i32),
    Receive,
}

impl Markers {
    pub fn parse(&self, line: &str) -> Option<Marker> {
        let rest = line.trim_end().strip_prefix(&self.prefix())?;
        let w: Vec<&str> = rest.split(' ').collect();
        Some(match w.as_slice() {
            ["user"] => Marker::User,
            ["su"] => Marker::Su,
            ["root"] => Marker::Root,
            ["receive"] => Marker::Receive,
            ["step", n, "begin"] => Marker::Begin(n.parse().ok()?),
            ["step", n, "skipped"] => Marker::Skipped(n.parse().ok()?),
            ["step", n, "end", rc] => Marker::End(n.parse().ok()?, rc.parse().ok()?),
            _ => return None,
        })
    }
}

/// One step of the shell: begin, its commands in a subshell with `set -e`, end with the exit code; or skipped.
fn step(m: &Markers, s: &Step) -> String {
    let mut body = vec![m.line(&format!("step {} begin", s.id))];
    let mut sub = vec!["( set -e".to_string()];
    if s.kind == "receive" {
        // The computer is ready for the file: the window starts writing it.
        sub.push(m.line("receive"));
    }
    sub.extend(s.commands.iter().cloned());
    sub.push(") 2>&1".into());
    body.push(sub.join("\n"));
    body.push("rc=$?".into());
    body.push(format!("printf '%s\\n' \"{}step {} end $rc\"", m.prefix(), s.id));
    body.push("[ \"$rc\" -eq 0 ] || exit \"$rc\"".into());
    let body = body.join("\n");
    match &s.condition {
        Some(c) => format!("if {c}; then\n{body}\nelse\n{}\nfi", m.line(&format!("step {} skipped", s.id))),
        None => body,
    }
}

/// How the root steps are reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    /// The account is root.
    Direct,
    /// Through `sudo -S` with the nonce prompt.
    Sudo,
    /// Decided on the computer: directly when the account is root (`id -u` is 0), else through `sudo` as above (the
    /// second login as an administrator's account, `Install::ElevatedLogin`).
    Auto,
    /// Through `su -` with root's password (`Install::ElevatedSu`). `su` reads the password from a terminal only, so it
    /// runs in the terminal `script` makes; `script`'s input is the session's, and the window writes the password there
    /// once, when `su`'s prompt shows on the standard output between the `su` and the `root` markers. The root script
    /// is a file in the account's temporary folder (`su -c` takes one command line; the folder is the account's own,
    /// and root copies the received file out of it and checks it again).
    Su,
}

/// The whole script of a run: the outer script as the account, the root script inside it.
///
/// The outer script works in a temporary folder of its own (a per-user installation downloads and extracts there),
/// removed at its end. Steps that receive the file as the account (a per-user installation, `su`) run before the root
/// steps; the other steps of the account after them. `size`: the size of the file the window sends, `PIT_SIZE` for a
/// receiving step that must not read to the end of the input (`su`).
pub fn compose(m: &Markers, steps: &[Step], root: Root, size: Option<u64>) -> String {
    let root_steps: Vec<&Step> = steps.iter().filter(|s| s.place == Place::RemoteRoot).collect();
    let receive: Vec<&Step> = steps.iter().filter(|s| s.place == Place::Remote && s.kind == "receive").collect();
    let user_steps: Vec<&Step> = steps.iter().filter(|s| s.place == Place::Remote && s.kind != "receive").collect();
    let mut outer = vec![
        "LC_ALL=C; export LC_ALL".to_string(),
        "exec 3<&0 </dev/null".into(),
        m.line("user"),
        "u=$(mktemp -d \"${TMPDIR:-/tmp}/partnerit-install.XXXXXX\") || exit 1".into(),
        "trap 'rm -rf \"$u\"' EXIT".into(),
        "trap 'rm -rf \"$u\"; exit 1' HUP INT TERM PIPE".into(),
        "cd \"$u\" || exit 1".into(),
    ];
    if let Some(n) = size {
        outer.push(format!("PIT_SIZE={n}"));
    }
    outer.extend(receive.iter().map(|s| step(m, s)));
    if !root_steps.is_empty() {
        let mut r = vec![
            "LC_ALL=C; export LC_ALL".to_string(),
            "exec 3<&0 </dev/null".into(),
            m.line("root"),
            "d=$(mktemp -d /tmp/partnerit-install.XXXXXX) || exit 1".into(),
            "trap 'rm -rf \"$d\"' EXIT".into(),
            "trap 'rm -rf \"$d\"; exit 1' HUP INT TERM PIPE".into(),
            "cd \"$d\" || exit 1".into(),
        ];
        if root == Root::Su {
            // The file the account received, out of the account's folder ($1) into root's own.
            r.push("[ -z \"$1\" ] || for f in \"$1\"/*; do case ${f##*/} in root.sh) ;; *) [ ! -f \"$f\" ] || cp -- \"$f\" . ;; esac; done".into());
        }
        r.extend(root_steps.iter().map(|s| step(m, s)));
        let script = r.join("\n");
        let inner = wrap(&script);
        // `-k`: sudo asks even when a cached authentication exists, so the window's answer to the prompt always goes
        // to sudo; `-p`: the nonce prompt, the only text the window answers.
        let sudo = format!("sudo -S -k -p {} -- {inner} <&3 3<&-", sq(&m.sudo_prompt()));
        match root {
            Root::Sudo => outer.push(sudo),
            Root::Direct => outer.push(format!("{inner} <&3 3<&-")),
            Root::Auto => outer.push(format!("if [ \"$(id -u)\" = 0 ]; then {inner} <&3 3<&-; else {sudo}; fi")),
            Root::Su => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(script.as_bytes());
                outer.push(format!("printf %s {b64} | base64 -d > \"$u/root.sh\" || exit 1"));
                outer.push(m.line("su"));
                // `script` runs its command with `$SHELL`, which may be any login shell: `sh` here. `-e`: its exit
                // status is the command's; `-q`: no banner. `$u` is mktemp's (no quote or space in it).
                outer.push("SHELL=/bin/sh script -qec \"su - root -c 'sh $u/root.sh $u'\" /dev/null <&3 3<&-".into());
            }
        }
        outer.push("rc=$?".into());
        outer.push("[ \"$rc\" -eq 0 ] || exit \"$rc\"".into());
    }
    outer.push("exec 3<&-".into());
    outer.extend(user_steps.iter().map(|s| step(m, s)));
    outer.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(id: usize, place: Place, condition: Option<&str>, commands: &[&str]) -> Step {
        Step { id, kind: "install", place, condition: condition.map(str::to_string), commands: commands.iter().map(|s| s.to_string()).collect() }
    }

    fn run(script: &str, stdin: &[u8]) -> (String, i32) {
        use std::io::Write as _;
        let mut c = std::process::Command::new("sh").arg("-c").arg(wrap(script)).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(stdin).unwrap();
        let o = c.wait_with_output().unwrap();
        (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))
    }

    #[test]
    fn markers_are_read_back_and_nothing_else_is_one() {
        let m = Markers { nonce: "00ff".into() };
        assert_eq!(m.parse("@@PIT-00ff step 3 end 100"), Some(Marker::End(3, 100)));
        assert_eq!(m.parse("@@PIT-00ff receive"), Some(Marker::Receive));
        assert_eq!(m.parse("@@PIT-0000 receive"), None, "another nonce");
        assert_eq!(m.parse("Setting up partnerit-core (0.2.2) ..."), None);
        assert_eq!(Markers::new().nonce.len(), 16);
    }

    /// The composed script, run by this machine's `sh` as the root of a test (no sudo): steps run in order, a
    /// condition that fails skips, a failing command ends the run with its step and code, and the temporary folder
    /// is removed.
    #[test]
    fn the_composed_script_runs_its_steps_and_stops_at_the_first_failure() {
        let m = Markers { nonce: "ab12".into() };
        let steps = vec![
            st(1, Place::RemoteRoot, None, &["echo one", "pwd > where"]),
            st(2, Place::RemoteRoot, Some("false"), &["echo never"]),
            st(3, Place::RemoteRoot, None, &["cat where", "false", "echo not after a failure"]),
            st(4, Place::Remote, None, &["echo never either"]),
        ];
        let (out, rc) = run(&compose(&m, &steps, Root::Direct, None), b"");
        assert_eq!(rc, 1, "{out}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "@@PIT-ab12 user");
        assert_eq!(lines[1], "@@PIT-ab12 root");
        assert_eq!(&lines[2..5], ["@@PIT-ab12 step 1 begin", "one", "@@PIT-ab12 step 1 end 0"]);
        assert_eq!(lines[5], "@@PIT-ab12 step 2 skipped");
        assert_eq!(lines[6], "@@PIT-ab12 step 3 begin");
        let tmp = lines[7];
        assert!(tmp.starts_with("/tmp/partnerit-install."), "{tmp}");
        assert_eq!(lines[8], "@@PIT-ab12 step 3 end 1");
        assert_eq!(lines.len(), 9, "{out}");
        assert!(!std::path::Path::new(tmp).exists(), "the temporary folder is removed");
    }

    /// The file arrives on the standard input after `receive`, and no command before it reads that input.
    #[test]
    fn only_the_receiving_step_reads_the_session_s_input() {
        let m = Markers { nonce: "cd34".into() };
        let receive = Step { id: 2, kind: "receive", place: Place::RemoteRoot, condition: None, commands: vec!["cat <&3 > f".into(), "wc -c < f".into(), "cat f".into()] };
        let steps = vec![st(1, Place::RemoteRoot, None, &["cat; echo read-nothing"]), receive, st(3, Place::Remote, None, &["cat; echo user-read-nothing"])];
        let (out, rc) = run(&compose(&m, &steps, Root::Direct, None), b"file-bytes");
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("\nread-nothing\n"), "{out}");
        assert!(out.contains("@@PIT-cd34 receive\n10\nfile-bytes"), "{out}");
        assert!(out.contains("\nuser-read-nothing\n"));
    }

    #[test]
    fn sudo_gets_the_nonce_prompt_and_the_session_s_input_only() {
        let m = Markers { nonce: "ef56".into() };
        let s = compose(&m, &[st(1, Place::RemoteRoot, None, &["true"])], Root::Sudo, None);
        let sudo = s.lines().find(|l| l.starts_with("sudo ")).unwrap();
        assert!(sudo.starts_with("sudo -S -k -p '@@PIT-ef56-sudo:' -- sh -c 'eval "), "{sudo}");
        assert!(sudo.ends_with("<&3 3<&-"));
    }

    /// A second login decides on the computer: root directly, else sudo; `su` gets root's script as a file of the
    /// account's folder, through `script`'s terminal with `sh` as its shell, and the file's size for the account's
    /// receiving step, which runs before root's.
    #[test]
    fn the_second_login_and_su_reach_root_their_own_way() {
        let m = Markers { nonce: "aa77".into() };
        let auto = compose(&m, &[st(1, Place::RemoteRoot, None, &["true"])], Root::Auto, None);
        let line = auto.lines().find(|l| l.starts_with("if [ \"$(id -u)\" = 0 ]; then sh -c ")).expect("the root test");
        assert!(line.contains("; else sudo -S -k -p '@@PIT-aa77-sudo:' -- sh -c "), "{line}");
        let receive = Step { id: 1, kind: "receive", place: Place::Remote, condition: None, commands: vec!["head -c \"$PIT_SIZE\" <&3 > f".into()] };
        let su = compose(&m, &[receive, st(2, Place::RemoteRoot, None, &["true"]), st(3, Place::Remote, None, &["true"])], Root::Su, Some(25));
        let lines: Vec<&str> = su.lines().collect();
        let at = |p: &str| lines.iter().position(|l| l.starts_with(p)).unwrap_or_else(|| panic!("{p}: {su}"));
        assert!(at("PIT_SIZE=25") < at("printf '%s\\n' '@@PIT-aa77 step 1 begin'"), "the size before the receiving step");
        assert!(at("printf '%s\\n' '@@PIT-aa77 step 1 begin'") < at("printf '%s\\n' '@@PIT-aa77 su'"), "the account receives before su");
        assert!(at("printf '%s\\n' '@@PIT-aa77 su'") < at("SHELL=/bin/sh script -qec \"su - root -c 'sh $u/root.sh $u'\" /dev/null <&3 3<&-"));
        // su's prompt and refusal are read as text: the C locale reaches `script` and `su` from the outer prelude.
        assert!(at("LC_ALL=C; export LC_ALL") < at("SHELL=/bin/sh script -qec "), "{su}");
        assert!(at("printf %s ") < at("printf '%s\\n' '@@PIT-aa77 su'") && lines[at("printf %s ")].ends_with("| base64 -d > \"$u/root.sh\" || exit 1"));
        assert!(at("exec 3<&-") < at("printf '%s\\n' '@@PIT-aa77 step 3 begin'"));
        assert!(!su.contains("sudo"));
    }

    #[test]
    fn the_wrapped_line_has_nothing_a_login_shell_would_read() {
        let w = wrap("echo 'it''s' \"$HOME\" `id` !x \\ \n");
        let inner = w.strip_prefix("sh -c 'eval \"$(printf %s ").unwrap().strip_suffix(" | base64 -d)\"'").unwrap();
        assert!(inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='), "{inner}");
    }
}
