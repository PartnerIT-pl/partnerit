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

/// Where the system's programs are: Linux and BSD, and NixOS (its setuid wrappers and its system profile).
const SYSTEM_PATH: &str = "/run/wrappers/bin:/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin";

/// The programs that get a password, and where they are looked for (job-wpnm).
///
/// `sudo` and `su` were run by name, so the `PATH` of the login account decided which program got the password (the
/// account's own, or root's). Now each is one of these fixed paths, and only when the login account can change neither the
/// program nor any folder above it ([`Programs::choice`]); otherwise the run ends before anything is asked or sent. The
/// model is `crates/ssh/src/su.rs`; it is simpler here, because the script runs in `/bin/sh`, not in the person's shell.
///
/// What else in the script matters:
/// - `script` makes the terminal `su` asks in, so root's password passes through it: chosen and checked the same way.
/// - `/bin/sh` and `base64` read and run this very script, so another program under their names could replace it: `sh` by
///   its path, `base64` from [`SYSTEM_PATH`] ([`wrap`]).
/// - `mktemp`, `id`, `cp`, `rm` and the package tools of the root steps run as root, and a sudo without `secure_path` keeps
///   the caller's `PATH`: when a run has root steps, everything up to their end has [`SYSTEM_PATH`].
/// - `printf`, `test`, `trap`, `cd` are built into the shell. The steps after root's run as the account, with its own
///   `PATH`: they get no password.
///
/// What remains: the account's login shell starts all this and reads the account's startup files first, and the account's
/// other programs can reach this run's processes. This is against a changed `PATH`, not against an account somebody
/// prepared; a login as another account (`Install::ElevatedLogin`) does not pass through it.
#[derive(Clone, Debug)]
pub struct Programs {
    path: String,
    sudo: Vec<String>,
    su: Vec<String>,
    script: Vec<String>,
    /// `false` only for the stand-ins of tests, which the test's own account owns.
    checked: bool,
}

impl Programs {
    pub fn system() -> Programs {
        let at = |paths: &[&str]| paths.iter().map(|p| p.to_string()).collect();
        Programs {
            path: SYSTEM_PATH.into(),
            // `/usr/bin/sudo` may be sudo-rs (Ubuntu's alternatives); the link's target is checked too. FreeBSD's is in
            // `/usr/local/bin`.
            sudo: at(&["/run/wrappers/bin/sudo", "/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo"]),
            su: at(&["/run/wrappers/bin/su", "/usr/bin/su", "/bin/su"]),
            script: at(&["/usr/bin/script", "/bin/script", "/run/current-system/sw/bin/script"]),
            checked: true,
        }
    }

    /// Stand-ins in `bin`, unchecked.
    #[cfg(all(test, unix))]
    pub fn stand_ins(bin: &std::path::Path) -> Programs {
        let at = |name: &str| vec![bin.join(name).display().to_string()];
        Programs { path: format!("{}:{SYSTEM_PATH}", bin.display()), sudo: at("sudo"), su: at("su"), script: at("script"), checked: false }
    }

    /// The same places with the check of the system's.
    #[cfg(all(test, unix))]
    pub fn checked(self) -> Programs {
        Programs { checked: true, ..self }
    }

    /// The shell functions of the choice. `pit_pick <name> <setuid> <path>...` puts the first trusted path into
    /// `pit_found`, or says why there is none in the marker line `untrusted <name> <why> [<path>]` and ends the script.
    fn functions(&self, m: &Markers) -> String {
        let changeable = if self.checked {
            "f=$1; while :; do if [ -O \"$f\" ] || [ -w \"$f\" ]; then return 0; fi; case $f in */*) ;; *) return 0 ;; esac; [ \"$f\" != / ] || return 1; f=${f%/*}; f=${f:-/}; done"
        } else {
            "return 1"
        };
        let setuid = if self.checked { "[ \"$pit_setuid\" = no ] || [ -u \"$p\" ]" } else { ":" };
        format!(
            "pit_changeable() {{ {changeable}; }}\n\
             pit_pick() {{\n\
             pit_name=$1; pit_setuid=$2; shift 2; pit_why=missing\n\
             for p; do\n\
             [ -f \"$p\" ] && [ -x \"$p\" ] || continue\n\
             if ! {{ {setuid}; }}; then pit_why=\"not_setuid $p\"; continue; fi\n\
             r=$(readlink -f \"$p\") && [ -n \"$r\" ] || {{ pit_why=\"unresolved $p\"; continue; }}\n\
             if pit_changeable \"$p\" || pit_changeable \"$r\"; then pit_why=\"changeable $p\"; continue; fi\n\
             pit_found=$p; return 0\n\
             done\n\
             printf '%s\\n' \"{}untrusted $pit_name $pit_why\"\n\
             exit 1\n\
             }}",
            m.prefix()
        )
    }

    /// The lines that choose the programs `root` needs, into `$sudo`, or `$su` and `$script`.
    fn choice(&self, m: &Markers, root: Root) -> Vec<String> {
        let words = |paths: &[String]| paths.iter().map(|p| sq(p)).collect::<Vec<_>>().join(" ");
        let sudo = format!("pit_pick sudo yes {}; sudo=$pit_found", words(&self.sudo));
        match root {
            Root::Direct => Vec::new(),
            Root::Sudo => vec![self.functions(m), sudo],
            // Root itself needs no sudo.
            Root::Auto => vec![self.functions(m), format!("if [ \"$(id -u)\" != 0 ]; then {sudo}; fi")],
            Root::Su => vec![self.functions(m), format!("pit_pick su yes {}; su=$pit_found", words(&self.su)), format!("pit_pick script no {}; script=$pit_found", words(&self.script))],
        }
    }
}

/// One line any login shell (sh, bash, zsh, fish, csh) passes to `/bin/sh` unchanged: the script in base64, decoded and
/// run by it. No quotes, backslashes or `!` of the script reach the login shell. The `PATH` set for `base64` ends with
/// the substitution.
pub fn wrap(script: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(script.as_bytes());
    format!("/bin/sh -c 'eval \"$(PATH={SYSTEM_PATH}; printf %s {b64} | base64 -d)\"'")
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
    /// No trusted `sudo`, `su` or `script` ([`Programs`]): the program, and why.
    Untrusted(String, String),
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
            ["untrusted", program, why @ ..] => Marker::Untrusted(program.to_string(), untrusted_reason(program, why)),
            ["step", n, "begin"] => Marker::Begin(n.parse().ok()?),
            ["step", n, "skipped"] => Marker::Skipped(n.parse().ok()?),
            ["step", n, "end", rc] => Marker::End(n.parse().ok()?, rc.parse().ok()?),
            _ => return None,
        })
    }
}

/// The sentence for a program that is not trusted (the detail of `root_program_untrusted`).
fn untrusted_reason(program: &str, why: &[&str]) -> String {
    match why {
        ["changeable", path] => format!("{path} or a folder above it can be changed by the account that logged in, so it is not certain that it is the system's {program}"),
        ["not_setuid", path] => format!("{path} is not setuid, so it is not a {program} that can become root"),
        ["unresolved", path] => format!("the file {path} points to could not be determined"),
        _ => format!("no {program} was found in the system's own folders"),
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
    /// travels in `su -c`'s command line, not as a file, which the account could change until root reads it; root copies
    /// the received file out of the account's folder and checks it again.
    Su,
}

/// The file of a run that the account receives and root installs (`Root::Su`).
pub struct Received {
    /// The name the plan's steps give it.
    pub name: String,
    /// Its size, `PIT_SIZE` for the receiving step: that step must not read to the end of the input.
    pub size: u64,
}

/// The whole script of a run: the outer script as the account, the root script inside it.
///
/// The outer script works in a temporary folder of its own (a per-user installation downloads and extracts there),
/// removed at its end. Steps that receive the file as the account (a per-user installation, `su`) run before the root
/// steps; the other steps of the account after them. `file`: the file the window sends when the account receives it for
/// root (`su`). A run with root steps chooses `programs` first.
pub fn compose(m: &Markers, steps: &[Step], root: Root, file: Option<&Received>, programs: &Programs) -> String {
    let root_steps: Vec<&Step> = steps.iter().filter(|s| s.place == Place::RemoteRoot).collect();
    let receive: Vec<&Step> = steps.iter().filter(|s| s.place == Place::Remote && s.kind == "receive").collect();
    let user_steps: Vec<&Step> = steps.iter().filter(|s| s.place == Place::Remote && s.kind != "receive").collect();
    let mut outer = vec![
        "LC_ALL=C; export LC_ALL".to_string(),
        "exec 3<&0 </dev/null".into(),
        m.line("user"),
    ];
    if !root_steps.is_empty() {
        outer.push(format!("pit_path=$PATH; PATH={}; export PATH", sq(&programs.path)));
        outer.extend(programs.choice(m, root));
        // `$u` goes into the command line of `su`: a folder with any other character than these is not used.
        outer.push("case ${TMPDIR:-/tmp} in *[!A-Za-z0-9/._-]*) TMPDIR=/tmp ;; esac".into());
    }
    outer.extend([
        "u=$(mktemp -d \"${TMPDIR:-/tmp}/partnerit-install.XXXXXX\") || exit 1".into(),
        "trap 'rm -rf \"$u\"' EXIT".into(),
        "trap 'rm -rf \"$u\"; exit 1' HUP INT TERM PIPE".into(),
        "cd \"$u\" || exit 1".into(),
    ]);
    if let Some(f) = file {
        outer.push(format!("PIT_SIZE={}", f.size));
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
        // Under `su` root takes the one file the account received out of the account's folder ($1) into its own, where a
        // root step checks it again. Whatever else the account's folder holds stays there; a run whose plan receives
        // nothing gets no folder of the account at all.
        let taken = file.filter(|_| root == Root::Su && !receive.is_empty());
        if let Some(f) = taken {
            r.push(format!("[ ! -f \"$1\"/{0} ] || cp -- \"$1\"/{0} .", sq(&f.name)));
        }
        r.extend(root_steps.iter().map(|s| step(m, s)));
        let script = r.join("\n");
        let inner = wrap(&script);
        // `-k`: sudo asks even when a cached authentication exists, so the window's answer to the prompt always goes
        // to sudo; `-p`: the nonce prompt, the only text the window answers.
        let sudo = format!("\"$sudo\" -S -k -p {} -- {inner} <&3 3<&-", sq(&m.sudo_prompt()));
        match root {
            Root::Sudo => outer.push(sudo),
            Root::Direct => outer.push(format!("{inner} <&3 3<&-")),
            Root::Auto => outer.push(format!("if [ \"$(id -u)\" = 0 ]; then {inner} <&3 3<&-; else {sudo}; fi")),
            Root::Su => {
                outer.push(m.line("su"));
                // `script` runs its command with `$SHELL`, which may be any login shell: `sh` here. `-e`: its exit
                // status is the command's; `-q`: no banner. The command: `<su> - root -c '<the root script> sh <$u>'`,
                // `$u` being the root script's `$1` when root takes the file from it; `$su` and `$u` need no quoting
                // (see above).
                const U: &str = "PIT-FOLDER";
                let folder = if taken.is_some() { format!(" sh {U}") } else { String::new() };
                let command = format!(" - root -c {}", sq(&format!("{inner}{folder}")));
                let command = sq(&command).replace(U, "'\"$u\"'");
                outer.push(format!("SHELL=/bin/sh \"$script\" -qec \"$su\"{command} /dev/null <&3 3<&-"));
            }
        }
        outer.push("rc=$?".into());
        outer.push("[ \"$rc\" -eq 0 ] || exit \"$rc\"".into());
        outer.push("PATH=$pit_path; export PATH".into());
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

    /// The script is for the computer it installs on, always a Unix one, so it runs only where the test has an `sh`.
    #[cfg(unix)]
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
    #[cfg(unix)]
    #[test]
    fn the_composed_script_runs_its_steps_and_stops_at_the_first_failure() {
        let m = Markers { nonce: "ab12".into() };
        let steps = vec![
            st(1, Place::RemoteRoot, None, &["echo one", "pwd > where"]),
            st(2, Place::RemoteRoot, Some("false"), &["echo never"]),
            st(3, Place::RemoteRoot, None, &["cat where", "false", "echo not after a failure"]),
            st(4, Place::Remote, None, &["echo never either"]),
        ];
        let (out, rc) = run(&compose(&m, &steps, Root::Direct, None, &Programs::system()), b"");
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
    #[cfg(unix)]
    #[test]
    fn only_the_receiving_step_reads_the_session_s_input() {
        let m = Markers { nonce: "cd34".into() };
        let receive = Step { id: 2, kind: "receive", place: Place::RemoteRoot, condition: None, commands: vec!["cat <&3 > f".into(), "wc -c < f".into(), "cat f".into()] };
        let steps = vec![st(1, Place::RemoteRoot, None, &["cat; echo read-nothing"]), receive, st(3, Place::Remote, None, &["cat; echo user-read-nothing"])];
        let (out, rc) = run(&compose(&m, &steps, Root::Direct, None, &Programs::system()), b"file-bytes");
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("\nread-nothing\n"), "{out}");
        assert!(out.contains("@@PIT-cd34 receive\n10\nfile-bytes"), "{out}");
        assert!(out.contains("\nuser-read-nothing\n"));
    }

    #[test]
    fn sudo_gets_the_nonce_prompt_and_the_session_s_input_only() {
        let m = Markers { nonce: "ef56".into() };
        let s = compose(&m, &[st(1, Place::RemoteRoot, None, &["true"])], Root::Sudo, None, &Programs::system());
        let sudo = s.lines().find(|l| l.starts_with("\"$sudo\" ")).unwrap();
        assert!(sudo.starts_with("\"$sudo\" -S -k -p '@@PIT-ef56-sudo:' -- /bin/sh -c 'eval "), "{sudo}");
        assert!(sudo.ends_with("<&3 3<&-"));
    }

    /// A second login decides on the computer: root directly, else sudo; `su` gets root's script as a file of the
    /// account's folder, through `script`'s terminal with `sh` as its shell, and the file's size for the account's
    /// receiving step, which runs before root's.
    #[test]
    fn the_second_login_and_su_reach_root_their_own_way() {
        let m = Markers { nonce: "aa77".into() };
        let auto = compose(&m, &[st(1, Place::RemoteRoot, None, &["true"])], Root::Auto, None, &Programs::system());
        let line = auto.lines().find(|l| l.starts_with("if [ \"$(id -u)\" = 0 ]; then /bin/sh -c ")).expect("the root test");
        assert!(line.contains("; else \"$sudo\" -S -k -p '@@PIT-aa77-sudo:' -- /bin/sh -c "), "{line}");
        let receive = Step { id: 1, kind: "receive", place: Place::Remote, condition: None, commands: vec!["head -c \"$PIT_SIZE\" <&3 > f".into()] };
        let su = compose(&m, &[receive, st(2, Place::RemoteRoot, None, &["true"]), st(3, Place::Remote, None, &["true"])], Root::Su, Some(&Received { name: "f".into(), size: 25 }), &Programs::system());
        let lines: Vec<&str> = su.lines().collect();
        let at = |p: &str| lines.iter().position(|l| l.starts_with(p)).unwrap_or_else(|| panic!("{p}: {su}"));
        assert!(at("PIT_SIZE=25") < at("printf '%s\\n' '@@PIT-aa77 step 1 begin'"), "the size before the receiving step");
        assert!(at("printf '%s\\n' '@@PIT-aa77 step 1 begin'") < at("printf '%s\\n' '@@PIT-aa77 su'"), "the account receives before su");
        assert!(at("printf '%s\\n' '@@PIT-aa77 su'") < at("SHELL=/bin/sh \"$script\" -qec \"$su\"' - root -c "));
        // su's prompt and refusal are read as text: the C locale reaches `script` and `su` from the outer prelude.
        assert!(at("LC_ALL=C; export LC_ALL") < at("SHELL=/bin/sh \"$script\" -qec "), "{su}");
        assert!(!su.contains("root.sh"), "root's script is no file the account could change");
        assert!(at("pit_pick su yes ") < at("PIT_SIZE=25") && at("pit_pick script no ") < at("PIT_SIZE=25"), "the programs are chosen before anything is sent: {su}");
        assert!(at("exec 3<&-") < at("printf '%s\\n' '@@PIT-aa77 step 3 begin'"));
        assert!(!su.contains("sudo"));
    }

    /// The programs that get a password come from the fixed paths and are checked, whatever `PATH` says: here with folders
    /// of the test's own account, which it can change, and with this system's own programs, which it cannot.
    #[cfg(unix)]
    #[test]
    fn a_program_that_gets_a_password_is_the_system_s_or_none() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, mode: u32| {
            let p = dir.path().join(name);
            std::fs::write(&p, "#!/bin/sh\necho 'the fake ran'\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p.display().to_string()
        };
        let m = Markers { nonce: "bb88".into() };
        // What the run would do up to the choice, with the account's `PATH` starting with its own folder.
        let choose = |p: &Programs, root: Root| {
            let s = compose(&m, &[st(1, Place::RemoteRoot, None, &["true"])], root, None, p);
            let head = s.split_once("case ${TMPDIR").unwrap().0;
            let (out, rc) = run(&format!("PATH='{}':$PATH; export PATH\n{head}\necho \"chosen $sudo $su $script\"", dir.path().display()), b"");
            let said = out.lines().last().unwrap_or_default().to_string();
            assert!(!out.contains("the fake ran"), "{out}");
            (m.parse(&said), said, rc)
        };
        let untrusted = |p: &Programs, root: Root, program: &str, words: &str| match choose(p, root) {
            (Some(Marker::Untrusted(name, why)), _, 1) => assert!(name == program && why.contains(words), "{name}: {why}"),
            other => panic!("{other:?}"),
        };
        let (own, plain) = (put("sudo", 0o4755), put("su", 0o755));
        put("script", 0o755);
        put("base64", 0o755);
        let with = |sudo: &str, su: &str| Programs { sudo: vec![sudo.into()], su: vec![su.into()], ..Programs::system() };
        if std::process::Command::new("id").arg("-u").output().unwrap().stdout == b"0\n" {
            eprintln!("skipped: root owns every program");
            return;
        }
        untrusted(&with(&own, "/nonexistent/su"), Root::Sudo, "sudo", "can be changed by the account");
        untrusted(&with(&own, "/nonexistent/su"), Root::Auto, "sudo", "can be changed by the account");
        untrusted(&with(&own, &plain), Root::Su, "su", "is not setuid");
        untrusted(&with(&own, "/nonexistent/su"), Root::Su, "su", "no su was found");
        // A link in the account's folder to a system program, and the other way round, is the account's to change.
        let Some(system) = ["/usr/bin/su", "/bin/su"].iter().find(|p| std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o4000 != 0)) else {
            eprintln!("skipped: no setuid su here");
            return;
        };
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(system, &link).unwrap();
        untrusted(&with(&link.display().to_string(), system), Root::Sudo, "sudo", "can be changed by the account");
        // The system's own program is found with the same check, past the account's.
        let p = Programs { sudo: vec![own, system.to_string()], ..Programs::system() };
        let (_, said, rc) = choose(&p, Root::Sudo);
        assert_eq!((said.trim(), rc), (format!("chosen {system}").as_str(), 0));
        if Programs::system().script.iter().any(|p| std::path::Path::new(p).is_file()) {
            let (_, said, rc) = choose(&Programs::system(), Root::Su);
            assert!(rc == 0 && said.contains("/su ") && said.ends_with("/script"), "{said}");
        }
    }

    #[test]
    fn the_wrapped_line_has_nothing_a_login_shell_would_read() {
        let w = wrap("echo 'it''s' \"$HOME\" `id` !x \\ \n");
        let inner = w.strip_prefix(&format!("/bin/sh -c 'eval \"$(PATH={SYSTEM_PATH}; printf %s ")).unwrap().strip_suffix(" | base64 -d)\"'").unwrap();
        assert!(inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='), "{inner}");
    }
}
