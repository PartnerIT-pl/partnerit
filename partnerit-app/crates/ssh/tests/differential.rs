//! Differential test of `run` over SSH: the same steps through the original driver (`tmux.sh connect` + `run` of
//! `harness/skills/tmux`) and through this crate's `SshManager`, against the same test sshd container, comparing exit
//! codes and outputs.
//!
//! Isolation of the original (as in `partnerit-term-proto`'s differential test):
//! * only `tmux.sh` is copied into a temporary directory and run from there; the files under `~/Projekty/GIT/harness`
//!   are only read;
//! * its environment is built from nothing: a temporary `HOME`, `TMUX_TMPDIR` (a private tmux server, never the
//!   owner's), a test identity, an explicit session name;
//! * `ssh` on its `PATH` is a shim that runs the real `ssh` with `-F /dev/null` and a private known-hosts file (`ssh`
//!   reads the account's real `~/.ssh` whatever `$HOME` says);
//! * its password window is a stub printing the container's visibly fake password (`AI_TMUX_ASKPASS`), forced on with
//!   `AI_TMUX_OKNO=tak` and a dummy `DISPLAY` (no window opens: the stub is not a GUI program);
//! * the private tmux server is ended through its own socket, also when the test panics.
//!
//! Skipped (with a message) when `tmux`, Docker, the original driver or the bundled core is missing.
// Unix-only test: Unix permissions, sockets or signals (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ID: &str = "partnerit-test-ssh-diff-conv-a";

#[derive(Debug, Clone)]
enum Step {
    Run(String, Option<u64>),
    Keys(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cmp {
    Full,
    Code,
    /// A deliberate difference: the original sends the command, the port refuses it before anything is typed
    /// (code 6). The reason is printed in the table.
    PortRefuses(&'static str),
}

/// A visibly fake token, built at run time so that the source holds no secret-shaped literal.
fn fake_token() -> String {
    ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
}

fn run(c: &str) -> (Step, Cmp) {
    (Step::Run(c.into(), None), Cmp::Full)
}

fn steps() -> Vec<(Step, Cmp)> {
    vec![
        run("echo hello"),
        run("printf abc"),
        run("printf 'a\\nb\\n\\nc\\n'"),
        run("false"),
        run("(exit 3)"),
        run("echo to-stderr >&2; echo to-stdout"),
        run("seq 1 1500"),
        run("uname -n"),
        run("id -un"),
        run("echo 'zażółć \"x\" $HOME'"),
        // A command that times out leaves the terminal dirty; the next run is refused until C-c.
        (Step::Run("read x".into(), Some(2)), Cmp::Full),
        run("echo refused-because-dirty"),
        (Step::Keys(vec!["C-c".into()]), Cmp::Code),
        run("echo recovered"),
        // Work package 6.2: a token pasted into a command. tmux.sh's SECRET_PATTERNS look only for assignments and
        // a few programs' password options, so the original sends it and the token lands in the scrollback and the
        // server's history; the port refuses it by the text rules of partnerit-secrets (text.secret.github.token).
        (Step::Run(format!("echo {}", fake_token()), None), Cmp::PortRefuses("a token pasted into a command is refused (text rules of partnerit-secrets)")),
        run("echo after-the-refusal"),
    ]
}

struct Original {
    dir: tempfile::TempDir,
    driver: PathBuf,
    socket_dir: PathBuf,
    home: PathBuf,
    bin: PathBuf,
    session: String,
}

impl Original {
    fn new(source: &Path) -> Original {
        let dir = tempfile::Builder::new().prefix("partnerit-sd-").tempdir_in("/tmp").unwrap();
        let skill = dir.path().join("skill");
        let home = dir.path().join("home");
        let socket_dir = dir.path().join("tmux");
        let bin = dir.path().join("bin");
        for d in [&skill, &home, &socket_dir, &bin] {
            std::fs::create_dir_all(d).unwrap();
        }
        let driver = skill.join("tmux.sh");
        std::fs::copy(source, &driver).unwrap();
        std::fs::write(home.join(".tmux.conf"), "set -g default-command \"/bin/bash --norc --noprofile\"\n").unwrap();
        let exe = |p: &Path, body: String| {
            std::fs::write(p, body).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        // `exec`: the pane's current command must be `ssh` (the original checks it).
        exe(
            &bin.join("ssh"),
            format!(
                "#!/bin/sh\nexec /usr/bin/ssh -F /dev/null -o UserKnownHostsFile={kh} -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=accept-new -o IdentityAgent=none -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \"$@\"\n",
                kh = home.join("known_hosts").display()
            ),
        );
        exe(&bin.join("askpass-stub"), format!("#!/bin/sh\nprintf '%s\\n' '{USER_PASSWORD}'\n"));
        Original { dir, driver, socket_dir, home, bin, session: "ai-partnerit-diff".into() }
    }

    fn env(&self) -> BTreeMap<String, String> {
        let mut e = BTreeMap::new();
        e.insert("PATH".into(), format!("{}:/usr/local/bin:/usr/bin:/bin", self.bin.display()));
        e.insert("HOME".into(), self.home.to_string_lossy().into_owned());
        e.insert("USER".into(), "test".into());
        e.insert("LANG".into(), "C.UTF-8".into());
        e.insert("LC_ALL".into(), "C.UTF-8".into());
        e.insert("TERM".into(), "xterm-256color".into());
        e.insert("SHELL".into(), "/bin/bash".into());
        e.insert("TMUX_TMPDIR".into(), self.socket_dir.to_string_lossy().into_owned());
        e.insert("AI_AGENT_SESSION_ID".into(), ID.into());
        e.insert("AI_TMUX_SESSION".into(), self.session.clone());
        e.insert("AI_TMUX_VIEW_DIR".into(), self.dir.path().join("no-view").to_string_lossy().into_owned());
        e.insert("AI_TMUX_LOG_DIR".into(), self.dir.path().join("logs").to_string_lossy().into_owned());
        e.insert("AI_SESJE_CONF".into(), self.dir.path().join("none.conf").to_string_lossy().into_owned());
        e.insert("AI_TMUX_POLL".into(), "1".into());
        e.insert("AI_TMUX_ASKPASS".into(), self.bin.join("askpass-stub").to_string_lossy().into_owned());
        e.insert("AI_TMUX_OKNO".into(), "tak".into());
        e.insert("DISPLAY".into(), ":partnerit-test-no-display".into());
        e
    }

    async fn call(&self, args: &[&str]) -> (i32, String, String) {
        let mut c = tokio::process::Command::new("/bin/bash");
        c.arg(&self.driver).args(args).env_clear().envs(self.env()).current_dir(&self.home).stdin(std::process::Stdio::null());
        c.kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(120), c.output()).await.expect("tmux.sh did not finish").unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn sockets(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.socket_dir)
            .map(|d| d.flatten().map(|e| e.path().join("default")).filter(|p| p.exists()).collect())
            .unwrap_or_default()
    }
}

impl Drop for Original {
    fn drop(&mut self) {
        for sock in self.sockets() {
            let _ = std::process::Command::new("tmux").arg("-S").arg(&sock).arg("kill-server").env_clear().status();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_run_against_tmux_sh() {
    let home = std::env::var("HOME").unwrap_or_default();
    let source = PathBuf::from(&home).join("Projekty/GIT/harness/skills/tmux/tmux.sh");
    if !Path::new("/usr/bin/tmux").exists() && !Path::new("/usr/sbin/tmux").exists() || !source.is_file() {
        eprintln!("SKIPPED differential_run_against_tmux_sh: tmux or {} is missing", source.display());
        return;
    }
    let Some(sshd) = Sshd::start("differential_run_against_tmux_sh") else { return };
    let script = Script::new();
    let Some(fx) = Fx::new("differential_run_against_tmux_sh", script.clone(), |_| {}).await else { return };
    let orig = Original::new(&source);

    // Both sides connect to the same container.
    let port = sshd.port.to_string();
    let (rc, out, err) = orig.call(&["connect", "-n", &orig.session, "-p", &port, "tester@127.0.0.1"]).await;
    assert_eq!(rc, 0, "tmux.sh connect failed: {out}{err}");
    let c = conv(11);
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    fx.mgr().connect(&c, Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap(), None, false, None).await.unwrap();

    let mut table = Vec::new();
    let mut unexpected = Vec::new();
    let mut equal = 0;
    for (i, (step, cmp)) in steps().into_iter().enumerate() {
        let (orc, oout, oerr) = match &step {
            Step::Run(cmd, None) => orig.call(&["run", cmd]).await,
            Step::Run(cmd, Some(t)) => orig.call(&["run", "-t", &t.to_string(), cmd]).await,
            Step::Keys(k) => {
                let mut a = vec!["keys"];
                a.extend(k.iter().map(String::as_str));
                orig.call(&a).await
            }
        };
        let (prc, pout) = match &step {
            Step::Run(cmd, t) => match fx.mgr().run(&c, None, cmd, t.map(Duration::from_secs), None).await {
                Ok(v) => (v["exit_code"].as_i64().unwrap_or(-1) as i32, v["output"].as_str().unwrap_or_default().to_string()),
                Err(f) => (f.code, String::new()),
            },
            Step::Keys(k) => match fx.mgr().keys(&c, None, k, None).await {
                Ok(_) => (0, String::new()),
                Err(f) => (f.code, String::new()),
            },
        };
        // Compared as they are: these steps print nothing run-specific and no word of the original's Polish texts.
        let (no, np) = (oout.clone(), pout.clone());
        let same = match cmp {
            Cmp::Full => orc == prc && no == np,
            Cmp::Code => orc == prc,
            Cmp::PortRefuses(_) => orc == 0 && prc == partnerit_ssh::manager::code::BLOCKED && np.is_empty(),
        };
        // The token is not printed.
        let label = match cmp {
            Cmp::PortRefuses(_) => format!("{i:2} Run(\"echo <fake token>\")"),
            _ => format!("{i:2} {step:?}"),
        };
        if let (true, Cmp::PortRefuses(why)) = (same, cmp) {
            table.push(format!("DELIBERATE {label}: original {orc}, port refused ({prc}): {why}"));
        } else if same {
            equal += 1;
            table.push(format!("EQUAL      {label} -> {orc}"));
        } else {
            let short = |s: &str| s.chars().take(300).collect::<String>();
            table.push(format!("UNEXPECTED {label}: original {orc} {:?} (stderr {:?}) / port {prc} {:?}", short(&no), short(&oerr), short(&np)));
            unexpected.push(i);
        }
    }
    eprintln!("DIFFERENTIAL over SSH ({} steps, {equal} equal):\n{}", table.len(), table.join("\n"));
    drop(orig);
    fx.finish().await;
    drop(sshd);
    assert!(unexpected.is_empty(), "unexpected differences at steps {unexpected:?}");
}
