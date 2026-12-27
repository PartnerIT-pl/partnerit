//! Evidence for the system registry ([`partnerit_systems`]): the fingerprint of the host key `ssh` accepted, read on the
//! workstation.
//!
//! The fingerprint is not taken from anything the server says. After a connect, `ssh -G <target>` (same options as
//! the connect used) tells which known-hosts files and which host-key alias `ssh` used; `ssh-keygen -l -F <name>`
//! then lists the entries of those files, which is where `ssh` stored the key the human accepted (or found it
//! already). Both programs only read local files and configuration; they never contact the server. (`ssh -G`
//! evaluates `Match exec` lines of the user's configuration, as any `ssh` run does.)
//!
//! There is no fingerprint when no entry is found: `StrictHostKeyChecking=no` with `UserKnownHostsFile=/dev/null`,
//! a known-hosts file `ssh-keygen` cannot read, a failed `ssh -G`/`ssh-keygen` or one that outlasts the time limit.
//! The connect itself is never affected.
//!
//! `ssh -G` prints the known-hosts files of one setting separated by spaces and does not quote a name that has one
//! (`C:\Users\John Smith\.ssh\known_hosts`), so the names are put together again from the files that exist
//! ([`split_files`]).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use partnerit_systems::{Fingerprint, FingerprintKind};

/// The settings of `ssh -G` that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EffectiveConfig {
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub host_key_alias: Option<String>,
    /// The values of `userknownhostsfile` and `globalknownhostsfile`, as printed.
    pub known_hosts: Vec<String>,
}

impl EffectiveConfig {
    /// The known-hosts files of the configuration that exist.
    fn files(&self) -> Vec<PathBuf> {
        self.known_hosts.iter().flat_map(|v| split_files(v, |p| p.is_file())).collect()
    }
}

/// The files of one `ssh -G` value: from each word on, the longest run of words (with the spaces between them) that
/// names an existing file; a word that starts none is left out. So a name with spaces is found, and `none` or a file
/// that does not exist gives nothing.
fn split_files(value: &str, exists: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let words: Vec<&str> = value.split(' ').collect();
    let mut files = Vec::new();
    let mut from = 0;
    while from < words.len() {
        let found = (from + 1..=words.len()).rev().map(|to| (to, PathBuf::from(words[from..to].join(" ")))).find(|(_, p)| !p.as_os_str().is_empty() && exists(p));
        match found {
            Some((to, file)) => {
                files.push(file);
                from = to;
            }
            None => from += 1,
        }
    }
    files
}

pub(crate) fn parse_config(output: &str) -> EffectiveConfig {
    let mut c = EffectiveConfig::default();
    for line in output.lines() {
        let Some((key, value)) = line.split_once(' ') else { continue };
        let value = value.trim();
        match key {
            "hostname" => c.hostname = Some(value.to_string()),
            "port" => c.port = value.parse().ok(),
            "hostkeyalias" if value != "none" => c.host_key_alias = Some(value.to_string()),
            "userknownhostsfile" | "globalknownhostsfile" if value != "none" => c.known_hosts.push(value.to_string()),
            _ => {}
        }
    }
    c
}

/// The names `ssh` stores a key under: `host`, `[host]:port` for another port than 22, or the alias.
pub(crate) fn lookup_names(c: &EffectiveConfig, fallback_host: &str, fallback_port: u16) -> Vec<String> {
    let port = c.port.unwrap_or(fallback_port);
    let alias = c.host_key_alias.as_deref();
    let base = alias.or(c.hostname.as_deref()).unwrap_or(fallback_host);
    let mut names = Vec::new();
    if port != 22 {
        names.push(format!("[{base}]:{port}"));
    }
    if port == 22 || alias.is_some() {
        names.push(base.to_string());
    }
    names
}

/// What `ssh-keygen -l -F` listed for one name.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Keys of ordinary entries.
    pub keys: Vec<Fingerprint>,
    /// Keys of `@revoked` entries.
    pub revoked: Vec<Fingerprint>,
}

/// Output of `ssh-keygen -l -E sha256 -F <name> -f <file>`: `# Host ... found: line N` comments, then
/// `<name> <ALGORITHM> SHA256:<digest>`. The comment of an entry with a marker ends in `REVOKED` (`@revoked`) or
/// `CA` (`@cert-authority`); the marker itself is not repeated on the key line.
///
/// A `@revoked` key is returned apart and never counts as the host's key. A `@cert-authority` entry holds the key of
/// a certificate authority, not of the host: it is left out.
pub(crate) fn parse_keygen(output: &str) -> Listed {
    #[derive(Clone, Copy, PartialEq)]
    enum Marker {
        None,
        Revoked,
        Authority,
    }
    let mut listed = Listed::default();
    let mut marker = Marker::None;
    for l in output.lines() {
        if let Some(comment) = l.strip_prefix('#') {
            marker = match comment.split_whitespace().last() {
                Some("REVOKED") => Marker::Revoked,
                Some("CA") => Marker::Authority,
                _ => Marker::None,
            };
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        // Should a version print the marker on the key line itself, honour that too.
        let (line_marker, f) = match f.split_first() {
            Some((&"@revoked", rest)) => (Marker::Revoked, rest.to_vec()),
            Some((&"@cert-authority", rest)) => (Marker::Authority, rest.to_vec()),
            _ => (Marker::None, f),
        };
        let m = if line_marker != Marker::None { line_marker } else { marker };
        let [_, algorithm, value, ..] = f.as_slice() else { continue };
        let Ok(fp) = Fingerprint::new(FingerprintKind::SshHostKey, algorithm, value) else { continue };
        match m {
            Marker::None => listed.keys.push(fp),
            Marker::Revoked => listed.revoked.push(fp),
            Marker::Authority => {}
        }
    }
    listed
}

/// `ssh-keygen` next to the `ssh` program when that has a directory, otherwise the one on `PATH`.
fn keygen_program(ssh: &Path) -> PathBuf {
    match ssh.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) if dir.join("ssh-keygen").is_file() => dir.join("ssh-keygen"),
        _ => PathBuf::from("ssh-keygen"),
    }
}

/// How long `ssh -G` and all the `ssh-keygen` calls of one [`read_fingerprints`] may take together. Both only read
/// local files, but `ssh -G` evaluates the `Match exec` lines of the user's configuration, which can run anything
/// (a command waiting for a network or a prompt); without a limit one such line would hang the end of a login.
const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Why nothing was read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// The named program did not finish within the limit and was killed (with the processes it started).
    TimedOut(&'static str),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::TimedOut(program) => write!(
                f,
                "`{program}` did not finish in time while reading the host key (a `Match exec` line of the ssh configuration can wait for something); it was stopped and the host is not identified"
            ),
        }
    }
}

/// Runs a program to its end before `deadline`. `Ok(None)` when it failed or could not start, `Err(TimedOut)` when
/// the deadline passed: the process and its process group are killed. The output is read on another thread, so a
/// grandchild that keeps the pipe open after the kill cannot block the caller.
fn run(name: &'static str, program: &Path, args: &[String], env: &BTreeMap<String, String>, deadline: Instant) -> Result<Option<String>, ReadError> {
    let mut cmd = Command::new(program);
    cmd.args(args).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    // Windows: never a console window of its own (CREATE_NO_WINDOW), whatever console the core has.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let Ok(mut child) = cmd.spawn() else {
        return Ok(None);
    };
    let pid = child.id() as i32;
    let mut stdout = child.stdout.take().expect("stdout was piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    let timed_out = |child: &mut std::process::Child| {
        // SAFETY: `pid` is our own child, which leads its own process group (`process_group(0)`).
        #[cfg(unix)]
        unsafe {
            libc::kill(-pid, libc::SIGKILL)
        };
        // Windows has no process group (job-8vg.26): only the program itself is killed below.
        #[cfg(not(unix))]
        let _ = pid;
        let _ = child.kill();
        let _ = child.wait();
        Err(ReadError::TimedOut(name))
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let Ok(bytes) = rx.recv_timeout(left) else { return timed_out(&mut child) };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.success().then(|| String::from_utf8_lossy(&bytes).into_owned())),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => return timed_out(&mut child),
            Err(_) => return Ok(None),
        }
    }
}

/// Reads the fingerprints of the host key of `destination` (`user@host`). `options` are the options of the connect
/// (`-p`, `-o ...`, the settings' extra arguments). Blocking; call from a blocking context. Empty when nothing is
/// found; a timeout is printed to the standard error as an observation and gives an empty result too.
pub(crate) fn read_fingerprints(ssh: &Path, options: &[String], env: &BTreeMap<String, String>, destination: &str, host: &str, port: u16) -> Vec<Fingerprint> {
    read_known(ssh, options, env, destination, host, port).keys
}

/// What `ssh` knows about a target.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Known {
    /// The names `ssh` stores the target's key under, which is also how its host-key question names the target. Without the
    /// configuration (`ssh -G` failed) the names that follow from the target alone.
    pub names: Vec<String>,
    pub keys: Vec<Fingerprint>,
}

/// As [`read_fingerprints`], with the names of the target.
pub(crate) fn read_known(ssh: &Path, options: &[String], env: &BTreeMap<String, String>, destination: &str, host: &str, port: u16) -> Known {
    read_known_within(ssh, options, env, destination, host, port, TIME_LIMIT).unwrap_or_else(|e| {
        eprintln!("[PartnerIT] {e}");
        Known { names: lookup_names(&EffectiveConfig::default(), host, port), keys: Vec::new() }
    })
}

/// The host `ssh` would connect to for `name` (job-w646.19): an alias of the ssh configuration gives its `HostName`.
/// `None` when `ssh -G` fails or times out, or when the configuration maps the name to itself. Blocking; reads only
/// local configuration, as [`read_fingerprints`] does.
pub(crate) fn effective_hostname(ssh: &Path, options: &[String], env: &BTreeMap<String, String>, name: &str) -> Option<String> {
    let mut args = options.to_vec();
    args.extend(["-G".to_string(), "--".to_string(), name.to_string()]);
    let output = run("ssh", ssh, &args, env, Instant::now() + RESOLVE_LIMIT).ok()??;
    parse_config(&output).hostname.filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case(name))
}

/// How long [`effective_hostname`] may take.
const RESOLVE_LIMIT: Duration = Duration::from_secs(5);

fn read_known_within(
    ssh: &Path,
    options: &[String],
    env: &BTreeMap<String, String>,
    destination: &str,
    host: &str,
    port: u16,
    limit: Duration,
) -> Result<Known, ReadError> {
    let deadline = Instant::now() + limit;
    let mut args = options.to_vec();
    args.extend(["-G".to_string(), "--".to_string(), destination.to_string()]);
    let config = run("ssh", ssh, &args, env, deadline)?.map(|o| parse_config(&o)).unwrap_or_default();
    let names = lookup_names(&config, host, port);
    let keygen = keygen_program(ssh);
    let mut found: Vec<Fingerprint> = Vec::new();
    let mut revoked: Vec<Fingerprint> = Vec::new();
    for file in &config.files() {
        for name in &names {
            let args = ["-l", "-E", "sha256", "-F", name, "-f", &file.to_string_lossy()].map(String::from);
            let listed = run("ssh-keygen", &keygen, &args, env, deadline)?.map(|o| parse_keygen(&o)).unwrap_or_default();
            revoked.extend(listed.revoked);
            for f in listed.keys {
                if !found.iter().any(|o| o.value == f.value) {
                    found.push(f);
                }
            }
        }
    }
    // A key revoked in any of the files is revoked for `ssh` too (it refuses it wherever it was listed), so it never
    // counts as the host's key, also when another file lists it as an ordinary entry.
    //
    // Stale entries are kept on purpose. `ssh-keygen -F` returns every entry of a name, so a key the machine had
    // before a reinstall can be listed next to its current one; nothing in the output says which of them `ssh` just
    // accepted. Guessing (the last line, the newest algorithm) would be wrong as often as right, and `ssh` itself
    // verified the server's key against these entries, so the accepted key is among them. The registry takes the
    // fingerprints as the set of the host's keys; a stale extra only widens what identifies the same host.
    found.retain(|f| !revoked.iter().any(|r| r.value == f.value));
    Ok(Known { names, keys: found })
}

// The fake programs are written by the helper that the integration tests share (why: tests/common/executable.rs).
#[cfg(all(test, unix))]
#[path = "../tests/common/executable.rs"]
mod executable_for_tests;

// The fixtures are shell scripts made executable with Unix modes (job-8vg.26).
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use executable_for_tests as executable;

    #[test]
    fn known_hosts_names_with_spaces_are_put_together_again() {
        let real = ["/h/John Smith/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts", "/a b c"];
        let split = |v: &str| split_files(v, |p| real.iter().any(|r| Path::new(r) == p));
        assert_eq!(split("/h/John Smith/.ssh/known_hosts /h/John Smith/.ssh/known_hosts2"), [PathBuf::from(real[0])]);
        assert_eq!(split("/etc/ssh/ssh_known_hosts /a b c"), [PathBuf::from(real[1]), PathBuf::from(real[2])]);
        assert_eq!(split("none"), Vec::<PathBuf>::new());
    }

    #[test]
    fn config_and_names() {
        let c = parse_config("user u\nhostname web.example\nport 2222\nhashknownhosts no\nglobalknownhostsfile /etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2\nuserknownhostsfile /home/u/.ssh/known_hosts\n");
        assert_eq!(c.known_hosts, ["/etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2", "/home/u/.ssh/known_hosts"]);
        assert_eq!(lookup_names(&c, "x", 22), ["[web.example]:2222"]);
        let c = parse_config("hostname web.example\nport 22\nuserknownhostsfile none\n");
        assert!(c.known_hosts.is_empty());
        assert_eq!(lookup_names(&c, "x", 22), ["web.example"]);
        let c = parse_config("hostname 10.0.0.1\nport 2200\nhostkeyalias web\n");
        assert_eq!(lookup_names(&c, "x", 22), ["[web]:2200", "web"]);
        assert_eq!(lookup_names(&EffectiveConfig::default(), "h", 22), ["h"]);
    }

    #[test]
    fn keygen_output() {
        let out = "# Host [127.0.0.1]:2222 found: line 1 \n[127.0.0.1]:2222 ED25519 SHA256:6nyqtZAxVfmwqehJDDocHxArtyqp4wncTMxdiRNULnI\n# Host [127.0.0.1]:2222 found: line 2 \n[127.0.0.1]:2222 RSA SHA256:CSpEMsClO/GtcfEYKLLpX73+a9s4MtfGJbxReDRb0YU\n";
        let f = parse_keygen(out).keys;
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].algorithm, "ED25519");
        assert_eq!(f[1].value, "SHA256:CSpEMsClO/GtcfEYKLLpX73+a9s4MtfGJbxReDRb0YU");
        assert_eq!(parse_keygen(""), Listed::default());
        assert_eq!(parse_keygen("garbage\n"), Listed::default());
    }

    const OK: &str = "SHA256:6nyqtZAxVfmwqehJDDocHxArtyqp4wncTMxdiRNULnI";
    const RSA: &str = "SHA256:CSpEMsClO/GtcfEYKLLpX73+a9s4MtfGJbxReDRb0YU";
    const BAD: &str = "SHA256:Ys8H2hKe4/OGrgFzf7y7WGZ8lvGgc9O+DIGdX5/h9xI";

    #[test]
    fn revoked_and_authority_entries_are_not_host_keys() {
        let out = format!("# Host h found: line 1 REVOKED\nh ED25519 {BAD}\n# Host h found: line 2 \nh ED25519 {OK}\n# Host h found: line 3 CA\nh RSA {RSA}\n");
        let l = parse_keygen(&out);
        assert_eq!(l.keys.iter().map(|f| f.value.as_str()).collect::<Vec<_>>(), [OK]);
        assert_eq!(l.revoked.iter().map(|f| f.value.as_str()).collect::<Vec<_>>(), [BAD]);
        // The marker on the key line itself is honoured too.
        let l = parse_keygen(&format!("@revoked h ED25519 {BAD}\nh ED25519 {OK}\n"));
        assert_eq!((l.keys.len(), l.revoked.len()), (1, 1));
    }

    /// A directory with a stand-in `ssh` and `ssh-keygen`, found next to each other the way the real pair is. The
    /// default `ssh` prints a configuration that names the directory's `known_hosts`; the default `ssh-keygen`
    /// prints `listing.txt`.
    struct Fake {
        dir: tempfile::TempDir,
        env: BTreeMap<String, String>,
    }

    impl Fake {
        fn new(listing: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path();
            std::fs::write(p.join("known_hosts"), "h.example.test ssh-ed25519 AAAA\n").unwrap();
            std::fs::write(p.join("listing.txt"), listing).unwrap();
            let config = format!("hostname h.example.test\nport 22\nuserknownhostsfile {}\nglobalknownhostsfile none\n", p.join("known_hosts").display());
            std::fs::write(p.join("config.txt"), config).unwrap();
            let f = Self { dir, env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]) };
            f.script("ssh", &format!("cat '{}'", f.path("config.txt")));
            f.script("ssh-keygen", &format!("cat '{}'", f.path("listing.txt")));
            f
        }

        fn path(&self, name: &str) -> String {
            self.dir.path().join(name).display().to_string()
        }

        fn script(&self, name: &str, body: &str) {
            executable::write_executable(self.dir.path().join(name), &format!("#!/bin/sh\n{body}\n"));
        }

        fn read(&self, limit: Duration) -> Result<Vec<Fingerprint>, ReadError> {
            read_known_within(&self.dir.path().join("ssh"), &[], &self.env, "u@h.example.test", "h.example.test", 22, limit).map(|k| k.keys)
        }
    }

    #[test]
    fn a_hung_ssh_is_killed_at_the_limit() {
        // `Match exec` stand-in: `ssh -G` starts a child that outlives it and keeps the pipe open.
        let f = Fake::new("");
        f.script("ssh", "sleep 30 &\nsleep 30");
        let started = Instant::now();
        assert_eq!(f.read(Duration::from_millis(500)), Err(ReadError::TimedOut("ssh")));
        assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    }

    #[test]
    fn a_hung_ssh_keygen_is_killed_at_the_limit() {
        let f = Fake::new("");
        f.script("ssh-keygen", "sleep 30");
        let started = Instant::now();
        assert_eq!(f.read(Duration::from_millis(500)), Err(ReadError::TimedOut("ssh-keygen")));
        assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    }

    #[test]
    fn an_alias_of_the_ssh_configuration_resolves_to_its_host_name() {
        // The fake `ssh -G` prints `hostname h.example.test`: the alias maps to it, the host name itself maps to nothing new.
        let f = Fake::new("");
        let ssh = f.dir.path().join("ssh");
        assert_eq!(effective_hostname(&ssh, &[], &f.env, "prod").as_deref(), Some("h.example.test"));
        assert_eq!(effective_hostname(&ssh, &[], &f.env, "H.Example.Test"), None);
        f.script("ssh", "exit 255");
        assert_eq!(effective_hostname(&ssh, &[], &f.env, "prod"), None);
    }

    #[test]
    fn revoked_keys_never_count_and_other_entries_are_kept() {
        let f = Fake::new(&format!(
            "# Host h found: line 1 \nh ED25519 {OK}\n# Host h found: line 2 REVOKED\nh ED25519 {BAD}\n# Host h found: line 3 \nh RSA {BAD}\n# Host h found: line 4 \nh RSA {RSA}\n"
        ));
        let got = f.read(Duration::from_secs(10)).unwrap();
        // The revoked key is gone although another line lists it as ordinary; the other keys stay.
        assert_eq!(got.iter().map(|f| f.value.as_str()).collect::<Vec<_>>(), [OK, RSA]);
        // Healthy fakes finish well within the limit.
        let f = Fake::new(&format!("# Host h found: line 1 \nh ED25519 {OK}\n"));
        assert_eq!(f.read(Duration::from_secs(10)).unwrap().len(), 1);
    }
}

/// The host key read with Windows' own OpenSSH and the environment the application gives it. `ssh -G` prints the known-hosts
/// file with backslashes there, and the folder of an account can have a space in its name.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn the_host_key_is_read_with_the_openssh_of_windows() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("John Smith");
        std::fs::create_dir(&home).unwrap();
        let key = home.join("key");
        let made = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key).status();
        if !made.is_ok_and(|s| s.success()) {
            eprintln!("SKIPPED the_host_key_is_read_with_the_openssh_of_windows: no OpenSSH in PATH");
            return;
        }
        let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let known = home.join("known_hosts");
        std::fs::write(&known, format!("[192.0.2.7]:2222 {public}")).unwrap();
        let options = ["-F", "NUL", "-p", "2222", "-o", &format!("UserKnownHostsFile=\"{}\"", known.display())].map(String::from);
        let env = crate::SshSettings::from_environment().env;
        let read = read_known(Path::new("ssh"), &options, &env, "tester@192.0.2.7", "192.0.2.7", 2222);
        assert_eq!(read.names, ["[192.0.2.7]:2222"]);
        assert_eq!(read.keys.len(), 1, "{read:?}");
        assert!(read.keys[0].to_string().contains("SHA256:"), "{read:?}");
    }
}
