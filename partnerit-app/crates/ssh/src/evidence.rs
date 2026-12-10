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
//! a known-hosts file `ssh-keygen` cannot read, a file name with a space in it (`ssh -G` prints the files separated
//! by spaces), or a failed `ssh -G`/`ssh-keygen`. The connect itself is never affected.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use partnerit_systems::{Fingerprint, FingerprintKind};

/// The settings of `ssh -G` that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EffectiveConfig {
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub host_key_alias: Option<String>,
    pub known_hosts: Vec<PathBuf>,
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
            "userknownhostsfile" | "globalknownhostsfile" => {
                c.known_hosts.extend(value.split_whitespace().filter(|f| *f != "none").map(PathBuf::from));
            }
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

/// Output of `ssh-keygen -l -E sha256 -F <name> -f <file>`: `# Host ... found: line N` comments, then
/// `<name> <ALGORITHM> SHA256:<digest>`.
pub(crate) fn parse_keygen(output: &str) -> Vec<Fingerprint> {
    output
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            match f.as_slice() {
                [_, algorithm, value, ..] => Fingerprint::new(FingerprintKind::SshHostKey, algorithm, value).ok(),
                _ => None,
            }
        })
        .collect()
}

/// `ssh-keygen` next to the `ssh` program when that has a directory, otherwise the one on `PATH`.
fn keygen_program(ssh: &Path) -> PathBuf {
    match ssh.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) if dir.join("ssh-keygen").is_file() => dir.join("ssh-keygen"),
        _ => PathBuf::from("ssh-keygen"),
    }
}

fn run(program: &Path, args: &[String], env: &BTreeMap<String, String>) -> Option<String> {
    let out = Command::new(program).args(args).env_clear().envs(env).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Reads the fingerprints of the host key of `destination` (`user@host`). `options` are the options of the connect
/// (`-p`, `-o ...`, the settings' extra arguments). Blocking; call from a blocking context. Empty when nothing is
/// found.
pub(crate) fn read_fingerprints(ssh: &Path, options: &[String], env: &BTreeMap<String, String>, destination: &str, host: &str, port: u16) -> Vec<Fingerprint> {
    let mut args = options.to_vec();
    args.extend(["-G".to_string(), "--".to_string(), destination.to_string()]);
    let Some(config) = run(ssh, &args, env).map(|o| parse_config(&o)) else { return Vec::new() };
    let keygen = keygen_program(ssh);
    let mut found: Vec<Fingerprint> = Vec::new();
    for file in config.known_hosts.iter().filter(|f| f.is_file()) {
        for name in lookup_names(&config, host, port) {
            let args = ["-l", "-E", "sha256", "-F", &name, "-f", &file.to_string_lossy()].map(String::from);
            for f in run(&keygen, &args, env).map(|o| parse_keygen(&o)).unwrap_or_default() {
                if !found.iter().any(|o| o.value == f.value) {
                    found.push(f);
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_names() {
        let c = parse_config("user u\nhostname web.example\nport 2222\nhashknownhosts no\nglobalknownhostsfile /etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2\nuserknownhostsfile /home/u/.ssh/known_hosts\n");
        assert_eq!(c.known_hosts.len(), 3);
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
        let f = parse_keygen(out);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].algorithm, "ED25519");
        assert_eq!(f[1].value, "SHA256:CSpEMsClO/GtcfEYKLLpX73+a9s4MtfGJbxReDRb0YU");
        assert!(parse_keygen("").is_empty());
        assert!(parse_keygen("garbage\n").is_empty());
    }
}
