//! The probe of a computer the person wants a core on (`core_install`): which of its ports answer, and over SSH, what
//! system it runs, whether the core is there and how root is reached. Asks nothing unless told to.

use super::script::{marker_free_line, wrap};
use partnerit_link::process::{core_search, diagnose};
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpStream;
use tokio::process::Command;

/// How long a port has to answer.
const PORT_WAIT: Duration = Duration::from_secs(3);
/// How long the quiet login and its script may take (the internet check on the computer is bounded at 6 s).
const QUIET_LIMIT: Duration = Duration::from_secs(30);
/// How long a login that may ask the person may take (`ssh`'s questions have their own limit of 2 minutes each).
const ASKING_LIMIT: Duration = Duration::from_secs(5 * 60);
/// The most a computer may answer to the probe, each of its two streams; the script prints about thirty short lines.
const ANSWER_MAX: usize = 1024 * 1024;
/// The default ports.
pub const SSH_PORT: u16 = 22;
pub const RDP_PORT: u16 = 3389;

/// The computer as the person named it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTarget {
    /// A host name, an address or an alias of the person's `~/.ssh/config`.
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    /// The person's `ssh_config` options of the SSH step (`Key=Value`, checked by `cores::clean_options`: a
    /// `ProxyJump`, an `IdentityFile`, ...), passed to every `ssh` of the installation as `-o`.
    pub options: Vec<String>,
}

/// A host: never an option, no spaces, `@` or control characters (`ssh` takes it as one argument after `--`).
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && !h.starts_with('-') && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']' | '%'))
}

/// An account name for `ssh -l` (or a Windows account `user` / `DOMAIN\user` for RDP).
pub fn valid_user(u: &str) -> bool {
    !u.is_empty() && u.len() <= 104 && !u.starts_with('-') && !u.chars().any(|c| c.is_whitespace() || c.is_control() || c == '@' || c == '\'' || c == '"')
}

impl SshTarget {
    /// The options of every `ssh` of the installation: the window's fixed ones first (`ssh` keeps the first value of
    /// an option), as for a link (`partnerit_link::process::Ssh::args`): no forwarding, no control master, no local
    /// command. The person's options come last, after the account and the port: `ssh` keeps the first value, so the
    /// account of a second login (`elevated_login`) wins over a `User=` among the options.
    pub fn args(&self, batch: bool, remote: &str) -> Vec<OsString> {
        let mut a: Vec<OsString> = vec!["-T".into()];
        let mut opts = vec!["ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", "ControlMaster=no", "ControlPath=none", "PermitLocalCommand=no", "ConnectTimeout=10", "ServerAliveInterval=15", "ServerAliveCountMax=4"];
        if batch {
            opts.push("BatchMode=yes");
        }
        for o in opts {
            a.push("-o".into());
            a.push(o.into());
        }
        a.extend(self.user_port());
        a.extend(self.person_options());
        a.push("--".into());
        a.push(self.host.clone().into());
        a.push(remote.into());
        a
    }

    fn person_options(&self) -> Vec<OsString> {
        self.options.iter().flat_map(|o| ["-o".into(), o.into()]).collect()
    }

    fn user_port(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        if let Some(p) = self.port {
            a.push("-p".into());
            a.push(p.to_string().into());
        }
        if let Some(u) = &self.user {
            a.push("-l".into());
            a.push(u.into());
        }
        a
    }

    /// What `core_register_ssh` takes for this computer: the destination and its options.
    pub fn register(&self) -> Value {
        let destination = match &self.user {
            Some(u) => format!("{u}@{}", self.host),
            None => self.host.clone(),
        };
        let has_port = self.options.iter().any(|o| o.split_once('=').is_some_and(|(k, _)| k.eq_ignore_ascii_case("port")));
        let port = self.port.filter(|_| !has_port).map(|p| format!("Port={p}"));
        let options: Vec<String> = port.into_iter().chain(self.options.iter().cloned()).collect();
        serde_json::json!({ "destination": destination, "options": options })
    }
}

use serde_json::Value;

/// What `ssh -G` says it would use for the target: the person's `~/.ssh/config` applied.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Resolved {
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    /// A `ProxyJump` or `ProxyCommand` is set: a direct connection to the port says nothing about the login.
    pub via_proxy: bool,
}

pub fn parse_resolved(out: &str, target: &SshTarget) -> Resolved {
    let mut r = Resolved { hostname: target.host.clone(), port: target.port.unwrap_or(SSH_PORT), user: target.user.clone(), via_proxy: false };
    for line in out.lines() {
        let Some((k, v)) = line.split_once(' ') else { continue };
        match k {
            "hostname" => r.hostname = v.to_string(),
            "port" => r.port = v.parse().unwrap_or(r.port),
            "user" => r.user = Some(v.to_string()),
            "proxyjump" | "proxycommand" if v != "none" => r.via_proxy = true,
            _ => {}
        }
    }
    r
}

/// The computer's system, as the probe's script reported it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct System {
    /// `uname -s`: `Linux`, `Darwin`, ...
    pub kernel: String,
    /// `uname -m`: `x86_64`, `aarch64`, ...
    pub arch: String,
    /// `/etc/os-release`: `ID`, `ID_LIKE`, `VERSION_ID`, `PRETTY_NAME`.
    pub os_id: Option<String>,
    pub os_like: Vec<String>,
    pub os_version: Option<String>,
    pub os_name: Option<String>,
    /// `apt`, `dnf`, `yum`, `pacman`, `zypper`, `apk`, or none known.
    pub package_manager: Option<String>,
    /// The programs found on the path: `dpkg`, `rpm`, `curl`, `wget`, `sudo`, `bash`, `sha256sum`, ...
    pub tools: Vec<String>,
    /// The glibc version (`2.36`); none on a musl system.
    pub glibc: Option<String>,
    /// How root is reached: `root` (the account is root), `sudo_nopasswd`, `sudo_password`, `sudo_unknown` (sudo is
    /// there and the account is in none of the usual admin groups: it may still be allowed), `no_sudo`.
    pub privilege: String,
    /// Whether the computer reached `https://github.com` within 6 s; `None`: it has nothing to try with.
    pub internet: Option<bool>,
    /// What the found core's `--version` printed (`partnerit-core 0.2.2`).
    pub core: Option<String>,
    /// The version of the installed `partnerit-core` package (dpkg, rpm or pacman), the version the release stamped.
    pub core_package: Option<String>,
    /// The core a link would run: what the link's own search found (`partnerit_link::process::core_search`: the
    /// login's `PATH`, then `~/.local/bin`, `/usr/local/bin`, `/usr/bin`).
    pub core_path: Option<String>,
    /// Where that core is: `user` (below the account's home: the per-user installation), `system` (below `/usr`), `other`.
    pub core_scope: Option<String>,
    /// The version the core wizard recorded next to a per-user installation (`<prefix>/lib/partnerit-core/version` for
    /// `<prefix>/bin/partnerit-core`): such a core has no package that would say it.
    pub core_recorded: Option<String>,
    /// The link protocols the found core speaks (`partnerit-core --protocol`, [`protocols_of`]); `None` for a core before
    /// v0.2.10, which does not know the option, and when no core was found.
    pub core_protocol: Option<partnerit_link::Protocols>,
    /// The account that logged in (`id -un`): whose core `elevated_login` stops.
    pub account: Option<String>,
}

/// The protocols a core printed for `--protocol` (`partnerit-core protocol 1 min 1`, the last such line). A core before
/// v0.2.10 prints an error instead: `None`.
pub fn protocols_of(output: &str) -> Option<partnerit_link::Protocols> {
    output.lines().rev().find_map(|l| {
        let rest = l.trim().strip_prefix("partnerit-core protocol ")?;
        let (current, oldest) = rest.split_once(" min ")?;
        let p = partnerit_link::Protocols { current: current.trim().parse().ok()?, oldest: oldest.trim().parse().ok()? };
        (p.oldest <= p.current).then_some(p)
    })
}

/// What the wizard says of a core it found, against the window's version `wanted` (job-q38c): `matches` when the core
/// can link with this window (the same version, or a protocol compatible with the window's), so the wizard registers it
/// instead of installing another; `same_version`, `protocol` (`{current, oldest}` or null) and `compatible` (null: the
/// core did not say its protocol) for the page to show.
pub fn core_state(installed: Option<&str>, protocols: Option<partnerit_link::Protocols>, wanted: &str) -> serde_json::Value {
    let same = installed == Some(wanted);
    let compatible = protocols.map(|p| p.compatible(partnerit_link::Protocols::OURS));
    serde_json::json!({
        "installed": installed,
        "wanted": wanted,
        "matches": installed.is_some() && (same || compatible == Some(true)),
        "same_version": same,
        "protocol": protocols,
        "compatible": compatible,
    })
}

impl System {
    pub fn has(&self, tool: &str) -> bool {
        self.tools.iter().any(|t| t == tool)
    }

    /// The version of the core a link would run: a system core's package version; a per-user core's recorded version;
    /// else what the program says (every binary up to v0.2.2 says the workspace's `0.1.0`).
    pub fn core_version(&self) -> Option<&str> {
        let reports = || self.core.as_deref().and_then(|c| c.strip_prefix("partnerit-core "));
        match self.core_scope.as_deref() {
            // The package's version describes `/usr/bin/partnerit-core` only, not a core found elsewhere.
            Some("system") | None => self.core_package.as_deref().or(self.core_recorded.as_deref()).or_else(reports),
            Some(_) => self.core_recorded.as_deref().or_else(reports),
        }
    }

    /// Whether the account has administrator rights: `yes` (root, or a member of `sudo`, `wheel` or `admin` with sudo),
    /// `unknown` (sudo is there, the account is in none of those groups: sudo may still allow it), `no`.
    pub fn admin(&self) -> &'static str {
        match self.privilege.as_str() {
            "root" | "sudo_nopasswd" | "sudo_password" => "yes",
            "sudo_unknown" => "unknown",
            _ => "no",
        }
    }
}

/// The probe's script: POSIX shell, one `key=value` per line. It changes nothing on the computer.
///
/// `sudo -n true` runs only for an account in the `sudo`, `wheel` or `admin` group: for an account sudo does not
/// know, sudo reports the attempt (a log line and, on many systems, a mail to root), which a quiet probe must not
/// cause. Such an account is `sudo_unknown`, and the installation finds out when sudo is asked.
///
/// The core is looked for as the link looks for it (`partnerit_link::process::core_search`), so the probe reports the
/// core a link would run.
pub fn probe_script() -> String {
    PROBE_SCRIPT.replace("@CORE_SEARCH@", &core_search())
}

const PROBE_SCRIPT: &str = r#"LC_ALL=C; export LC_ALL
printf 'pit=1\n'
printf 'kernel=%s\n' "$(uname -s 2>/dev/null)"
printf 'arch=%s\n' "$(uname -m 2>/dev/null)"
[ -r /etc/os-release ] && grep -E '^(ID|ID_LIKE|VERSION_ID|PRETTY_NAME)=' /etc/os-release | sed 's/^/os./'
for c in apt-get dnf yum pacman zypper apk dpkg rpm curl wget sudo su script bash sha256sum timeout head base64 mktemp dpkg-deb rpm2cpio rpm2archive cpio bsdtar tar zstd; do
  command -v "$c" >/dev/null 2>&1 && printf 'has=%s\n' "$c"
done
@CORE_SEARCH@
if [ -n "$c" ]; then
  printf 'core_path=%s\n' "$c"
  case $c in
    "$HOME"/*) printf 'core_scope=user\n' ;;
    /usr/*) printf 'core_scope=system\n' ;;
    *) printf 'core_scope=other\n' ;;
  esac
  v=$("$c" --version 2>/dev/null) && printf 'core=%s\n' "$v"
  v=$("$c" --protocol 2>/dev/null) && printf 'core_protocol=%s\n' "$v"
  f=${c%/*}/../lib/partnerit-core/version
  [ -r "$f" ] && printf 'core_recorded=%s\n' "$(head -n 1 "$f")"
fi
p=$(dpkg-query -W -f='${Version}' partnerit-core 2>/dev/null)
[ -n "$p" ] || p=$(rpm -q --qf '%{VERSION}' partnerit-core 2>/dev/null) || p=
[ -n "$p" ] || p=$(pacman -Q partnerit-core 2>/dev/null | sed 's/^partnerit-core //; s/-[0-9]*$//')
[ -n "$p" ] && printf 'core_package=%s\n' "$p"
printf 'account=%s\n' "$(id -un 2>/dev/null)"
printf 'glibc=%s\n' "$(getconf GNU_LIBC_VERSION 2>/dev/null)"
if [ "$(id -u)" = 0 ]; then
  printf 'privilege=root\n'
elif command -v sudo >/dev/null 2>&1; then
  case " $(id -nG 2>/dev/null) " in
    *" sudo "*|*" wheel "*|*" admin "*) if sudo -n true >/dev/null 2>&1; then printf 'privilege=sudo_nopasswd\n'; else printf 'privilege=sudo_password\n'; fi ;;
    *) printf 'privilege=sudo_unknown\n' ;;
  esac
else
  printf 'privilege=no_sudo\n'
fi
net=unknown
if command -v curl >/dev/null 2>&1; then
  if curl -fsS -o /dev/null -I --connect-timeout 4 --max-time 6 https://github.com >/dev/null 2>&1; then net=yes; else net=no; fi
elif command -v wget >/dev/null 2>&1; then
  if wget -q --spider -T 6 -t 1 https://github.com >/dev/null 2>&1; then net=yes; else net=no; fi
elif command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
  if timeout 6 bash -c 'exec 3<>/dev/tcp/github.com/443' >/dev/null 2>&1; then net=yes; else net=no; fi
fi
printf 'internet=%s\n' "$net"
printf 'end=1\n'
"#;

fn unquote(v: &str) -> String {
    let v = v.trim();
    let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\''))).unwrap_or(v);
    v.replace("\\\"", "\"")
}

/// The system of the probe's output; `None` when the script did not run to its end (not a POSIX shell, or cut off).
pub fn parse_system(out: &str) -> Option<System> {
    let mut kv: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in out.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.entry(k.trim()).or_default().push(v);
        }
    }
    let one = |k: &str| kv.get(k).and_then(|v| v.first()).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if one("pit").as_deref() != Some("1") || one("end").as_deref() != Some("1") {
        return None;
    }
    let tools: Vec<String> = kv.get("has").map(|v| v.iter().map(|s| s.trim().to_string()).collect()).unwrap_or_default();
    let has = |t: &str| tools.iter().any(|x| x == t);
    let package_manager = if has("apt-get") {
        Some("apt")
    } else if has("dnf") {
        Some("dnf")
    } else if has("pacman") {
        Some("pacman")
    } else if has("yum") {
        Some("yum")
    } else if has("zypper") {
        Some("zypper")
    } else if has("apk") {
        Some("apk")
    } else {
        None
    };
    Some(System {
        kernel: one("kernel").unwrap_or_default(),
        arch: one("arch").unwrap_or_default(),
        os_id: one("os.ID").map(|v| unquote(&v)),
        os_like: one("os.ID_LIKE").map(|v| unquote(&v).split_whitespace().map(str::to_string).collect()).unwrap_or_default(),
        os_version: one("os.VERSION_ID").map(|v| unquote(&v)),
        os_name: one("os.PRETTY_NAME").map(|v| unquote(&v)),
        package_manager: package_manager.map(str::to_string),
        glibc: one("glibc").and_then(|g| g.strip_prefix("glibc ").map(str::to_string)),
        privilege: one("privilege").unwrap_or_else(|| "no_sudo".into()),
        internet: match one("internet").as_deref() {
            Some("yes") => Some(true),
            Some("no") => Some(false),
            _ => None,
        },
        core: one("core").filter(|c| c.starts_with("partnerit-core ")),
        core_package: one("core_package").filter(|p| !p.contains(' ')),
        core_path: one("core_path"),
        core_scope: one("core_scope").filter(|s| matches!(s.as_str(), "user" | "system" | "other")),
        core_recorded: one("core_recorded").filter(|v| super::plan::valid_version(v)),
        core_protocol: one("core_protocol").as_deref().and_then(protocols_of),
        account: one("account"),
        tools,
    })
}

/// The SSH side of the probe.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SshProbe {
    /// What `ssh -G` resolved.
    pub resolved: Resolved,
    /// Whether the resolved port answered; `None` behind a proxy (only the login can tell).
    pub port_open: Option<bool>,
    /// `ok`, `failed` (see `code`) or `not_tried`.
    pub login: &'static str,
    /// Why the login failed: `ssh_auth_failed` (keys and agent were not enough: a password is needed),
    /// `ssh_host_key_failed` (the host key is unknown or changed: asked only by a login that asks),
    /// `ssh_unreachable`, `remote_shell_unsupported` (the login works, the script did not run: not a POSIX shell),
    /// `probe_timed_out`, `output_too_large`, `ssh_failed`.
    pub code: Option<String>,
    /// The last line of `ssh`'s error output (no answer is ever in it).
    pub detail: Option<String>,
    pub system: Option<System>,
}

/// Whether `host:port` takes a TCP connection within [`PORT_WAIT`].
pub async fn port_open(host: &str, port: u16) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    matches!(tokio::time::timeout(PORT_WAIT, TcpStream::connect((host.as_str(), port))).await, Ok(Ok(_)))
}

/// Windows: the window is a GUI program, so a console program it starts would get a console window of its own, which
/// the person could see and close. CREATE_NO_WINDOW gives `ssh` a console without a window; its questions go to the
/// askpass mode (SSH_ASKPASS_REQUIRE=force), never to that console.
pub(crate) fn no_console(c: &mut Command) {
    #[cfg(windows)]
    c.creation_flags(0x0800_0000);
    #[cfg(not(windows))]
    let _ = c;
}

/// `ssh -G` for the target.
pub async fn resolve(program: &OsStr, target: &SshTarget) -> Resolved {
    let mut c = Command::new(program);
    c.arg("-G").args(target.user_port()).args(target.person_options()).arg("--").arg(&target.host).stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    no_console(&mut c);
    match tokio::time::timeout(Duration::from_secs(5), c.output()).await {
        Ok(Ok(o)) if o.status.success() => parse_resolved(&String::from_utf8_lossy(&o.stdout), target),
        _ => parse_resolved("", target),
    }
}

/// How a program that was read with a limit ended.
#[derive(Debug)]
enum Answer {
    Whole(std::process::Output),
    /// One of its streams was longer than the limit; the program was ended.
    TooLarge,
    /// The person cancelled; the program was ended.
    Stopped,
}

/// Runs `c` and reads at most `max` bytes of each of its two streams, until `stop` ends.
async fn output_within(c: &mut Command, max: usize, stop: impl std::future::Future<Output = ()>) -> std::io::Result<Answer> {
    async fn read(stream: Option<impl tokio::io::AsyncRead + Unpin>, max: usize) -> std::io::Result<Option<Vec<u8>>> {
        let Some(stream) = stream else { return Ok(Some(Vec::new())) };
        let mut b = Vec::new();
        stream.take(max as u64 + 1).read_to_end(&mut b).await?;
        Ok(Some(b).filter(|b| b.len() <= max))
    }
    /// `Err(None)` ends both reads as soon as one stream is too long.
    async fn whole(r: impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>>) -> Result<Vec<u8>, Option<std::io::Error>> {
        r.await.map_err(Some)?.ok_or(None)
    }
    let mut child = c.spawn()?;
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let both = async { tokio::try_join!(whole(read(out, max)), whole(read(err, max))) };
    let both = tokio::select! {
        r = both => r,
        _ = stop => {
            // Killed and waited for: nothing of the login stays behind.
            let _ = child.kill().await;
            return Ok(Answer::Stopped);
        }
    };
    match both {
        Ok((stdout, stderr)) => Ok(Answer::Whole(std::process::Output { status: child.wait().await?, stdout, stderr })),
        Err(None) => {
            let _ = child.kill().await;
            Ok(Answer::TooLarge)
        }
        Err(Some(e)) => Err(e),
    }
}

/// The login and the script. `env`: the askpass variables of a login that may ask the person; without them the login
/// is `BatchMode` and asks nothing (the person's keys, agent and `~/.ssh/config` only). `stop` ends it early (the
/// person cancelled; the caller then discards the answer).
pub async fn login(program: &OsStr, target: &SshTarget, env: Option<&BTreeMap<String, String>>, stop: impl std::future::Future<Output = ()>) -> SshProbe {
    let mut c = Command::new(program);
    c.args(target.args(env.is_none(), &wrap(&probe_script()))).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    no_console(&mut c);
    if let Some(env) = env {
        c.envs(env);
    }
    let limit = if env.is_some() { ASKING_LIMIT } else { QUIET_LIMIT };
    let mut p = SshProbe { login: "failed", ..SshProbe::default() };
    let out = match tokio::time::timeout(limit, output_within(&mut c, ANSWER_MAX, stop)).await {
        Ok(Ok(Answer::Whole(o))) => o,
        Ok(Ok(Answer::Stopped)) => return p,
        Ok(Ok(Answer::TooLarge)) => {
            p.code = Some("output_too_large".into());
            p.detail = Some(format!("the computer answered with more than {} KiB", ANSWER_MAX / 1024));
            return p;
        }
        Ok(Err(e)) => {
            p.code = Some("ssh_failed".into());
            p.detail = Some(format!("ssh could not be started: {e}"));
            return p;
        }
        Err(_) => {
            p.code = Some("probe_timed_out".into());
            return p;
        }
    };
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    p.detail = said.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(marker_free_line);
    if let Some(system) = parse_system(&String::from_utf8_lossy(&out.stdout)) {
        p.login = "ok";
        p.system = Some(system);
        return p;
    }
    let code = match diagnose(&said, Some(out.status)) {
        // The script's own `command not found` (no `sh`) is not the core missing.
        Some(e) if e.code() == "remote_core_missing" => "remote_shell_unsupported".to_string(),
        Some(e) => e.code().to_string(),
        None if out.status.code() == Some(255) => "ssh_unreachable".to_string(),
        None => {
            p.login = "ok";
            "remote_shell_unsupported".to_string()
        }
    };
    p.code = Some(code);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A computer that answers without an end does not fill the window's memory, on either stream, and `ssh` is ended.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_answer_that_is_too_large_is_not_read_to_its_end() {
        let sh = |script: &str| {
            let mut c = Command::new("sh");
            c.args(["-c", script]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
            c
        };
        for endless in ["while :; do echo xxxxxxxxxxxxxxxx; done", "while :; do echo xxxxxxxxxxxxxxxx >&2; done"] {
            let r = tokio::time::timeout(Duration::from_secs(20), output_within(&mut sh(endless), 4096, std::future::pending())).await.expect("it ends").unwrap();
            assert!(matches!(r, Answer::TooLarge), "{r:?}");
        }
        match output_within(&mut sh("echo out; echo err >&2; exit 3"), 4096, std::future::pending()).await.unwrap() {
            Answer::Whole(o) => assert_eq!((o.stdout.as_slice(), o.stderr.as_slice(), o.status.code()), (&b"out\n"[..], &b"err\n"[..], Some(3))),
            r => panic!("{r:?}"),
        }
        // The probe says so.
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        std::fs::write(&ssh, "#!/bin/sh\nwhile :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done\n").unwrap();
        std::fs::set_permissions(&ssh, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        // A process that another test forks meanwhile may still have the file open for writing (ETXTBSY): wait until it runs.
        for attempt in 0.. {
            match Command::new(&ssh).stdin(Stdio::null()).stdout(Stdio::null()).kill_on_drop(true).spawn() {
                Ok(mut c) => {
                    c.kill().await.unwrap();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 100 => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(e) => panic!("{e}"),
            }
        }
        let target = SshTarget { host: "db1".into(), user: None, port: None, options: vec![] };
        let p = login(ssh.as_os_str(), &target, None, std::future::pending()).await;
        assert_eq!((p.login, p.code.as_deref()), ("failed", Some("output_too_large")), "{:?}", p.detail);
    }

    #[test]
    fn the_person_s_config_decides_the_host_port_and_user() {
        let t = SshTarget { host: "db1".into(), user: None, port: None, options: vec![] };
        let r = parse_resolved("user op\nhostname 10.0.0.5\nport 2222\nproxyjump none\nproxycommand none\n", &t);
        assert_eq!(r, Resolved { hostname: "10.0.0.5".into(), port: 2222, user: Some("op".into()), via_proxy: false });
        assert!(parse_resolved("proxyjump bastion\n", &t).via_proxy);
        assert_eq!(parse_resolved("", &t).port, 22);
    }

    #[test]
    fn hosts_and_users_are_never_options() {
        for ok in ["db1", "10.0.0.5", "host.example.org", "[::1]", "fe80::1%eth0", "alias_1"] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in ["-oProxyCommand=x", "a b", "u@h", "h;id", ""] {
            assert!(!valid_host(bad), "{bad}");
        }
        assert!(valid_user("op") && valid_user("LAB\\tester"));
        assert!(!valid_user("-l") && !valid_user("a b") && !valid_user("it's"));
    }

    #[test]
    fn the_ssh_arguments_put_the_window_s_options_first_and_the_host_after_the_end_of_options() {
        let t = SshTarget { host: "db1".into(), user: Some("op".into()), port: Some(2222), options: vec![] };
        let a: Vec<String> = t.args(true, "sh -c x").into_iter().map(|s| s.into_string().unwrap()).collect();
        let dd = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(&a[dd..], ["--", "db1", "sh -c x"]);
        assert!(a.contains(&"BatchMode=yes".to_string()));
        assert!(a.windows(2).any(|w| w == ["-p", "2222"]) && a.windows(2).any(|w| w == ["-l", "op"]));
        assert!(a.iter().position(|x| x == "ControlMaster=no").unwrap() < dd);
        assert!(!t.args(false, "x").iter().any(|x| x == "BatchMode=yes"));
        assert_eq!(t.register(), serde_json::json!({ "destination": "op@db1", "options": ["Port=2222"] }));
    }

    #[test]
    fn the_person_s_options_follow_the_window_s_and_the_account_and_come_before_the_host() {
        let t = SshTarget { host: "db1".into(), user: Some("adm".into()), port: None, options: vec!["User=other".into(), "ProxyJump=bastion".into()] };
        let a: Vec<String> = t.args(true, "x").into_iter().map(|s| s.into_string().unwrap()).collect();
        let at = |x: &str| a.iter().position(|y| y == x).unwrap();
        assert!(a.windows(2).any(|w| w == ["-o", "ProxyJump=bastion"]) && a.windows(2).any(|w| w == ["-o", "User=other"]));
        assert!(at("BatchMode=yes") < at("adm") && at("adm") < at("User=other") && at("ProxyJump=bastion") < at("--"));
        assert_eq!(t.register()["options"], serde_json::json!(["User=other", "ProxyJump=bastion"]));
        let with_port = SshTarget { port: Some(22), options: vec!["port=2200".into()], ..t };
        assert_eq!(with_port.register()["options"], serde_json::json!(["port=2200"]), "no second Port next to the person's own");
    }

    #[test]
    fn the_probe_output_becomes_the_system() {
        let out = "pit=1\nkernel=Linux\narch=x86_64\nos.ID=debian\nos.VERSION_ID=\"12\"\nos.PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nos.ID_LIKE=\"rhel fedora\"\nhas=apt-get\nhas=dpkg\nhas=sudo\nglibc=glibc 2.36\nprivilege=sudo_password\ninternet=no\nend=1\n";
        let s = parse_system(out).unwrap();
        assert_eq!(s.package_manager.as_deref(), Some("apt"));
        assert_eq!(s.os_version.as_deref(), Some("12"));
        assert_eq!(s.os_name.as_deref(), Some("Debian GNU/Linux 12 (bookworm)"));
        assert_eq!(s.os_like, ["rhel", "fedora"]);
        assert_eq!(s.glibc.as_deref(), Some("2.36"));
        assert_eq!(s.internet, Some(false));
        assert!(s.has("dpkg") && !s.has("curl"));
        assert_eq!(s.core, None);
        assert!(parse_system("pit=1\nkernel=Linux\n").is_none(), "a cut-off script tells nothing");
        assert!(parse_system("'sh' is not recognized as an internal or external command").is_none());
    }

    /// The probe finds the core where the link finds it: a per-user core that the login's `PATH` lacks, with the
    /// version recorded beside it; and reports its scope.
    #[test]
    #[cfg(unix)] // A shell-script stand-in core and a POSIX `sh` (job-j5cv).
    fn the_probe_finds_a_per_user_core_outside_the_path_and_its_recorded_version() {
        use std::os::unix::fs::PermissionsExt as _;
        if ["/usr/local/bin/partnerit-core", "/usr/bin/partnerit-core"].iter().any(|p| std::path::Path::new(p).exists()) {
            return; // A workstation with a system core: the search would find that one after the PATH.
        }
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(home.path().join(".local/lib/partnerit-core")).unwrap();
        std::fs::write(bin.join("partnerit-core"), "#!/bin/sh\n[ \"$1\" = --version ] && echo 'partnerit-core 0.1.0'\n[ \"$1\" = --protocol ] && echo 'partnerit-core protocol 3 min 1'\nexit 0\n").unwrap();
        std::fs::set_permissions(bin.join("partnerit-core"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(home.path().join(".local/lib/partnerit-core/version"), "0.2.2\n").unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(probe_script()).env("HOME", home.path()).env(partnerit_link::fence::ROOT, home.path()).env("PATH", "/usr/bin:/bin").output().unwrap();
        let s = parse_system(&String::from_utf8_lossy(&out.stdout)).expect("the script ran to its end");
        assert_eq!(s.core_path.as_deref(), Some(bin.join("partnerit-core").to_str().unwrap()));
        assert_eq!((s.core_scope.as_deref(), s.core_recorded.as_deref(), s.core.as_deref()), (Some("user"), Some("0.2.2"), Some("partnerit-core 0.1.0")));
        assert_eq!(s.core_version(), Some("0.2.2"), "the recorded version, not what the binary says");
        assert_eq!(s.core_protocol, Some(partnerit_link::Protocols { current: 3, oldest: 1 }), "the probe asks the core for its protocol");
    }

    #[test]
    fn a_core_s_protocol_is_read_from_its_answer_or_not_at_all() {
        let p = |current, oldest| Some(partnerit_link::Protocols { current, oldest });
        assert_eq!(protocols_of("partnerit-core protocol 1 min 1\n"), p(1, 1));
        assert_eq!(protocols_of("noise\r\npartnerit-core protocol 4 min 2\r\n"), p(4, 2));
        for bad in ["", "unknown argument \"--protocol\"; see --help", "partnerit-core 0.2.9", "partnerit-core protocol x min 1", "partnerit-core protocol 1 min 2"] {
            assert_eq!(protocols_of(bad), None, "{bad:?}");
        }
    }

    /// A core already on the computer is taken when it can link with the window: the same version, or another one
    /// whose protocol is compatible (job-q38c).
    #[test]
    fn a_found_core_matches_when_it_can_link_not_only_when_it_is_the_window_s_version() {
        let ours = partnerit_link::Protocols::OURS;
        let s = core_state(Some("0.2.10"), Some(ours), "0.2.10");
        assert_eq!((s["matches"].as_bool(), s["same_version"].as_bool(), s["compatible"].as_bool()), (Some(true), Some(true), Some(true)));
        let s = core_state(Some("0.2.11"), Some(ours), "0.2.10");
        assert_eq!((s["matches"].as_bool(), s["same_version"].as_bool(), s["compatible"].as_bool()), (Some(true), Some(false), Some(true)), "another version, a compatible protocol");
        assert_eq!(s["protocol"], serde_json::json!({ "current": ours.current, "oldest": ours.oldest }));
        let s = core_state(Some("0.2.9"), None, "0.2.10");
        assert_eq!((s["matches"].as_bool(), s["compatible"].is_null()), (Some(false), true), "a core before v0.2.10 says no protocol");
        let newer = partnerit_link::Protocols { current: ours.current + 3, oldest: ours.current + 1 };
        assert_eq!(core_state(Some("9.0.0"), Some(newer), "0.2.10")["matches"].as_bool(), Some(false), "a core that dropped the window's protocol");
        let s = core_state(None, None, "0.2.10");
        assert_eq!((s["matches"].as_bool(), s["installed"].is_null()), (Some(false), true));
    }

    /// The probe's script runs in this machine's `sh` and reports this machine (a real run, not a parse).
    #[test]
    #[cfg(unix)] // Needs a POSIX `sh` and `uname` (job-j5cv).
    fn the_probe_script_runs_in_a_posix_shell() {
        let out = std::process::Command::new("sh").arg("-c").arg(probe_script()).output().unwrap();
        let s = parse_system(&String::from_utf8_lossy(&out.stdout)).expect("the script ran to its end");
        assert_eq!(s.kernel, std::process::Command::new("uname").arg("-s").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap());
        assert!(!s.privilege.is_empty());
        // And once more through the wrapping the login uses, as the remote login shell would run it.
        let out = std::process::Command::new("sh").arg("-c").arg(wrap(&probe_script())).output().unwrap();
        assert!(parse_system(&String::from_utf8_lossy(&out.stdout)).is_some());
    }
}
