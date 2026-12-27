//! The plans of an installation: which route the window takes for a probed computer, and the visible steps of it,
//! each with the exact commands that run (`core_install`). Pure: no process, no network.

use super::probe::System;
use crate::updates::signature;
use partnerit_link::process::core_search;
use serde::Serialize;

/// Where the release files are published: one GitHub release per version (`README.md`, "Releases").
pub const RELEASE_BASE: &str = "https://github.com/PartnerIT-pl/partnerit/releases/download";
/// The `partnerit-release` packages and the DNF index (README, "Installing from the package repositories").
const PAGES: &str = "https://partnerit-pl.github.io/partnerit";
/// The project key and its fingerprint (README, "Installing on Arch Linux").
const KEY_URL: &str = "https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc";
const KEY_FINGERPRINT: &str = "BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3";
/// The oldest glibc the Linux builds run on (README, "Releases": built on Ubuntu 22.04).
const GLIBC_MIN: (u32, u32) = (2, 35);
/// The release number of the rpm and Arch packages (`partnerit-core-<version>-1...`).
const PACKAGE_RELEASE: u32 = 1;

/// A version of PartnerIT: three numbers, nothing else (it is put into commands and URLs).
pub fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.chars().all(|c| c.is_ascii_digit()))
}

/// A word quoted for a POSIX shell.
pub fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The routes, in the order the window prefers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// The project's package repository, set up the way the README describes, then the core of the window's version.
    Repository,
    /// The computer downloads the release file of the window's version, checks it against the SHA-256 the window read
    /// from the signed checksum file (or checks that signature itself when the window has no internet) and installs it.
    ReleaseDownload,
    /// The window downloads the release file and its signed checksums, checks them and sends the file to the computer.
    WindowDownload,
    /// The person picks the release file on this workstation (the window has no internet either); the window sends it.
    WindowFile,
    /// Nothing runs: the plan says why and what the person can do.
    Instructions,
}

impl Route {
    pub fn parse(s: &str) -> Option<Route> {
        Some(match s {
            "repository" => Route::Repository,
            "release_download" => Route::ReleaseDownload,
            "window_download" => Route::WindowDownload,
            "window_file" => Route::WindowFile,
            "instructions" => Route::Instructions,
            _ => return None,
        })
    }
}

/// Whose rights install the core, and so where it goes. The routes above say where the file comes from; this says
/// who installs it. The window never picks an elevated one by itself: when the account has no administrator rights,
/// the plan asks ([`Question`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Install {
    /// For the whole computer with the account's own rights: Linux, the account is root or in `sudo`, `wheel` or
    /// `admin` (the package into `/usr`); Windows, the account's session is elevated (`%ProgramFiles%\PartnerIT`).
    System,
    /// For this account only, without root: Linux `~/.local/bin/partnerit-core` and the package's private files in
    /// `~/.local/lib/partnerit-core` (the core finds its `bd` there by itself); Windows
    /// `%LOCALAPPDATA%\Programs\PartnerIT`.
    User,
    /// For the whole computer through sudo as this account, which is in none of the administrators' groups: sudo
    /// decides (it may refuse).
    ElevatedSudo,
    /// For the whole computer through a second login as an administrator's account the person names: over SSH that
    /// account becomes root itself or through sudo; over RDP that account's Windows session, which must be elevated.
    ElevatedLogin,
    /// For the whole computer through `su -` with root's password, over the account's own login.
    ElevatedSu,
    /// Windows over RDP: for the whole computer through the UAC prompt in the account's own session, which the window
    /// shows to the person while it waits: an administrator's consent (Yes or No), or, for a standard account, an
    /// administrator's name and password typed by the person into Windows (over-the-shoulder elevation; that
    /// administrator needs no RDP right). The window never answers the prompt and never handles that password.
    ElevatedUac,
}

impl Install {
    pub fn parse(s: &str) -> Option<Install> {
        Some(match s {
            "system" => Install::System,
            "user" => Install::User,
            "elevated_sudo" => Install::ElevatedSudo,
            "elevated_login" => Install::ElevatedLogin,
            "elevated_su" => Install::ElevatedSu,
            "elevated_uac" => Install::ElevatedUac,
            _ => return None,
        })
    }

    /// Whether the installation is the whole computer's.
    pub fn system_wide(self) -> bool {
        self != Install::User
    }
}

/// What the person has to decide before the plan has steps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Question {
    /// `elevation`: the account has no administrator rights (`admin` `no`), or none the window can see (`unknown`:
    /// sudo is there, the account is in none of the administrators' groups). Install with elevated rights (one of the
    /// `elevated_*` installs, which asks for an administrator's login or root's password), or for this account only
    /// (`user`)?
    pub kind: &'static str,
    pub admin: &'static str,
    /// The installs the person may choose, in the order the page offers them.
    pub installs: Vec<Install>,
}

/// The package format of the computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Deb,
    Rpm,
    Arch,
    WindowsZip,
}

/// The release file of a version for a computer, and the checksum file that lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReleaseFile {
    pub format: Format,
    /// The file name, exactly as the release publishes it (the file dialog's default name).
    pub name: String,
    pub url: String,
    /// `SHA256SUMS-<system>`.
    pub sums_name: String,
    pub sums_url: String,
    /// The extension the file dialog filters on (`deb`, `rpm`, `zst`, `zip`).
    pub extension: &'static str,
}

impl ReleaseFile {
    fn new(format: Format, version: &str, name: String, sums: &str, extension: &'static str) -> ReleaseFile {
        let base = format!("{RELEASE_BASE}/v{version}");
        ReleaseFile { format, url: format!("{base}/{name}"), name, sums_url: format!("{base}/{sums}"), sums_name: sums.to_string(), extension }
    }

    /// The file of the Linux core of `version` for `format` and the machine `arch` (`uname -m`), when one is published.
    pub fn linux(format: Format, version: &str, arch: &str) -> Option<ReleaseFile> {
        let (deb, rpm, sums) = match arch {
            "x86_64" | "amd64" => ("amd64", "x86_64", "SHA256SUMS-linux"),
            "aarch64" | "arm64" => ("arm64", "aarch64", "SHA256SUMS-linux-arm64"),
            _ => return None,
        };
        Some(match format {
            Format::Deb => ReleaseFile::new(format, version, format!("partnerit-core_{version}_{deb}.deb"), sums, "deb"),
            Format::Rpm => ReleaseFile::new(format, version, format!("partnerit-core-{version}-{PACKAGE_RELEASE}.{rpm}.rpm"), sums, "rpm"),
            Format::Arch => ReleaseFile::new(format, version, format!("partnerit-core-{version}-{PACKAGE_RELEASE}-{rpm}.pkg.tar.zst"), sums, "zst"),
            Format::WindowsZip => return None,
        })
    }

    /// The Windows core `.zip` of `version` (its name carries the `v`, unlike the Linux files).
    pub fn windows(version: &str) -> ReleaseFile {
        ReleaseFile::new(Format::WindowsZip, version, format!("partnerit-core-v{version}-x86_64-pc-windows-msvc.zip"), "SHA256SUMS-windows", "zip")
    }

    /// The folder the `.zip` holds (one folder with the tree of the installation).
    pub fn zip_folder(&self) -> &str {
        self.name.trim_end_matches(".zip")
    }
}

/// Where a step runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// In the window, on this workstation (a download, a check).
    Window,
    /// On the computer, as the account that logged in.
    Remote,
    /// On the computer, as root (through `sudo` unless the account is root).
    RemoteRoot,
    /// On the computer, in the PowerShell worker of the account's Windows session.
    RemoteWindows,
}

/// One visible step: what it is, where it runs, when it is skipped, and the exact commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    pub id: usize,
    /// What the step does, a key the page translates: `prerequisites`, `keyring`, `key`, `repository`, `upgrade`,
    /// `install`, `release_file`, `download`, `pick_file`, `receive`, `install_file`, `install_user` (the package
    /// extracted into the account's home), `check_elevation` (Windows: the session is elevated), `uac_install`
    /// (Windows: the installation for all users started through the UAC prompt the person answers), `verify`,
    /// `stop_old_core`.
    pub kind: &'static str,
    pub place: Place,
    /// A shell test (or, for a window step, a sentence): the step runs only when it holds, else it is `skipped`.
    pub condition: Option<String>,
    /// The exact commands (POSIX shell, or PowerShell for a Windows step). A window step lists what it does.
    pub commands: Vec<String>,
}

/// Why a plan runs nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Instructions {
    /// `login_needed`, `unsupported_system`, `unsupported_architecture`, `glibc_too_old`, `remote_shell_unsupported`,
    /// `no_file`, `no_route` (the chosen install has no way to bring the file: a per-user installation on a computer
    /// without a downloader and a window without internet still has the person's own file, so this is rare).
    pub reason: &'static str,
    /// What the person could install by hand: the release file and its checksum file, when one exists.
    pub file: Option<ReleaseFile>,
}

/// What a logon to a Windows account told (`windows.rs`, the RDP probe).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WindowsFacts {
    /// The account is in the local Administrators group (`S-1-5-32-544`, also when UAC filters it out of the token).
    pub admin: bool,
    /// The session's token is elevated (high integrity, `S-1-16-12288`): the built-in Administrator, UAC off, or an
    /// already elevated session.
    pub elevated: bool,
    /// UAC (`EnableLUA`), and how it asks an administrator (`ConsentPromptBehaviorAdmin`: 0 elevates without asking).
    pub uac: Option<bool>,
    pub consent_admin: Option<u32>,
    /// `PROCESSOR_ARCHITECTURE`.
    pub arch: String,
    /// The cores at the installation's places, per-user first.
    pub cores: Vec<WindowsCore>,
}

/// A core at one of the installation's places on Windows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WindowsCore {
    /// `user` (`%LOCALAPPDATA%\Programs\PartnerIT`) or `system` (`%ProgramFiles%\PartnerIT`).
    pub scope: String,
    pub path: String,
    /// The version the core wizard recorded next to it (`version`), when it installed it.
    pub recorded: Option<String>,
    /// What `--version` printed.
    pub reports: Option<String>,
    /// What `--protocol` printed, read (`probe::protocols_of`); `None` for a core before v0.2.10.
    pub protocol: Option<partnerit_link::Protocols>,
}

impl WindowsFacts {
    /// The core the RDP worker runs of these, chosen as [`windows_find_core`] chooses it on the computer: the newest
    /// one this window can link with; equal ones, the earlier place.
    pub fn found(&self) -> Option<&WindowsCore> {
        self.cores.iter().fold(None, |best, c| match best {
            Some(b) if c.rank() <= WindowsCore::rank(b) => Some(b),
            _ => Some(c),
        })
    }
}

impl WindowsCore {
    /// Whether this window can link with it, then the version `--version` printed.
    fn rank(&self) -> (bool, [u64; 3]) {
        let compatible = self.protocol.is_some_and(|p| p.compatible(partnerit_link::Protocols::OURS));
        let mut version = [0; 3];
        if let Some(v) = self.reports.as_deref().and_then(|r| r.strip_prefix("partnerit-core ")).filter(|v| valid_version(v)) {
            for (n, part) in version.iter_mut().zip(v.split('.')) {
                *n = part.parse().unwrap_or(0);
            }
        }
        (compatible, version)
    }

    pub fn version(&self) -> Option<&str> {
        self.recorded.as_deref().or_else(|| self.reports.as_deref().and_then(|r| r.strip_prefix("partnerit-core ")))
    }
}

/// What the planner knows about the target: a probed Linux computer over SSH, or a Windows account over RDP (what its
/// logon told, when the RDP probe ran).
#[derive(Clone, Debug)]
pub enum Target<'a> {
    Ssh(&'a System),
    Windows(Option<&'a WindowsFacts>),
}

/// The result of planning: the route, the steps, the file and what else could be chosen.
#[derive(Clone, Debug, Serialize)]
pub struct Steps {
    pub route: Route,
    /// The routes the person may choose instead (the first is the one the window recommends).
    pub routes: Vec<Route>,
    pub steps: Vec<Step>,
    pub file: Option<ReleaseFile>,
    pub instructions: Option<Instructions>,
    /// Who installs; `None` while the question is open (or when nothing can be installed).
    pub install: Option<Install>,
    /// The installs the person may choose.
    pub installs: Vec<Install>,
    /// What the person must decide first; while it is open the plan has no steps and cannot run.
    pub question: Option<Question>,
}

impl Steps {
    fn instructions(i: Instructions) -> Steps {
        Steps { route: Route::Instructions, routes: vec![], steps: vec![], file: i.file.clone(), instructions: Some(i), install: None, installs: vec![], question: None }
    }
}

/// What the planner was told besides the target.
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// The route the person chose; `None`: the window's recommendation.
    pub route: Option<Route>,
    /// Who installs, as the person chose; `None`: the account's own rights when it has them, else the question.
    pub install: Option<Install>,
    /// Whether the window reached the release (it fetched the checksum file, and its signature verified).
    pub window_online: bool,
    /// The SHA-256 the window or the computer will check the file against (from the signed checksum file, or computed
    /// from the person's file), lower-case hex. Shown in the step that checks.
    pub sha256: Option<String>,
}

fn manager(s: &System) -> Option<&str> {
    s.package_manager.as_deref()
}

/// The package format of a Linux computer: by its package manager, else by `dpkg` or `rpm` alone.
pub fn format_of(s: &System) -> Option<Format> {
    match manager(s) {
        Some("apt") => Some(Format::Deb),
        Some("dnf" | "yum" | "zypper") => Some(Format::Rpm),
        Some("pacman") => Some(Format::Arch),
        _ if s.has("dpkg") => Some(Format::Deb),
        _ if s.has("rpm") => Some(Format::Rpm),
        _ => None,
    }
}

fn glibc_ok(v: &str) -> bool {
    let mut it = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let (a, b) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    (a, b) >= GLIBC_MIN
}

/// Why nothing can be installed on `s` (before any route), or `None`.
fn blocker(s: &System, version: &str) -> Option<Instructions> {
    let file = |f: Format| ReleaseFile::linux(f, version, &s.arch);
    if s.kernel != "Linux" {
        return Some(Instructions { reason: "unsupported_system", file: None });
    }
    let Some(format) = format_of(s) else {
        // v0.2.2 publishes no Linux tar.gz (only the unpublished macOS one): a Linux without dpkg, rpm or pacman gets
        // the instructions, not an extraction the project does not describe.
        return Some(Instructions { reason: "unsupported_system", file: None });
    };
    if file(format).is_none() {
        return Some(Instructions { reason: "unsupported_architecture", file: None });
    }
    if let Some(g) = &s.glibc {
        if !glibc_ok(g) {
            return Some(Instructions { reason: "glibc_too_old", file: file(format) });
        }
    } else {
        // No glibc at all (musl): the builds do not run there.
        return Some(Instructions { reason: "unsupported_system", file: file(format) });
    }
    // An account without root is no longer a reason to stop (part 1 said `no_root`): the plan asks how to install.
    None
}

/// The installs a probed computer offers and the one taken without asking (`None`: the plan asks); nothing when
/// nothing can be installed there.
pub fn offered(s: &System) -> (Vec<Install>, Option<Install>) {
    match format_of(s) {
        Some(format) if blocker(s, "0.0.0").is_none() => installs_for(s, format),
        _ => (vec![], None),
    }
}

/// The installs `s` offers, in the order the page offers them, and the one taken without asking (`None`: ask).
///
/// The account's own rights install for the whole computer as before. Without them the window asks; a core already
/// installed for the account alone is updated the same way without asking (the person chose that way before).
fn installs_for(s: &System, format: Format) -> (Vec<Install>, Option<Install>) {
    let user = user_extract(s, format).is_some();
    let su = s.has("su") && s.has("script");
    let mut v = Vec::new();
    let default = match s.admin() {
        "yes" => {
            v.push(Install::System);
            if user {
                v.push(Install::User);
            }
            Some(Install::System)
        }
        admin => {
            if user {
                v.push(Install::User);
            }
            if admin == "unknown" {
                v.push(Install::ElevatedSudo);
            }
            v.push(Install::ElevatedLogin);
            if su {
                v.push(Install::ElevatedSu);
            }
            None
        }
    };
    let default = match s.core_scope.as_deref() {
        Some("user") if user => Some(Install::User),
        _ => default,
    };
    (v, default)
}

/// The commands that extract the release package `name` (in the current directory) into `./x` without root, with
/// the tools `s` has; `None` when it has none for `format`.
fn user_extract(s: &System, format: Format) -> Option<Vec<String>> {
    // `@NAME@` is the release file's name (letters, digits, `.`, `-`, `_`), put in by `install_user`.
    let f = "'./@NAME@'";
    let cmds: Vec<String> = match format {
        Format::Deb if s.has("dpkg-deb") => vec![format!("dpkg-deb -x {f} x")],
        // libarchive reads the `ar` of a `.deb` and the archive inside it.
        Format::Deb if s.has("bsdtar") => vec!["mkdir x".into(), format!("bsdtar -xOf {f} 'data.tar.*' | bsdtar -xf - -C x")],
        Format::Rpm if s.has("rpm2cpio") && s.has("cpio") => vec!["mkdir x".into(), format!("rpm2cpio {f} | (cd x && cpio -idm --quiet)")],
        Format::Rpm if s.has("bsdtar") => vec!["mkdir x".into(), format!("bsdtar -xf {f} -C x")],
        // rpm 4.15 and later (Fedora has no cpio by default): the payload as a tar on standard output.
        Format::Rpm if s.has("rpm2archive") && s.has("tar") => vec!["mkdir x".into(), format!("rpm2archive - < {f} | tar -xzf - -C x")],
        Format::Arch if s.has("bsdtar") => vec!["mkdir x".into(), format!("bsdtar -xf {f} -C x")],
        Format::Arch if s.has("tar") && s.has("zstd") => vec!["mkdir x".into(), format!("zstd -dc {f} | tar -xf - -C x")],
        _ => return None,
    };
    Some(cmds)
}

/// The steps of a per-user installation after the file is in the current directory: extracted, the programs into
/// `~/.local/bin` and the package's private files (the pinned `bd`) into `~/.local/lib/partnerit-core`, the layout an
/// installed core finds them in by itself (`partnerit_core::bundle_resource_dir`: `<prefix>/bin/partnerit-core` uses
/// `<prefix>/lib/partnerit-core`), and the version recorded there, because nothing else on the computer says it.
/// Each file is copied beside its place and renamed over it, so a running core keeps its own file.
fn install_user(b: &mut Builder, s: &System, format: Format, name: &str, version: &str) {
    let mut c: Vec<String> = user_extract(s, format).expect("offered only with a tool").into_iter().map(|l| l.replace("@NAME@", name)).collect();
    c.extend([
        "[ -x x/usr/bin/partnerit-core ] || { echo 'the package holds no usr/bin/partnerit-core'; exit 1; }".to_string(),
        "mkdir -p \"$HOME/.local/bin\" \"$HOME/.local/lib\"".into(),
        "rm -rf \"$HOME/.local/lib/partnerit-core.new\"".into(),
        "cp -R x/usr/lib/partnerit-core \"$HOME/.local/lib/partnerit-core.new\"".into(),
        format!("printf '%s\\n' {} > \"$HOME/.local/lib/partnerit-core.new/version\"", sq(version)),
        "rm -rf \"$HOME/.local/lib/partnerit-core\"".into(),
        "mv \"$HOME/.local/lib/partnerit-core.new\" \"$HOME/.local/lib/partnerit-core\"".into(),
        "for f in x/usr/bin/*; do n=${f##*/}; cp \"$f\" \"$HOME/.local/bin/.$n.new\"; chmod 755 \"$HOME/.local/bin/.$n.new\"; mv -f \"$HOME/.local/bin/.$n.new\" \"$HOME/.local/bin/$n\"; done".into(),
    ]);
    b.push("install_user", Place::Remote, None, c);
}

/// The routes of a per-user installation for `s`, recommended first: the computer's download (it needs no root),
/// the window's download, the person's file. No repository: a package manager installs for the whole computer.
fn user_routes_for(s: &System, inputs: &Inputs) -> Vec<Route> {
    let mut r = Vec::new();
    if s.internet == Some(true) && (s.has("curl") || s.has("wget")) && s.has("sha256sum") {
        r.push(Route::ReleaseDownload);
    }
    if inputs.window_online {
        r.push(Route::WindowDownload);
    }
    r.push(Route::WindowFile);
    if s.internet != Some(true) && (s.has("curl") || s.has("wget")) && s.has("sha256sum") {
        r.push(Route::ReleaseDownload);
    }
    r
}

/// The routes possible for `s`, recommended first.
fn routes_for(s: &System, inputs: &Inputs) -> Vec<Route> {
    let repo = matches!(manager(s), Some("apt" | "dnf" | "pacman"));
    let online = s.internet == Some(true);
    let mut r = Vec::new();
    if online {
        if repo {
            r.push(Route::Repository);
        }
        r.push(Route::ReleaseDownload);
    }
    if inputs.window_online {
        r.push(Route::WindowDownload);
    }
    r.push(Route::WindowFile);
    // The routes that need the computer online are offered last when its internet is not known.
    if !online {
        if repo {
            r.push(Route::Repository);
        }
        r.push(Route::ReleaseDownload);
    }
    r
}

/// The command that fetches a URL into the current directory under its own name.
fn fetch(s: &System, url: &str) -> String {
    if s.has("curl") || !s.has("wget") {
        format!("curl -fsSLO {}", sq(url))
    } else {
        format!("wget -q {}", sq(url))
    }
}

/// The commands that fetch the release file into the current directory and check it. `sha`: the SHA-256 the window read
/// from the checksum file whose signature it verified; without it (the window has no internet) the computer fetches the
/// checksum file, its signature and the project's key, and checks the signature with `gpgv` first
/// ([`signature::shell_check`]). A plain `SHA256SUMS` from the same place as the file proves nothing by itself.
fn fetch_checked(s: &System, file: &ReleaseFile, sha: Option<&str>) -> Vec<String> {
    let mut c = vec![fetch(s, &file.url)];
    match sha {
        Some(sha) => c.push(check_sha(sha, &file.name)),
        None => {
            let get_key = if s.has("curl") || !s.has("wget") { "curl -fsSL -o" } else { "wget -q -O" };
            let get_key = format!("{get_key} {} {}", signature::KEY_FILE, sq(signature::KEY_URL));
            c.push(fetch(s, &file.sums_url));
            c.push(fetch(s, &format!("{}.asc", file.sums_url)));
            // `set -e` of the step does not see a failure inside an `&&` list.
            c.push(format!("{} || exit 1", signature::shell_check(&file.sums_name, &get_key)));
            c.push(check_sums(&file.name, &file.sums_name));
        }
    }
    c
}

/// The line that checks `name` against the checksum file `sums` in the current directory.
fn check_sums(name: &str, sums: &str) -> String {
    format!("awk -v f={} '$2 == f || $2 == \"*\" f' {} | sha256sum -c -", sq(name), sq(sums))
}

const APT: &str = "DEBIAN_FRONTEND=noninteractive apt-get";

/// The command that installs a local package file with the computer's own tools; `online`: the package manager may
/// fetch dependencies, else the low-level tool that never reaches a repository (an offline `apt` or `dnf` stalls).
fn install_file(s: &System, format: Format, name: &str, online: bool) -> String {
    let f = sq(&format!("./{name}"));
    match (format, manager(s), online) {
        (Format::Deb, Some("apt"), true) => format!("{APT} install -y {f}"),
        (Format::Deb, _, _) => format!("dpkg -i {f}"),
        (Format::Rpm, Some("dnf"), true) => format!("dnf install -y {f}"),
        (Format::Rpm, Some("yum"), true) => format!("yum install -y {f}"),
        (Format::Rpm, _, _) => format!("rpm -Uvh {f}"),
        (Format::Arch, _, _) => format!("pacman -U --noconfirm {f}"),
        (Format::WindowsZip, _, _) => String::new(),
    }
}

/// The command that prints the installed version of the `partnerit-core` package (nothing when it is not installed).
///
/// The package's version, not `partnerit-core --version`: the release stamps the version into the packages only, and
/// every binary up to v0.2.2 reports the workspace's `0.1.0` (found by this package's container test, 2026-12-14).
pub fn package_query(format: Format) -> &'static str {
    match format {
        Format::Deb => "dpkg-query -W -f='${Version}' partnerit-core 2>/dev/null",
        Format::Rpm => "rpm -q --qf '%{VERSION}' partnerit-core 2>/dev/null",
        Format::Arch => "pacman -Q partnerit-core 2>/dev/null | sed 's/^partnerit-core //; s/-[0-9]*$//'",
        Format::WindowsZip => "",
    }
}

/// The shell test "the package of `version` is not installed".
fn not_installed(format: Format, version: &str) -> String {
    format!("[ \"$({})\" != {} ]", package_query(format), sq(version))
}

struct Builder {
    steps: Vec<Step>,
}

impl Builder {
    fn push(&mut self, kind: &'static str, place: Place, condition: Option<String>, commands: Vec<String>) {
        let id = self.steps.len() + 1;
        self.steps.push(Step { id, kind, place, condition, commands });
    }
}

/// The steps that install curl when the computer has no downloader (a fresh Debian has neither curl nor wget).
fn prerequisites(b: &mut Builder, s: &System) {
    if s.has("curl") || s.has("wget") {
        return;
    }
    match manager(s) {
        Some("apt") => b.push("prerequisites", Place::RemoteRoot, None, vec![format!("{APT} update"), format!("{APT} install -y ca-certificates curl")]),
        Some("dnf") => b.push("prerequisites", Place::RemoteRoot, None, vec!["dnf install -y curl".into()]),
        Some("yum") => b.push("prerequisites", Place::RemoteRoot, None, vec!["yum install -y curl".into()]),
        Some("pacman") => b.push("prerequisites", Place::RemoteRoot, None, vec!["pacman -Sy --noconfirm --needed curl".into()]),
        _ => {}
    }
}

/// The release file downloaded on the computer, checked ([`fetch_checked`]) and installed.
fn release_file_step(b: &mut Builder, s: &System, file: &ReleaseFile, kind: &'static str, condition: Option<String>, sha: Option<&str>) {
    let mut c = fetch_checked(s, file, sha);
    c.push(install_file(s, file.format, &file.name, true));
    b.push(kind, Place::RemoteRoot, condition, c);
}

/// The commands that install `partnerit-release` on a computer with apt. The .deb has no signature of its own, but the
/// signed index of the APT repository names its hash. So apt fetches it from that repository with the project's key as the
/// only one it accepts there, and checks it on the way. It works in the step's temporary folder, on lists of its own:
/// nothing of the system's apt changes before the package is installed, and none of the system's other sources can give
/// the package. Not `gpgv`, as for a release's checksum file: apt brings the program it checks with (`sqv` since Debian
/// 13, which has no `gpgv`).
///
/// The system's default release and pins do not count either: apt refuses a default release that no source has, and the
/// one source here has none of the system's.
///
/// `update` ends with 0 when the repository could not be reached; `download` then finds no package and fails.
///
/// The package's file name has its version, which the window does not know, so the last step names it with a pattern: apt
/// downloads it into a new folder that holds nothing else.
fn release_deb() -> Vec<String> {
    let own = "-o Dir::Etc::SourceList=\"$pit_apt/partnerit.list\" -o Dir::Etc::SourceParts=/dev/null -o Dir::State::Lists=\"$pit_apt/lists\" -o APT::Default-Release= -o Dir::Etc::Preferences=/dev/null -o Dir::Etc::PreferencesParts=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Sandbox::User=root";
    vec![
        // The repository is read over HTTPS; the computer may have a downloader and no certificates.
        format!("[ -e /etc/ssl/certs/ca-certificates.crt ] || {{ {APT} update && {APT} install -y ca-certificates; }}"),
        signature::write_key(),
        format!("printf 'deb [signed-by=%s] %s apt/\\n' \"$PWD/{}\" {} >partnerit.list", signature::KEY_FILE, sq(&format!("{RELEASE_BASE}/"))),
        "mkdir -p lists/partial".into(),
        "pit_apt=$PWD".into(),
        format!("{APT} {own} update"),
        "mkdir release && cd release || exit 1".into(),
        format!("{APT} {own} download partnerit-release"),
        format!("{APT} install -y ./partnerit-release_*.deb"),
        format!("{APT} update"),
    ]
}

/// The line that lets the downloaded `partnerit-release.rpm` through only with a signature of the project's key: in a key
/// database of its own, which holds that key alone, so a package signed by another key the system trusts does not pass.
/// `rpmkeys` ends with 0 for a package without any signature too ("digests OK"), hence the words.
/// `dnf install ./file.rpm` checks no signature of a local file by default.
const RELEASE_RPM_CHECK: &str = "mkdir keys && rpmkeys --dbpath \"$PWD/keys\" --import partnerit.gpg.asc && { LC_ALL=C rpmkeys --dbpath \"$PWD/keys\" --checksig partnerit-release.rpm | grep -q ' signatures OK$' || { echo 'partnerit-release.rpm is not signed with the PartnerIT key' >&2; false; }; } || exit 1";

/// The repository route of a computer with apt, dnf or pacman (README, "Installing from the package repositories",
/// "Installing on Arch Linux"), the window's version pinned; when the repository does not have that version, the
/// release file of it.
///
/// `partnerit-release` brings the repository and the key every later package is checked with, so it is itself checked
/// with the key compiled into the window before it is installed (job-qo45): [`release_deb`], [`RELEASE_RPM_CHECK`]. On
/// Arch no package brings the key: `pacman-key --lsign-key` trusts the compiled-in fingerprint alone.
fn repository(b: &mut Builder, s: &System, file: &ReleaseFile, version: &str, sha: Option<&str>) {
    prerequisites(b, s);
    match manager(s) {
        Some("apt") => {
            b.push("repository", Place::RemoteRoot, None, release_deb());
            b.push("install", Place::RemoteRoot, Some(format!("apt-cache show {} >/dev/null 2>&1", sq(&format!("partnerit-core={version}")))), vec![format!("{APT} install -y {}", sq(&format!("partnerit-core={version}")))]);
        }
        Some("dnf") => {
            // `makecache`: the repository's metadata is signed (`repo_gpgcheck=1`), and its key is imported at the first
            // read of it, which asks; `-y` accepts the key the release package installed, and the step's output shows
            // its fingerprint. Without it the condition below stops at that question (found in a Fedora container).
            b.push("repository", Place::RemoteRoot, None, vec![fetch(s, &format!("{PAGES}/partnerit-release.rpm")), signature::write_key(), RELEASE_RPM_CHECK.into(), "dnf install -y ./partnerit-release.rpm".into(), "dnf -y makecache".into()]);
            let nv = sq(&format!("partnerit-core-{version}"));
            b.push("install", Place::RemoteRoot, Some(format!("dnf -y -q repoquery {nv} 2>/dev/null | grep -q partnerit-core")), vec![format!("dnf install -y {nv}")]);
        }
        Some("pacman") => {
            // A keyring without pacman's own signing key cannot sign the project's key locally: the `archlinux` image
            // ships the public keys without it (found in a container); an installed Arch has it.
            b.push("keyring", Place::RemoteRoot, Some("! gpg --homedir /etc/pacman.d/gnupg --list-secret-keys 2>/dev/null | grep -q '^sec'".into()), vec!["pacman-key --init".into(), "pacman-key --populate".into()]);
            b.push("key", Place::RemoteRoot, None, vec![format!("curl -fsSL {} | pacman-key --add -", sq(KEY_URL)), format!("pacman-key --lsign-key {KEY_FINGERPRINT}")]);
            b.push(
                "repository",
                Place::RemoteRoot,
                Some("! grep -q '^\\[partnerit\\]' /etc/pacman.conf".into()),
                vec!["printf '\\n[partnerit]\\nSigLevel = Required\\nServer = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch\\n' >> /etc/pacman.conf".into()],
            );
            // Arch supports no partial upgrades: the README's `pacman -Syu` brings the whole system up to date.
            b.push("upgrade", Place::RemoteRoot, None, vec!["pacman -Syu --noconfirm".into()]);
            b.push(
                "install",
                Place::RemoteRoot,
                Some(format!("pacman -Si partnerit/partnerit-core 2>/dev/null | grep -Eq {}", sq(&format!("^Version +: {}-", version.replace('.', "\\."))))),
                vec!["pacman -S --noconfirm --needed partnerit/partnerit-core".into()],
            );
        }
        _ => {}
    }
    release_file_step(b, s, file, "release_file", Some(not_installed(file.format, version)), sha);
}

/// The steps after the installation, as the account that logged in: the old core of another version stops (so the
/// next link starts the new one), then the check: which core the link's own search finds (`found`), the one this
/// installation put in place (`expected`), that it answers, and its version (`package`: the package database's for
/// the whole computer, the recorded one for the account). A link runs what `found` names; when it is not `expected`
/// the run says `core_shadowed`.
///
/// Differs from part 1 (bare `partnerit-core` on the login's `PATH`) on purpose: a per-user core is in `~/.local/bin`,
/// which that `PATH` usually lacks, and the check must see what the link sees.
fn finish(b: &mut Builder, s: &System, format: Format, version: &str, install: Install) {
    if s.core.is_some() && s.core_version() != Some(version) {
        if install != Install::ElevatedLogin {
            b.push("stop_old_core", Place::Remote, None, vec![core_search(), "[ -z \"$c\" ] || \"$c\" stop || true".into()]);
        } else if let Some(person) = s.account.as_deref().filter(|a| super::probe::valid_user(a)) {
            // The second login is the administrator's, and the old core is the person's: root stops it as the person
            // (`stop` ends the core that holds the account's lock, whatever its version). The program is the package's,
            // which root just installed, never one the person could have written.
            b.push("stop_old_core", Place::RemoteRoot, None, vec![format!("runuser -u {} -- /usr/bin/partnerit-core stop || true", sq(person))]);
        }
    }
    let (expected, recorded) = match install {
        Install::User => ("\"$HOME/.local/bin/partnerit-core\"".to_string(), "cat \"$HOME/.local/lib/partnerit-core/version\"".to_string()),
        _ => ("/usr/bin/partnerit-core".to_string(), package_query(format).to_string()),
    };
    b.push(
        "verify",
        Place::Remote,
        None,
        vec![
            core_search(),
            "printf 'found %s\\n' \"$c\"".into(),
            format!("printf 'expected %s\\n' {expected}"),
            // `-ef`: the same file (`/bin` and `/usr/bin` are one directory on many systems).
            format!("if [ -n \"$c\" ] && [ \"$c\" -ef {expected} ]; then printf 'same yes\\n'; else printf 'same no\\n'; fi"),
            format!("{expected} --version"),
            format!("printf 'package %s\\n' \"$({recorded})\""),
        ],
    );
}

/// The window's steps that bring the file: the download (with the checksum file) or the person's file.
fn window_steps(b: &mut Builder, route: Route, file: &ReleaseFile) {
    match route {
        Route::WindowDownload => b.push("download", Place::Window, None, vec![format!("download {}", file.url), format!("download {}", file.sums_url), format!("check the signature {}.asc with the PartnerIT key", file.sums_name), format!("check the SHA-256 of {} against {}", file.name, file.sums_name)]),
        _ => b.push("pick_file", Place::Window, None, vec![format!("the file {} chosen on this computer", file.name)]),
    }
}

/// The line that checks the file `name` in the current directory against `sha`.
fn check_sha(sha: &str, name: &str) -> String {
    format!("printf '%s  %s\\n' {} {} | sha256sum -c -", sq(sha), sq(name))
}

/// The plan for `target`, the window's `version`.
pub fn plan(target: Target<'_>, version: &str, inputs: &Inputs) -> Steps {
    let mut b = Builder { steps: Vec::new() };
    let s = match target {
        Target::Windows(facts) => return windows(version, inputs, facts),
        Target::Ssh(s) => s,
    };
    if let Some(i) = blocker(s, version) {
        return Steps::instructions(i);
    }
    // The blocker checked both: a format and a file.
    let format = format_of(s).expect("checked");
    let file = ReleaseFile::linux(format, version, &s.arch).expect("checked");
    let (installs, default) = installs_for(s, format);
    let Some(install) = inputs.install.filter(|i| installs.contains(i)).or(default) else {
        // No rights of its own: the person decides (never the window).
        let question = Question { kind: "elevation", admin: s.admin(), installs: installs.clone() };
        return Steps { route: Route::Instructions, routes: vec![], steps: vec![], file: Some(file), instructions: None, install: None, installs, question: Some(question) };
    };
    let routes = if install == Install::User { user_routes_for(s, inputs) } else { routes_for(s, inputs) };
    let route = inputs.route.filter(|r| routes.contains(r)).unwrap_or(routes[0]);
    let sha = inputs.sha256.clone().unwrap_or_else(|| "<sha256>".into());
    match (install, route) {
        (Install::User, Route::ReleaseDownload) => {
            b.push("release_file", Place::Remote, None, fetch_checked(s, &file, inputs.sha256.as_deref()));
            install_user(&mut b, s, format, &file.name, version);
        }
        (Install::User, Route::WindowDownload | Route::WindowFile) => {
            window_steps(&mut b, route, &file);
            b.push("receive", Place::Remote, None, vec![format!("cat <&3 > {}", sq(&file.name)), check_sha(&sha, &file.name)]);
            install_user(&mut b, s, format, &file.name, version);
        }
        (_, Route::Repository) => repository(&mut b, s, &file, version, inputs.sha256.as_deref()),
        (_, Route::ReleaseDownload) => {
            prerequisites(&mut b, s);
            release_file_step(&mut b, s, &file, "release_file", None, inputs.sha256.as_deref());
        }
        (Install::ElevatedSu, Route::WindowDownload | Route::WindowFile) => {
            window_steps(&mut b, route, &file);
            // Under `su` the session's input stays open after the file (`su` reads root's password from it later,
            // through `script`'s terminal), so the account reads exactly the file's size (`PIT_SIZE`, set by the run),
            // into its own temporary folder; root checks the copy it takes from there again.
            b.push("receive", Place::Remote, None, vec![format!("head -c \"$PIT_SIZE\" <&3 > {}", sq(&file.name)), check_sha(&sha, &file.name)]);
            b.push("install_file", Place::RemoteRoot, None, vec![check_sha(&sha, &file.name), install_file(s, format, &file.name, false)]);
        }
        (_, Route::WindowDownload | Route::WindowFile) => {
            window_steps(&mut b, route, &file);
            // The file arrives on the standard input of this SSH session (descriptor 3 of the script) once the
            // computer said it is ready; nothing else follows it there.
            b.push("receive", Place::RemoteRoot, None, vec![format!("cat <&3 > {}", sq(&file.name)), check_sha(&sha, &file.name)]);
            b.push("install_file", Place::RemoteRoot, None, vec![install_file(s, format, &file.name, false)]);
        }
        (_, Route::Instructions) => {}
    }
    finish(&mut b, s, format, version, install);
    Steps { route, routes, steps: b.steps, file: Some(file), instructions: None, install: Some(install), installs, question: None }
}

/// The plan for a Windows account over RDP: the window brings the `.zip` (downloaded or the person's), the worker
/// checks it and extracts it into the per-account folder of the Windows installer.
///
/// Differs from the brief's first order (the computer downloading by itself) on purpose: the RDP probe cannot tell
/// whether the computer reaches the internet before the logon, and the window's file over the connection's drive works
/// for an online and an offline computer alike, in one logon.
///
/// Who installs (job-uxx7, part 2): per account (`user`, as in part 1) needs no rights. For the whole computer
/// (`%ProgramFiles%\PartnerIT`, which the RDP worker also searches) the installing job must run elevated: `system`
/// when the account's own session is (its logon told), `elevated_uac` through the UAC prompt in the account's session
/// (job-1q6w), `elevated_login` through a logon as an administrator's account the person names, whose session must be
/// elevated: with UAC on an administrator's RDP session is not (its token is filtered), and that run stops at its first
/// job (`check_elevation`) with `windows_elevation_needs_consent`, before anything is copied.
///
/// `elevated_uac` (job-1q6w): the worker starts the installing job with the `runas` verb (`Process.Start`); Windows shows the
/// UAC prompt on the session's secure desktop; the window shows the session to the person (`core_install_view_*`), who
/// answers it: Yes for an administrator's account, or an administrator's name and password for a standard account. The
/// window never presses a key in the prompt. The plan offers it first when the session is not elevated and UAC is on,
/// and never takes it without the person's answer (the question, or their choice). Why not `Start-Process -Credential`
/// or a scheduled task with the administrator's password: the worker's jobs are files on the connection's drive, so the
/// password would be written to disk, and a scheduled task keeps it in the system's store; and `-Credential` alone gives
/// the same filtered token. A password the person types into the prompt goes from the view through the RDP client into
/// Windows only.
fn windows(version: &str, inputs: &Inputs, facts: Option<&WindowsFacts>) -> Steps {
    let file = ReleaseFile::windows(version);
    let (installs, default) = match facts {
        // Without the logon's facts: the per-account installation of part 1, which needs no rights.
        None => (vec![Install::User, Install::ElevatedUac, Install::ElevatedLogin], Some(Install::User)),
        Some(f) if f.elevated => (vec![Install::User, Install::System], Some(if f.found().is_some_and(|c| c.scope == "system") { Install::System } else { Install::User })),
        // Not elevated: the person decides, elevation through UAC first (the page's recommendation), unless a
        // per-account core is there to update. Without UAC (`EnableLUA` 0) there is no prompt: an administrator's
        // session would be elevated already, and a standard account cannot ask an administrator.
        Some(f) => {
            let mut v = Vec::new();
            if f.uac != Some(false) {
                v.push(Install::ElevatedUac);
            }
            v.extend([Install::User, Install::ElevatedLogin]);
            (v, f.found().filter(|c| c.scope == "user").map(|_| Install::User))
        }
    };
    let Some(install) = inputs.install.filter(|i| installs.contains(i)).or(default) else {
        let admin = if facts.is_some_and(|f| f.admin) { "yes" } else { "no" };
        let question = Question { kind: "elevation", admin, installs: installs.clone() };
        return Steps { route: Route::Instructions, routes: vec![], steps: vec![], file: Some(file), instructions: None, install: None, installs, question: Some(question) };
    };
    let mut routes = Vec::new();
    if inputs.window_online {
        routes.push(Route::WindowDownload);
    }
    routes.push(Route::WindowFile);
    let route = inputs.route.filter(|r| routes.contains(r)).unwrap_or(routes[0]);
    let mut b = Builder { steps: Vec::new() };
    window_steps(&mut b, route, &file);
    let dir = if install.system_wide() { WINDOWS_SYSTEM_DIR } else { WINDOWS_USER_DIR };
    let sha = inputs.sha256.clone().unwrap_or_else(|| "<sha256>".into()).to_ascii_uppercase();
    if install == Install::ElevatedUac {
        b.push("uac_install", Place::RemoteWindows, None, windows_uac_install(&file, &sha, version));
    } else {
        // `elevated_login` is another account's logon, which cannot stop the person's core: the person's own connection
        // does (`windows.rs`), and before that logon, which on a client Windows ends the person's connection. A core
        // stopped for an installation that then fails starts again at the next link. `elevated_uac` stops it in its own
        // job; the other installs as their own account.
        if install == Install::ElevatedLogin {
            if let Some(old) = facts.and_then(WindowsFacts::found).filter(|c| c.version() != Some(version)) {
                b.push("stop_old_core", Place::RemoteWindows, None, windows_stop_core(&old.path));
            }
        }
        if install.system_wide() {
            b.push("check_elevation", Place::RemoteWindows, None, windows_check_elevation());
        }
        b.push("install_file", Place::RemoteWindows, None, windows_install(&file, &sha, install.system_wide(), version));
    }
    b.push("verify", Place::RemoteWindows, None, windows_verify(dir));
    Steps { route, routes, steps: b.steps, file: Some(file), instructions: None, install: Some(install), installs, question: None }
}

/// Which UAC prompt Windows shows the account (`elevated_uac`): `consent` (Yes or No) for an administrator,
/// `credentials` (an administrator's name and password) for a standard account, `silent` for an administrator on a
/// computer whose policy elevates without asking (`ConsentPromptBehaviorAdmin` 0: no prompt appears); `None` without
/// the logon's facts.
pub fn uac_prompt(facts: Option<&WindowsFacts>) -> Option<&'static str> {
    facts.map(|f| match (f.admin, f.consent_admin) {
        (true, Some(0)) => "silent",
        (true, _) => "consent",
        (false, _) => "credentials",
    })
}

/// The file on the connection's drive the worker writes once the UAC prompt was accepted (the elevated job started):
/// the window tells the wait for the person's answer from the installation by it.
pub const UAC_ACCEPTED: &str = "uac-accepted";
/// The file on the connection's drive the elevated job writes its output to (it cannot write the worker's output).
pub const UAC_RESULT: &str = "uac-result";
/// How long after the prompt appears the elevated job still installs. Later it ends at once (exit code 3) and installs
/// nothing, so a Yes after the window stopped waiting (it waits 30 s longer, `windows.rs`) changes nothing.
pub const UAC_DEADLINE_SECS: u64 = 270;

/// The job of `elevated_uac`: the installation for all users ([`windows_install`] into `%ProgramFiles%\PartnerIT`) as
/// a script the worker starts elevated through the UAC prompt.
///
/// The elevated script travels as `-EncodedCommand` in the elevated process's command line, so nothing the account
/// can write (its temporary folder, the connection's drive) is run elevated. It reads the `.zip` from the connection's
/// drive (`\\tsclient\ai`, which ends with the window's connection), copies it into a folder only administrators can
/// change ([`windows_install`]) and checks its SHA-256 there, so a file changed on the drive is not installed; after [`UAC_DEADLINE_SECS`] it ends at once.
/// Its output goes to [`UAC_RESULT`] on the drive, and the worker prints it and its own verdict: `uac_declined` (No, or
/// the prompt closed: Windows error 1223), `uac_unavailable` (Windows did not start it for another reason),
/// `uac_expired`.
fn windows_uac_install(file: &ReleaseFile, sha_upper: &str, version: &str) -> Vec<String> {
    let accepted = ps_word(&format!("\\\\tsclient\\ai\\{UAC_ACCEPTED}"));
    let result = ps_word(&format!("\\\\tsclient\\ai\\{UAC_RESULT}"));
    let mut v = vec![
        format!("$__pitAccepted = {accepted}"),
        format!("$__pitResult = {result}"),
        "Remove-Item -LiteralPath $__pitAccepted, $__pitResult -Force -ErrorAction SilentlyContinue".to_string(),
        // The elevated script, literal (a single-quoted here-string); only its deadline is put in below.
        "$__pitElevated = @'".to_string(),
        "if ([DateTime]::UtcNow.Ticks -gt __PIT_DEADLINE__) { exit 3 }".to_string(),
        "$__pitOut = @(& {".to_string(),
    ];
    v.extend(windows_install(file, sha_upper, true, version).into_iter().map(|l| format!("  {l}")));
    v.extend([
        "})".to_string(),
        format!("$__pitOut | Set-Content -LiteralPath {result} -Encoding utf8"),
        "if ($__pitOut -contains 'partnerit-install: ok') { exit 0 } else { exit 1 }".to_string(),
        "'@".to_string(),
        format!("$__pitElevated = $__pitElevated.Replace('__PIT_DEADLINE__', [string][DateTime]::UtcNow.AddSeconds({UAC_DEADLINE_SECS}).Ticks)"),
        "$__pitEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($__pitElevated))".to_string(),
        "$__pitProc = $null".to_string(),
        // `Process.Start` with the `runas` verb, not `Start-Process -Verb RunAs`: Windows PowerShell 5.1's
        // `Start-Process` turns Windows' error into an exception with only its translated message (seen on the win11
        // VM), while `Process.Start` keeps the `Win32Exception` and its code.
        "$__pitInfo = New-Object System.Diagnostics.ProcessStartInfo".to_string(),
        "$__pitInfo.FileName = Join-Path $PSHOME 'powershell.exe'".to_string(),
        "$__pitInfo.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + $__pitEncoded".to_string(),
        "$__pitInfo.Verb = 'runas'".to_string(),
        "$__pitInfo.UseShellExecute = $true".to_string(),
        "$__pitInfo.WindowStyle = 'Hidden'".to_string(),
        "try {".to_string(),
        "  $__pitProc = [System.Diagnostics.Process]::Start($__pitInfo)".to_string(),
        "} catch {".to_string(),
        // ERROR_CANCELLED (1223): the person said No, or closed the prompt.
        "  if (@($_.Exception.NativeErrorCode, $_.Exception.InnerException.NativeErrorCode) -contains 1223) { 'partnerit-install: failed uac_declined' } else { 'partnerit-install: failed uac_unavailable ' + $_.Exception.Message }".to_string(),
        "}".to_string(),
        "if ($__pitProc) {".to_string(),
        "  'accepted' | Set-Content -LiteralPath $__pitAccepted".to_string(),
        // The core of this account, which the elevated half cannot stop when another administrator raised it. Only now: a
        // prompt answered No leaves the core running.
        format!("  $__pitOld = Join-Path {WINDOWS_SYSTEM_DIR} 'partnerit-core.exe'"),
        "  if (Test-Path -LiteralPath $__pitOld) { & $__pitOld stop 2>&1 | Out-Null }".to_string(),
        "  $null = $__pitProc.Handle".to_string(),
        "  $__pitProc.WaitForExit()".to_string(),
        "  $__pitCode = $__pitProc.ExitCode".to_string(),
        "  Get-Content -LiteralPath $__pitResult -ErrorAction SilentlyContinue".to_string(),
        "  if ($__pitCode -eq 3) { 'partnerit-install: failed uac_expired' } elseif ($__pitCode -ne 0 -and -not (Test-Path -LiteralPath $__pitResult)) { 'partnerit-install: failed the elevated installation ended with ' + $__pitCode }".to_string(),
        "  Remove-Item -LiteralPath $__pitAccepted, $__pitResult -Force -ErrorAction SilentlyContinue".to_string(),
        "}".to_string(),
    ]);
    v
}

/// The installation's folders on Windows, as PowerShell expressions: per account (the Windows installer's per-user
/// folder) and for the whole computer (its all-users folder). The RDP worker searches them in this order
/// (`rdp_link.rs`, `job_command`).
pub const WINDOWS_USER_DIR: &str = "(Join-Path $env:LOCALAPPDATA 'Programs\\PartnerIT')";
pub const WINDOWS_SYSTEM_DIR: &str = "(Join-Path $env:ProgramFiles 'PartnerIT')";

/// The PowerShell expression of the session's group SIDs (`whoami /groups`, read by position: its column names and
/// texts are in the system's language, the SIDs are not).
const WINDOWS_SIDS: &str = "@(whoami /groups /fo csv /nh | ConvertFrom-Csv -Header n,t,s,a | ForEach-Object { $_.s })";

/// The first lines of what runs with administrator rights: PowerShell's own modules only, and `%ProgramFiles%` as
/// Windows has it. The elevated process of a UAC prompt gets the account's own variables, `PSModulePath` among them. No
/// command stands before the first line: PowerShell would look for its module.
pub const WINDOWS_ELEVATED_ENV: [&str; 2] = ["$env:PSModulePath = \"$PSHOME\\Modules\"", "$env:ProgramFiles = [Environment]::GetFolderPath('ProgramFiles')"];

/// The lines that make the folder `var` that only administrators and the system can enter or change: in
/// `%ProgramFiles%`, where no other account can make or rename one, with its own access list and nothing inherited. What
/// is copied into it gets the same list.
pub fn windows_admin_folder(var: &str, prefix: &str) -> [String; 3] {
    [
        "$__pitAcl = New-Object System.Security.AccessControl.DirectorySecurity; $__pitAcl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')".into(),
        format!("{var} = $env:ProgramFiles + '\\{prefix}-' + [guid]::NewGuid()"),
        format!("[void][IO.Directory]::CreateDirectory({var}, $__pitAcl)"),
    ]
}

/// The job that stops a system-wide installation unless the session is elevated (high or system integrity).
fn windows_check_elevation() -> Vec<String> {
    vec![
        format!("$__pitSids = {WINDOWS_SIDS}"),
        "if ($__pitSids -contains 'S-1-16-12288' -or $__pitSids -contains 'S-1-16-16384') { 'partnerit-install: ok' } elseif ($__pitSids -contains 'S-1-5-32-544') { 'partnerit-install: failed not_elevated' } else { 'partnerit-install: failed not_administrator' }".into(),
    ]
}

/// The lines that leave in `$__pitCore` the core of the installation's places the RDP worker runs, or `$null`: the
/// newest one this window can link with (job-grsi: an older per-user core hid a newer system one); equal ones, per-user
/// first; a single one is not asked anything. The same choice as [`WindowsFacts::found`] and, for Linux,
/// `partnerit_link::process::core_search`.
pub fn windows_find_core() -> Vec<String> {
    let (current, oldest) = (partnerit_link::PROTOCOL, partnerit_link::MIN_PROTOCOL);
    vec![
        "$__pitCore = $null".into(),
        format!("$__pitCores = @(@({WINDOWS_USER_DIR}, {WINDOWS_SYSTEM_DIR}) | ForEach-Object {{ Join-Path $_ 'partnerit-core.exe' }} | Where-Object {{ Test-Path -LiteralPath $_ }})"),
        "if ($__pitCores.Count -eq 1) { $__pitCore = $__pitCores[0] } elseif ($__pitCores.Count -gt 1) {".into(),
        "  $__pitBest = [long]-1".into(),
        "  foreach ($__pitC in $__pitCores) {".into(),
        "    $__pitN = [long]0".into(),
        "    if ([string](& $__pitC --version 2>&1 | Select-Object -First 1) -match '^partnerit-core (\\d+)\\.(\\d+)\\.(\\d+)$') { $__pitN = [long]$Matches[1] * 1000000 + [long]$Matches[2] * 1000 + [long]$Matches[3] }".into(),
        format!("    if ([string](& $__pitC --protocol 2>&1 | Select-Object -First 1) -match '^partnerit-core protocol (\\d+) min (\\d+)$' -and [int]$Matches[1] -ge {oldest} -and [int]$Matches[2] -le {current}) {{ $__pitN += [long]1000000000000 }}"),
        "    if ($__pitN -gt $__pitBest) { $__pitBest = $__pitN; $__pitCore = $__pitC }".into(),
        "  }".into(),
        "}".into(),
    ]
}

/// The job that stops the core of the account it runs as, with the program at `path`. Its last line says how it went
/// (`windows::stop_result`): no program or no running core is success. What the program says on its error stream (also
/// "No core runs.") is taken as plain text, or Windows PowerShell would show it as an error of its own (job-vc0y).
fn windows_stop_core(path: &str) -> Vec<String> {
    vec![
        format!("$__pitOld = {}", ps_word(path)),
        "if (Test-Path -LiteralPath $__pitOld) {".into(),
        "  try {".into(),
        "    $global:LASTEXITCODE = $null".into(),
        "    $__pitSaid = @(& $__pitOld stop 2>&1 | ForEach-Object { \"$_\" })".into(),
        "    $__pitSaid".into(),
        "    if ($LASTEXITCODE -eq 0) { 'partnerit-stop: ok' } else { 'partnerit-stop: failed ' + ($__pitSaid -join ' ') + ' (exit code ' + $LASTEXITCODE + ')' }".into(),
        "  } catch { 'partnerit-stop: failed ' + $_.Exception.Message }".into(),
        "} else { 'partnerit-stop: ok' }".into(),
    ]
}

/// The job that tells what the RDP worker would run (`found`, [`windows_find_core`]), the one this installation put in
/// place (`expected`), and that it answers.
fn windows_verify(dir: &str) -> Vec<String> {
    let mut v = windows_find_core();
    v.extend([
        format!("$__pitExe = Join-Path {dir} 'partnerit-core.exe'"),
        "'found ' + $__pitCore".into(),
        "'expected ' + $__pitExe".into(),
        "& $__pitExe --version".into(),
    ]);
    v
}

/// The job of the RDP probe: what the account's logon is (administrator, elevated, UAC) and the cores at the
/// installation's places, one marked `key=value` per line. Reads only.
pub fn windows_probe() -> Vec<String> {
    vec![
        format!("$__pitSids = {WINDOWS_SIDS}"),
        "'partnerit-probe: admin=' + ($__pitSids -contains 'S-1-5-32-544')".into(),
        "'partnerit-probe: elevated=' + ($__pitSids -contains 'S-1-16-12288' -or $__pitSids -contains 'S-1-16-16384')".into(),
        "$__pitUac = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction SilentlyContinue".into(),
        "if ($__pitUac) { 'partnerit-probe: uac=' + $__pitUac.EnableLUA; 'partnerit-probe: consent_admin=' + $__pitUac.ConsentPromptBehaviorAdmin }".into(),
        "'partnerit-probe: arch=' + $env:PROCESSOR_ARCHITECTURE".into(),
        "foreach ($__pitScope in 'user', 'system') {".into(),
        format!("  $__pitDir = if ($__pitScope -eq 'user') {{ {WINDOWS_USER_DIR} }} else {{ {WINDOWS_SYSTEM_DIR} }}"),
        "  $__pitExe = Join-Path $__pitDir 'partnerit-core.exe'".into(),
        "  if (Test-Path -LiteralPath $__pitExe) {".into(),
        "    'partnerit-probe: core=' + $__pitScope + '|' + $__pitExe".into(),
        "    $__pitVer = Join-Path $__pitDir 'version'".into(),
        "    if (Test-Path -LiteralPath $__pitVer) { 'partnerit-probe: recorded=' + $__pitScope + '|' + (Get-Content -LiteralPath $__pitVer -TotalCount 1) }".into(),
        "    'partnerit-probe: reports=' + $__pitScope + '|' + ((& $__pitExe --version 2>&1) | Select-Object -First 1)".into(),
        "    'partnerit-probe: protocol=' + $__pitScope + '|' + ((& $__pitExe --protocol 2>&1) | Select-Object -First 1)".into(),
        "  }".into(),
        "}".into(),
        "'partnerit-probe: end=1'".into(),
    ]
}

/// The facts of the RDP probe's output; `None` when the job did not run to its end.
pub fn parse_windows_probe(out: &str) -> Option<WindowsFacts> {
    let mut f = WindowsFacts::default();
    let mut end = false;
    for l in out.lines() {
        let Some((k, v)) = l.trim().strip_prefix("partnerit-probe: ").and_then(|r| r.split_once('=')) else { continue };
        let scoped = || v.split_once('|').filter(|(s, _)| matches!(*s, "user" | "system"));
        match k {
            "admin" => f.admin = v.eq_ignore_ascii_case("true"),
            "elevated" => f.elevated = v.eq_ignore_ascii_case("true"),
            "uac" => f.uac = v.parse::<u32>().ok().map(|n| n != 0),
            "consent_admin" => f.consent_admin = v.parse().ok(),
            "arch" => f.arch = v.to_string(),
            "core" => {
                if let Some((s, p)) = scoped() {
                    f.cores.push(WindowsCore { scope: s.into(), path: p.into(), recorded: None, reports: None, protocol: None });
                }
            }
            "recorded" | "reports" => {
                if let Some((s, val)) = scoped() {
                    if let Some(c) = f.cores.iter_mut().find(|c| c.scope == s) {
                        if k == "recorded" {
                            c.recorded = Some(val.trim().to_string()).filter(|v| valid_version(v));
                        } else {
                            c.reports = Some(val.trim().to_string()).filter(|v| v.starts_with("partnerit-core "));
                        }
                    }
                }
            }
            "protocol" => {
                if let Some((s, val)) = scoped() {
                    if let Some(c) = f.cores.iter_mut().find(|c| c.scope == s) {
                        c.protocol = super::probe::protocols_of(val);
                    }
                }
            }
            "end" => end = true,
            _ => {}
        }
    }
    end.then_some(f)
}

/// A word quoted for PowerShell (single quotes, doubled inside). PowerShell also ends a single-quoted word at the
/// typographic quotation marks U+2018 to U+201B, so a value with one of them, or with a line end or another control
/// character, is refused: no value the window writes needs them, except a path of an account whose name has one.
pub fn ps_quote(s: &str) -> Result<String, String> {
    match s.chars().find(|c| matches!(c, '\u{2018}'..='\u{201b}' | '\u{2028}' | '\u{2029}') || c.is_control()) {
        Some(c) => Err(format!("the value {s:?} cannot be put into a PowerShell command: it has the character U+{:04X}", u32::from(c))),
        None => Ok(format!("'{}'", s.replace('\'', "''"))),
    }
}

/// [`ps_quote`] for the words of the installation's own jobs. None comes from outside: file and folder names are made
/// from a version of three numbers ([`valid_version`]) and the SHA-256 has 64 hexadecimal digits; the account and the host
/// are in no script. A word that is refused all the same stops the job where it stands.
fn ps_word(s: &str) -> String {
    ps_quote(s).unwrap_or_else(|_| "$(throw 'a word of this job cannot be quoted')".into())
}

/// The PowerShell lines that install the `.zip` from the connection's drive: copied to a temporary folder (`system`, for
/// the whole computer: a folder only administrators can change, so that what was checked is what is installed), checked,
/// a running core stopped, extracted into `dir` (one of the installation's folders, `packaging/windows/installer.nsi`),
/// the version recorded there (`version`: every binary up to v0.2.2 reports `0.1.0`, and nothing else on Windows says
/// which release a `.zip` was), the temporary folder removed. The last line says how it went, marked.
fn windows_install(file: &ReleaseFile, sha_upper: &str, system: bool, version: &str) -> Vec<String> {
    let name = ps_word(&file.name);
    let folder = ps_word(&format!("{}\\*", file.zip_folder()));
    let dir = if system { WINDOWS_SYSTEM_DIR } else { WINDOWS_USER_DIR };
    let mut v: Vec<String> = Vec::new();
    if system {
        v.extend(WINDOWS_ELEVATED_ENV.map(String::from));
        v.push("try {".into());
        v.extend(windows_admin_folder("$__pitTmp", "partnerit-install").map(|l| format!("  {l}")));
    } else {
        v.extend([
            "$__pitTmp = Join-Path $env:TEMP ('partnerit-install-' + [guid]::NewGuid())".to_string(),
            "try {".into(),
            "  New-Item -ItemType Directory -Path $__pitTmp -ErrorAction Stop | Out-Null".into(),
        ]);
    }
    v.extend([
        format!("  $__pitDir = {dir}"),
        format!("  Copy-Item -LiteralPath (Join-Path '\\\\tsclient\\ai' {name}) -Destination $__pitTmp -ErrorAction Stop"),
        format!("  $__pitZip = Join-Path $__pitTmp {name}"),
        format!("  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $__pitZip).Hash -ne {}) {{ throw 'the SHA-256 of the file does not match' }}", ps_word(sha_upper)),
        "  $__pitExe = Join-Path $__pitDir 'partnerit-core.exe'".into(),
        "  if (Test-Path -LiteralPath $__pitExe) { & $__pitExe stop 2>&1 | Out-Null }".into(),
        // A running program cannot be replaced, and `stop` ends only the core of the account it runs as: elevated through
        // another administrator's name it does not reach the person's, which the worker stops meanwhile
        // (`windows_uac_install`). A core of a third account stays, and the copy below says that the file is in use.
        "  for ($__pitI = 0; $__pitI -lt 60 -and (Test-Path -LiteralPath $__pitExe); $__pitI++) { try { [IO.File]::Open($__pitExe, 'Open', 'ReadWrite', 'None').Close(); break } catch { Start-Sleep -Milliseconds 500 } }".into(),
        "  Expand-Archive -LiteralPath $__pitZip -DestinationPath $__pitTmp -Force -ErrorAction Stop".into(),
        "  New-Item -ItemType Directory -Force -Path $__pitDir -ErrorAction Stop | Out-Null".into(),
        format!("  Copy-Item -Path (Join-Path $__pitTmp {folder}) -Destination $__pitDir -Recurse -Force -ErrorAction Stop"),
        format!("  Set-Content -LiteralPath (Join-Path $__pitDir 'version') -Value {} -Encoding ascii -ErrorAction Stop", ps_word(version)),
        "  'partnerit-install: ok'".into(),
        "} catch { 'partnerit-install: failed ' + $_.Exception.Message } finally { Remove-Item -LiteralPath $__pitTmp -Recurse -Force -ErrorAction SilentlyContinue }".into(),
    ]);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn system(manager: Option<&str>, has: &[&str]) -> System {
        System {
            kernel: "Linux".into(),
            arch: "x86_64".into(),
            os_id: Some("debian".into()),
            os_like: vec![],
            os_version: Some("12".into()),
            os_name: Some("Debian GNU/Linux 12 (bookworm)".into()),
            package_manager: manager.map(str::to_string),
            tools: has.iter().map(|s| s.to_string()).collect(),
            glibc: Some("2.36".into()),
            privilege: "sudo_password".into(),
            internet: Some(true),
            core: None,
            core_package: None,
            core_path: None,
            core_scope: None,
            core_recorded: None,
            core_protocol: None,
            account: Some("op".into()),
        }
    }

    fn kinds(s: &Steps) -> Vec<&'static str> {
        s.steps.iter().map(|s| s.kind).collect()
    }

    fn all(s: &Steps) -> String {
        s.steps.iter().flat_map(|s| s.commands.iter().cloned().chain(s.condition.clone())).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn versions_are_three_numbers_only() {
        assert!(valid_version("0.2.2"));
        for bad in ["0.2", "0.2.2-rc.1", "v0.2.2", "0.2.2; rm -rf /", "", "1..2", "0.2.2.1"] {
            assert!(!valid_version(bad), "{bad}");
        }
    }

    #[test]
    fn quoting_keeps_any_word_one_word() {
        assert_eq!(sq("plain"), "'plain'");
        assert_eq!(sq("it's"), "'it'\\''s'");
        assert_eq!(sq("$(x) `y` \"z\""), "'$(x) `y` \"z\"'");
        assert_eq!(ps_quote("O'Brien").unwrap(), "'O''Brien'");
        assert_eq!(ps_quote("C:\\Users\\Żółć \u{201c}x\u{201d}").unwrap(), "'C:\\Users\\Żółć \u{201c}x\u{201d}'");
        for c in ['\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}', '\n', '\r', '\0', '\u{85}', '\u{2028}'] {
            assert!(ps_quote(&format!("a{c}; b")).unwrap_err().contains("U+"), "{c:?}");
            assert!(ps_word(&format!("a{c}; b")).starts_with("$(throw "), "{c:?}");
        }
        // Run the quoted word through a real shell: it comes back unchanged. Windows has no `sh`; the word is for one of Linux.
        #[cfg(unix)]
        for w in ["a b", "it's", "$HOME", "`id`", "x\"y", "back\\slash", "new\nline"] {
            let out = std::process::Command::new("sh").arg("-c").arg(format!("printf %s {}", sq(w))).output().unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), w);
        }
    }

    #[test]
    fn the_release_files_have_the_published_names() {
        assert_eq!(ReleaseFile::linux(Format::Deb, "0.2.2", "x86_64").unwrap().name, "partnerit-core_0.2.2_amd64.deb");
        assert_eq!(ReleaseFile::linux(Format::Deb, "0.2.2", "aarch64").unwrap().sums_name, "SHA256SUMS-linux-arm64");
        assert_eq!(ReleaseFile::linux(Format::Rpm, "0.2.2", "x86_64").unwrap().name, "partnerit-core-0.2.2-1.x86_64.rpm");
        let arch = ReleaseFile::linux(Format::Arch, "0.2.2", "aarch64").unwrap();
        assert_eq!(arch.name, "partnerit-core-0.2.2-1-aarch64.pkg.tar.zst");
        assert_eq!(arch.url, "https://github.com/PartnerIT-pl/partnerit/releases/download/v0.2.2/partnerit-core-0.2.2-1-aarch64.pkg.tar.zst");
        assert_eq!(ReleaseFile::windows("0.2.2").name, "partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip");
        assert_eq!(ReleaseFile::windows("0.2.2").zip_folder(), "partnerit-core-v0.2.2-x86_64-pc-windows-msvc");
        assert!(ReleaseFile::linux(Format::Deb, "0.2.2", "armv7l").is_none());
    }

    #[test]
    fn debian_online_uses_the_apt_repository_with_the_version_pinned_and_the_release_file_as_fallback() {
        let s = system(Some("apt"), &["dpkg", "sudo", "bash"]);
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        assert_eq!(p.route, Route::Repository);
        assert_eq!(kinds(&p), ["prerequisites", "repository", "install", "release_file", "verify"], "a fresh Debian has no curl");
        let c = all(&p);
        let r = &p.steps[1].commands;
        let at = |part: &str| r.iter().position(|c| c.contains(part)).unwrap_or_else(|| panic!("{part}: {r:?}"));
        assert!(!r.concat().contains("partnerit-release.deb"), "never the bare file: {r:?}");
        assert!(r[at("printf 'deb ")].contains("[signed-by=%s] %s apt/") && r[at("printf 'deb ")].contains("\"$PWD/partnerit.gpg.asc\" 'https://github.com/PartnerIT-pl/partnerit/releases/download/'"), "{r:?}");
        let own: Vec<_> = r.iter().filter(|c| c.contains("$pit_apt/lists")).collect();
        assert!(own.len() == 2 && own[0].ends_with(" update") && own[1].ends_with(" download partnerit-release"), "{r:?}");
        for c in own {
            assert!(["Dir::Etc::SourceParts=/dev/null", "Dir::Etc::SourceList=\"$pit_apt/partnerit.list\"", "-o APT::Default-Release= ", "Dir::Etc::Preferences=/dev/null", "Dir::Etc::PreferencesParts=/dev/null"].iter().all(|o| c.contains(o)), "{c}");
        }
        // The package's name is a pattern: the folder holds only what apt downloaded.
        assert!(at("pit_apt=$PWD") < at("mkdir release && cd release || exit 1") && at("mkdir release && cd release || exit 1") < at(" download partnerit-release"), "{r:?}");
        assert!(at("BEGIN PGP PUBLIC KEY") < at(" download partnerit-release") && at(" download partnerit-release") < at("install -y ./partnerit-release_"), "{r:?}");
        assert!(!c.contains("curl -fsSL 'https://partnerit-pl"), "the key is not fetched");
        assert!(c.contains("apt-get install -y 'partnerit-core=0.2.2'"));
        assert!(c.contains("apt-cache show 'partnerit-core=0.2.2'"));
        assert!(c.contains("[ \"$(dpkg-query -W -f='${Version}' partnerit-core 2>/dev/null)\" != '0.2.2' ]"), "{c}");
        assert!(c.contains("awk -v f='partnerit-core_0.2.2_amd64.deb'"));
        assert_eq!(p.steps[3].condition.as_deref(), Some(not_installed(Format::Deb, "0.2.2").as_str()), "the release file only when the repository did not install the version");
        assert_eq!(p.routes, [Route::Repository, Route::ReleaseDownload, Route::WindowFile]);
    }

    /// The computer's own download is checked against the hash the window verified, or, when the window has none, against
    /// a checksum file whose signature the computer checks first; never against a bare checksum file.
    #[test]
    fn a_release_file_the_computer_downloads_is_checked_against_signed_checksums() {
        let sha = "ab".repeat(32);
        let step = |s: &System, inputs: Inputs| {
            let p = plan(Target::Ssh(s), "0.2.2", &inputs);
            p.steps.iter().find(|s| s.kind == "release_file").unwrap_or_else(|| panic!("{:?}", kinds(&p))).commands.clone()
        };
        let root = system(Some("apt"), &["dpkg", "dpkg-deb", "curl", "sha256sum", "sudo"]);
        for (route, install) in [(Route::Repository, Install::System), (Route::ReleaseDownload, Install::System), (Route::ReleaseDownload, Install::User)] {
            let inputs = |sha: Option<String>| Inputs { route: Some(route), install: Some(install), window_online: sha.is_some(), sha256: sha };
            let c = step(&root, inputs(Some(sha.clone())));
            assert_eq!(c[1], format!("printf '%s  %s\\n' '{sha}' 'partnerit-core_0.2.2_amd64.deb' | sha256sum -c -"), "{route:?} {install:?}");
            assert!(!c.concat().contains("SHA256SUMS"), "nothing of the computer's checksum file is used: {c:?}");
            let c = step(&root, inputs(None));
            assert!(c[2].contains("/v0.2.2/SHA256SUMS-linux.asc'"), "{c:?}");
            assert!(c[3].contains("gpgv ") && c[3].contains(KEY_FINGERPRINT) && c[3].ends_with(" || exit 1"), "{c:?}");
            assert!(c[4].contains("sha256sum -c -"), "the checksums only after the signature: {c:?}");
        }
        let wget = system(Some("apt"), &["dpkg", "wget", "sha256sum", "sudo"]);
        let c = step(&wget, Inputs { route: Some(Route::ReleaseDownload), ..Inputs::default() });
        assert!(c[3].contains("wget -q -O partnerit.gpg.asc 'https://") && !c.concat().contains("curl"), "{c:?}");
    }

    #[test]
    fn fedora_online_uses_the_dnf_repository() {
        let mut s = system(Some("dnf"), &["rpm", "curl", "sudo"]);
        s.os_id = Some("fedora".into());
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs { window_online: true, ..Inputs::default() });
        assert_eq!(kinds(&p), ["repository", "install", "release_file", "verify"]);
        let c = all(&p);
        let r = &p.steps[0].commands;
        assert_eq!(r[0], "curl -fsSLO 'https://partnerit-pl.github.io/partnerit/partnerit-release.rpm'");
        assert!(r[1].contains("BEGIN PGP PUBLIC KEY") && r[1].ends_with(">partnerit.gpg.asc"), "the compiled-in key: {r:?}");
        assert!(r[2].contains("--checksig partnerit-release.rpm") && r[2].ends_with(" || exit 1"), "{r:?}");
        assert_eq!(r[3], "dnf install -y ./partnerit-release.rpm");
        assert!(c.contains("dnf install -y 'partnerit-core-0.2.2'"));
        assert!(c.contains("dnf -y makecache") && c.contains("dnf -y -q repoquery 'partnerit-core-0.2.2'"), "the metadata key is accepted before the query");
        assert!(c.contains("dnf install -y './partnerit-core-0.2.2-1.x86_64.rpm'"));
        assert_eq!(p.routes, [Route::Repository, Route::ReleaseDownload, Route::WindowDownload, Route::WindowFile]);
    }

    #[test]
    fn arch_online_adds_the_key_and_the_pacman_entry_and_upgrades() {
        let s = system(Some("pacman"), &["curl", "sudo"]);
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        assert_eq!(kinds(&p), ["keyring", "key", "repository", "upgrade", "install", "release_file", "verify"]);
        let c = all(&p);
        assert!(c.contains("pacman-key --lsign-key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3"));
        assert!(c.contains("Server = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch"));
        assert!(c.contains("grep -Eq '^Version +: 0\\.2\\.2-'"));
        assert!(c.contains("pacman -U --noconfirm './partnerit-core-0.2.2-1-x86_64.pkg.tar.zst'"));
    }

    #[test]
    fn an_offline_computer_gets_the_window_s_file_and_offline_tools() {
        let mut s = system(Some("apt"), &["dpkg", "curl", "sudo"]);
        s.internet = Some(false);
        let online = plan(Target::Ssh(&s), "0.2.2", &Inputs { window_online: true, sha256: Some("ab".repeat(32)), ..Inputs::default() });
        assert_eq!(online.route, Route::WindowDownload);
        assert_eq!(kinds(&online), ["download", "receive", "install_file", "verify"]);
        assert_eq!(online.steps[0].place, Place::Window);
        let c = all(&online);
        assert!(c.contains("dpkg -i './partnerit-core_0.2.2_amd64.deb'"), "no apt on an offline computer: {c}");
        assert!(c.contains(&format!("printf '%s  %s\\n' '{}' 'partnerit-core_0.2.2_amd64.deb' | sha256sum -c -", "ab".repeat(32))));
        let offline = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        assert_eq!(offline.route, Route::WindowFile, "neither side online: the person's file");
        assert_eq!(kinds(&offline), ["pick_file", "receive", "install_file", "verify"]);
        let mut f = system(Some("dnf"), &["rpm", "curl"]);
        f.internet = Some(false);
        assert!(all(&plan(Target::Ssh(&f), "0.2.2", &Inputs::default())).contains("rpm -Uvh './partnerit-core-0.2.2-1.x86_64.rpm'"));
    }

    #[test]
    fn another_linux_downloads_the_release_file_or_gets_instructions() {
        let s = system(Some("zypper"), &["rpm", "curl"]);
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        assert_eq!(p.route, Route::ReleaseDownload);
        assert!(all(&p).contains("rpm -Uvh './partnerit-core-0.2.2-1.x86_64.rpm'"));
        let alpine = System { glibc: None, ..system(Some("apk"), &["curl"]) };
        assert_eq!(plan(Target::Ssh(&alpine), "0.2.2", &Inputs::default()).instructions.unwrap().reason, "unsupported_system");
        let old = System { glibc: Some("2.31".into()), ..system(Some("apt"), &["curl"]) };
        assert_eq!(plan(Target::Ssh(&old), "0.2.2", &Inputs::default()).instructions.unwrap().reason, "glibc_too_old");
        let arm32 = System { arch: "armv7l".into(), ..system(Some("apt"), &["curl"]) };
        assert_eq!(plan(Target::Ssh(&arm32), "0.2.2", &Inputs::default()).instructions.unwrap().reason, "unsupported_architecture");
        let nosudo = System { privilege: "no_sudo".into(), ..system(Some("apt"), &["curl"]) };
        assert_eq!(plan(Target::Ssh(&nosudo), "0.2.2", &Inputs::default()).question.unwrap().kind, "elevation", "no root: a question, not instructions");
        let mac = System { kernel: "Darwin".into(), ..system(None, &["curl"]) };
        assert_eq!(plan(Target::Ssh(&mac), "0.2.2", &Inputs::default()).route, Route::Instructions);
    }

    #[test]
    fn a_core_of_another_version_is_stopped_after_the_installation() {
        let s = System { core: Some("partnerit-core 0.1.0".into()), core_package: Some("0.2.1".into()), ..system(Some("apt"), &["curl"]) };
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        assert_eq!(&kinds(&p)[kinds(&p).len() - 2..], ["stop_old_core", "verify"]);
    }

    #[test]
    fn a_chosen_route_is_taken_only_when_it_is_offered() {
        let s = system(Some("apt"), &["curl"]);
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs { route: Some(Route::WindowFile), ..Inputs::default() });
        assert_eq!(p.route, Route::WindowFile);
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs { route: Some(Route::WindowDownload), ..Inputs::default() });
        assert_eq!(p.route, Route::Repository, "the window is offline: its download is not offered");
    }

    #[test]
    fn windows_gets_the_zip_through_the_drive_into_the_per_account_folder() {
        let p = plan(Target::Windows(None), "0.2.2", &Inputs { window_online: true, sha256: Some("1f".repeat(32)), ..Inputs::default() });
        assert_eq!(p.route, Route::WindowDownload);
        assert_eq!(kinds(&p), ["download", "install_file", "verify"]);
        let c = all(&p);
        assert!(c.contains("Join-Path '\\\\tsclient\\ai' 'partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip'"), "{c}");
        assert!(c.contains(&"1F".repeat(32)), "Get-FileHash gives upper-case hex");
        assert!(c.contains("'partnerit-core-v0.2.2-x86_64-pc-windows-msvc\\*'"));
        assert!(c.contains("Programs\\PartnerIT"));
        assert_eq!(plan(Target::Windows(None), "0.2.2", &Inputs::default()).route, Route::WindowFile);
        assert!(c.contains("Set-Content -LiteralPath (Join-Path $__pitDir 'version') -Value '0.2.2'"), "the version is recorded beside the core");
        assert_eq!(p.install, Some(Install::User), "without the logon's facts: per account, as in part 1");
    }

    fn with(s: System, f: impl FnOnce(&mut System)) -> System {
        let mut s = s;
        f(&mut s);
        s
    }

    /// No administrator rights: the plan asks and has no steps; it never picks an elevated way by itself.
    #[test]
    fn an_account_without_rights_gets_the_question_not_a_route() {
        let s = with(system(Some("apt"), &["dpkg", "dpkg-deb", "curl", "sha256sum", "su", "script"]), |s| s.privilege = "no_sudo".into());
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        let q = p.question.clone().expect("a question");
        assert_eq!((q.kind, q.admin), ("elevation", "no"));
        assert_eq!(q.installs, [Install::User, Install::ElevatedLogin, Install::ElevatedSu]);
        assert!(p.steps.is_empty() && p.install.is_none() && p.instructions.is_none());
        // sudo is there but the account is in no administrators' group: sudo as this account is one more choice.
        let unknown = with(s.clone(), |s| s.privilege = "sudo_unknown".into());
        let q = plan(Target::Ssh(&unknown), "0.2.2", &Inputs::default()).question.unwrap();
        assert_eq!((q.admin, q.installs.as_slice()), ("unknown", [Install::User, Install::ElevatedSudo, Install::ElevatedLogin, Install::ElevatedSu].as_slice()));
        // No `su` or no `script`: no `su` choice; no extraction tool: no per-user choice.
        let bare = with(system(Some("apt"), &["dpkg", "curl"]), |s| s.privilege = "no_sudo".into());
        assert_eq!(plan(Target::Ssh(&bare), "0.2.2", &Inputs::default()).question.unwrap().installs, [Install::ElevatedLogin]);
        // An install that is not offered is not taken: the question stays.
        assert!(plan(Target::Ssh(&bare), "0.2.2", &Inputs { install: Some(Install::User), ..Inputs::default() }).question.is_some());
        // An administrator is not asked.
        let admin = system(Some("apt"), &["dpkg", "dpkg-deb", "curl"]);
        let p = plan(Target::Ssh(&admin), "0.2.2", &Inputs::default());
        assert_eq!((p.install, p.question.is_none()), (Some(Install::System), true));
        assert_eq!(p.installs, [Install::System, Install::User]);
    }

    /// A per-user installation on each family: the package extracted without root with the tools the computer has,
    /// the programs into `~/.local/bin`, the private files into `~/.local/lib/partnerit-core`, the version recorded; no
    /// step runs as root; the check looks where the link looks.
    #[test]
    fn a_per_user_installation_extracts_the_package_into_the_home() {
        let user = Inputs { install: Some(Install::User), window_online: true, sha256: Some("ab".repeat(32)), ..Inputs::default() };
        let cases: [(System, &str, &str); 5] = [
            (system(Some("apt"), &["dpkg", "dpkg-deb", "sha256sum"]), "dpkg-deb -x './partnerit-core_0.2.2_amd64.deb' x", "window_download"),
            (system(Some("dnf"), &["rpm", "rpm2cpio", "cpio", "curl", "sha256sum"]), "rpm2cpio './partnerit-core-0.2.2-1.x86_64.rpm' | (cd x && cpio -idm --quiet)", "release_download"),
            (system(Some("dnf"), &["rpm", "rpm2archive", "tar", "curl", "sha256sum"]), "rpm2archive - < './partnerit-core-0.2.2-1.x86_64.rpm' | tar -xzf - -C x", "release_download"),
            (system(Some("pacman"), &["bsdtar", "curl", "sha256sum"]), "bsdtar -xf './partnerit-core-0.2.2-1-x86_64.pkg.tar.zst' -C x", "release_download"),
            (system(Some("pacman"), &["tar", "zstd", "wget", "sha256sum"]), "zstd -dc './partnerit-core-0.2.2-1-x86_64.pkg.tar.zst' | tar -xf - -C x", "release_download"),
        ];
        for (s, extract, route) in cases {
            let s = with(s, |s| s.privilege = "no_sudo".into());
            let p = plan(Target::Ssh(&s), "0.2.2", &user);
            assert_eq!((p.install, serde_json::to_value(p.route).unwrap()), (Some(Install::User), serde_json::json!(route)), "{extract}");
            assert!(p.steps.iter().all(|st| st.place != Place::RemoteRoot), "nothing as root: {:?}", kinds(&p));
            let c = all(&p);
            assert!(c.contains(extract), "{c}");
            assert!(c.contains("cp -R x/usr/lib/partnerit-core \"$HOME/.local/lib/partnerit-core.new\""), "{c}");
            assert!(c.contains("printf '%s\\n' '0.2.2' > \"$HOME/.local/lib/partnerit-core.new/version\""));
            assert!(c.contains("mv -f \"$HOME/.local/bin/.$n.new\" \"$HOME/.local/bin/$n\""));
            assert!(!c.contains("apt-get") && !c.contains("dnf ") && !c.contains("pacman "), "no package manager: {c}");
            let verify = p.steps.last().unwrap();
            assert_eq!(verify.kind, "verify");
            assert!(verify.commands[0] == core_search() && verify.commands.iter().any(|l| l.contains("\"$HOME/.local/bin/partnerit-core\" --version")));
            assert!(verify.commands.iter().any(|l| l.contains("cat \"$HOME/.local/lib/partnerit-core/version\"")));
        }
        // Without a downloader the computer's own download is not offered; the window's is.
        let s = with(system(Some("apt"), &["dpkg", "dpkg-deb", "sha256sum"]), |s| s.privilege = "no_sudo".into());
        let p = plan(Target::Ssh(&s), "0.2.2", &user);
        assert_eq!(p.routes, [Route::WindowDownload, Route::WindowFile]);
        assert_eq!(kinds(&p), ["download", "receive", "install_user", "verify"]);
        assert_eq!(p.steps[1].place, Place::Remote, "the account receives the file itself");
        assert!(p.steps[1].commands[0].starts_with("cat <&3 > "));
    }

    /// A core installed for the account alone is updated the same way without asking, also for an administrator.
    #[test]
    fn a_per_user_core_is_updated_per_user() {
        let s = with(system(Some("apt"), &["dpkg", "dpkg-deb", "curl", "sha256sum"]), |s| {
            s.privilege = "no_sudo".into();
            s.core = Some("partnerit-core 0.1.0".into());
            s.core_path = Some("/home/op/.local/bin/partnerit-core".into());
            s.core_scope = Some("user".into());
            s.core_recorded = Some("0.2.1".into());
            s.core_package = Some("9.9.9".into());
        });
        assert_eq!(s.core_version(), Some("0.2.1"), "the recorded version, not the package's: the package is another file");
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
        assert_eq!((p.install, p.question.is_none()), (Some(Install::User), true));
        assert_eq!(&kinds(&p)[kinds(&p).len() - 2..], ["stop_old_core", "verify"]);
        assert!(p.steps[p.steps.len() - 2].commands[1].contains("\"$c\" stop"), "the old core found as the link finds it");
        let admin = with(s, |s| s.privilege = "sudo_password".into());
        assert_eq!(plan(Target::Ssh(&admin), "0.2.2", &Inputs::default()).install, Some(Install::User));
    }

    /// job-p4gc: the old core of the person who logged in is stopped also when an administrator's login installs: by
    /// root, as that account, with the package's program. An account name that could not be one stops nothing.
    #[test]
    fn a_second_login_stops_the_person_s_old_core_as_the_person() {
        let old = with(system(Some("apt"), &["dpkg", "curl", "sha256sum"]), |s| {
            s.privilege = "sudo_unknown".into();
            s.core = Some("partnerit-core 0.2.1".into());
            s.core_package = Some("0.2.1".into());
            s.core_scope = Some("system".into());
        });
        let inputs = Inputs { install: Some(Install::ElevatedLogin), window_online: true, ..Inputs::default() };
        let p = plan(Target::Ssh(&old), "0.2.2", &inputs);
        assert_eq!(&kinds(&p)[kinds(&p).len() - 2..], ["stop_old_core", "verify"]);
        let stop = &p.steps[p.steps.len() - 2];
        assert_eq!((stop.place, stop.commands.as_slice()), (Place::RemoteRoot, &["runuser -u 'op' -- /usr/bin/partnerit-core stop || true".to_string()][..]));
        let same = plan(Target::Ssh(&old), "0.2.1", &inputs);
        assert!(!kinds(&same).contains(&"stop_old_core"), "the same version: nothing to stop");
        for bad in [None, Some("a b".to_string()), Some("-x".to_string())] {
            let s = with(old.clone(), |s| s.account = bad.clone());
            assert!(!kinds(&plan(Target::Ssh(&s), "0.2.2", &inputs)).contains(&"stop_old_core"), "{bad:?}");
        }
    }

    /// job-p4gc, Windows: an administrator's logon cannot stop the person's core; the person's connection does, before
    /// the administrator logs on.
    #[test]
    fn a_windows_second_login_stops_the_person_s_old_core_before_the_copy() {
        let core = |scope: &str, version: &str| WindowsCore { scope: scope.into(), path: format!("C:\\Users\\O'Brien\\{scope}\\partnerit-core.exe"), recorded: None, reports: Some(format!("partnerit-core {version}")), protocol: Some(partnerit_link::Protocols::OURS) };
        let facts = WindowsFacts { cores: vec![core("user", "0.2.1")], uac: Some(true), ..WindowsFacts::default() };
        let inputs = Inputs { install: Some(Install::ElevatedLogin), window_online: true, ..Inputs::default() };
        let p = plan(Target::Windows(Some(&facts)), "0.2.2", &inputs);
        assert_eq!(kinds(&p), ["download", "stop_old_core", "check_elevation", "install_file", "verify"]);
        assert_eq!(p.steps[1].commands[0], "$__pitOld = 'C:\\Users\\O''Brien\\user\\partnerit-core.exe'");
        let script = p.steps[1].commands.join("\n");
        assert!(script.contains("@(& $__pitOld stop 2>&1 | ForEach-Object { \"$_\" })"), "the error stream as plain text: {script}");
        assert!(script.contains("if ($LASTEXITCODE -eq 0) { 'partnerit-stop: ok' } else { 'partnerit-stop: failed '"), "{script}");
        assert!(script.ends_with("} else { 'partnerit-stop: ok' }"), "no program there: nothing to stop: {script}");
        assert!(!kinds(&plan(Target::Windows(Some(&facts)), "0.2.1", &inputs)).contains(&"stop_old_core"));
    }

    /// job-grsi: of the cores at the two places, the newest the window can link with is the one the facts name; the
    /// worker's job and the check choose the same way on the computer.
    #[test]
    fn the_windows_core_that_runs_is_the_newest_the_window_can_link_with() {
        let core = |scope: &str, version: &str, protocol: Option<partnerit_link::Protocols>| WindowsCore { scope: scope.into(), path: format!("C:\\{scope}"), recorded: None, reports: Some(format!("partnerit-core {version}")), protocol };
        let ours = Some(partnerit_link::Protocols::OURS);
        let newer = Some(partnerit_link::Protocols { current: partnerit_link::PROTOCOL + 1, oldest: partnerit_link::PROTOCOL + 1 });
        let found = |a: WindowsCore, b: WindowsCore| WindowsFacts { cores: vec![a, b], ..WindowsFacts::default() }.found().unwrap().scope.clone();
        assert_eq!(found(core("user", "0.3.9", ours), core("system", "0.3.10", ours)), "system");
        assert_eq!(found(core("user", "0.4.0", ours), core("system", "0.3.10", ours)), "user");
        assert_eq!(found(core("user", "0.3.1", ours), core("system", "0.3.1", ours)), "user", "equal: per-user first");
        assert_eq!(found(core("user", "9.0.0", newer), core("system", "0.3.1", ours)), "system");
        assert_eq!(found(core("user", "9.0.0", None), core("system", "0.3.1", ours)), "system");
        let find = windows_find_core().join("\n");
        assert!(find.contains(&format!("[int]$Matches[1] -ge {} -and [int]$Matches[2] -le {}", partnerit_link::MIN_PROTOCOL, partnerit_link::PROTOCOL)), "{find}");
        assert!(windows_verify(WINDOWS_SYSTEM_DIR).join("\n").starts_with(&find), "the check sees what the worker runs");
    }

    /// The elevated installs: the same root steps as the account's own rights; `su` receives the file as the account by
    /// its size and root checks it again; a second login stops the person's core as the person.
    #[test]
    fn the_elevated_installs_run_the_system_steps() {
        let s = with(system(Some("apt"), &["dpkg", "curl", "sha256sum", "su", "script"]), |s| {
            s.privilege = "no_sudo".into();
            s.internet = Some(false);
            s.core = Some("partnerit-core 0.1.0".into());
            s.core_package = Some("0.2.1".into());
        });
        let su = plan(Target::Ssh(&s), "0.2.2", &Inputs { install: Some(Install::ElevatedSu), window_online: true, sha256: Some("cd".repeat(32)), ..Inputs::default() });
        assert_eq!(kinds(&su), ["download", "receive", "install_file", "stop_old_core", "verify"]);
        assert_eq!((su.steps[1].place, su.steps[2].place), (Place::Remote, Place::RemoteRoot));
        assert_eq!(su.steps[1].commands[0], "head -c \"$PIT_SIZE\" <&3 > 'partnerit-core_0.2.2_amd64.deb'");
        assert_eq!(su.steps[2].commands[0], check_sha(&"cd".repeat(32), "partnerit-core_0.2.2_amd64.deb"), "root checks its copy");
        assert!(su.steps[4].commands.iter().any(|l| l == "/usr/bin/partnerit-core --version"));
        let login = plan(Target::Ssh(&s), "0.2.2", &Inputs { install: Some(Install::ElevatedLogin), window_online: true, ..Inputs::default() });
        assert_eq!(kinds(&login), ["download", "receive", "install_file", "stop_old_core", "verify"]);
        assert_eq!(login.steps[1].place, Place::RemoteRoot);
        let online = with(s.clone(), |s| s.internet = Some(true));
        let repo = plan(Target::Ssh(&online), "0.2.2", &Inputs { install: Some(Install::ElevatedSu), ..Inputs::default() });
        assert_eq!(repo.route, Route::Repository);
        assert!(repo.steps.iter().filter(|st| st.kind != "verify" && st.kind != "stop_old_core").all(|st| st.place == Place::RemoteRoot));
    }

    #[test]
    fn windows_asks_a_non_administrator_and_installs_for_all_users_only_elevated() {
        let core = |scope: &str| WindowsCore { scope: scope.into(), path: format!("C:\\{scope}\\partnerit-core.exe"), recorded: Some("0.2.1".into()), reports: None, protocol: None };
        let standard = WindowsFacts { admin: false, ..WindowsFacts::default() };
        let p = plan(Target::Windows(Some(&standard)), "0.2.2", &Inputs::default());
        let q = p.question.unwrap();
        assert_eq!((q.admin, q.installs.as_slice()), ("no", [Install::ElevatedUac, Install::User, Install::ElevatedLogin].as_slice()), "UAC first, the person's own account kept");
        assert!(p.steps.is_empty());
        let with_user_core = WindowsFacts { cores: vec![core("user")], ..standard.clone() };
        assert_eq!(plan(Target::Windows(Some(&with_user_core)), "0.2.2", &Inputs::default()).install, Some(Install::User), "the per-account core is updated per account");
        let login = plan(Target::Windows(Some(&standard)), "0.2.2", &Inputs { install: Some(Install::ElevatedLogin), window_online: true, ..Inputs::default() });
        assert_eq!(kinds(&login), ["download", "check_elevation", "install_file", "verify"]);
        let c = all(&login);
        assert!(c.contains("$__pitDir = (Join-Path $env:ProgramFiles 'PartnerIT')"), "{c}");
        assert!(!c.contains("$env:TEMP") && c.contains("$env:PSModulePath = \"$PSHOME\\Modules\""), "an administrator's logon works in the administrators' folder too: {c}");
        assert!(all(&plan(Target::Windows(Some(&with_user_core)), "0.2.2", &Inputs::default())).contains("$__pitTmp = Join-Path $env:TEMP"), "the account's own installation in its own folder");
        assert!(c.contains("'S-1-16-12288'") && c.contains("whoami /groups /fo csv /nh"), "elevation is read from the SIDs");
        let elevated = WindowsFacts { admin: true, elevated: true, cores: vec![core("system")], ..WindowsFacts::default() };
        let p = plan(Target::Windows(Some(&elevated)), "0.2.2", &Inputs::default());
        assert_eq!((p.install, p.installs.as_slice()), (Some(Install::System), [Install::User, Install::System].as_slice()));
        // An administrator under UAC is asked too (job-1q6w): the window never takes elevation, nor gives it up, by itself.
        let filtered = WindowsFacts { admin: true, elevated: false, uac: Some(true), ..WindowsFacts::default() };
        let p = plan(Target::Windows(Some(&filtered)), "0.2.2", &Inputs::default());
        let q = p.question.expect("a question");
        assert_eq!((p.install, q.admin, q.installs.as_slice()), (None, "yes", [Install::ElevatedUac, Install::User, Install::ElevatedLogin].as_slice()));
        assert_eq!(plan(Target::Windows(Some(&filtered)), "0.2.2", &Inputs { install: Some(Install::User), ..Inputs::default() }).install, Some(Install::User));
        // Without UAC there is no prompt to answer: not offered.
        let no_uac = WindowsFacts { uac: Some(false), ..standard.clone() };
        assert_eq!(plan(Target::Windows(Some(&no_uac)), "0.2.2", &Inputs::default()).question.unwrap().installs, [Install::User, Install::ElevatedLogin]);
        assert_eq!(plan(Target::Windows(Some(&no_uac)), "0.2.2", &Inputs { install: Some(Install::ElevatedUac), ..Inputs::default() }).install, None, "not offered, not taken");
        assert_eq!((uac_prompt(Some(&filtered)), uac_prompt(Some(&standard)), uac_prompt(None)), (Some("consent"), Some("credentials"), None));
        // The policy "elevate without prompting" concerns administrators only.
        let quiet = |f: &WindowsFacts| WindowsFacts { consent_admin: Some(0), ..f.clone() };
        assert_eq!((uac_prompt(Some(&quiet(&filtered))), uac_prompt(Some(&quiet(&standard)))), (Some("silent"), Some("credentials")));
        assert_eq!(Install::parse("elevated_uac"), Some(Install::ElevatedUac));
        assert_eq!(serde_json::to_value(Install::ElevatedUac).unwrap(), "elevated_uac");
    }

    /// `elevated_uac` (job-1q6w): one job that the worker starts elevated through the UAC prompt; the elevated script
    /// travels in the command line, reads the file from the window's drive, checks it in its own folder, installs for
    /// all users and refuses after its deadline. The worker's own lines tell the answer.
    #[test]
    fn windows_elevates_through_the_uac_prompt_in_one_job() {
        let standard = WindowsFacts { admin: false, uac: Some(true), ..WindowsFacts::default() };
        let p = plan(Target::Windows(Some(&standard)), "0.2.2", &Inputs { install: Some(Install::ElevatedUac), window_online: true, sha256: Some("ab".repeat(32)), ..Inputs::default() });
        assert_eq!((p.install, p.question.is_none()), (Some(Install::ElevatedUac), true));
        assert_eq!(kinds(&p), ["download", "uac_install", "verify"], "no check_elevation: the session is not elevated");
        let job = p.steps[1].commands.clone();
        let c = job.join("\n");
        assert!(c.contains("$__pitInfo.Verb = 'runas'") && c.contains("[System.Diagnostics.Process]::Start($__pitInfo)"), "{c}");
        assert!(c.contains("-EncodedCommand ' + $__pitEncoded"), "the elevated script is in the command line, not a file");
        assert!(!c.contains("-Credential") && !c.to_ascii_lowercase().contains("password"), "no password passes through the job");
        // The elevated script is the here-string between `@'` and `'@`: nothing in it ends it early.
        let open = job.iter().position(|l| l == "$__pitElevated = @'").unwrap();
        let close = job.iter().position(|l| l == "'@").unwrap();
        let elevated = &job[open + 1..close];
        assert!(elevated.iter().all(|l| !l.starts_with("'@")));
        let e = elevated.join("\n");
        assert!(e.starts_with("if ([DateTime]::UtcNow.Ticks -gt __PIT_DEADLINE__) { exit 3 }"), "the deadline comes first: {e}");
        assert!(e.contains("$__pitDir = (Join-Path $env:ProgramFiles 'PartnerIT')"), "for all users");
        assert!(e.contains("Join-Path '\\\\tsclient\\ai' 'partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip'"), "the file from the window's drive");
        // Nothing before PowerShell's own module path needs a module, and the file is checked, extracted and installed in
        // a folder of the administrators, never in the account's.
        let at = |w: &str| e.find(w).unwrap_or_else(|| panic!("{w}: {e}"));
        assert!(elevated[2].trim() == "$env:PSModulePath = \"$PSHOME\\Modules\"" && elevated[3].trim() == "$env:ProgramFiles = [Environment]::GetFolderPath('ProgramFiles')", "{e}");
        assert!(!e.contains("$env:TEMP") && !e.contains("$env:TMP") && !e.contains("GetTempPath"), "{e}");
        assert!(at("SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')") < at("[IO.Directory]::CreateDirectory($__pitTmp, $__pitAcl)"));
        assert!(at("$__pitTmp = $env:ProgramFiles + '\\partnerit-install-'") < at("CreateDirectory($__pitTmp") && at("CreateDirectory($__pitTmp") < at("Copy-Item -LiteralPath"), "{e}");
        assert!(e.contains(&"AB".repeat(32)), "checked in the elevated job's own folder");
        assert!(e.contains("Set-Content -LiteralPath '\\\\tsclient\\ai\\uac-result'"));
        assert!(c.contains(&format!("AddSeconds({UAC_DEADLINE_SECS})")));
        // The person's own running core: stopped by the worker once the prompt was accepted, waited for by the elevated half.
        let worker = job[close..].join("\n");
        assert!(worker.find("'accepted' |").unwrap() < worker.find("& $__pitOld stop").unwrap(), "{worker}");
        assert!(at("& $__pitExe stop") < at("[IO.File]::Open($__pitExe") && at("[IO.File]::Open($__pitExe") < at("Expand-Archive"), "{e}");
        assert!(c.contains("-contains 1223) { 'partnerit-install: failed uac_declined' }"));
        assert!(c.contains("'accepted' | Set-Content -LiteralPath $__pitAccepted") && c.contains("$__pitAccepted = '\\\\tsclient\\ai\\uac-accepted'"));
        assert!(all(&p).contains("$__pitExe = Join-Path (Join-Path $env:ProgramFiles 'PartnerIT') 'partnerit-core.exe'"), "verify looks in Program Files");
        // Without the logon's facts it is offered as well, never taken by itself.
        let none = plan(Target::Windows(None), "0.2.2", &Inputs::default());
        assert_eq!((none.install, none.installs.as_slice()), (Some(Install::User), [Install::User, Install::ElevatedUac, Install::ElevatedLogin].as_slice()));
    }

    #[test]
    fn the_windows_probe_output_becomes_the_facts() {
        let out = "noise\npartnerit-probe: admin=True\npartnerit-probe: elevated=False\npartnerit-probe: uac=1\npartnerit-probe: consent_admin=5\npartnerit-probe: arch=AMD64\n\
                   partnerit-probe: core=user|C:\\Users\\op\\AppData\\Local\\Programs\\PartnerIT\\partnerit-core.exe\npartnerit-probe: recorded=user|0.2.1\npartnerit-probe: reports=user|partnerit-core 0.1.0\npartnerit-probe: protocol=user|partnerit-core protocol 1 min 1\n\
                   partnerit-probe: core=system|C:\\Program Files\\PartnerIT\\partnerit-core.exe\npartnerit-probe: reports=system|partnerit-core 0.1.0\npartnerit-probe: protocol=system|unknown argument \"--protocol\"; see --help\npartnerit-probe: end=1\n";
        let f = parse_windows_probe(out).unwrap();
        assert!(f.admin && !f.elevated);
        assert_eq!((f.uac, f.consent_admin, f.arch.as_str()), (Some(true), Some(5), "AMD64"));
        assert_eq!(f.cores.len(), 2);
        assert_eq!((f.found().unwrap().scope.as_str(), f.found().unwrap().version()), ("user", Some("0.2.1")), "the per-account core is the newest here");
        assert_eq!(f.cores[1].version(), Some("0.1.0"));
        assert_eq!((f.cores[0].protocol, f.cores[1].protocol), (Some(partnerit_link::Protocols { current: 1, oldest: 1 }), None), "a core before v0.2.10 does not know --protocol");
        assert!(parse_windows_probe("partnerit-probe: admin=True\n").is_none(), "cut off");
        assert!(windows_probe().iter().all(|l| !l.contains("Password")), "the probe reads only");
    }
}
