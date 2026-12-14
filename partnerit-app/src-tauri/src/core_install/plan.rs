//! The plans of an installation: which route the window takes for a probed computer, and the visible steps of it,
//! each with the exact commands that run (`core_install`). Pure: no process, no network.

use super::probe::System;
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
    /// The computer downloads the release file of the window's version and installs it.
    ReleaseDownload,
    /// The window downloads the release file and its checksums, checks them and sends the file to the computer.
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
    /// `install`, `release_file`, `download`, `pick_file`, `receive`, `install_file`, `verify`, `stop_old_core`.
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
    /// `login_needed`, `unsupported_system`, `unsupported_architecture`, `glibc_too_old`, `no_root`,
    /// `remote_shell_unsupported`, `no_file`.
    pub reason: &'static str,
    /// What the person could install by hand: the release file and its checksum file, when one exists.
    pub file: Option<ReleaseFile>,
}

/// What the planner knows about the target: a probed Linux computer over SSH, or a Windows account over RDP.
#[derive(Clone, Debug)]
pub enum Target<'a> {
    Ssh(&'a System),
    Windows,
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
}

/// What the planner was told besides the target.
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// The route the person chose; `None`: the window's recommendation.
    pub route: Option<Route>,
    /// Whether the window reached the release (it fetched the checksum file).
    pub window_online: bool,
    /// The SHA-256 the window will check the file against (from the checksum file, or computed from the person's
    /// file), lower-case hex. Shown in the receiving step.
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
    if s.privilege == "no_sudo" {
        return Some(Instructions { reason: "no_root", file: file(format) });
    }
    None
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

/// The release file downloaded on the computer, checked against its checksum file and installed.
fn release_file_step(b: &mut Builder, s: &System, file: &ReleaseFile, kind: &'static str, condition: Option<String>) {
    b.push(kind, Place::RemoteRoot, condition, vec![fetch(s, &file.url), fetch(s, &file.sums_url), check_sums(&file.name, &file.sums_name), install_file(s, file.format, &file.name, true)]);
}

/// The repository route of a computer with apt, dnf or pacman (README, "Installing from the package repositories",
/// "Installing on Arch Linux"), the window's version pinned; when the repository does not have that version, the
/// release file of it.
fn repository(b: &mut Builder, s: &System, file: &ReleaseFile, version: &str) {
    prerequisites(b, s);
    match manager(s) {
        Some("apt") => {
            let release = format!("{PAGES}/partnerit-release.deb");
            b.push("repository", Place::RemoteRoot, None, vec![fetch(s, &release), format!("{APT} install -y ./partnerit-release.deb"), format!("{APT} update")]);
            b.push("install", Place::RemoteRoot, Some(format!("apt-cache show {} >/dev/null 2>&1", sq(&format!("partnerit-core={version}")))), vec![format!("{APT} install -y {}", sq(&format!("partnerit-core={version}")))]);
        }
        Some("dnf") => {
            // `makecache`: the repository's metadata is signed (`repo_gpgcheck=1`), and its key is imported at the first
            // read of it, which asks; `-y` accepts the key the release package installed, and the step's output shows
            // its fingerprint. Without it the condition below stops at that question (found in a Fedora container).
            b.push("repository", Place::RemoteRoot, None, vec![format!("dnf install -y {}", sq(&format!("{PAGES}/partnerit-release.rpm"))), "dnf -y makecache".into()]);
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
    release_file_step(b, s, file, "release_file", Some(not_installed(file.format, version)));
}

/// The steps after the installation, as the account: the old core of another version stops (so the next link starts
/// the new one), the program answers, and the installed package's version is read (`package <version>`).
fn finish(b: &mut Builder, s: &System, format: Format, version: &str) {
    if s.core.is_some() && s.core_package.as_deref() != Some(version) {
        b.push("stop_old_core", Place::Remote, None, vec!["partnerit-core stop || true".into()]);
    }
    b.push("verify", Place::Remote, None, vec!["partnerit-core --version".into(), format!("printf 'package %s\\n' \"$({})\"", package_query(format))]);
}

/// The window's steps that bring the file: the download (with the checksum file) or the person's file.
fn window_steps(b: &mut Builder, route: Route, file: &ReleaseFile) {
    match route {
        Route::WindowDownload => b.push("download", Place::Window, None, vec![format!("download {}", file.url), format!("download {}", file.sums_url), format!("check the SHA-256 of {} against {}", file.name, file.sums_name)]),
        _ => b.push("pick_file", Place::Window, None, vec![format!("the file {} chosen on this computer", file.name)]),
    }
}

/// The plan for `target`, the window's `version`.
pub fn plan(target: Target<'_>, version: &str, inputs: &Inputs) -> Steps {
    let mut b = Builder { steps: Vec::new() };
    let s = match target {
        Target::Windows => return windows(version, inputs),
        Target::Ssh(s) => s,
    };
    if let Some(i) = blocker(s, version) {
        return Steps { route: Route::Instructions, routes: vec![], steps: vec![], file: i.file.clone(), instructions: Some(i) };
    }
    // The blocker checked both: a format and a file.
    let format = format_of(s).expect("checked");
    let file = ReleaseFile::linux(format, version, &s.arch).expect("checked");
    let routes = routes_for(s, inputs);
    let route = inputs.route.filter(|r| routes.contains(r)).unwrap_or(routes[0]);
    match route {
        Route::Repository => repository(&mut b, s, &file, version),
        Route::ReleaseDownload => {
            prerequisites(&mut b, s);
            release_file_step(&mut b, s, &file, "release_file", None);
        }
        Route::WindowDownload | Route::WindowFile => {
            window_steps(&mut b, route, &file);
            let sha = inputs.sha256.clone().unwrap_or_else(|| "<sha256>".into());
            // The file arrives on the standard input of this SSH session (descriptor 3 of the script) once the
            // computer said it is ready; nothing else follows it there.
            b.push("receive", Place::RemoteRoot, None, vec![format!("cat <&3 > {}", sq(&file.name)), format!("printf '%s  %s\\n' {} {} | sha256sum -c -", sq(&sha), sq(&file.name))]);
            b.push("install_file", Place::RemoteRoot, None, vec![install_file(s, format, &file.name, false)]);
        }
        Route::Instructions => {}
    }
    finish(&mut b, s, format, version);
    Steps { route, routes, steps: b.steps, file: Some(file), instructions: None }
}

/// The plan for a Windows account over RDP: the window brings the `.zip` (downloaded or the person's), the worker
/// checks it and extracts it into the per-account folder of the Windows installer.
///
/// Differs from the brief's first order (the computer downloading by itself) on purpose: the RDP probe cannot tell
/// whether the computer reaches the internet before the logon, and the window's file over the connection's drive works
/// for an online and an offline computer alike, in one logon.
fn windows(version: &str, inputs: &Inputs) -> Steps {
    let file = ReleaseFile::windows(version);
    let mut routes = Vec::new();
    if inputs.window_online {
        routes.push(Route::WindowDownload);
    }
    routes.push(Route::WindowFile);
    let route = inputs.route.filter(|r| routes.contains(r)).unwrap_or(routes[0]);
    let mut b = Builder { steps: Vec::new() };
    window_steps(&mut b, route, &file);
    let sha = inputs.sha256.clone().unwrap_or_else(|| "<sha256>".into()).to_ascii_uppercase();
    b.push("install_file", Place::RemoteWindows, None, windows_install(&file, &sha));
    b.push("verify", Place::RemoteWindows, None, vec!["& (Join-Path $env:LOCALAPPDATA 'Programs\\PartnerIT\\partnerit-core.exe') --version".into()]);
    Steps { route, routes, steps: b.steps, file: Some(file), instructions: None }
}

/// A word quoted for PowerShell (single quotes, doubled inside).
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The PowerShell lines that install the `.zip` from the connection's drive: copied to a temporary folder, checked,
/// a running core stopped, extracted into `%LOCALAPPDATA%\Programs\PartnerIT` (the folder of the Windows installer,
/// `packaging/windows/installer.nsi`), the temporary folder removed. The last line says how it went, marked.
fn windows_install(file: &ReleaseFile, sha_upper: &str) -> Vec<String> {
    let name = ps_quote(&file.name);
    let folder = ps_quote(&format!("{}\\*", file.zip_folder()));
    vec![
        "$__pitDir = Join-Path $env:LOCALAPPDATA 'Programs\\PartnerIT'".into(),
        "$__pitTmp = Join-Path $env:TEMP ('partnerit-install-' + [guid]::NewGuid())".into(),
        "try {".into(),
        "  New-Item -ItemType Directory -Path $__pitTmp -ErrorAction Stop | Out-Null".into(),
        format!("  Copy-Item -LiteralPath (Join-Path '\\\\tsclient\\ai' {name}) -Destination $__pitTmp -ErrorAction Stop"),
        format!("  $__pitZip = Join-Path $__pitTmp {name}"),
        format!("  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $__pitZip).Hash -ne {}) {{ throw 'the SHA-256 of the file does not match' }}", ps_quote(sha_upper)),
        "  $__pitExe = Join-Path $__pitDir 'partnerit-core.exe'".into(),
        "  if (Test-Path -LiteralPath $__pitExe) { & $__pitExe stop 2>&1 | Out-Null }".into(),
        "  Expand-Archive -LiteralPath $__pitZip -DestinationPath $__pitTmp -Force -ErrorAction Stop".into(),
        "  New-Item -ItemType Directory -Force -Path $__pitDir -ErrorAction Stop | Out-Null".into(),
        format!("  Copy-Item -Path (Join-Path $__pitTmp {folder}) -Destination $__pitDir -Recurse -Force -ErrorAction Stop"),
        "  'partnerit-install: ok'".into(),
        "} catch { 'partnerit-install: failed ' + $_.Exception.Message } finally { Remove-Item -LiteralPath $__pitTmp -Recurse -Force -ErrorAction SilentlyContinue }".into(),
    ]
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
        assert_eq!(ps_quote("O'Brien"), "'O''Brien'");
        // Run the quoted word through a real shell: it comes back unchanged.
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
        assert!(c.contains("curl -fsSLO 'https://partnerit-pl.github.io/partnerit/partnerit-release.deb'"));
        assert!(c.contains("apt-get install -y 'partnerit-core=0.2.2'"));
        assert!(c.contains("apt-cache show 'partnerit-core=0.2.2'"));
        assert!(c.contains("[ \"$(dpkg-query -W -f='${Version}' partnerit-core 2>/dev/null)\" != '0.2.2' ]"), "{c}");
        assert!(c.contains("awk -v f='partnerit-core_0.2.2_amd64.deb'"));
        assert_eq!(p.steps[3].condition.as_deref(), Some(not_installed(Format::Deb, "0.2.2").as_str()), "the release file only when the repository did not install the version");
        assert_eq!(p.routes, [Route::Repository, Route::ReleaseDownload, Route::WindowFile]);
    }

    #[test]
    fn fedora_online_uses_the_dnf_repository() {
        let mut s = system(Some("dnf"), &["rpm", "curl", "sudo"]);
        s.os_id = Some("fedora".into());
        let p = plan(Target::Ssh(&s), "0.2.2", &Inputs { window_online: true, ..Inputs::default() });
        assert_eq!(kinds(&p), ["repository", "install", "release_file", "verify"]);
        let c = all(&p);
        assert!(c.contains("dnf install -y 'https://partnerit-pl.github.io/partnerit/partnerit-release.rpm'"));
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
        assert_eq!(plan(Target::Ssh(&nosudo), "0.2.2", &Inputs::default()).instructions.unwrap().reason, "no_root");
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
        let p = plan(Target::Windows, "0.2.2", &Inputs { window_online: true, sha256: Some("1f".repeat(32)), ..Inputs::default() });
        assert_eq!(p.route, Route::WindowDownload);
        assert_eq!(kinds(&p), ["download", "install_file", "verify"]);
        let c = all(&p);
        assert!(c.contains("Join-Path '\\\\tsclient\\ai' 'partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip'"), "{c}");
        assert!(c.contains(&"1F".repeat(32)), "Get-FileHash gives upper-case hex");
        assert!(c.contains("'partnerit-core-v0.2.2-x86_64-pc-windows-msvc\\*'"));
        assert!(c.contains("Programs\\PartnerIT"));
        assert_eq!(plan(Target::Windows, "0.2.2", &Inputs::default()).route, Route::WindowFile);
    }
}
