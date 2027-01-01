//! How a program of PartnerIT is installed: which package, installer or file holds its executable.
//!
//! Detection, in this order:
//! - **AppImage** (Linux, the window only): the AppImage runtime sets `APPIMAGE` (the image file) and `APPDIR` (where it
//!   is mounted); the executable must lie under `APPDIR`, so a variable inherited by a program started from inside an
//!   AppImage is not taken for its own;
//! - **a snap** (Linux): the executable lies in a revision of the snap `partnerit` under snapd's mount directory. Told by
//!   the path, not by `SNAP`: programs started from any other snap inherit that variable, and the core has none of it;
//! - **a package** (Linux): the package database says which package owns the executable (`pacman -Qqo`, `rpm -qf`,
//!   `dpkg-query -S`; only the databases the computer has are asked). The package must be one of PartnerIT's
//!   (`partnerit`, `partnerit-core`, the AUR `-bin` packages). Whether the project's package repository is set up is read
//!   from the files its `partnerit-release` package (or the README's pacman entry) writes;
//! - **the core for one account** (Linux): the core wizard's installation without root, `~/.local/bin/partnerit-core`
//!   with its version file in `~/.local/lib/partnerit-core/version` (`core_install` plan, `Install::User`);
//! - **Windows**: the NSIS installer leaves `uninstall.exe` in its folder (packaging/windows/installer.nsi); the folder
//!   is the account's own (`%LOCALAPPDATA%\Programs\...`) or the whole computer's. Without an uninstaller the folder is
//!   the core's `.zip` extracted by hand or by the core wizard;
//! - anything else (built from source, copied by hand, macOS, which has no published build) is **manual**.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// How the program is installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Windows: the NSIS installer, for this account (its default, `%LOCALAPPDATA%\Programs\PartnerIT`).
    WindowsInstallerUser,
    /// Windows: the NSIS installer, into a folder of the whole computer (`/D=` into Program Files): writing there
    /// needs the UAC prompt.
    WindowsInstallerMachine,
    /// Windows: a folder without the installer (the core's `.zip` extracted, by hand or by the core wizard).
    WindowsFolder,
    /// Linux: a Debian package (apt, dpkg).
    Deb,
    /// Linux: an RPM package (dnf, yum, rpm).
    Rpm,
    /// Linux: an Arch Linux package (pacman).
    Arch,
    /// Linux: the window's AppImage.
    AppImage,
    /// Linux: the snap (the window and the core in one). snapd updates it from the store by itself.
    Snap,
    /// Linux: the core for this account only, in `~/.local` (no root).
    UserLocal,
    /// Built from source, copied by hand, or a system without published builds.
    Manual,
}

/// What [`detect`] found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Install {
    pub kind: Kind,
    /// `linux`, `windows` or `macos` (`std::env::consts::OS`).
    pub os: String,
    /// `x86_64` or `aarch64` (`std::env::consts::ARCH`).
    pub arch: String,
    /// The installed file: the executable, or the AppImage file for an AppImage.
    pub path: String,
    /// The package that owns the executable (`partnerit`, `partnerit-core`, `partnerit-bin`...), or the snap's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// A package only: the project's package repository is set up on the computer.
    pub repository: bool,
    /// An RPM package that a store built from source (Fedora COPR, the openSUSE Build Service): updates come from that
    /// store through the package manager, and a release file must not replace it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store: bool,
    /// This account may write the installed file's folder (an AppImage is replaced in place; a Windows installation
    /// whose folder is not writable is updated through the UAC prompt).
    pub writable: bool,
    /// The system's `ID` from `/etc/os-release` (`fedora`, `debian`, `arch`...), for the person; Linux only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
}

/// What detection reads from the computer: a trait so that the tests can describe a computer.
pub trait Probe {
    /// An environment variable.
    fn env(&self, name: &str) -> Option<String>;
    /// Whether a file exists.
    fn exists(&self, path: &Path) -> bool;
    /// A small text file.
    fn read(&self, path: &Path) -> Option<String>;
    /// Runs a program and gives its standard output when it exits with 0; `None` when it is missing or fails.
    fn run(&self, program: &str, args: &[&str]) -> Option<String>;
    /// Whether this account may create files in `dir`.
    fn writable(&self, dir: &Path) -> bool;
}

/// The facts of the program whose installation is asked about.
pub struct Facts<'a> {
    /// The running executable (canonical: symbolic links resolved).
    pub exe: &'a Path,
    pub os: &'a str,
    pub arch: &'a str,
}

/// The packages of PartnerIT, as the package databases name them.
const PACKAGES: &[&str] = &["partnerit", "partnerit-core", "partnerit-bin", "partnerit-core-bin"];

/// The files the project's repository setup writes (scripts/repos.sh: the `partnerit-release` packages; README, the
/// pacman entry).
const DNF_REPO: &str = "/etc/yum.repos.d/partnerit.repo";
const APT_SOURCE: &str = "/etc/apt/sources.list.d/partnerit.sources";
const PACMAN_CONF: &str = "/etc/pacman.conf";

/// Where snapd mounts the snaps: `/snap` on Ubuntu and Debian, the other one on Fedora, Arch Linux and openSUSE (there
/// `/snap` is at most a link to it, and the executable's path is canonical).
const SNAP_MOUNTS: [&str; 2] = ["/snap", "/var/lib/snapd/snap"];

/// Finds how the program at `facts.exe` is installed.
pub fn detect(facts: &Facts<'_>, probe: &dyn Probe) -> Install {
    let dir = facts.exe.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut install = Install {
        kind: Kind::Manual,
        os: facts.os.to_string(),
        arch: facts.arch.to_string(),
        path: facts.exe.display().to_string(),
        package: None,
        repository: false,
        store: false,
        writable: probe.writable(&dir),
        distro: None,
    };
    match facts.os {
        "linux" => linux(facts, probe, &mut install),
        "windows" => windows(facts, probe, &mut install),
        _ => {}
    }
    install
}

fn linux(facts: &Facts<'_>, probe: &dyn Probe, install: &mut Install) {
    install.distro = probe.read(Path::new("/etc/os-release")).and_then(|t| os_release_id(&t));
    if let (Some(image), Some(appdir)) = (probe.env("APPIMAGE"), probe.env("APPDIR")) {
        if !appdir.is_empty() && facts.exe.starts_with(&appdir) {
            let image = PathBuf::from(image);
            install.kind = Kind::AppImage;
            install.writable = image.parent().is_some_and(|d| probe.writable(d));
            install.path = image.display().to_string();
            return;
        }
    }
    if let Some(name) = snap_of(facts.exe, probe) {
        install.kind = Kind::Snap;
        install.package = Some(name);
        // The mounted snap is read-only for everyone.
        install.writable = false;
        return;
    }
    let exe = facts.exe.to_string_lossy();
    // Only the databases the computer has: a Fedora with dpkg installed for some tool keeps an empty dpkg database.
    let owners: [(Kind, &str, &str, Vec<&str>); 3] = [
        (Kind::Arch, "/var/lib/pacman/local", "pacman", vec!["-Qqo", &exe]),
        (Kind::Rpm, "/var/lib/rpm", "rpm", vec!["-qf", "--qf", "%{NAME}\\n%{VENDOR}\\n", &exe]),
        (Kind::Deb, "/var/lib/dpkg/status", "dpkg-query", vec!["-S", &exe]),
    ];
    for (kind, db, program, args) in owners {
        if !probe.exists(Path::new(db)) {
            continue;
        }
        let Some(out) = probe.run(program, &args) else { continue };
        let Some(package) = owner(kind, &out) else { continue };
        install.kind = kind;
        install.package = Some(package);
        install.repository = match kind {
            Kind::Rpm => probe.exists(Path::new(DNF_REPO)),
            Kind::Deb => probe.exists(Path::new(APT_SOURCE)),
            Kind::Arch => probe.read(Path::new(PACMAN_CONF)).is_some_and(|c| pacman_has_repository(&c)),
            _ => false,
        };
        install.store = kind == Kind::Rpm && out.lines().nth(1).is_some_and(is_store);
        return;
    }
    if let Some(home) = probe.env("HOME").filter(|h| !h.is_empty()) {
        let local = Path::new(&home).join(".local/bin/partnerit-core");
        if facts.exe == local && probe.exists(&Path::new(&home).join(".local/lib/partnerit-core/version")) {
            install.kind = Kind::UserLocal;
        }
    }
}

/// The snap of PartnerIT that holds `exe`: `<mounts>/partnerit/<revision>/...` with the snap's own description.
fn snap_of(exe: &Path, probe: &dyn Probe) -> Option<String> {
    let (mounts, rest) = SNAP_MOUNTS.iter().find_map(|m| Some((Path::new(m), exe.strip_prefix(m).ok()?)))?;
    let mut parts = rest.components();
    let name = parts.next()?.as_os_str().to_str()?;
    let revision = parts.next()?;
    let known = PACKAGES.contains(&name) && probe.exists(&mounts.join(name).join(revision).join("meta/snap.yaml"));
    known.then(|| name.to_string())
}

/// The vendor that a store writes into the packages it builds; the project's own packages have none.
fn is_store(vendor: &str) -> bool {
    vendor.starts_with("obs://") || vendor.starts_with("Fedora Project COPR") || vendor.starts_with("Fedora Copr")
}

/// The PartnerIT package named in a package database's answer about a file.
fn owner(kind: Kind, out: &str) -> Option<String> {
    let line = out.lines().map(str::trim).find(|l| !l.is_empty())?;
    let name = match kind {
        // `partnerit: /usr/bin/partnerit` (a diversion adds lines that start with `diversion by`).
        Kind::Deb => line.split_once(':')?.0.trim(),
        // `pacman -Qqo` prints the bare name, and the query of `rpm` has it on the first line.
        _ => line,
    };
    let name = name.split(':').next().unwrap_or(name); // `partnerit:amd64` (multi-arch)
    PACKAGES.contains(&name).then(|| name.to_string())
}

/// Whether `pacman.conf` has the `[partnerit]` repository the README adds (not commented out).
fn pacman_has_repository(conf: &str) -> bool {
    conf.lines().any(|l| l.trim() == "[partnerit]")
}

/// `ID` of `/etc/os-release`.
fn os_release_id(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix("ID=")).map(|v| v.trim().trim_matches('"').to_string()).filter(|v| !v.is_empty())
}

fn windows(facts: &Facts<'_>, probe: &dyn Probe, install: &mut Install) {
    // The folder from the text of the path: the tests describe a Windows computer on any system, where `Path` would not
    // split at `\`.
    let exe = facts.exe.to_string_lossy();
    let dir = exe.rfind(['\\', '/']).map_or("", |i| &exe[..i]).to_string();
    install.writable = probe.writable(Path::new(&dir));
    if !probe.exists(Path::new(&format!("{dir}\\uninstall.exe"))) {
        install.kind = Kind::WindowsFolder;
        return;
    }
    // Compared without regard to case, as Windows compares paths.
    let per_user = probe.env("LOCALAPPDATA").filter(|d| !d.is_empty()).is_some_and(|d| {
        let d = d.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        let here = dir.to_ascii_lowercase();
        here.starts_with(&format!("{d}\\")) || here.starts_with(&format!("{d}/"))
    });
    install.kind = if per_user { Kind::WindowsInstallerUser } else { Kind::WindowsInstallerMachine };
}

/// The computer as it is: the real environment, files and programs.
pub struct SystemProbe;

impl Probe for SystemProbe {
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read(&self, path: &Path) -> Option<String> {
        use std::io::Read as _;
        let mut s = String::new();
        std::fs::File::open(path).ok()?.take(256 * 1024).read_to_string(&mut s).ok()?;
        Some(s)
    }

    fn run(&self, program: &str, args: &[&str]) -> Option<String> {
        let out = std::process::Command::new(program)
            .args(args)
            // The answers are parsed: the package tools' own language, not the person's.
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn writable(&self, dir: &Path) -> bool {
        // Tried, not read from the permissions: ACLs, read-only mounts and Windows folder rights all count.
        let probe = dir.join(format!(".partnerit-write-check-{}", std::process::id()));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// A described computer.
    #[derive(Default)]
    struct Computer {
        env: BTreeMap<String, String>,
        files: BTreeMap<String, String>,
        answers: BTreeMap<String, String>,
        writable: BTreeSet<String>,
    }

    impl Computer {
        fn file(mut self, p: &str, text: &str) -> Self {
            self.files.insert(p.into(), text.into());
            self
        }
        fn env(mut self, k: &str, v: &str) -> Self {
            self.env.insert(k.into(), v.into());
            self
        }
        fn answer(mut self, program: &str, out: &str) -> Self {
            self.answers.insert(program.into(), out.into());
            self
        }
        fn writable(mut self, d: &str) -> Self {
            self.writable.insert(d.into());
            self
        }
    }

    impl Probe for Computer {
        fn env(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn exists(&self, path: &Path) -> bool {
            self.files.contains_key(&path.display().to_string())
        }
        fn read(&self, path: &Path) -> Option<String> {
            self.files.get(&path.display().to_string()).cloned()
        }
        fn run(&self, program: &str, _args: &[&str]) -> Option<String> {
            self.answers.get(program).cloned()
        }
        fn writable(&self, dir: &Path) -> bool {
            self.writable.contains(&dir.display().to_string())
        }
    }

    fn linux(exe: &str, c: &Computer) -> Install {
        detect(&Facts { exe: Path::new(exe), os: "linux", arch: "x86_64" }, c)
    }

    #[test]
    fn a_fedora_package_with_the_repository() {
        let c = Computer::default()
            .file("/etc/os-release", "NAME=\"Fedora Linux\"\nID=fedora\n")
            .file("/var/lib/rpm", "")
            .file(DNF_REPO, "")
            .answer("rpm", "partnerit\n");
        let i = linux("/usr/bin/partnerit", &c);
        assert_eq!((i.kind, i.package.as_deref(), i.repository, i.distro.as_deref()), (Kind::Rpm, Some("partnerit"), true, Some("fedora")));
        assert!(!i.writable, "/usr/bin is not the account's");
    }

    #[test]
    fn a_package_that_a_store_built_is_told_by_its_vendor() {
        let of = |vendor: &str| linux("/usr/bin/partnerit-app", &Computer::default().file("/var/lib/rpm", "").answer("rpm", &format!("partnerit\n{vendor}\n")));
        for vendor in ["Fedora Project COPR (someone/partnerit)", "obs://build.opensuse.org/home:someone:partnerit"] {
            let i = of(vendor);
            assert_eq!((i.kind, i.package.as_deref(), i.store), (Kind::Rpm, Some("partnerit"), true), "{vendor}");
        }
        assert!(!of("(none)").store, "the project's own package");
        // A core of an earlier version does not send the field.
        let old = serde_json::to_value(of("(none)")).unwrap();
        assert!(old.get("store").is_none() && !serde_json::from_value::<Install>(old).unwrap().store);
    }

    #[test]
    fn a_debian_package_without_the_repository_and_multiarch_names() {
        let c = Computer::default().file("/var/lib/dpkg/status", "").answer("dpkg-query", "partnerit-core:arm64: /usr/bin/partnerit-core\n");
        let i = linux("/usr/bin/partnerit-core", &c);
        assert_eq!((i.kind, i.package.as_deref(), i.repository), (Kind::Deb, Some("partnerit-core"), false));
    }

    #[test]
    fn an_arch_package_reads_the_pacman_entry() {
        let c = Computer::default().file("/var/lib/pacman/local", "").file(PACMAN_CONF, "[core]\nInclude = x\n#[partnerit]\n").answer("pacman", "partnerit\n");
        assert!(!linux("/usr/bin/partnerit", &c).repository, "a commented entry is no repository");
        let c = c.file(PACMAN_CONF, "[core]\n\n[partnerit]\nSigLevel = Required\n");
        let i = linux("/usr/bin/partnerit", &c);
        assert_eq!((i.kind, i.repository), (Kind::Arch, true));
    }

    #[test]
    fn a_file_owned_by_another_package_or_by_none_is_manual() {
        let c = Computer::default().file("/var/lib/rpm", "").answer("rpm", "coreutils\n");
        assert_eq!(linux("/usr/bin/partnerit", &c).kind, Kind::Manual);
        let c = Computer::default().file("/var/lib/dpkg/status", "");
        assert_eq!(linux("/home/me/src/partnerit/target/release/partnerit-app", &c).kind, Kind::Manual);
    }

    #[test]
    fn a_database_the_computer_does_not_have_is_not_asked() {
        // dpkg-query would answer, but the computer has no dpkg database: its answer is not taken.
        let c = Computer::default().answer("dpkg-query", "partnerit: /usr/bin/partnerit\n");
        assert_eq!(linux("/usr/bin/partnerit", &c).kind, Kind::Manual);
    }

    #[test]
    fn an_appimage_is_the_image_file_only_for_its_own_program() {
        let c = Computer::default().env("APPIMAGE", "/home/me/Apps/partnerit_0.2.9_amd64.AppImage").env("APPDIR", "/tmp/.mount_partnXYZ").writable("/home/me/Apps");
        let i = linux("/tmp/.mount_partnXYZ/usr/bin/partnerit", &c);
        assert_eq!((i.kind, i.path.as_str(), i.writable), (Kind::AppImage, "/home/me/Apps/partnerit_0.2.9_amd64.AppImage", true));
        // A program started from inside the AppImage inherits the variables but is not under APPDIR.
        assert_eq!(linux("/usr/bin/partnerit-core", &c).kind, Kind::Manual);
    }

    #[cfg(unix)]
    #[test]
    fn a_snap_is_told_by_the_place_of_its_program() {
        // Ubuntu: dpkg knows nothing of it, and is not asked.
        let c = Computer::default().file("/snap/partnerit/x1/meta/snap.yaml", "").file("/var/lib/dpkg/status", "").answer("dpkg-query", "partnerit: x\n");
        for exe in ["/snap/partnerit/x1/usr/bin/partnerit-app", "/snap/partnerit/x1/usr/bin/partnerit-core"] {
            let i = linux(exe, &c);
            assert_eq!((i.kind, i.package.as_deref(), i.repository, i.writable), (Kind::Snap, Some("partnerit"), false, false), "{exe}");
        }
        let c = Computer::default().file("/var/lib/snapd/snap/partnerit/12/meta/snap.yaml", "");
        assert_eq!(linux("/var/lib/snapd/snap/partnerit/12/usr/bin/partnerit-app", &c).kind, Kind::Snap);
        // Started from another snap (a terminal in one), or a program of another snap.
        let c = Computer::default().env("SNAP", "/snap/partnerit/x1").file("/snap/partnerit/x1/meta/snap.yaml", "").file("/snap/code/9/meta/snap.yaml", "");
        assert_eq!(linux("/usr/bin/partnerit", &c).kind, Kind::Manual);
        assert_eq!(linux("/snap/code/9/usr/bin/partnerit", &c).kind, Kind::Manual);
        assert_eq!(linux("/snap/partnerit/notes", &c).kind, Kind::Manual);
    }

    #[cfg(unix)]
    #[test]
    fn the_core_for_one_account_is_its_local_installation() {
        let c = Computer::default().env("HOME", "/home/me").file("/home/me/.local/lib/partnerit-core/version", "0.2.9\n");
        assert_eq!(linux("/home/me/.local/bin/partnerit-core", &c).kind, Kind::UserLocal);
        assert_eq!(linux("/home/me/bin/partnerit-core", &c).kind, Kind::Manual);
    }

    #[test]
    fn windows_installations_per_account_per_computer_or_a_folder() {
        let win = |exe: &str, c: &Computer| detect(&Facts { exe: Path::new(exe), os: "windows", arch: "x86_64" }, c);
        let c = Computer::default()
            .env("LOCALAPPDATA", "C:\\Users\\me\\AppData\\Local")
            .file("C:\\Users\\me\\AppData\\Local\\Programs\\PartnerIT\\uninstall.exe", "")
            .file("C:\\Program Files\\PartnerIT\\uninstall.exe", "")
            .writable("C:\\Users\\me\\AppData\\Local\\Programs\\PartnerIT");
        let i = win("C:\\Users\\me\\AppData\\Local\\Programs\\PartnerIT\\partnerit-app.exe", &c);
        assert_eq!((i.kind, i.writable), (Kind::WindowsInstallerUser, true));
        let i = win("C:\\Program Files\\PartnerIT\\partnerit-app.exe", &c);
        assert_eq!((i.kind, i.writable), (Kind::WindowsInstallerMachine, false));
        assert_eq!(win("C:\\Tools\\PartnerIT\\partnerit-core.exe", &c).kind, Kind::WindowsFolder);
    }

    #[test]
    fn macos_is_manual() {
        let i = detect(&Facts { exe: Path::new("/Applications/PartnerIT.app/Contents/MacOS/partnerit"), os: "macos", arch: "aarch64" }, &Computer::default());
        assert_eq!(i.kind, Kind::Manual);
    }

    #[test]
    fn the_install_serialises_for_the_page_and_the_link() {
        let c = Computer::default().file("/var/lib/rpm", "").answer("rpm", "partnerit-core\n");
        let v = serde_json::to_value(linux("/usr/bin/partnerit-core", &c)).unwrap();
        assert_eq!(v["kind"], "rpm");
        assert_eq!(v["package"], "partnerit-core");
        assert_eq!(v["os"], "linux");
    }
}
