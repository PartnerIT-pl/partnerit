//! The window's and the cores' versions against the newest release, and updating in place (job-q59c; owner's request
//! and decisions, 2026-12-21). Status: the backend; the status bar items and the dialogs are the designer's
//! (`ui/src/updates.ts` holds the page's logic).
//!
//! **The check.** Only when the person asks for it ([`update_check`]; owner's decision, 2026-12-25: PartnerIT makes no connection of its
//! own accord), a release build asks GitHub for the newest
//! release of `PartnerIT-pl/partnerit` (`GET https://api.github.com/repos/PartnerIT-pl/partnerit/releases/latest`, which
//! never names a draft or a pre-release; both are refused here as well). The request carries a generic `User-Agent`
//! and nothing about the person or the computer beyond what any HTTPS request shows (its address). It has a short
//! time limit; any failure makes the state `unknown`, never a dialog. A development build and the self-test build do
//! not ask (no network in tests); the self-test build points the check at a local fake server through
//! `PARTNERIT_UPDATE_TEST_BASE` (compiled only with `ui-selftest`, and in unit tests).
//!
//! **How the window is updated** depends on how it is installed (`partnerit_install::detect`):
//! - *Windows installer* (`windows_installer_user`, `windows_installer_machine`): the window downloads
//!   `PartnerIT_<v>_x64-setup.exe` and `SHA256SUMS-windows` of the release, checks the SHA-256, stops its local core
//!   when the installer would replace it (gracefully, as `partnerit-core stop` does: its terminals and agents end), and
//!   hands over to a PowerShell that runs the installer in its passive mode with `/UPDATE` (and `/NOCORE` when the
//!   folder has no core), waits for it, removes the file and starts the new window; the window exits at once. The
//!   installer installs for the account without elevation (`installMode: currentUser`); a folder the account cannot
//!   write (an installation into Program Files) takes administrator rights, so Windows shows the UAC prompt; the
//!   elevated step copies the installer into a folder only administrators can change, checks the SHA-256 of the copy
//!   and runs the copy ([`elevated_installer_script`]). A window that runs with administrator rights already takes the
//!   same step without a prompt. The installer is not signed (owner's decision, 2026-12-16): the trust is the checksum file published with the
//!   release and its OpenPGP signature by the project's key (below).
//! - *Linux package with the project's repository* (`deb`, `rpm`): the system's package manager under `pkexec`, so
//!   polkit asks for the password of a privileged user in its own window; only `partnerit` and, when installed as a
//!   package, `partnerit-core` are upgraded, pinned to the new version: `dnf upgrade -y --refresh partnerit-<v>
//!   partnerit-core-<v>`; `apt-get update`, then `apt-get install -y --only-upgrade partnerit=<v> partnerit-core=<v>`.
//! - *Linux package without the repository*: the package files of the release are downloaded and checked against
//!   `SHA256SUMS-linux[-arm64]` (signed, below), then installed by `dnf install -y` or `apt-get install -y` under
//!   `pkexec`: root installs its own copies, whose SHA-256 it checks again ([`INSTALL_FILES`]).
//! - *Arch Linux package*: pacman supports no partial upgrades (`pacman -Sy partnerit` alone can leave the system
//!   with libraries of two generations), and a whole-system `pacman -Syu` is not something a click in another program
//!   should run unseen. So the window opens a terminal tab on its local core with `sudo pacman -Syu` typed but not run
//!   (without the repository: `sudo pacman -U <release URLs>`, which checks the packages' signatures); the person reads
//!   it, presses Enter and answers sudo and pacman there.
//! - *No `pkexec`* (no polkit) on a deb or rpm system: the same terminal tab, with the `sudo` form of the command.
//! - *An rpm package that a store built* (Fedora COPR, the openSUSE Build Service): the same terminal tab, with the
//!   package manager's command for the store's packages; the release files never replace them.
//! - *AppImage*: the new AppImage is downloaded next to the old one, checked, made executable and renamed over it
//!   (atomic on one file system; the file keeps its old name, so desktop entries keep working). When the folder is not
//!   writable the window says so and changes nothing (no elevation for a file the person put there).
//! - *Snap* (`snap`): snapd updates it from the store by itself, a release file must not be installed beside it, and
//!   `snap refresh` refuses while the application runs, so a command typed into its own terminal cannot work either. The
//!   window says that the store updates it (`blocked: snap`) and does nothing. The core is in the same snap; snapd does not count
//!   it among the snap's running programs, and one that runs goes on in its old revision, with its terminals, until it ends.
//! - *Anything else* (built from source, macOS, the AUR `-bin` packages): `manual`, with the release page.
//!
//! **The restart of the window.** After a package or AppImage update the window starts its new version and exits
//! ([`relaunch_and_exit`]: a small shell waits for this process to end, so the single-instance check does not hand the
//! start back to it; both the window's exit and the shell's wait have a limit). After the update by a typed command
//! (the terminal tab) the window restarts as well (job-0ryh): it watches its own package ([`installed`]) and, once another
//! version is installed and no package manager works any more, does the same. The window counts a new version as its own
//! update for [`TYPED_LIMIT`] after the command was typed, and only when the program changed after that. A version that
//! came another way (a system updater, a command in another terminal) never restarts the window by itself: its status
//! names it (`restart`), and `update_window_restart` restarts the window when the person asks.
//!
//! **The local core.** A package upgrade of `partnerit-core` restarts the running cores itself, but only a few seconds
//! after the package manager has ended (`restart-cores`, started by the package's scriptlet; before job-0ryh it did so in
//! the middle of the transaction, which killed a package manager running in a terminal of that core). The window's link
//! to the local core then breaks and is linked again by itself (`core_link.rs`); before the window restarts, it waits up
//! to [`CORE_WAIT`] for that, so its new version finds the new core. While the window runs the package manager itself it
//! starts no local core. The Windows installer replaces the core beside the window after the window stopped it; the next
//! link starts the new version. A local core that the same update does not cover (an AppImage window with a packaged
//! core) is listed with the cores whose protocol would stop being compatible, and has its own status and update.
//!
//! **Cores.** A window links any core whose link protocol is compatible with its own, whatever its version (job-q38c;
//! owner's decision, 2026-12-21); the welcome tells the core's version, protocols and capabilities, which the link
//! state keeps. A core refused with `version_mismatch` (incompatible protocols) names its version and the side to update
//! in the refusal (`partnerit_link::mismatch_core_version`, `mismatch_update`). A linked core tells
//! how it is installed (`core_install_info`); the window keeps the last answer per core in `core-installs.json` of its
//! settings, so that a core that no longer links after an update still gets the right command. For a core on another
//! computer the window never runs a privileged command: it proposes the command for that core's installation, typed into
//! a new terminal tab on that core when it is linked (the person checks it and presses Enter, sudo asks there), or
//! shown for copying when it is not (the core wizard can install the window's version there too).
//!
//! Before the window is updated, [`Updates::plan`] lists the linked cores whose protocol would not be compatible with
//! the new window's, for the page to ask. The release names its protocols in its notes (`Link protocol: <current>
//! (oldest accepted: <oldest>)`, written by `scripts/release.sh`); a release without that line (its notes were made by
//! hand or by the workflow alone) lists the linked cores of another version than the new one, marked `known: false`:
//! they may stop linking. A linked core of a compatible protocol is not listed, whatever its version.
//!
//! Records: `app_update_started` and `app_update_failed` in the local core's audit log (`core_update_record`), and the
//! same lines in the window's log. No credential passes through any of it: polkit, UAC and sudo ask the person in their
//! own windows. Downloads come only from `github.com/PartnerIT-pl/partnerit` and GitHub's asset hosts (redirects to
//! any other host are refused), into a private temporary folder that is removed afterwards.
//!
//! **Signed checksums** (job-s3lf; owner's decision, 2026-12-21). Every download the window makes itself is checked
//! against `SHA256SUMS-<system>`, and that file only after its detached signature `SHA256SUMS-<system>.asc` (same
//! release, same hosts) verifies with the project's public key compiled into the window ([`signature`]). No
//! signature on the release: `update_signature_missing`; a signature that does not verify with that key (another
//! key, changed bytes, not a signature): `update_signature_invalid`. Nothing of an unverified checksum file is read.
//! The command proposed for a core installed from a release file (deb, rpm) checks the same signature with `gpgv`
//! before `sha256sum -c` ([`core_command`]).

use crate::log_file::window_log;
use crate::core_install::fetch::{listed, RunDir};
use crate::core_install::plan::{sq, windows_admin_folder, Format, ReleaseFile, WINDOWS_ELEVATED_ENV};
use crate::core_link::{file_id, CoreLink, Emit, FileId, LinkState, PageError};
use crate::links::Links;
use base64::Engine as _;
use partnerit_install::{Freshness, Install, Kind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;

mod installed;
pub mod signature;

/// The repository whose releases are PartnerIT's.
const REPO: &str = "PartnerIT-pl/partnerit";
/// GitHub's REST API.
const API: &str = "https://api.github.com";
/// The page of the newest release, for a manual update.
pub const RELEASE_PAGE: &str = "https://github.com/PartnerIT-pl/partnerit/releases/latest";
/// What the requests call themselves: generic, nothing about the person (GitHub refuses a request without one).
const USER_AGENT: &str = "PartnerIT-update-check";
/// The hosts a download may reach, redirects included: the release's own URL and GitHub's storage of release assets.
const DOWNLOAD_HOSTS: [&str; 3] = ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];
/// The time limit of the check (it never holds anything up; a slow answer is `unknown`).
const CHECK_LIMIT: Duration = Duration::from_secs(10);
/// The largest answer of the API the window reads.
const RELEASE_MAX: usize = 2 << 20;
/// The largest checksum file.
const SUMS_MAX: usize = 64 * 1024;
/// How long a download may take in all.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(20 * 60);
/// The file in the window's settings directory with the last installation each core reported.
const CORE_INSTALLS_FILE: &str = "core-installs.json";
/// The page's events: the status after the check, and the progress of an update.
pub const STATUS_EVENT: &str = "app-update-status";
pub const PROGRESS_EVENT: &str = "app-update-progress";
/// The file in the window's settings directory where the Windows hand-over leaves the outcome of an installer that did
/// not install (the UAC prompt declined, the installer failed), for the window it starts again to report.
const HANDOVER_FILE: &str = "update-handover.json";
/// How long the restarted window waits for its local core before it records a failed hand-over.
const HANDOVER_RECORD_WAIT: Duration = Duration::from_secs(120);
/// How often the window looks whether its package was upgraded.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// How long after an update command was typed into a terminal a new version of the window counts as that update.
const TYPED_LIMIT: Duration = Duration::from_secs(2 * 3600);
/// How long the window waits for its local core to be replaced before it restarts into its new version (the package's
/// `restart-cores` acts about four seconds after the package manager's end, and a core has a few seconds to stop).
const CORE_WAIT: Duration = Duration::from_secs(30);
/// The shortest time the page's message about the restart stays on the screen.
const SAY_RESTART: Duration = Duration::from_secs(4);
/// How long this process may take to exit before it is ended; and how long the shell that starts the new version waits
/// for it (then it ends it).
const EXIT_LIMIT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const RELAUNCH_LIMIT_S: u32 = 20;
/// The commands of the core ([`partnerit_core::install_info`]).
const CORE_INSTALL_INFO: &str = "core_install_info";
const CORE_UPDATE_RECORD: &str = "core_update_record";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------------------------------------------------------------- where the window asks

/// Where the check asks and from where downloads may come.
#[derive(Clone, Debug)]
pub struct Source {
    /// The API's base (`https://api.github.com`, or a test server).
    pub api: String,
    /// The base of release downloads: `<download>/v<version>/<file>`.
    pub download: String,
    /// A test server: plain HTTP to it is allowed (only in tests and the self-test build).
    pub test_base: Option<String>,
    /// The key the checksum files' signatures must verify with: the project's, compiled in (tests put their own).
    pub key: Arc<pgp::composed::SignedPublicKey>,
}

impl Source {
    pub fn github() -> Source {
        Source { api: API.into(), download: format!("https://github.com/{REPO}/releases/download"), test_base: None, key: signature::project_key() }
    }

    /// A local fake server at `base` (tests): the API and the downloads are both under it.
    #[cfg(any(test, feature = "ui-selftest"))]
    pub fn test(base: &str) -> Source {
        let base = base.trim_end_matches('/').to_string();
        Source { api: base.clone(), download: format!("{base}/{REPO}/releases/download"), test_base: Some(base), key: signature::project_key() }
    }

    /// Whether a download (or a redirect of one) may go to `url`.
    fn allowed(&self, url: &reqwest::Url) -> bool {
        if let Some(base) = &self.test_base {
            if url.as_str().starts_with(&format!("{base}/")) {
                return true;
            }
        }
        if url.scheme() != "https" {
            return false;
        }
        match url.host_str() {
            Some("github.com") => url.path().starts_with(&format!("/{REPO}/")),
            Some("api.github.com") => url.path().starts_with(&format!("/repos/{REPO}/")),
            Some(h) => DOWNLOAD_HOSTS.contains(&h),
            None => false,
        }
    }
}

/// The source of this build: GitHub for a release build; in the self-test build only a test server named by
/// `PARTNERIT_UPDATE_TEST_BASE`; a development build asks nobody (`None`).
fn build_source() -> Option<Source> {
    #[cfg(feature = "ui-selftest")]
    {
        // The fake server's checksum files are signed with a test key, named by `PARTNERIT_UPDATE_TEST_KEY` (a file with
        // the armoured public key); without it the project's key is kept and the fake server's files do not verify.
        return std::env::var("PARTNERIT_UPDATE_TEST_BASE").ok().filter(|b| b.starts_with("http://127.0.0.1:")).map(|b| {
            let mut s = Source::test(&b);
            if let Some(k) = std::env::var_os("PARTNERIT_UPDATE_TEST_KEY").and_then(|p| std::fs::read_to_string(p).ok()).and_then(|k| signature::parse_key(&k).ok()) {
                s.key = Arc::new(k);
            }
            s
        });
    }
    #[cfg(not(feature = "ui-selftest"))]
    {
        if cfg!(debug_assertions) {
            None
        } else {
            Some(Source::github())
        }
    }
}

static TLS: std::sync::Once = std::sync::Once::new();

fn client(source: &Source, limit: Duration) -> Result<reqwest::Client, String> {
    // The one TLS provider of the application (as `partnerit-auth` and `core_install` install it).
    TLS.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    let s = source.clone();
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(limit)
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else if s.allowed(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("a redirect to a host other than GitHub's release storage")
            }
        }))
        .build()
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- the newest release

/// The newest release as the window uses it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Release {
    /// Without the `v`.
    pub version: String,
    pub page: String,
    pub assets: Vec<Asset>,
    /// The link protocols of the release's window and core, from its notes ([`protocols_in_notes`]); `None` when the
    /// notes do not name them.
    pub protocols: Option<partnerit_link::Protocols>,
}

/// The line of a release's notes that names its link protocols, as `scripts/release.sh` writes it: `Link protocol: 2
/// (oldest accepted: 1)`. The first such line counts; anything else in the notes is ignored.
pub fn protocols_in_notes(notes: &str) -> Option<partnerit_link::Protocols> {
    let rest = notes.lines().find_map(|l| l.trim().strip_prefix("Link protocol: "))?;
    let (current, rest) = rest.split_once(" (oldest accepted: ")?;
    let oldest = rest.strip_suffix(')')?;
    let p = partnerit_link::Protocols { current: current.parse().ok()?, oldest: oldest.parse().ok()? };
    (p.oldest >= 1 && p.oldest <= p.current).then_some(p)
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

impl Release {
    fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

#[derive(Deserialize)]
struct ApiRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ApiAsset>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Deserialize)]
struct ApiAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Reads the API's answer: a release that is no draft and no pre-release, whose assets lie in the repository's
/// downloads of its tag. Assets elsewhere are dropped.
pub fn parse_release(body: &[u8], source: &Source) -> Result<Release, String> {
    let r: ApiRelease = serde_json::from_slice(body).map_err(|e| format!("the answer is not a release: {e}"))?;
    if r.draft || r.prerelease {
        return Err("the newest release is a draft or a pre-release".into());
    }
    let v = partnerit_install::Version::parse(&r.tag_name).ok_or_else(|| format!("the tag {:?} is not a version", r.tag_name))?;
    if v.is_pre_release() || !r.tag_name.starts_with('v') {
        return Err(format!("the tag {:?} is not a release version", r.tag_name));
    }
    let version = v.plain();
    let prefix = format!("{}/v{version}/", source.download);
    let assets = r
        .assets
        .into_iter()
        .filter(|a| a.browser_download_url == format!("{prefix}{}", a.name) && !a.name.contains('/') && !a.name.starts_with('.'))
        .map(|a| Asset { name: a.name, url: a.browser_download_url, size: a.size })
        .collect();
    let page = if r.html_url.starts_with(&format!("https://github.com/{REPO}/releases/")) { r.html_url } else { RELEASE_PAGE.into() };
    let protocols = r.body.as_deref().and_then(protocols_in_notes);
    Ok(Release { version, page, assets, protocols })
}

/// Why a check gave no release. `reached`: GitHub answered, but not with a release the window can use (its limit for
/// requests without a login, a fault on its side, an answer that is not a release).
#[derive(Clone, Debug, PartialEq)]
pub struct CheckFailure {
    pub reached: bool,
    /// For the log, in English.
    pub detail: String,
}

/// Asks for the newest release.
pub async fn fetch_latest(source: &Source) -> Result<Release, CheckFailure> {
    let answered = |detail: String| CheckFailure { reached: true, detail };
    let url = format!("{}/repos/{REPO}/releases/latest", source.api);
    let r = client(source, CHECK_LIMIT)
        .map_err(|detail| CheckFailure { reached: false, detail })?
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        // A refused redirect is an answer too.
        .map_err(|e| CheckFailure { reached: e.is_redirect(), detail: e.to_string() })?;
    if !r.status().is_success() {
        return Err(answered(format!("HTTP {}", r.status().as_u16())));
    }
    let body = read_limited(r, RELEASE_MAX).await.map_err(answered)?;
    parse_release(&body, source).map_err(answered)
}

// ---------------------------------------------------------------- the notes of a release

/// The notes of one release, for the "What's new?" dialog (job-96h4). `body` is the release's Markdown as written on
/// GitHub; the page renders it safely.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseNotes {
    /// Without the `v`.
    pub version: String,
    /// The release's title (the tag when it has none).
    pub name: String,
    pub body: String,
    /// The release's page on GitHub.
    pub url: String,
    /// RFC 3339, as GitHub gives it; empty when it is not known.
    pub published_at: String,
}

#[derive(Deserialize)]
struct ApiNotes {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
}

/// Reads the API's answer for the release tagged `v<version>`. `Err("not_found")`: a draft, a pre-release or another tag.
pub fn parse_notes(body: &[u8], version: &str) -> Result<ReleaseNotes, &'static str> {
    let r: ApiNotes = serde_json::from_slice(body).map_err(|_| "failed")?;
    if r.draft || r.prerelease || r.tag_name != format!("v{version}") {
        return Err("not_found");
    }
    let tag_page = format!("https://github.com/{REPO}/releases/tag/v{version}");
    let url = if r.html_url.starts_with(&format!("https://github.com/{REPO}/releases/")) { r.html_url } else { tag_page };
    let name = r.name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or(r.tag_name);
    Ok(ReleaseNotes { version: version.into(), name, body: r.body.unwrap_or_default(), url, published_at: r.published_at.unwrap_or_default() })
}

/// The version as it goes into a URL: digits, letters, dots and dashes only (a `v` in front is dropped).
fn notes_version(v: &str) -> Option<&str> {
    let v = v.trim();
    let v = v.strip_prefix('v').unwrap_or(v);
    (!v.is_empty() && v.len() <= 40 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')).then_some(v)
}

/// Asks for the release tagged `v<version>`. Errors are the page's codes: `offline` (no connection or no answer in
/// time), `not_found` (no such release: a development build), `rate_limited`, `failed`.
pub async fn fetch_notes(source: &Source, version: &str) -> Result<ReleaseNotes, &'static str> {
    let version = notes_version(version).ok_or("not_found")?;
    let url = format!("{}/repos/{REPO}/releases/tags/v{version}", source.api);
    let r = client(source, CHECK_LIMIT)
        .map_err(|_| "failed")?
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| if e.is_connect() || e.is_timeout() { "offline" } else { "failed" })?;
    match r.status().as_u16() {
        200..=299 => {}
        404 => return Err("not_found"),
        429 => return Err("rate_limited"),
        // GitHub answers 403 when the unauthenticated limit is used up (and says so in this header).
        403 if r.headers().get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()) == Some("0") => return Err("rate_limited"),
        _ => return Err("failed"),
    }
    let body = read_limited(r, RELEASE_MAX).await.map_err(|_| "failed")?;
    parse_notes(&body, version)
}

async fn read_limited(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err("the answer is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Downloads a small asset of the release (a checksum file or its signature), at most `max` bytes. `Ok(None)`: the
/// server has no such file (HTTP 404).
async fn fetch_small(source: &Source, asset: &Asset, max: usize) -> Result<Option<Vec<u8>>, Failure> {
    let fail = |e: String| Failure::new("update_download_failed", e);
    let url = reqwest::Url::parse(&asset.url).map_err(|e| fail(e.to_string()))?;
    if !source.allowed(&url) {
        return Err(fail(format!("{} is not a download of this repository", asset.url)));
    }
    let r = client(source, CHECK_LIMIT).map_err(fail)?.get(url).send().await.map_err(|e| fail(e.to_string()))?;
    if r.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !r.status().is_success() {
        return Err(fail(format!("{}: HTTP {}", asset.name, r.status().as_u16())));
    }
    read_limited(r, max).await.map(Some).map_err(fail)
}

/// Downloads the checksum file `sums` of the release and its signature `<sums>.asc`, checks the signature over the
/// exact bytes with the source's key, and only then returns the SHA-256 the file lists for `name`.
async fn listed_hash(source: &Source, release: &Release, sums: &str, name: &str) -> Result<String, Failure> {
    let asset = release.asset(sums).ok_or_else(|| Failure::new("update_no_asset", format!("the release has no {sums}")))?;
    let sig_name = format!("{sums}.asc");
    let untrusted = |u: signature::Untrusted| match u {
        signature::Untrusted::Missing => Failure::new("update_signature_missing", format!("the release has no {sig_name}")),
        signature::Untrusted::Invalid(e) => Failure::new("update_signature_invalid", format!("{sig_name}: {e}")),
    };
    let sig_asset = release.asset(&sig_name).ok_or_else(|| untrusted(signature::Untrusted::Missing))?;
    let body = fetch_small(source, asset, SUMS_MAX).await?.ok_or_else(|| Failure::new("update_download_failed", format!("{sums}: HTTP 404")))?;
    let sig = fetch_small(source, sig_asset, signature::SIG_MAX).await?;
    let text = signature::signed_text(&source.key, &body, sig.as_deref()).map_err(untrusted)?;
    listed(&text, name).ok_or_else(|| Failure::new("update_no_asset", format!("{sums} does not list {name}")))
}

/// Downloads `asset` into `dest` and checks it against `sha256`, reporting the bytes so far.
async fn download(source: &Source, asset: &Asset, dest: &Path, sha256: &str, progress: &(dyn Fn(u64, u64) + Send + Sync)) -> Result<(), Failure> {
    let fail = |e: String| Failure::new("update_download_failed", e);
    let url = reqwest::Url::parse(&asset.url).map_err(|e| fail(e.to_string()))?;
    if !source.allowed(&url) {
        return Err(fail(format!("{} is not a download of this repository", asset.url)));
    }
    let mut r = client(source, DOWNLOAD_LIMIT).map_err(fail)?.get(url).send().await.map_err(|e| fail(e.to_string()))?;
    if !r.status().is_success() {
        return Err(fail(format!("{}: HTTP {}", asset.name, r.status().as_u16())));
    }
    let total = r.content_length().unwrap_or(asset.size);
    let mut f = tokio::fs::File::create(dest).await.map_err(|e| fail(e.to_string()))?;
    let mut h = Sha256::new();
    let (mut n, mut reported) = (0u64, 0u64);
    while let Some(chunk) = r.chunk().await.map_err(|e| fail(e.to_string()))? {
        h.update(&chunk);
        f.write_all(&chunk).await.map_err(|e| fail(e.to_string()))?;
        n += chunk.len() as u64;
        if n - reported >= 1 << 20 {
            reported = n;
            progress(n, total);
        }
    }
    f.flush().await.map_err(|e| fail(e.to_string()))?;
    progress(n, total);
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got != sha256 {
        let _ = tokio::fs::remove_file(dest).await;
        return Err(Failure::new("update_checksum_mismatch", format!("the SHA-256 of {} is {got}, the checksum file lists {sha256}", asset.name)));
    }
    Ok(())
}

// ---------------------------------------------------------------- the files of a release

/// The checksum file of a system's files.
fn sums_name(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("SHA256SUMS-linux"),
        ("linux", "aarch64") => Some("SHA256SUMS-linux-arm64"),
        ("windows", "x86_64") => Some("SHA256SUMS-windows"),
        _ => None,
    }
}

/// The window's release file for an installation (scripts/release.sh: the names Tauri gives them).
pub fn window_file(kind: Kind, version: &str, arch: &str) -> Option<String> {
    Some(match (kind, arch) {
        (Kind::WindowsInstallerUser | Kind::WindowsInstallerMachine, "x86_64") => format!("PartnerIT_{version}_x64-setup.exe"),
        (Kind::Deb, "x86_64") => format!("partnerit_{version}_amd64.deb"),
        (Kind::Deb, "aarch64") => format!("partnerit_{version}_arm64.deb"),
        (Kind::Rpm, "x86_64" | "aarch64") => format!("partnerit-{version}-1.{arch}.rpm"),
        (Kind::Arch, "x86_64" | "aarch64") => format!("partnerit-{version}-1-{arch}.pkg.tar.zst"),
        // The AppImage of x86_64 is named with Debian's word, the aarch64 one with the kernel's (as published).
        (Kind::AppImage, "x86_64") => format!("partnerit_{version}_amd64.AppImage"),
        (Kind::AppImage, "aarch64") => format!("partnerit_{version}_aarch64.AppImage"),
        _ => return None,
    })
}

/// The core's package file for a Linux package installation.
fn core_file(kind: Kind, version: &str, arch: &str) -> Option<ReleaseFile> {
    let format = match kind {
        Kind::Deb => Format::Deb,
        Kind::Rpm => Format::Rpm,
        Kind::Arch => Format::Arch,
        _ => return None,
    };
    ReleaseFile::linux(format, version, arch)
}

// ---------------------------------------------------------------- what the page is told

/// How an update is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// The Windows installer, downloaded and run by the window.
    Installer,
    /// The system's package manager under polkit, from the project's repository.
    Package,
    /// The release's package files, downloaded and checked by the window, installed under polkit.
    PackageFile,
    /// The AppImage replaced by the window.
    AppImage,
    /// A command typed into a terminal tab, run by the person (Arch, no polkit, a core on another computer).
    Terminal,
    /// Updated by the same update as the window (the local core of a package or installer window).
    WithWindow,
    /// The core wizard installs the window's version on that computer (a core installed by it, or on Windows).
    Wizard,
    /// Nothing the window can do: the release page.
    Manual,
}

/// What asks the person for rights during the update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Elevation {
    /// polkit's password window (`pkexec`).
    Polkit,
    /// Windows' UAC prompt.
    Uac,
    /// `sudo` in the terminal tab.
    Sudo,
}

/// The window's own status.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WindowPart {
    pub version: String,
    pub freshness: Freshness,
    pub install: Install,
    pub method: Method,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elevation: Option<Elevation>,
    /// The person may start the update now (an update exists and the window can carry it out or type it).
    pub can_update: bool,
    /// Why it cannot, when there is an update: `appimage_not_writable`, `no_release_file`, `snap` (the store updates it), `manual`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<&'static str>,
    /// `terminal`: the command typed into the tab.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// What `update_status` answers.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Status {
    /// `not_asked` (nobody pressed the button since the start), `checking` (the check runs), `done`, `failed` (`problem` says why), `off` (a development build).
    pub check: &'static str,
    /// `failed`: `not_reached` (no connection to GitHub, or no answer in time) or `no_release` (GitHub answered, but not with a release).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<&'static str>,
    /// The newest release's version, once known. A later check that runs or failed does not take it back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    pub release_page: String,
    pub window: WindowPart,
    /// An update of the window or the local core runs.
    pub busy: bool,
    /// Another version of the window is installed than the one that runs, and the window does not restart by itself:
    /// the person restarts it (`update_window_restart`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart: Option<Restart>,
}

/// The version a restart of the window brings.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Restart {
    pub version: String,
}

/// A core's status.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CorePart {
    pub core: String,
    /// The core's version, when known (linked: the one its welcome named; refused: the version its refusal named).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Against the newest release.
    pub freshness: Freshness,
    /// Whether it can link with this window: true when linked, false when refused with `version_mismatch` (its
    /// protocol is not compatible), `None` when not known. The name is kept from before job-q38c, when only the
    /// window's own version linked; a core of another version with a compatible protocol is `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches_window: Option<bool>,
    /// For a core refused with `version_mismatch`: the end whose protocol is too old. `window` means this core is newer
    /// than the window speaks: the window is updated, not the core.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update: Option<partnerit_link::Side>,
    pub linked: bool,
    /// How it is installed: its own answer now, or the last one the window kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install: Option<Install>,
    pub method: Method,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elevation: Option<Elevation>,
    /// The version an update brings it to: the window's, or the newest release's when the window is older.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// `terminal`: the command for the person.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The core a terminal tab with `command` opens on (this core, when it is linked); absent: show the command for
    /// copying.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_core: Option<String>,
    /// The person may start its update now (`package`/`package_file` of the local core, or a tab).
    pub can_update: bool,
}

/// A linked core that would stop linking with the window after its update. The JSON keeps the name `mismatching` and
/// these fields; since job-q38c the list holds the cores whose protocol would not be compatible, not those of another
/// version.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Mismatch {
    pub core: String,
    /// `local`, `wss`, `ssh`, `rdp`.
    pub transport: String,
    /// The name the person gave it; absent for the local core.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The core's version now.
    pub version: String,
    /// True: the release names its protocols and this core's is not compatible with them; false: the release names
    /// none, and the core is of another version than the new window, so it may stop linking.
    pub known: bool,
}

/// What `update_window_plan` answers, for the page's confirmation.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Plan {
    pub from: String,
    pub to: String,
    pub method: Method,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elevation: Option<Elevation>,
    /// The local core is updated by the same update; its terminals and agents end (the package restarts it, the
    /// installer replaces it after the window stopped it).
    pub local_core_with_window: bool,
    /// The window closes and starts its new version.
    pub restarts: bool,
    /// The linked cores whose protocol would not be compatible with the new window's ([`mismatching`]).
    pub mismatching: Vec<Mismatch>,
}

/// What `update_window_start` and `update_core_start` answer.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "started", rename_all = "snake_case")]
pub enum Started {
    /// The window carries the update out; its progress comes as `app-update-progress`.
    Running,
    /// The person runs `command` in a terminal tab on `tab_core` (none: show it for copying).
    Terminal {
        command: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        tab_core: Option<String>,
    },
}

/// A failure of an update: a code for the page and an English detail.
#[derive(Clone, Debug, PartialEq)]
pub struct Failure {
    pub code: &'static str,
    pub detail: String,
}

impl Failure {
    fn new(code: &'static str, detail: impl Into<String>) -> Failure {
        Failure { code, detail: detail.into() }
    }
}

// ---------------------------------------------------------------- the decisions (pure)

/// The window's part: how it would be updated and whether it can be now.
/// `with_core`: the local core is a package of the same kind (named in a typed command); `local_core_linked`: a
/// terminal tab can be opened on this computer.
pub fn window_part(install: &Install, running: &str, latest: Option<&Release>, pkexec: bool, local_core_linked: bool, with_core: bool) -> WindowPart {
    let freshness = latest.map_or(Freshness::Unknown, |r| partnerit_install::compare(running, &r.version));
    let mut part = WindowPart { version: running.into(), freshness, install: install.clone(), method: Method::Manual, elevation: None, can_update: false, blocked: None, command: None };
    let aur = install.package.as_deref().is_some_and(|p| p.ends_with("-bin"));
    part.method = match install.kind {
        Kind::WindowsInstallerUser | Kind::WindowsInstallerMachine => Method::Installer,
        Kind::Rpm if install.store => Method::Terminal,
        Kind::Deb | Kind::Rpm if !pkexec => Method::Terminal,
        Kind::Deb | Kind::Rpm if install.repository => Method::Package,
        Kind::Deb | Kind::Rpm => Method::PackageFile,
        Kind::Arch if !aur => Method::Terminal,
        Kind::AppImage => Method::AppImage,
        _ => Method::Manual,
    };
    part.elevation = match part.method {
        Method::Installer if !install.writable => Some(Elevation::Uac),
        Method::Package | Method::PackageFile => Some(Elevation::Polkit),
        Method::Terminal => Some(Elevation::Sudo),
        _ => None,
    };
    if freshness != Freshness::Outdated {
        return part;
    }
    let Some(release) = latest else { return part };
    let file = window_file(install.kind, &release.version, &install.arch);
    let published = file.as_deref().is_some_and(|f| release.asset(f).is_some()) && sums_name(&install.os, &install.arch).is_some_and(|s| release.asset(s).is_some());
    match part.method {
        Method::Manual if install.kind == Kind::Snap => part.blocked = Some("snap"),
        Method::Manual => part.blocked = Some("manual"),
        Method::Terminal => {
            part.command = window_command(install, &release.version, release, with_core);
            part.can_update = part.command.is_some() && local_core_linked;
        }
        Method::Package => part.can_update = true,
        Method::Installer | Method::PackageFile | Method::AppImage if !published => part.blocked = Some("no_release_file"),
        Method::AppImage if !install.writable => part.blocked = Some("appimage_not_writable"),
        _ => part.can_update = true,
    }
    part
}

/// The command a person types to update the window (Arch, or no polkit), with the core package when `with_core`.
fn window_command(install: &Install, version: &str, release: &Release, with_core: bool) -> Option<String> {
    let v = version;
    match install.kind {
        Kind::Arch if install.repository => Some("sudo pacman -Syu".into()),
        Kind::Arch => {
            let mut urls = vec![release.asset(&window_file(Kind::Arch, v, &install.arch)?)?.url.clone()];
            if with_core {
                if let Some(f) = core_file(Kind::Arch, v, &install.arch) {
                    if let Some(a) = release.asset(&f.name) {
                        urls.push(a.url.clone());
                    }
                }
            }
            Some(format!("sudo pacman -U {}", urls.iter().map(|u| sq(u)).collect::<Vec<_>>().join(" ")))
        }
        Kind::Rpm if install.store => Some(store_command(install, if with_core { &["partnerit", "partnerit-core"] } else { &["partnerit"] })),
        Kind::Rpm => Some(format!("sudo dnf upgrade --refresh {}", packages(Kind::Rpm, v, with_core).join(" "))),
        Kind::Deb => Some(format!("sudo apt-get update && sudo apt-get install --only-upgrade {}", packages(Kind::Deb, v, with_core).join(" "))),
        _ => None,
    }
}

/// The command that updates packages from the store they came from. No version is named: the store builds a release some
/// time after it is published.
fn store_command(install: &Install, packages: &[&str]) -> String {
    let packages = packages.join(" ");
    if install.distro.as_deref().is_some_and(|d| d.starts_with("opensuse") || d.starts_with("sle")) {
        format!("sudo zypper refresh && sudo zypper update {packages}")
    } else {
        format!("sudo dnf upgrade --refresh {packages}")
    }
}

/// The pinned package names: `partnerit-0.3.0` (dnf) or `partnerit=0.3.0` (apt).
fn packages(kind: Kind, version: &str, with_core: bool) -> Vec<String> {
    let pin = |p: &str| match kind {
        Kind::Rpm => format!("{p}-{version}"),
        _ => format!("{p}={version}"),
    };
    let mut v = vec![pin("partnerit")];
    if with_core {
        v.push(pin("partnerit-core"));
    }
    v
}

/// The command a person types on a core's computer to bring that core to `target`: the package manager of its
/// installation, through the repository when it is set up, else the release file checked against its checksum file,
/// whose signature `gpgv` checks first ([`signature::shell_check`]). `None` when no command fits (the method says what does).
pub fn core_command(install: &Install, target: &str) -> (Method, Option<String>) {
    let pin = |p: &str| match install.kind {
        Kind::Rpm => sq(&format!("{p}-{target}")),
        _ => sq(&format!("{p}={target}")),
    };
    if install.package.as_deref().is_some_and(|p| p.ends_with("-bin")) {
        return (Method::Manual, None);
    }
    match install.kind {
        Kind::Rpm if install.store => (Method::Terminal, Some(store_command(install, &["partnerit-core"]))),
        Kind::Rpm if install.repository => (Method::Terminal, Some(format!("sudo dnf upgrade --refresh {}", pin("partnerit-core")))),
        Kind::Deb if install.repository => (Method::Terminal, Some(format!("sudo apt-get update && sudo apt-get install --only-upgrade {}", pin("partnerit-core")))),
        Kind::Arch if install.repository => (Method::Terminal, Some("sudo pacman -Syu".into())),
        Kind::Arch => match core_file(Kind::Arch, target, &install.arch) {
            Some(f) => (Method::Terminal, Some(format!("sudo pacman -U {}", sq(&f.url)))),
            None => (Method::Manual, None),
        },
        Kind::Rpm | Kind::Deb => match core_file(install.kind, target, &install.arch) {
            Some(f) => {
                let manager = if install.kind == Kind::Rpm { "dnf" } else { "apt-get" };
                let check = format!("awk -v f={} '$2 == f || $2 == \"*\" f' {} | sha256sum -c -", sq(&f.name), sq(&f.sums_name));
                let signed = signature::shell_check(&f.sums_name, &format!("curl -fsSL -o {} {}", signature::KEY_FILE, sq(signature::KEY_URL)));
                (Method::Terminal, Some(format!("cd \"$(mktemp -d)\" && curl -fsSLO {} && curl -fsSLO {} && curl -fsSLO {} && {signed} && {check} && sudo {manager} install -y ./{}", sq(&f.url), sq(&f.sums_url), sq(&format!("{}.asc", f.sums_url)), sq(&f.name))))
            }
            None => (Method::Manual, None),
        },
        Kind::UserLocal | Kind::WindowsFolder | Kind::WindowsInstallerUser | Kind::WindowsInstallerMachine => (Method::Wizard, None),
        // A snap: the store updates it; nothing for the person to type.
        Kind::AppImage | Kind::Snap | Kind::Manual => (Method::Manual, None),
    }
}


/// The version a core is brought to: the window's, or the newest release's when the window is older (the person
/// updates the window as well).
fn core_target(window: &str, latest: Option<&str>) -> String {
    match latest {
        Some(l) if partnerit_install::compare(window, l) == Freshness::Outdated => l.to_string(),
        _ => window.to_string(),
    }
}

/// The linked cores that would no longer link after the window becomes `to`, whose protocols are `to_protocols` when
/// its release names them; the local core is left out when the same update covers it.
///
/// Only the linked ones: their version and protocols are known from their welcome. A core refused with
/// `version_mismatch` does not link now either, and one that is not linked has no known protocol; neither is listed.
/// With the release's protocols, a core is listed when its own are not compatible with them (`known`). Without them, a
/// core of another version than `to` is listed as one that may stop linking (`known: false`).
pub fn mismatching(rows: &[crate::cores::Row], window: &str, to: &str, to_protocols: Option<partnerit_link::Protocols>, local_with_window: bool) -> Vec<Mismatch> {
    if window == to {
        return Vec::new();
    }
    rows.iter()
        .filter(|r| !(local_with_window && r.id == crate::cores::LOCAL))
        .filter_map(|r| match &r.link {
            Some(LinkState::Linked { version, protocol, min_protocol, .. }) => {
                let core = partnerit_link::Protocols { current: *protocol, oldest: *min_protocol };
                let known = match to_protocols {
                    Some(new) if !core.compatible(new) => true,
                    Some(_) => return None,
                    None if version != to => false,
                    None => return None,
                };
                Some(Mismatch { core: r.id.clone(), transport: r.transport.to_string(), name: r.name.clone(), host: r.host.clone(), version: version.clone(), known })
            }
            _ => None,
        })
        .collect()
}

/// Whether the local core is updated by the window's update.
pub fn local_with_window(window: &Install, core: Option<&Install>) -> bool {
    let Some(core) = core else { return false };
    match window.kind {
        Kind::Deb | Kind::Rpm | Kind::Arch => core.kind == window.kind && core.store == window.store && core.package.as_deref() == Some("partnerit-core"),
        Kind::Snap => core.kind == Kind::Snap,
        Kind::WindowsInstallerUser | Kind::WindowsInstallerMachine => folder_of(&core.path) == folder_of(&window.path),
        _ => false,
    }
}

fn folder_of(path: &str) -> String {
    path.rfind(['\\', '/']).map_or("", |i| &path[..i]).to_ascii_lowercase()
}

// ---------------------------------------------------------------- the state

enum Check {
    Off,
    /// Nobody asked since the start.
    NotAsked,
    Running,
    Done,
    Failed {
        reached: bool,
    },
}

/// The last installation and version a core reported.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Reported {
    version: String,
    install: Value,
}

pub struct Updates {
    emit: Emit,
    source: Option<Source>,
    check: Mutex<Check>,
    /// The release the last successful check found: kept while a repeat runs and after one that failed.
    newest: Mutex<Option<Release>>,
    /// The window's installation, read once (in the background at start: it may ask the package database).
    window: OnceLock<Install>,
    /// The local core's installation (its program as `sidecar::locate` finds it), read once.
    local_core: OnceLock<Option<Install>>,
    cores: Mutex<BTreeMap<String, Reported>>,
    file: PathBuf,
    busy: AtomicBool,
    /// A Windows hand-over of the previous process whose installer did not install, until it is reported.
    pending: Mutex<Option<(Job, Failure)>>,
    /// The release notes asked for so far, by version, for the window's lifetime (only answers, never failures).
    notes: Mutex<BTreeMap<String, ReleaseNotes>>,
    /// The installed version that waits for a restart of the window.
    restart: Mutex<Option<Restart>>,
    /// The window's update by a typed command, from the moment the command was given out.
    typed: Mutex<Option<Typed>>,
    /// The window's links, from the page's first question for the status.
    links: OnceLock<Arc<Links>>,
}

/// An update command of the window that the person runs in a terminal.
#[derive(Clone)]
struct Typed {
    at: Instant,
    /// The window's program then: only a change after it is this command's work.
    file: Option<FileId>,
    app: tauri::AppHandle,
    links: Arc<Links>,
}

/// Whether the installed file `file` is the work of the command typed `age` ago, when the program was `then`.
fn by_the_command(age: Duration, then: Option<&FileId>, file: &FileId) -> bool {
    age <= TYPED_LIMIT && then != Some(file)
}

fn detect_here(exe: &Path) -> Install {
    let exe = std::fs::canonicalize(exe).map(plain_path).unwrap_or_else(|_| exe.to_path_buf());
    partnerit_install::detect(&partnerit_install::Facts { exe: &exe, os: std::env::consts::OS, arch: std::env::consts::ARCH }, &partnerit_install::SystemProbe)
}

/// `canonicalize` gives the verbatim form on Windows (`\\?\C:\...`, `\\?\UNC\server\share\...`). The installation's path
/// is compared with `%LOCALAPPDATA%` (`partnerit_install::detect`), handed to the installer as `/D=` and to
/// `Start-Process`, and shown; all of them want the ordinary form. Found on the win11 VM (job-q59c): a per-account
/// installation was taken for one of the whole computer.
fn plain_path(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.as_bytes().get(1) == Some(&b':') {
            return PathBuf::from(rest);
        }
    }
    p
}

/// What the Windows hand-over writes when its installer did not install ([`installer_script`]).
#[derive(Deserialize)]
struct Handover {
    code: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

/// Reads and removes the hand-over's outcome: the update it was and its failure.
fn take_handover(path: &Path) -> Option<(Job, Failure)> {
    let text = std::fs::read_to_string(path).ok();
    let _ = std::fs::remove_file(path);
    let h: Handover = serde_json::from_str(text?.trim_start_matches('\u{feff}')).ok()?;
    let code = match h.code.as_str() {
        "update_cancelled" => "update_cancelled",
        "update_not_authorized" => "update_not_authorized",
        "update_checksum_mismatch" => "update_checksum_mismatch",
        _ => "update_install_failed",
    };
    Some((Job { target: "window", from: h.from, to: h.to, method: Method::Installer }, Failure::new(code, h.detail)))
}

impl Updates {
    pub fn new(emit: Emit, config_dir: &Path) -> Arc<Updates> {
        Self::asking(build_source(), emit, config_dir)
    }

    fn asking(source: Option<Source>, emit: Emit, config_dir: &Path) -> Arc<Updates> {
        let file = config_dir.join(CORE_INSTALLS_FILE);
        let cores = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let check = if source.is_some() { Check::NotAsked } else { Check::Off };
        let pending = Mutex::new(take_handover(&config_dir.join(HANDOVER_FILE)));
        Arc::new(Updates { emit, source, check: Mutex::new(check), newest: Mutex::default(), window: OnceLock::new(), local_core: OnceLock::new(), cores: Mutex::new(cores), file, busy: AtomicBool::new(false), pending, notes: Mutex::new(BTreeMap::new()), restart: Mutex::default(), typed: Mutex::default(), links: OnceLock::new() })
    }

    /// Reports a failed hand-over of the previous process once the page asks for the status (its listeners are up by
    /// then): the page is told as of a failed update, and `app_update_failed` is recorded once the local core links.
    fn report_handover(self: &Arc<Self>, links: Arc<Links>) {
        let Some((job, failure)) = lock(&self.pending).take() else { return };
        self.progress("window", "failed", json!({ "code": failure.code, "detail": failure.detail }));
        tauri::async_runtime::spawn(async move {
            let deadline = tokio::time::Instant::now() + HANDOVER_RECORD_WAIT;
            while !links.get(crate::cores::LOCAL).is_some_and(|l| l.is_linked()) && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Self::record(&links, &job, Some(&failure)).await;
        });
    }

    /// Reads the installations. Asks nobody on the network.
    pub fn start(self: &Arc<Self>) {
        let warm = self.clone();
        // The package database is asked off the page's thread, before the page's first status.
        tauri::async_runtime::spawn_blocking(move || {
            let w = warm.window();
            window_log!("this window: {:?} at {} (writable: {})", w.kind, w.path, w.writable);
            warm.local_core();
            if matches!(w.kind, Kind::Deb | Kind::Rpm | Kind::Arch) {
                warm.watch_package();
            }
        });
    }

    /// Asks for the newest release, because the person wants to know. One question at a time, and none while an update runs, which
    /// works with the release that was found. The page is told when it starts and when it ends.
    pub async fn check_now(&self) {
        let Some(source) = self.source.clone() else { return };
        {
            let mut check = lock(&self.check);
            if matches!(*check, Check::Running) || self.busy.load(Ordering::SeqCst) {
                return;
            }
            *check = Check::Running;
        }
        self.tell_status();
        let ended = match fetch_latest(&source).await {
            Ok(r) => {
                *lock(&self.newest) = Some(r);
                Check::Done
            }
            Err(e) => {
                window_log!("the newest release could not be read: {}", e.detail);
                Check::Failed { reached: e.reached }
            }
        };
        *lock(&self.check) = ended;
        self.tell_status();
    }

    fn tell_status(&self) {
        let linked = self.links.get().and_then(|l| l.get(crate::cores::LOCAL)).is_some_and(|l| l.is_linked());
        (self.emit)(STATUS_EVENT, serde_json::to_value(self.status(linked)).unwrap_or(Value::Null));
    }

    /// Looks after the window's own package for the window's lifetime (its own thread; Linux packages only).
    fn watch_package(self: Arc<Self>) {
        let Some(running) = installed::running_file() else { return };
        std::thread::spawn(move || {
            let path = PathBuf::from(&self.window().path);
            let package = self.window().package.clone().unwrap_or_else(|| "partnerit".into());
            let mut before: Option<installed::Look> = None;
            loop {
                std::thread::sleep(LOOK_EVERY);
                let file = file_id(&path);
                if file.as_ref() == Some(&running) {
                    before = None;
                    continue;
                }
                // The window's own update decides itself what happens next.
                if self.busy.load(Ordering::SeqCst) {
                    before = None;
                    continue;
                }
                let works = installed::package_manager_works();
                let version = if works { None } else { installed::installed_version(self.window().kind, &package) };
                let now = installed::Look { file, works, version };
                match installed::verdict(&running, partnerit_link::VERSION, before.as_ref(), &now) {
                    installed::Verdict::Installed { version, file } => self.new_version_installed(version, &file),
                    installed::Verdict::Same => self.set_restart(None),
                    installed::Verdict::Unsettled => {}
                }
                before = Some(now);
            }
        });
    }

    /// Another version of the window is installed and the package manager has ended: the window restarts when that was
    /// its own typed command, else the page can offer it.
    fn new_version_installed(self: &Arc<Self>, version: String, file: &FileId) {
        let typed = lock(&self.typed).clone().filter(|t| by_the_command(t.at.elapsed(), t.file.as_ref(), file));
        if let Some(t) = typed {
            *lock(&self.typed) = None;
            if !self.busy.swap(true, Ordering::SeqCst) {
                window_log!("the typed command installed version {version} of the window: restarting into it");
                self.restart_into(t.app, t.links);
                return;
            }
        }
        self.set_restart(Some(Restart { version }));
    }

    /// The version a restart brings; `None` when the running one is installed (again). The page is told of a change.
    fn set_restart(&self, new: Option<Restart>) {
        let changed = {
            let mut r = lock(&self.restart);
            let changed = *r != new;
            *r = new.clone();
            changed
        };
        if changed {
            match new {
                Some(_) => window_log!("another version of the window is installed; a restart brings it"),
                None => window_log!("the running version of the window is installed again"),
            }
            let linked = self.links.get().and_then(|l| l.get(crate::cores::LOCAL)).is_some_and(|l| l.is_linked());
            (self.emit)(STATUS_EVENT, serde_json::to_value(self.status(linked)).unwrap_or(Value::Null));
        }
    }

    /// Tells the page that the window restarts, then waits for the local core's replacement, and at least [`SAY_RESTART`],
    /// so that a person can read why the window closes and why the local core's terminals end before it.
    async fn say_restarting(&self, links: &Links) {
        self.progress("window", "restarting", Value::Null);
        tokio::join!(core_replaced(links), tokio::time::sleep(SAY_RESTART));
    }

    /// Restarts the window into the installed version, once its local core has been replaced too. `busy` is held.
    fn restart_into(self: &Arc<Self>, app: tauri::AppHandle, links: Arc<Links>) {
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            me.say_restarting(&links).await;
            relaunch_and_exit(&app, Relaunch::Program(PathBuf::from(&me.window().path)));
        });
    }

    /// Restarts the window into the version that is installed already ([`Status::restart`]).
    pub fn restart_window(self: &Arc<Self>, app: tauri::AppHandle, links: Arc<Links>) -> Result<(), PageError> {
        if lock(&self.restart).is_none() {
            return Err(PageError::new("update_not_needed"));
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(PageError::new("update_busy"));
        }
        self.restart_into(app, links);
        Ok(())
    }

    /// The release notes of `version`, from the memory or from GitHub (a development build with no source of its own
    /// asks GitHub too: its version may be a published one; the self-test build never asks it).
    pub async fn release_notes(&self, version: &str) -> Result<ReleaseNotes, &'static str> {
        let key = notes_version(version).ok_or("not_found")?.to_string();
        if let Some(n) = lock(&self.notes).get(&key) {
            return Ok(n.clone());
        }
        let source = match &self.source {
            Some(s) => s.clone(),
            None if cfg!(feature = "ui-selftest") => return Err("offline"),
            None => Source::github(),
        };
        let n = fetch_notes(&source, &key).await?;
        lock(&self.notes).insert(key, n.clone());
        Ok(n)
    }

    fn latest(&self) -> Option<Release> {
        lock(&self.newest).clone()
    }

    fn window(&self) -> &Install {
        self.window.get_or_init(|| detect_here(&std::env::current_exe().unwrap_or_default()))
    }

    fn local_core(&self) -> Option<&Install> {
        self.local_core.get_or_init(|| crate::sidecar::locate().ok().map(|p| detect_here(&p))).as_ref()
    }

    pub fn status(&self, local_core_linked: bool) -> Status {
        let (check, problem) = match &*lock(&self.check) {
            Check::Off => ("off", None),
            Check::NotAsked => ("not_asked", None),
            Check::Running => ("checking", None),
            Check::Done => ("done", None),
            Check::Failed { reached: false } => ("failed", Some("not_reached")),
            Check::Failed { reached: true } => ("failed", Some("no_release")),
        };
        let latest = self.latest();
        let pkexec = Path::new("/usr/bin/pkexec").exists();
        let window = window_part(self.window(), partnerit_link::VERSION, latest.as_ref(), pkexec, local_core_linked, self.window_local_core_with());
        Status {
            check,
            problem,
            latest: latest.as_ref().map(|r| r.version.clone()),
            release_page: latest.as_ref().map_or_else(|| RELEASE_PAGE.to_string(), |r| r.page.clone()),
            window,
            busy: self.busy.load(Ordering::SeqCst),
            restart: lock(&self.restart).clone(),
        }
    }

    fn remember(&self, core: &str, info: &Value) {
        let (Some(version), Some(install)) = (info["version"].as_str(), info.get("install")) else { return };
        let mut cores = lock(&self.cores);
        cores.insert(core.to_string(), Reported { version: version.to_string(), install: install.clone() });
        let text = serde_json::to_vec_pretty(&*cores).unwrap_or_default();
        let tmp = self.file.with_extension("json.tmp");
        // The folder is not there yet when no settings were ever saved (the mode came from `PARTNERIT_WORK_MODE`).
        let folder = self.file.parent().map_or(Ok(()), std::fs::create_dir_all);
        if let Err(e) = folder.and_then(|()| std::fs::write(&tmp, text)).and_then(|()| std::fs::rename(&tmp, &self.file)) {
            window_log!("the cores' installations were not saved: {e}");
        }
    }

    /// The status of core `core`, asking it for its installation when it is linked.
    pub async fn core_status(&self, links: &Links, rows: &[crate::cores::Row], core: &str) -> CorePart {
        let row = rows.iter().find(|r| r.id == core);
        let link = links.get(core).filter(|l| l.is_linked());
        let linked = link.is_some();
        if let Some(l) = &link {
            if let Ok(info) = l.call_json(CORE_INSTALL_INFO, Value::Null).await {
                self.remember(core, &info);
            }
        }
        // A linked core's version is the one its welcome named (it may differ from the window's); a refused one's, the
        // one its refusal named.
        let (version, compatible) = match row.and_then(|r| r.link.as_ref()) {
            Some(LinkState::Linked { version, .. }) => (Some(version.clone()), Some(true)),
            Some(LinkState::Failed { code, detail, .. }) if code == "version_mismatch" => (partnerit_link::mismatch_core_version(detail).map(str::to_string), Some(false)),
            _ => (None, linked.then_some(true)),
        };
        let update = match row.and_then(|r| r.link.as_ref()) {
            Some(LinkState::Failed { update, .. }) => *update,
            _ => None,
        };
        let install: Option<Install> = if core == crate::cores::LOCAL {
            self.local_core().cloned()
        } else {
            lock(&self.cores).get(core).and_then(|r| install_from(&r.install))
        };
        let latest = self.latest();
        let target = core_target(partnerit_link::VERSION, latest.as_ref().map(|r| r.version.as_str()));
        core_part(core, version, compatible, update, linked, install, &target, latest.as_ref(), self.window_local_core_with(), Path::new("/usr/bin/pkexec").exists())
    }

    fn window_local_core_with(&self) -> bool {
        local_with_window(self.window(), self.local_core())
    }

    pub fn plan(&self, rows: &[crate::cores::Row]) -> Result<Plan, PageError> {
        let latest = self.latest().ok_or_else(|| PageError::new("update_check_unknown"))?;
        let status = self.status(false);
        if status.window.freshness != Freshness::Outdated {
            return Err(PageError::new("update_not_needed"));
        }
        let with = self.window_local_core_with();
        Ok(Plan {
            from: partnerit_link::VERSION.into(),
            to: latest.version.clone(),
            method: status.window.method,
            elevation: status.window.elevation,
            local_core_with_window: with,
            restarts: matches!(status.window.method, Method::Installer | Method::Package | Method::PackageFile | Method::AppImage | Method::Terminal),
            mismatching: mismatching(rows, partnerit_link::VERSION, &latest.version, latest.protocols, with),
        })
    }
}

fn install_from(v: &Value) -> Option<Install> {
    // The core's answer is read field by field: the type is the window's, and an older core may lack a field.
    let kind: Kind = serde_json::from_value(v.get("kind")?.clone()).ok()?;
    let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    Some(Install {
        kind,
        os: text("os")?,
        arch: text("arch")?,
        path: text("path").unwrap_or_default(),
        package: text("package"),
        repository: v.get("repository").and_then(Value::as_bool).unwrap_or(false),
        store: v.get("store").and_then(Value::as_bool).unwrap_or(false),
        writable: v.get("writable").and_then(Value::as_bool).unwrap_or(false),
        distro: text("distro"),
    })
}

/// A core's part (pure). `compatible`: whether it can link with this window (`CorePart::matches_window`); `update`: the
/// end to update when it cannot; `local_with`: the window's update covers the local core.
#[allow(clippy::too_many_arguments)]
pub fn core_part(core: &str, version: Option<String>, compatible: Option<bool>, update: Option<partnerit_link::Side>, linked: bool, install: Option<Install>, target: &str, latest: Option<&Release>, local_with: bool, pkexec: bool) -> CorePart {
    let freshness = match (&version, latest) {
        (Some(v), Some(r)) => partnerit_install::compare(v, &r.version),
        _ => Freshness::Unknown,
    };
    let matches_window = compatible;
    let mut part = CorePart { core: core.into(), version, freshness, matches_window, update, linked, install: install.clone(), method: Method::Manual, elevation: None, target: None, command: None, tab_core: None, can_update: false };
    // A core too new for the window needs no update of its own: the window does.
    let needs = (matches_window == Some(false) && update != Some(partnerit_link::Side::Window)) || freshness == Freshness::Outdated;
    let local = core == crate::cores::LOCAL;
    if local && local_with {
        part.method = Method::WithWindow;
        return part;
    }
    let Some(install) = install else {
        return part;
    };
    let (method, command) = core_command(&install, target);
    part.method = method;
    part.target = Some(target.to_string());
    if local && matches!(install.kind, Kind::Deb | Kind::Rpm) && !install.store && pkexec {
        // The local core on this computer: the window can run its package update under polkit itself.
        part.method = if install.repository { Method::Package } else { Method::PackageFile };
        part.elevation = Some(Elevation::Polkit);
        part.can_update = needs;
        return part;
    }
    if method == Method::Terminal {
        part.elevation = Some(Elevation::Sudo);
        part.command = command;
        if linked {
            part.tab_core = Some(core.to_string());
        }
        part.can_update = needs;
    } else if method == Method::Wizard {
        part.can_update = needs;
    }
    part
}

// ---------------------------------------------------------------- carrying an update out

/// What one update does.
struct Job {
    target: &'static str,
    from: String,
    to: String,
    method: Method,
}

impl Updates {
    fn progress(&self, target: &str, phase: &str, more: Value) {
        let mut v = json!({ "target": target, "phase": phase });
        if let (Some(o), Some(m)) = (v.as_object_mut(), more.as_object()) {
            o.extend(m.clone());
        }
        (self.emit)(PROGRESS_EVENT, v);
    }

    async fn record(links: &Links, job: &Job, failure: Option<&Failure>) {
        let event = if failure.is_some() { "failed" } else { "started" };
        match failure {
            Some(f) => window_log!("the update of the {} from {} to {} ({:?}) failed: {}{}", job.target, job.from, job.to, job.method, f.code, logged_detail(f)),
            None => window_log!("the update of the {} from {} to {} ({:?}) started", job.target, job.from, job.to, job.method),
        }
        let Some(local) = links.get(crate::cores::LOCAL).filter(|l| l.is_linked()) else { return };
        let method = serde_json::to_value(job.method).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let mut args = json!({ "event": event, "from": job.from, "to": job.to, "method": method });
        if let Some(f) = failure {
            args["detail"] = json!(format!("{}: {}", f.code, f.detail));
        }
        let _ = local.call_json(CORE_UPDATE_RECORD, args).await;
    }

    /// Starts the window's update. `Terminal` is an answer, and the window restarts once the command has installed its
    /// new version ([`Updates::watch_package`]); the others run in the background. When the newest version is installed
    /// already and only the restart is left, the window restarts.
    pub fn start_window(self: &Arc<Self>, app: tauri::AppHandle, links: Arc<Links>) -> Result<Started, PageError> {
        let local_linked = links.get(crate::cores::LOCAL).is_some_and(|l| l.is_linked());
        let status = self.status(local_linked);
        let latest = self.latest().ok_or_else(|| PageError::new("update_check_unknown"))?;
        if status.window.freshness != Freshness::Outdated {
            return Err(PageError::new("update_not_needed"));
        }
        if !status.window.can_update && status.window.method != Method::Terminal {
            return Err(PageError { code: "update_unavailable".into(), data: json!({ "blocked": status.window.blocked }) });
        }
        if status.restart.as_ref().is_some_and(|r| r.version == latest.version) {
            self.restart_window(app, links)?;
            return Ok(Started::Running);
        }
        if status.window.method == Method::Terminal {
            let command = status.window.command.ok_or_else(|| PageError::new("update_unavailable"))?;
            *lock(&self.typed) = Some(Typed { at: Instant::now(), file: file_id(Path::new(&self.window().path)), app, links });
            return Ok(Started::Terminal { command, tab_core: local_linked.then(|| crate::cores::LOCAL.to_string()) });
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(PageError::new("update_busy"));
        }
        let job = Job { target: "window", from: partnerit_link::VERSION.into(), to: latest.version.clone(), method: status.window.method };
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            Self::record(&links, &job, None).await;
            // The package manager replaces the core's program: should the core end meanwhile, nothing starts the old one.
            let hold = matches!(job.method, Method::Package | Method::PackageFile).then(|| links.shared().hold_local());
            let result = me.run_window(&links, &job, &latest).await;
            drop(hold);
            match result {
                Ok(relaunch) => {
                    me.say_restarting(&links).await;
                    relaunch_and_exit(&app, relaunch);
                }
                Err(f) => {
                    Self::record(&links, &job, Some(&f)).await;
                    me.progress("window", "failed", json!({ "code": f.code, "detail": f.detail, "command": me.status(false).window.command }));
                    me.busy.store(false, Ordering::SeqCst);
                }
            }
        });
        Ok(Started::Running)
    }

    /// Starts the local core's own update (a packaged core beside a window that the window's update does not cover).
    pub fn start_local_core(self: &Arc<Self>, links: Arc<Links>, part: CorePart) -> Result<Started, PageError> {
        if !part.can_update {
            return Err(PageError::new("update_unavailable"));
        }
        match part.method {
            Method::Terminal => {
                return Ok(Started::Terminal { command: part.command.unwrap_or_default(), tab_core: part.tab_core });
            }
            Method::Package | Method::PackageFile => {}
            _ => return Err(PageError::new("update_unavailable")),
        }
        let install = part.install.clone().ok_or_else(|| PageError::new("update_unavailable"))?;
        let target = part.target.clone().ok_or_else(|| PageError::new("update_unavailable"))?;
        let latest = self.latest();
        if part.method == Method::PackageFile && latest.as_ref().map(|r| r.version.as_str()) != Some(target.as_str()) {
            // The files come from the newest release only.
            return Err(PageError::new("update_unavailable"));
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(PageError::new("update_busy"));
        }
        let job = Job { target: "local_core", from: part.version.clone().unwrap_or_default(), to: target.clone(), method: part.method };
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            Self::record(&links, &job, None).await;
            let hold = links.shared().hold_local();
            let r = match job.method {
                Method::Package => me.package_from_repository("local_core", &install, &target, &["partnerit-core"]).await,
                _ => match latest {
                    Some(rel) => me.package_files("local_core", &install, &rel, false, true).await,
                    None => Err(Failure::new("update_check_unknown", "the newest release is not known")),
                },
            };
            drop(hold);
            match r {
                Ok(()) => {
                    // "Done" once the window is linked to the new core, not while the old one still runs.
                    core_replaced(&links).await;
                    me.progress("local_core", "done", Value::Null);
                }
                Err(f) => {
                    Self::record(&links, &job, Some(&f)).await;
                    me.progress("local_core", "failed", json!({ "code": f.code, "detail": f.detail }));
                }
            }
            me.busy.store(false, Ordering::SeqCst);
        });
        Ok(Started::Running)
    }

    /// Runs the window's update; `Ok` with what to start once the window has exited.
    async fn run_window(&self, links: &Links, job: &Job, release: &Release) -> Result<Relaunch, Failure> {
        let with_core = local_with_window(self.window(), self.local_core());
        match job.method {
            Method::Package => {
                let mut pkgs = vec![self.window().package.as_deref().unwrap_or("partnerit")];
                if with_core {
                    pkgs.push("partnerit-core");
                }
                self.package_from_repository("window", self.window(), &release.version, &pkgs).await?;
                Ok(Relaunch::Program(PathBuf::from(&self.window().path)))
            }
            Method::PackageFile => {
                self.package_files("window", self.window(), release, true, with_core).await?;
                Ok(Relaunch::Program(PathBuf::from(&self.window().path)))
            }
            Method::AppImage => {
                self.appimage(release).await?;
                Ok(Relaunch::Program(PathBuf::from(&self.window().path)))
            }
            Method::Installer => self.installer(links, release, with_core).await,
            _ => Err(Failure::new("update_unavailable", "this installation is updated by hand")),
        }
    }

    /// Downloads the release's file `name` into `dest`, checks it and returns the SHA-256 it was checked against.
    async fn checked_download(&self, target: &str, release: &Release, name: &str, sums: &str, dest: &Path) -> Result<String, Failure> {
        let source = self.source.clone().ok_or_else(|| Failure::new("update_check_unknown", "this build does not update"))?;
        let asset = release.asset(name).cloned().ok_or_else(|| Failure::new("update_no_asset", format!("the release has no {name}")))?;
        self.progress(target, "downloading", json!({ "file": name, "bytes": 0, "total": asset.size }));
        let sha = listed_hash(&source, release, sums, name).await?;
        let file = name.to_string();
        download(&source, &asset, dest, &sha, &|bytes, total| self.progress(target, "downloading", json!({ "file": file, "bytes": bytes, "total": total }))).await?;
        Ok(sha)
    }

    /// `pkexec` the package manager to upgrade `pkgs` from the configured repository, pinned to `version`.
    async fn package_from_repository(&self, target: &str, install: &Install, version: &str, pkgs: &[&str]) -> Result<(), Failure> {
        self.progress(target, "installing", Value::Null);
        let argv = repository_argv(install.kind, version, pkgs).ok_or_else(|| Failure::new("update_unavailable", "no package manager for this installation"))?;
        run_pkexec(&argv).await
    }

    /// Downloads the window's (and the core's) package files, checks them and installs them through `pkexec`.
    async fn package_files(&self, target: &str, install: &Install, release: &Release, window: bool, core: bool) -> Result<(), Failure> {
        let sums = sums_name(&install.os, &install.arch).ok_or_else(|| Failure::new("update_no_asset", "no release files for this system"))?;
        let dir = RunDir::new().map_err(|e| Failure::new("update_download_failed", e.to_string()))?;
        let mut files = Vec::new();
        let mut names = Vec::new();
        if window {
            names.push(window_file(install.kind, &release.version, &install.arch).ok_or_else(|| Failure::new("update_no_asset", "no window package for this system"))?);
        }
        if core {
            if let Some(f) = core_file(install.kind, &release.version, &install.arch) {
                names.push(f.name);
            }
        }
        for name in names {
            let dest = dir.0.join(&name);
            let sha = self.checked_download(target, release, &name, sums, &dest).await?;
            files.push((dest, sha));
        }
        self.progress(target, "installing", Value::Null);
        let argv = file_argv(install.kind, &files).ok_or_else(|| Failure::new("update_unavailable", "no package manager for this installation"))?;
        let r = run_pkexec(&argv).await;
        drop(dir);
        r
    }

    /// Replaces the AppImage file with the new one, checked, in one rename.
    async fn appimage(&self, release: &Release) -> Result<(), Failure> {
        let image = PathBuf::from(&self.window().path);
        let dir = image.parent().ok_or_else(|| Failure::new("appimage_not_writable", "the AppImage has no folder"))?.to_path_buf();
        let name = window_file(Kind::AppImage, &release.version, &self.window().arch).ok_or_else(|| Failure::new("update_no_asset", "no AppImage for this system"))?;
        let sums = sums_name("linux", &self.window().arch).ok_or_else(|| Failure::new("update_no_asset", "no release files for this system"))?;
        let part = dir.join(format!(".{name}.partnerit-update-{}", std::process::id()));
        let r = async {
            self.checked_download("window", release, &name, sums, &part).await?;
            self.progress("window", "installing", Value::Null);
            replace_file(&part, &image).map_err(|e| Failure::new("appimage_not_writable", format!("{}: {e}", image.display())))
        }
        .await;
        if r.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        r
    }

    /// Downloads and checks the Windows installer, stops the local core it would replace, and returns the hand-over.
    async fn installer(&self, links: &Links, release: &Release, with_core: bool) -> Result<Relaunch, Failure> {
        let name = window_file(self.window().kind, &release.version, &self.window().arch).ok_or_else(|| Failure::new("update_no_asset", "no installer for this system"))?;
        let sums = sums_name("windows", &self.window().arch).ok_or_else(|| Failure::new("update_no_asset", "no release files for this system"))?;
        // A new folder; one that exists already is refused. It is removed when this fails, else by the hand-over after
        // the installer ran, which is after this process has ended.
        let dir = RunDir::new().map_err(|e| Failure::new("update_download_failed", e.to_string()))?;
        let setup = dir.0.join(&name);
        let handover = HandoverTo { report: self.file.with_file_name(HANDOVER_FILE), from: partnerit_link::VERSION.into(), to: release.version.clone() };
        let script = |sha: &str| installer_script(&setup, sha, &dir.0, Path::new(&self.window().path), !self.window().writable, !with_core, &handover).map_err(|e| Failure::new("update_install_failed", e));
        // Tried first: a path the script cannot carry (`ps_quote`) stops the update before anything is downloaded.
        script("")?;
        let sha = self.checked_download("window", release, &name, sums, &setup).await?;
        let script = script(&sha)?;
        self.progress("window", "installing", Value::Null);
        if with_core {
            // The installer would close the running core by force (its passive mode does); stopped here it ends its
            // programs as `partnerit-core stop` does.
            if let Err(e) = links.shared().stop_local_core() {
                window_log!("the local core did not stop before the update: {e}");
            }
        }
        dir.keep();
        Ok(Relaunch::Installer { script })
    }
}

/// The package manager's command line for an upgrade from the repository, run under `pkexec`.
pub fn repository_argv(kind: Kind, version: &str, pkgs: &[&str]) -> Option<Vec<String>> {
    match kind {
        Kind::Rpm => {
            let dnf = if Path::new("/usr/bin/dnf").exists() || !Path::new("/usr/bin/yum").exists() { "/usr/bin/dnf" } else { "/usr/bin/yum" };
            let mut v: Vec<String> = vec![dnf.into(), "upgrade".into(), "-y".into(), "--refresh".into()];
            v.extend(pkgs.iter().map(|p| format!("{p}-{version}")));
            Some(v)
        }
        Kind::Deb => {
            // Two steps under one password: `apt-get update` (the repository's new index), then only these packages.
            let pinned: Vec<String> = pkgs.iter().map(|p| sq(&format!("{p}={version}"))).collect();
            let script = format!("export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --only-upgrade {}", pinned.join(" "));
            Some(vec!["/bin/sh".into(), "-c".into(), script])
        }
        _ => None,
    }
}

/// The exit code of [`INSTALL_FILES`] for a file whose copy does not have the expected SHA-256; neither apt-get nor dnf
/// ends with it.
const COPY_MISMATCH: i32 = 97;

/// What root runs to install downloaded package files: `$1` is `deb` or `rpm`, then a SHA-256 and a path for each file.
/// The files are the account's, which can change them while polkit's window waits for the password, so root copies each
/// one into a folder of its own, checks the copy and installs the copy. Its tools come from fixed folders. Others may
/// read the folder: apt reads packages as its own account `_apt`.
const INSTALL_FILES: &str = r#"
PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C DEBIAN_FRONTEND=noninteractive
export PATH LC_ALL DEBIAN_FRONTEND
umask 022
kind=$1
shift
dir=$(mktemp -d /tmp/partnerit-update.XXXXXXXXXX) || exit 1
trap 'rm -rf -- "$dir"' EXIT
trap 'exit 1' HUP INT TERM
chmod 755 "$dir" && cd "$dir" || exit 1
n=$(($# / 2))
while [ "$n" -gt 0 ]; do
    file=./${2##*/}
    cp -- "$2" "$file" || exit 1
    if ! printf '%s  %s\n' "$1" "$file" | sha256sum -c - >/dev/null 2>&1; then
        echo "the SHA-256 of $file is not the one that was checked before the password" >&2
        exit 97
    fi
    shift 2
    set -- "$@" "$file"
    n=$((n - 1))
done
case $kind in
    deb) apt-get install -y "$@" ;;
    rpm) dnf install -y "$@" ;;
    *) exit 1 ;;
esac
"#;

/// The command line that installs downloaded package files (each with the SHA-256 it was checked against), run under
/// `pkexec`: one command, so one password.
pub fn file_argv(kind: Kind, files: &[(PathBuf, String)]) -> Option<Vec<String>> {
    let kind = match kind {
        Kind::Rpm => "rpm",
        Kind::Deb => "deb",
        _ => return None,
    };
    let mut v: Vec<String> = ["/bin/sh", "-c", INSTALL_FILES, "sh", kind].map(String::from).to_vec();
    v.extend(files.iter().flat_map(|(path, sha)| [sha.clone(), path.display().to_string()]));
    Some(v)
}

/// Runs `argv` as root through `pkexec`: polkit asks the person in its own window. Exit codes of pkexec: 126 the
/// person dismissed the window, 127 not authorised or no authentication agent.
async fn run_pkexec(argv: &[String]) -> Result<(), Failure> {
    let out = tokio::process::Command::new("/usr/bin/pkexec")
        .args(argv)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| Failure::new("update_install_failed", format!("pkexec could not be started: {e}")))?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(126) => Err(Failure::new("update_cancelled", "the password window was closed")),
        Some(127) => Err(Failure::new("update_not_authorized", tail(&out.stderr))),
        Some(COPY_MISMATCH) => Err(Failure::new("update_checksum_mismatch", tail(&out.stderr))),
        c => Err(Failure::new("update_install_failed", format!("exit code {}: {}", c.map_or("none".into(), |c| c.to_string()), tail(&[out.stdout, out.stderr].concat())))),
    }
}

/// What of a failure's detail goes to the window's log: nothing of the details that end with a program's output.
fn logged_detail(f: &Failure) -> String {
    match f.code {
        "update_not_authorized" | "update_install_failed" | "update_checksum_mismatch" => String::new(),
        _ => format!(": {}", f.detail),
    }
}

/// The last lines of a program's output, for a failure's detail.
fn tail(out: &[u8]) -> String {
    let text = String::from_utf8_lossy(out);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(12)..].join("\n")
}

/// Puts `new` in place of `old` in one rename, executable, keeping the old file's name.
fn replace_file(new: &Path, old: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(new, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(new, old)
}

/// What starts once the window has exited.
#[derive(Debug)]
// The installer's script is read only by the Windows hand-over.
#[cfg_attr(not(windows), allow(dead_code))]
enum Relaunch {
    /// The new version of the window (Linux).
    Program(PathBuf),
    /// The Windows installer, then the window.
    Installer { script: String },
}

/// Where the Windows hand-over reports an installer that did not install, and the update it was.
#[derive(Debug)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct HandoverTo {
    pub report: PathBuf,
    pub from: String,
    pub to: String,
}

/// Waits (at most [`CORE_WAIT`]) until the window's local core is no longer one whose program was replaced: the
/// package's `restart-cores` stops the old one shortly after the package manager's end, and the link comes back by
/// itself to the new one. Nothing to wait for when the window has no such core.
async fn core_replaced(links: &Links) {
    let old = |l: &Arc<CoreLink>| match l.state() {
        LinkState::Linked { .. } | LinkState::Failed { reconnect: Some(_), .. } => l.program_replaced(),
        _ => false,
    };
    let deadline = tokio::time::Instant::now() + CORE_WAIT;
    while links.get(crate::cores::LOCAL).as_ref().is_some_and(old) {
        if tokio::time::Instant::now() >= deadline {
            window_log!("the local core still runs its old program after {CORE_WAIT:?}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Hands over and exits. An exit that hangs (a page or a library that does not end) is cut off after [`EXIT_LIMIT`]:
/// the new version starts only when this process has ended.
fn relaunch_and_exit(app: &tauri::AppHandle, relaunch: Relaunch) {
    std::thread::spawn(|| {
        std::thread::sleep(EXIT_LIMIT);
        window_log!("the window did not exit within {EXIT_LIMIT:?}: ended");
        // Not std::process::exit, whose handlers may be what hangs.
        #[cfg(unix)]
        // SAFETY: _exit takes a plain integer and only ends this process.
        unsafe {
            libc::_exit(0)
        }
        #[cfg(not(unix))]
        std::process::abort()
    });
    crate::selftest::update_restart_begins();
    if let Err(e) = spawn_relaunch(&relaunch) {
        window_log!("the new version could not be started: {e}");
    }
    app.exit(0);
}

/// Waits for the process `$1` to end, at most `$2` seconds, then ends it, and becomes the program `$3`: a second window
/// would hand its start to the first (single instance). The original waited without a limit on `kill -0` alone, which
/// holds for a zombie (a parent that does not collect it) and for a pid given to another process meanwhile. So the state
/// and the start time in `/proc` count where there is one: field 3 and field 22, the 1st and the 20th after the name.
#[cfg(unix)]
const RELAUNCH: &str = r#"
start() {
    kill -0 "$1" 2>/dev/null || return 1
    [ -r /proc/self/stat ] || { echo here; return 0; }
    line=
    { read -r line <"/proc/$1/stat"; } 2>/dev/null
    set -- ${line##*\) }
    case "${1:-X}" in Z | X) return 1 ;; esac
    shift 19 && echo "$1"
}
pid=$1 left=$(($2 * 5)) program=$3
first=$(start "$pid")
while [ -n "$first" ] && [ "$(start "$pid")" = "$first" ]; do
    [ "$left" -gt 0 ] || { kill -KILL "$pid" 2>/dev/null; sleep 1; break; }
    left=$((left - 1))
    sleep 0.2
done
exec "$program"
"#;

#[cfg(unix)]
fn spawn_relaunch(r: &Relaunch) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    let Relaunch::Program(program) = r else { return Ok(()) };
    std::process::Command::new("/bin/sh")
        .args(["-c", RELAUNCH, "sh", &std::process::id().to_string(), &RELAUNCH_LIMIT_S.to_string()])
        .arg(program)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
        .map(|_| ())
}

#[cfg(windows)]
fn spawn_relaunch(r: &Relaunch) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    let script = match r {
        Relaunch::Installer { script } => script.clone(),
        Relaunch::Program(p) => program_script(p).map_err(std::io::Error::other)?,
    };
    // Not DETACHED_PROCESS (the original flags were CREATE_NO_WINDOW | DETACHED_PROCESS): Windows PowerShell 5.1 started
    // without a console ran nothing at all, so the window exited and no installer ever started (seen on the win11 VM,
    // job-q59c). CREATE_NO_WINDOW gives it a hidden console of its own; the new process group keeps the window's
    // Ctrl+C away from it. The process outlives the window (no job object holds it).
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    std::process::Command::new(system_powershell(std::env::var_os("SystemRoot").as_deref()))
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
}

#[cfg(not(any(unix, windows)))]
fn spawn_relaunch(_: &Relaunch) -> std::io::Result<()> {
    Ok(())
}

/// A word quoted for PowerShell. PowerShell takes U+2018 to U+201B for a single quote as well, so such a character in a
/// path (an account named D'Arcy with U+2019) would end the word: each of them, like the ordinary one, is doubled, which
/// PowerShell reads as that one character (its own `EscapeSingleQuotedStringContent` does the same; job-t7ow). A line
/// end or another control character is refused: no path of an installation has one. The core installer's function of the
/// same name (`core_install/plan.rs`) refuses the quotation marks as well; here they come in the paths of the person's
/// own computer, whose update has to work.
fn ps_quote(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            return Err(format!("the value {s:?} cannot be put into a PowerShell command: it has the character U+{:04X}", u32::from(c)));
        }
        if matches!(c, '\'' | '\u{2018}'..='\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    Ok(out)
}

/// The PowerShell of the Windows hand-over: waits for the window to exit, runs the installer (passive, `/UPDATE`,
/// `/NOCORE` when the folder had no core, `/D=` the window's folder; when the folder is not the account's, through UAC and
/// [`elevated_installer_script`], which is what starts elevated; a hand-over that has administrator rights itself, because
/// the window was started with them, runs that script without a prompt, whatever the folder: its file is the account's
/// too, and what it starts has its rights),
/// removes it, and starts the window again, the old one when the installer did not run (UAC declined).
///
/// `/D=` (found on the win11 VM, job-q59c): without it the installer takes the folder from the registry of the account
/// it runs as (`HKCU\Software\<manufacturer>\<product>`, installMode currentUser). Through UAC that is the
/// administrator who answers the prompt, whose registry names his own installation or none (then his
/// `%LOCALAPPDATA%\Programs`), so the window's folder stayed old. NSIS reads `/D=` only as the last argument and
/// unquoted, which is how the one argument string below carries it.
///
/// `Process.Start` with the `runas` verb rather than `Start-Process -Verb RunAs` (the original): when the prompt is
/// declined, Windows PowerShell 5.1's `Start-Process` throws an `InvalidOperationException` that keeps only the
/// translated message, not the Win32 error, so the decline was reported as a failed installation (seen on the win11
/// VM, job-q59c). `Process.Start` throws the `Win32Exception` itself, with `NativeErrorCode` 1223.
///
/// An installer that did not install (the prompt declined: Win32 error 1223; any other failure to start it; an exit
/// code other than 0) leaves `{code, detail, from, to}` in `handover.report`, which the started window reports
/// ([`Updates::report_handover`]). The original design restarted the old window without a word.
///
/// The hand-over may have administrator rights (a window started with them), so it loads PowerShell's own modules only, like
/// what starts elevated: the first line sets `PSModulePath` and no command stands before it. The window that is started again
/// gets the value back that this one has ([`module_path_word`]). The command that starts it needs no search then: it is of the
/// module that `Wait-Process` loaded.
///
/// The paths hold the account's name and the chosen folder; one that [`ps_quote`] refuses is an error.
pub fn installer_script(setup: &Path, sha256: &str, dir: &Path, window: &Path, elevate: bool, no_core: bool, handover: &HandoverTo) -> Result<String, String> {
    let window_text = window.display().to_string();
    let folder = window_text.rfind(['\\', '/']).map_or("", |i| &window_text[..i]);
    let mut args = vec!["/P".to_string(), "/UPDATE".to_string()];
    if no_core {
        args.push("/NOCORE".into());
    }
    if !folder.is_empty() {
        args.push(format!("/D={folder}"));
    }
    let setup = setup.display().to_string();
    let args = args.join(" ");
    // The script travels in the elevated process's command line, so no file of the account is run elevated.
    let checked = {
        let script: Vec<u8> = elevated_installer_script(&setup, sha256, &args)?.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(script);
        format!("$si.FileName = Join-Path $PSHOME 'powershell.exe'; $si.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}'; ")
    };
    let start = if elevate {
        format!("{checked}$si.WindowStyle = 'Hidden'; $si.UseShellExecute = $true; $si.Verb = 'runas'; ")
    } else {
        // The token decides, not the folder: a folder in Program Files is writable for a window with these rights.
        format!(
            "if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) \
             {{ {checked}$si.UseShellExecute = $false; $si.CreateNoWindow = $true }} \
             else {{ $si.FileName = {}; $si.Arguments = {}; $si.UseShellExecute = $true }}; ",
            ps_quote(&setup)?,
            ps_quote(&args)?
        )
    };
    Ok(format!(
        "$ErrorActionPreference = 'Stop'; $had = $env:PSModulePath; {modules}; Wait-Process -Id {pid} -ErrorAction SilentlyContinue; $code = $null; $detail = ''; \
         try {{ $si = New-Object System.Diagnostics.ProcessStartInfo; {start}\
         $p = [System.Diagnostics.Process]::Start($si); $p.WaitForExit(); \
         if ($p.ExitCode -eq {ELEVATED_MISMATCH}) {{ $code = 'update_checksum_mismatch'; $detail = 'the SHA-256 of the installer is not the one that was checked after the download' }} \
         elseif ($null -ne $p.ExitCode -and $p.ExitCode -ne 0) {{ $code = 'update_install_failed'; $detail = \"the installer ended with exit code $($p.ExitCode)\" }} }} \
         catch {{ $e = $_.Exception; while ($null -ne $e.InnerException) {{ $e = $e.InnerException }}; \
         if ($e.NativeErrorCode -eq 1223) {{ $code = 'update_cancelled'; $detail = 'the UAC prompt was declined' }} else {{ $code = 'update_install_failed'; $detail = $_.Exception.Message }} }}; \
         Remove-Item -LiteralPath {dir} -Recurse -Force -ErrorAction SilentlyContinue; \
         if ($code) {{ try {{ [IO.File]::WriteAllText({report}, (@{{ code = $code; detail = $detail; from = {from}; to = {to} }} | ConvertTo-Json -Compress)) }} catch {{ }} }}; \
         $env:PSModulePath = {had}; Start-Process -FilePath {window}",
        modules = WINDOWS_ELEVATED_ENV[0],
        had = module_path_word(std::env::var_os("PSModulePath").as_deref()),
        pid = std::process::id(),
        dir = ps_quote(&dir.display().to_string())?,
        report = ps_quote(&handover.report.display().to_string())?,
        from = ps_quote(&handover.from)?,
        to = ps_quote(&handover.to)?,
        window = ps_quote(&window_text)?,
    ))
}

/// The PowerShell of Windows by its full path (`system_root`: the variable `SystemRoot`): a name is searched for in the window's own
/// folder and in `PATH` first, and what is started here may have administrator rights (job-hg7x).
#[cfg(any(windows, test))]
fn system_powershell(system_root: Option<&std::ffi::OsStr>) -> std::ffi::OsString {
    let mut path = system_root.filter(|root| !root.is_empty()).unwrap_or("C:\\Windows".as_ref()).to_os_string();
    path.push("\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    path
}

/// The script that starts `program` again. As in [`installer_script`], `Start-Process` comes from the system's modules, also when the
/// account has one of that name, and the program gets the window's own `PSModulePath`.
#[cfg(any(windows, test))]
fn program_script(program: &Path) -> Result<String, String> {
    Ok(format!(
        "$had = $env:PSModulePath; {modules}; Import-Module Microsoft.PowerShell.Management; $env:PSModulePath = {had}; Start-Process -FilePath {program}",
        modules = WINDOWS_ELEVATED_ENV[0],
        had = module_path_word(std::env::var_os("PSModulePath").as_deref()),
        program = ps_quote(&program.display().to_string())?,
    ))
}

/// The window's own `PSModulePath` as a PowerShell word: `$null` (which removes the variable) when it has none. Not what the
/// script finds, because PowerShell adds the account's and the system's folders to it when it starts. Only when the value cannot
/// be written into the command line, or takes too much of its 32767 characters, the script's own (`$had`) has to do.
fn module_path_word(value: Option<&std::ffi::OsStr>) -> String {
    const MAX_CHARS: usize = 8000;
    let Some(value) = value else { return "$null".into() };
    value.to_str().filter(|v| v.chars().count() <= MAX_CHARS).and_then(|v| ps_quote(v).ok()).unwrap_or_else(|| "$had".into())
}

/// The exit code of [`elevated_installer_script`] for an installer whose copy does not have the expected SHA-256 (an NSIS
/// installer ends with 0, 1 or 2).
const ELEVATED_MISMATCH: i32 = 1097;

/// The PowerShell that runs with administrator rights: it copies the installer into a folder only administrators can
/// change, checks the copy's SHA-256, runs the copy and ends with its exit code. The downloaded file is the account's,
/// which can change it while the UAC prompt waits. `%TEMP%` is that folder too, because the installer unpacks its own
/// helpers there. Not `UseShellExecute`: the shell would ask the account's own settings how to open a program.
fn elevated_installer_script(setup: &str, sha256: &str, args: &str) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];
    lines.extend(WINDOWS_ELEVATED_ENV.map(String::from));
    lines.extend(["$code = 1098".to_string(), "try {".into()]);
    lines.extend(windows_admin_folder("$work", "partnerit-update"));
    lines.extend([
        "$copy = $work + '\\setup.exe'".to_string(),
        format!("[IO.File]::Copy({}, $copy)", ps_quote(setup)?),
        format!("if ((Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash -ne {}) {{ $code = {ELEVATED_MISMATCH} }} else {{", ps_quote(&sha256.to_ascii_uppercase())?),
        "$env:TEMP = $work; $env:TMP = $work".into(),
        "$si = New-Object System.Diagnostics.ProcessStartInfo; $si.FileName = $copy; $si.WorkingDirectory = $work; $si.UseShellExecute = $false".into(),
        format!("$si.Arguments = {}", ps_quote(args)?),
        "$p = [System.Diagnostics.Process]::Start($si); $p.WaitForExit(); $code = $p.ExitCode }".into(),
        // The installer's own helpers may end a moment after it.
        "} finally { foreach ($i in 1..10) { if (-not $work -or -not (Test-Path -LiteralPath $work)) { break }; Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 300 } }".into(),
        "exit $code".into(),
    ]);
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------- the commands of the page

/// The window's status against the newest release (`check: "not_asked"` until [`update_check`]).
#[tauri::command]
pub fn update_status(updates: tauri::State<'_, Arc<Updates>>, links: tauri::State<'_, Arc<Links>>) -> Status {
    let _ = updates.links.set(links.inner().clone());
    updates.inner().report_handover(links.inner().clone());
    updates.status(links.get(crate::cores::LOCAL).is_some_and(|l| l.is_linked()))
}

/// Asks GitHub for the newest release: the person pressed the button. `app-update-status` says `checking`, then the result; the answer is
/// the status after it.
#[tauri::command]
pub async fn update_check(updates: tauri::State<'_, Arc<Updates>>, links: tauri::State<'_, Arc<Links>>) -> Result<Status, ()> {
    updates.check_now().await;
    Ok(updates.status(links.get(crate::cores::LOCAL).is_some_and(|l| l.is_linked())))
}

/// The status of a core (its version, how it is installed, how it is updated).
#[tauri::command]
pub async fn update_core_status(updates: tauri::State<'_, Arc<Updates>>, links: tauri::State<'_, Arc<Links>>, controller: tauri::State<'_, Arc<crate::app_state::Controller>>, on_core: String) -> Result<CorePart, PageError> {
    let rows = controller.cores_view().cores;
    Ok(updates.core_status(&links, &rows, &on_core).await)
}

/// What the window's update would do, with the linked cores that would no longer match, for the page to confirm.
#[tauri::command]
pub fn update_window_plan(updates: tauri::State<'_, Arc<Updates>>, controller: tauri::State<'_, Arc<crate::app_state::Controller>>) -> Result<Plan, PageError> {
    updates.plan(&controller.cores_view().cores)
}

/// Starts the window's update (after the page's confirmation).
#[tauri::command]
pub fn update_window_start(app: tauri::AppHandle, updates: tauri::State<'_, Arc<Updates>>, links: tauri::State<'_, Arc<Links>>) -> Result<Started, PageError> {
    updates.start_window(app, links.inner().clone())
}

/// Restarts the window into its version that is installed already (`restart` of the status). It answers, then
/// `app-update-progress` says `restarting` and the window closes. `update_not_needed`: no other version is installed.
#[tauri::command]
pub fn update_window_restart(app: tauri::AppHandle, updates: tauri::State<'_, Arc<Updates>>, links: tauri::State<'_, Arc<Links>>) -> Result<(), PageError> {
    updates.inner().restart_window(app, links.inner().clone())
}

/// Starts a core's update: the local core's package under polkit, or the terminal command of any core.
#[tauri::command]
pub async fn update_core_start(updates: tauri::State<'_, Arc<Updates>>, links: tauri::State<'_, Arc<Links>>, controller: tauri::State<'_, Arc<crate::app_state::Controller>>, on_core: String) -> Result<Started, PageError> {
    let rows = controller.cores_view().cores;
    let part = updates.core_status(&links, &rows, &on_core).await;
    if on_core != crate::cores::LOCAL {
        return match (part.method, part.command) {
            (Method::Terminal, Some(command)) if part.can_update => Ok(Started::Terminal { command, tab_core: part.tab_core }),
            _ => Err(PageError::new("update_unavailable")),
        };
    }
    updates.inner().start_local_core(links.inner().clone(), part)
}

/// The notes of the release tagged `v<version>` (default: this window's version), asked from GitHub once per version
/// and kept for the window's lifetime. Errors: `offline`, `not_found`, `rate_limited`, `failed`.
#[tauri::command]
pub async fn release_notes(updates: tauri::State<'_, Arc<Updates>>, version: Option<String>) -> Result<ReleaseNotes, PageError> {
    let version = version.unwrap_or_else(|| partnerit_link::VERSION.to_string());
    updates.release_notes(&version).await.map_err(PageError::new)
}

#[cfg(test)]
pub(crate) mod tests;
