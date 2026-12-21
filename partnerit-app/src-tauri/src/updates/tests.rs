//! The update logic against a fake release server on 127.0.0.1 (no real network) and described installations.

use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::io::AsyncReadExt as _;

fn install(kind: Kind, arch: &str) -> Install {
    let os = match kind {
        Kind::WindowsInstallerUser | Kind::WindowsInstallerMachine | Kind::WindowsFolder => "windows",
        _ => "linux",
    };
    Install { kind, os: os.into(), arch: arch.into(), path: "/usr/bin/partnerit-app".into(), package: Some("partnerit".into()), repository: true, writable: false, distro: None }
}

/// The assets of v0.2.9 exactly as published (from `gh release view v0.2.9`), for another version.
fn published(version: &str) -> Release {
    let names = [
        format!("partnerit-{version}-1-aarch64.pkg.tar.zst"),
        format!("partnerit-{version}-1-x86_64.pkg.tar.zst"),
        format!("partnerit-{version}-1.aarch64.rpm"),
        format!("partnerit-{version}-1.x86_64.rpm"),
        format!("partnerit-core-{version}-1-x86_64.pkg.tar.zst"),
        format!("partnerit-core-{version}-1.x86_64.rpm"),
        format!("partnerit-core-{version}-1.aarch64.rpm"),
        format!("partnerit-core-v{version}-x86_64-pc-windows-msvc.zip"),
        format!("partnerit-core_{version}_amd64.deb"),
        format!("partnerit-core_{version}_arm64.deb"),
        format!("partnerit_{version}_aarch64.AppImage"),
        format!("partnerit_{version}_amd64.AppImage"),
        format!("partnerit_{version}_amd64.deb"),
        format!("partnerit_{version}_arm64.deb"),
        format!("PartnerIT_{version}_x64-setup.exe"),
        "SHA256SUMS-linux".into(),
        "SHA256SUMS-linux-arm64".into(),
        "SHA256SUMS-windows".into(),
    ];
    let base = format!("https://github.com/PartnerIT-pl/partnerit/releases/download/v{version}");
    Release { version: version.into(), page: RELEASE_PAGE.into(), assets: names.into_iter().map(|n| Asset { url: format!("{base}/{n}"), name: n, size: 1 }).collect() }
}

// ---------------------------------------------------------------- the release

fn api_body(tag: &str, prerelease: bool, draft: bool, base: &str) -> String {
    json!({
        "tag_name": tag,
        "html_url": format!("https://github.com/PartnerIT-pl/partnerit/releases/tag/{tag}"),
        "draft": draft,
        "prerelease": prerelease,
        "assets": [
            { "name": "SHA256SUMS-linux", "browser_download_url": format!("{base}/{tag}/SHA256SUMS-linux"), "size": 10 },
            { "name": "evil.deb", "browser_download_url": "https://example.test/evil.deb", "size": 10 },
            { "name": "other.deb", "browser_download_url": format!("{base}/v0.0.1/other.deb"), "size": 10 }
        ]
    })
    .to_string()
}

#[test]
fn a_release_is_read_with_only_its_own_downloads() {
    let s = Source::github();
    let r = parse_release(api_body("v0.3.0", false, false, &s.download).as_bytes(), &s).unwrap();
    assert_eq!(r.version, "0.3.0");
    assert_eq!(r.page, "https://github.com/PartnerIT-pl/partnerit/releases/tag/v0.3.0");
    assert_eq!(r.assets.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["SHA256SUMS-linux"], "an asset elsewhere or of another tag is dropped");
}

#[test]
fn pre_releases_drafts_and_odd_tags_are_refused() {
    let s = Source::github();
    assert!(parse_release(api_body("v0.3.0-rc.1", true, false, &s.download).as_bytes(), &s).is_err());
    assert!(parse_release(api_body("v0.3.0-rc.1", false, false, &s.download).as_bytes(), &s).is_err(), "a pre-release tag even when not marked");
    assert!(parse_release(api_body("v0.3.0", false, true, &s.download).as_bytes(), &s).is_err());
    assert!(parse_release(api_body("apt", false, false, &s.download).as_bytes(), &s).is_err(), "the rolling releases are no versions");
    assert!(parse_release(b"<html>", &s).is_err());
}

/// A server that answers every request with `answer(path)` (status line and body) and keeps the request heads.
async fn fake_server(answer: impl Fn(&str) -> (String, Vec<u8>) + Send + Sync + 'static) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (answer, kept) = (Arc::new(answer), heads.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let (answer, kept) = (answer.clone(), kept.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 8192];
                let n = s.read(&mut b).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&b[..n]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                lock(&kept).push(head);
                let (status, body) = answer(&path);
                let mut out = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                out.extend_from_slice(&body);
                let _ = s.write_all(&out).await;
            });
        }
    });
    (base, heads)
}

#[tokio::test]
async fn the_check_asks_the_api_with_a_generic_agent_only() {
    // The body names the download base of the server, which is known only once it listens: a late-bound cell.
    let body = Arc::new(Mutex::new(String::new()));
    let b2 = body.clone();
    let (base, heads) = fake_server(move |_| ("200 OK".into(), lock(&b2).clone().into_bytes())).await;
    let s = Source::test(&base);
    *lock(&body) = api_body("v0.3.0", false, false, &s.download);
    let r = fetch_latest(&s).await.unwrap();
    assert_eq!(r.version, "0.3.0");
    assert_eq!(r.assets.len(), 1);
    let head = lock(&heads)[0].to_ascii_lowercase();
    assert!(head.starts_with("get /repos/partnerit-pl/partnerit/releases/latest "), "{head}");
    assert!(head.contains("user-agent: partnerit-update-check\r\n"), "{head}");
    let names: Vec<&str> = head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(n, _)| n).collect();
    for n in &names {
        assert!(["user-agent", "accept", "x-github-api-version", "host", "accept-encoding"].contains(n), "an unexpected header {n} in {head}");
    }
}

#[tokio::test]
async fn a_failed_check_is_an_error_not_a_release() {
    let (base, _) = fake_server(|_| ("500 Internal Server Error".into(), b"x".to_vec())).await;
    assert!(fetch_latest(&Source::test(&base)).await.is_err());
    let (base, _) = fake_server(|_| ("200 OK".into(), vec![b' '; RELEASE_MAX + 1])).await;
    assert!(fetch_latest(&Source::test(&base)).await.unwrap_err().contains("too large"));
}

// ---------------------------------------------------------------- downloads

#[test]
fn downloads_come_only_from_the_repository_and_github_s_asset_hosts() {
    let s = Source::github();
    let ok = |u: &str| s.allowed(&reqwest::Url::parse(u).unwrap());
    assert!(ok("https://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/x.deb"));
    assert!(ok("https://objects.githubusercontent.com/github-production-release-asset/1/x"));
    assert!(ok("https://release-assets.githubusercontent.com/github-production-release-asset/1/x"));
    assert!(ok("https://api.github.com/repos/PartnerIT-pl/partnerit/releases/latest"));
    assert!(!ok("https://github.com/someone/else/releases/download/v1/x.deb"));
    assert!(!ok("http://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/x.deb"));
    assert!(!ok("https://example.test/PartnerIT-pl/partnerit/x"));
    assert!(!ok("https://github.com.example.test/PartnerIT-pl/partnerit/x"));
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn a_download_is_checked_against_the_release_s_checksum_file() {
    let file = b"the new package".to_vec();
    let sums = format!("{}  partnerit_0.3.0_amd64.deb\n{}  other\n", sha(&file), "0".repeat(64));
    let f2 = file.clone();
    let (base, _) = fake_server(move |path| match path.rsplit('/').next().unwrap() {
        "SHA256SUMS-linux" => ("200 OK".into(), sums.clone().into_bytes()),
        "partnerit_0.3.0_amd64.deb" => ("200 OK".into(), f2.clone()),
        "bad.deb" => ("200 OK".into(), b"tampered".to_vec()),
        _ => ("404 Not Found".into(), Vec::new()),
    })
    .await;
    let s = Source::test(&base);
    let asset = |n: &str| Asset { name: n.into(), url: format!("{}/v0.3.0/{n}", s.download), size: 0 };
    let release = Release { version: "0.3.0".into(), page: RELEASE_PAGE.into(), assets: vec![asset("SHA256SUMS-linux"), asset("partnerit_0.3.0_amd64.deb"), asset("bad.deb")] };
    let dir = RunDir::new().unwrap();
    let hash = listed_hash(&s, &release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen2 = seen.clone();
    download(&s, &release.assets[1], &dir.0.join("a.deb"), &hash, &move |n, _| {
        seen2.store(n as usize, Ordering::SeqCst);
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read(dir.0.join("a.deb")).unwrap(), file);
    assert_eq!(seen.load(Ordering::SeqCst), file.len());
    let e = download(&s, &release.assets[2], &dir.0.join("b.deb"), &hash, &|_, _| {}).await.unwrap_err();
    assert_eq!(e.code, "update_checksum_mismatch");
    assert!(!dir.0.join("b.deb").exists(), "a file that does not check is removed");
    let e = listed_hash(&s, &release, "SHA256SUMS-linux", "missing.deb").await.unwrap_err();
    assert_eq!(e.code, "update_no_asset");
}

#[tokio::test]
async fn a_redirect_to_another_host_is_refused() {
    let (other, other_heads) = fake_server(|_| ("200 OK".into(), b"x".to_vec())).await;
    // 127.0.0.2 is another host than the test server's 127.0.0.1.
    let elsewhere = other.replace("127.0.0.1", "127.0.0.2");
    let (base, _) = fake_server(move |_| (format!("302 Found\r\nLocation: {elsewhere}/x"), Vec::new())).await;
    let s = Source::test(&base);
    let a = Asset { name: "x".into(), url: format!("{}/v0.3.0/x", s.download), size: 0 };
    let dir = RunDir::new().unwrap();
    let e = download(&s, &a, &dir.0.join("x"), &sha(b"x"), &|_, _| {}).await.unwrap_err();
    assert_eq!(e.code, "update_download_failed");
    assert!(lock(&other_heads).is_empty(), "nothing reached the other host");
    let a = Asset { name: "x".into(), url: "https://example.test/x".into(), size: 0 };
    assert_eq!(download(&s, &a, &dir.0.join("y"), &sha(b"x"), &|_, _| {}).await.unwrap_err().code, "update_download_failed");
}

// ---------------------------------------------------------------- names and decisions

#[test]
fn the_window_s_files_have_the_published_names() {
    let r = published("0.2.9");
    for (kind, arch) in [(Kind::Deb, "x86_64"), (Kind::Deb, "aarch64"), (Kind::Rpm, "x86_64"), (Kind::Rpm, "aarch64"), (Kind::Arch, "x86_64"), (Kind::Arch, "aarch64"), (Kind::AppImage, "x86_64"), (Kind::AppImage, "aarch64"), (Kind::WindowsInstallerUser, "x86_64")] {
        let name = window_file(kind, "0.2.9", arch).unwrap();
        assert!(r.asset(&name).is_some(), "{kind:?} {arch}: {name}");
    }
    assert_eq!(window_file(Kind::WindowsInstallerUser, "0.2.9", "aarch64"), None, "no Windows arm64 build");
    for (kind, arch) in [(Kind::Deb, "aarch64"), (Kind::Rpm, "x86_64"), (Kind::Arch, "x86_64")] {
        assert!(r.asset(&core_file(kind, "0.2.9", arch).unwrap().name).is_some(), "core {kind:?} {arch}");
    }
}

#[test]
fn the_window_s_method_follows_its_installation() {
    let r = published("0.3.0");
    let part = |i: &Install, pkexec: bool, linked: bool| window_part(i, "0.2.9", Some(&r), pkexec, linked, true);

    let p = part(&install(Kind::Rpm, "x86_64"), true, false);
    assert_eq!((p.freshness, p.method, p.elevation, p.can_update), (Freshness::Outdated, Method::Package, Some(Elevation::Polkit), true));

    let mut deb = install(Kind::Deb, "aarch64");
    deb.repository = false;
    let p = part(&deb, true, false);
    assert_eq!((p.method, p.can_update), (Method::PackageFile, true));

    let p = part(&install(Kind::Deb, "x86_64"), false, true);
    assert_eq!((p.method, p.elevation, p.can_update), (Method::Terminal, Some(Elevation::Sudo), true));
    assert_eq!(p.command.as_deref(), Some("sudo apt-get update && sudo apt-get install --only-upgrade partnerit=0.3.0 partnerit-core=0.3.0"));
    assert!(!part(&install(Kind::Deb, "x86_64"), false, false).can_update, "no tab without a linked local core");

    let p = part(&install(Kind::Arch, "x86_64"), true, true);
    assert_eq!((p.method, p.command.as_deref()), (Method::Terminal, Some("sudo pacman -Syu")));
    let mut arch = install(Kind::Arch, "x86_64");
    arch.repository = false;
    let c = part(&arch, true, true).command.unwrap();
    assert!(c.starts_with("sudo pacman -U 'https://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/partnerit-0.3.0-1-x86_64.pkg.tar.zst' 'https://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/partnerit-core-0.3.0-1-x86_64.pkg.tar.zst'"), "{c}");
    let mut aur = install(Kind::Arch, "x86_64");
    aur.package = Some("partnerit-bin".into());
    assert_eq!(part(&aur, true, true).blocked, Some("manual"));

    let mut image = install(Kind::AppImage, "x86_64");
    let p = part(&image, false, false);
    assert_eq!((p.method, p.blocked, p.can_update), (Method::AppImage, Some("appimage_not_writable"), false));
    image.writable = true;
    assert!(part(&image, false, false).can_update);

    let p = part(&install(Kind::WindowsInstallerMachine, "x86_64"), false, false);
    assert_eq!((p.method, p.elevation, p.can_update), (Method::Installer, Some(Elevation::Uac), true));
    let mut user = install(Kind::WindowsInstallerUser, "x86_64");
    user.writable = true;
    assert_eq!(part(&user, false, false).elevation, None, "the account's own folder needs no UAC");
    assert_eq!(part(&install(Kind::WindowsInstallerUser, "aarch64"), false, false).blocked, Some("no_release_file"));

    assert_eq!(part(&install(Kind::Manual, "x86_64"), true, true).blocked, Some("manual"));
}

#[test]
fn nothing_is_offered_without_a_newer_release() {
    let i = install(Kind::Rpm, "x86_64");
    let p = window_part(&i, "0.3.0", Some(&published("0.3.0")), true, true, true);
    assert_eq!((p.freshness, p.can_update), (Freshness::Current, false));
    let p = window_part(&i, "0.3.1", Some(&published("0.3.0")), true, true, true);
    assert_eq!((p.freshness, p.can_update), (Freshness::Newer, false));
    let p = window_part(&i, "0.2.9", None, true, true, true);
    assert_eq!((p.freshness, p.can_update), (Freshness::Unknown, false));
}

#[test]
fn a_core_s_command_fits_its_installation() {
    let cmd = |i: &Install| core_command(i, "0.3.0");
    assert_eq!(cmd(&install(Kind::Rpm, "x86_64")), (Method::Terminal, Some("sudo dnf upgrade --refresh 'partnerit-core-0.3.0'".into())));
    assert_eq!(cmd(&install(Kind::Deb, "x86_64")), (Method::Terminal, Some("sudo apt-get update && sudo apt-get install --only-upgrade 'partnerit-core=0.3.0'".into())));
    assert_eq!(cmd(&install(Kind::Arch, "aarch64")).1.as_deref(), Some("sudo pacman -Syu"));
    let mut deb = install(Kind::Deb, "aarch64");
    deb.repository = false;
    let c = cmd(&deb).1.unwrap();
    assert!(c.contains("curl -fsSLO 'https://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/partnerit-core_0.3.0_arm64.deb'"), "{c}");
    assert!(c.contains("'SHA256SUMS-linux-arm64' | sha256sum -c -"), "{c}");
    assert!(c.ends_with("sudo apt-get install -y ./'partnerit-core_0.3.0_arm64.deb'"), "{c}");
    assert_eq!(cmd(&install(Kind::UserLocal, "x86_64")).0, Method::Wizard);
    assert_eq!(cmd(&install(Kind::WindowsFolder, "x86_64")).0, Method::Wizard);
    assert_eq!(cmd(&install(Kind::Manual, "x86_64")), (Method::Manual, None));
    let mut aur = install(Kind::Arch, "x86_64");
    aur.package = Some("partnerit-core-bin".into());
    assert_eq!(cmd(&aur).0, Method::Manual);
}

#[test]
fn a_core_s_part_says_where_its_command_goes() {
    let r = published("0.3.0");
    let window = partnerit_link::VERSION;
    // A linked remote core (the window's version) on Fedora: the command, typed into a tab on that core.
    let p = core_part("ssh:op@jump", Some(window.into()), true, Some(install(Kind::Rpm, "x86_64")), "0.3.0", Some(&r), false, true);
    assert_eq!((p.method, p.tab_core.as_deref(), p.elevation), (Method::Terminal, Some("ssh:op@jump"), Some(Elevation::Sudo)));
    assert_eq!(p.command.as_deref(), Some("sudo dnf upgrade --refresh 'partnerit-core-0.3.0'"));
    // Refused for its version: no tab on it, the command for copying.
    let p = core_part("ssh:op@jump", Some("0.0.1".into()), false, Some(install(Kind::Rpm, "x86_64")), window, Some(&r), false, true);
    assert_eq!((p.matches_window, p.tab_core, p.can_update), (Some(false), None, true));
    // Unknown installation: nothing to propose.
    let p = core_part("wss:op@jump:7443", None, false, None, window, Some(&r), false, true);
    assert_eq!((p.method, p.can_update, p.freshness), (Method::Manual, false, Freshness::Unknown));
    // The local core of a package window goes with it; beside an AppImage it has its own package update.
    let p = core_part(crate::cores::LOCAL, Some(window.into()), true, Some(install(Kind::Deb, "x86_64")), "0.3.0", Some(&r), true, true);
    assert_eq!(p.method, Method::WithWindow);
    let p = core_part(crate::cores::LOCAL, Some(window.into()), true, Some(install(Kind::Deb, "x86_64")), "0.3.0", Some(&r), false, true);
    assert_eq!((p.method, p.elevation, p.can_update), (Method::Package, Some(Elevation::Polkit), partnerit_install::compare(window, "0.3.0") == Freshness::Outdated));
}

#[test]
fn the_local_core_goes_with_a_package_or_installer_window_only() {
    let mut core = install(Kind::Deb, "x86_64");
    core.package = Some("partnerit-core".into());
    assert!(local_with_window(&install(Kind::Deb, "x86_64"), Some(&core)));
    assert!(!local_with_window(&install(Kind::Rpm, "x86_64"), Some(&core)));
    assert!(!local_with_window(&install(Kind::AppImage, "x86_64"), Some(&core)));
    assert!(!local_with_window(&install(Kind::Deb, "x86_64"), None));
    let mut w = install(Kind::WindowsInstallerUser, "x86_64");
    w.path = "C:\\Users\\me\\AppData\\Local\\Programs\\PartnerIT\\partnerit-app.exe".into();
    let mut c = install(Kind::WindowsInstallerUser, "x86_64");
    c.path = "c:\\users\\me\\appdata\\local\\programs\\partnerit\\partnerit-core.exe".into();
    assert!(local_with_window(&w, Some(&c)));
    c.path = "C:\\Tools\\partnerit-core.exe".into();
    assert!(!local_with_window(&w, Some(&c)));
}

fn row(id: &str, transport: &'static str, link: Option<LinkState>) -> crate::cores::Row {
    crate::cores::Row {
        id: id.into(),
        transport,
        name: (transport != "local").then(|| format!("{id} name")),
        active: false,
        host: (transport != "local").then(|| "jump.example.test".into()),
        port: None,
        account: None,
        behind_proxy: None,
        destination: None,
        options: None,
        forward_x11: None,
        x11_trusted: None,
        forward_agent: None,
        core: None,
        local: None,
        connect_at_start: false,
        web_local: false,
        link,
        login: None,
        delegation: None,
    }
}

fn linked() -> LinkState {
    LinkState::Linked { instance: "i".into(), host: "h".into(), account: "a".into(), outlives_logout: false, paired: false, key_changes: 0, resumed: false, x11: None }
}

#[test]
fn the_cores_that_would_stop_matching_are_the_linked_ones() {
    let mismatch = partnerit_link::HandshakeError::VersionMismatch { core: "0.2.8".into(), window: "0.2.9".into() };
    let rows = vec![
        row(crate::cores::LOCAL, "local", Some(linked())),
        row("ssh:op@jump", "ssh", Some(linked())),
        row("wss:op@old:7443", "wss", Some(LinkState::failed("version_mismatch", mismatch.to_string()))),
        row("rdp:op@win", "rdp", Some(LinkState::failed("core_link_lost", "d"))),
        row("ssh:op@never", "ssh", None),
    ];
    let m = mismatching(&rows, "0.2.9", "0.3.0", true);
    assert_eq!(m, vec![Mismatch { core: "ssh:op@jump".into(), transport: "ssh".into(), name: Some("ssh:op@jump name".into()), host: Some("jump.example.test".into()), version: "0.2.9".into() }]);
    let m = mismatching(&rows, "0.2.9", "0.3.0", false);
    assert_eq!(m.iter().map(|m| m.core.as_str()).collect::<Vec<_>>(), [crate::cores::LOCAL, "ssh:op@jump"], "the local core when the update does not cover it");
    assert!(mismatching(&rows, "0.3.0", "0.3.0", false).is_empty());
}

#[test]
fn the_privileged_command_lines_name_only_partnerit_s_packages() {
    let a = repository_argv(Kind::Rpm, "0.3.0", &["partnerit", "partnerit-core"]).unwrap();
    assert_eq!(&a[1..], ["upgrade", "-y", "--refresh", "partnerit-0.3.0", "partnerit-core-0.3.0"]);
    let a = repository_argv(Kind::Deb, "0.3.0", &["partnerit"]).unwrap();
    assert_eq!(a[..2], ["/bin/sh", "-c"]);
    assert_eq!(a[2], "export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --only-upgrade 'partnerit=0.3.0'");
    assert_eq!(repository_argv(Kind::Arch, "0.3.0", &["partnerit"]), None, "pacman is never run by the window");
    let f = file_argv(Kind::Deb, &[PathBuf::from("/tmp/x/partnerit_0.3.0_amd64.deb")]).unwrap();
    assert_eq!(f, ["/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get", "install", "-y", "/tmp/x/partnerit_0.3.0_amd64.deb"]);
    assert_eq!(file_argv(Kind::Rpm, &[PathBuf::from("/tmp/a.rpm")]).unwrap(), ["/usr/bin/dnf", "install", "-y", "/tmp/a.rpm"]);
}

#[test]
fn the_windows_hand_over_runs_the_installer_then_the_window() {
    let s = installer_script(Path::new("C:\\T\\p u\\PartnerIT_0.3.0_x64-setup.exe"), Path::new("C:\\T\\p u"), Path::new("C:\\P\\it's\\partnerit-app.exe"), true, true);
    assert!(s.contains("Start-Process -FilePath 'C:\\T\\p u\\PartnerIT_0.3.0_x64-setup.exe' -ArgumentList '/P','/UPDATE','/NOCORE' -Wait -PassThru -Verb RunAs"), "{s}");
    assert!(s.contains("Start-Process -FilePath 'C:\\P\\it''s\\partnerit-app.exe'"), "{s}");
    assert!(s.contains(&format!("Wait-Process -Id {}", std::process::id())), "{s}");
    assert!(s.contains("Remove-Item -LiteralPath 'C:\\T\\p u' -Recurse"), "{s}");
    let s = installer_script(Path::new("C:\\s.exe"), Path::new("C:\\d"), Path::new("C:\\w.exe"), false, false);
    assert!(!s.contains("RunAs") && !s.contains("/NOCORE"), "{s}");
}

#[test]
fn an_appimage_is_replaced_in_one_rename_and_stays_executable() {
    let dir = RunDir::new().unwrap();
    let old = dir.0.join("partnerit_0.2.9_amd64.AppImage");
    let new = dir.0.join(".partnerit_0.3.0_amd64.AppImage.partnerit-update-1");
    std::fs::write(&old, b"old").unwrap();
    std::fs::write(&new, b"new").unwrap();
    replace_file(&new, &old).unwrap();
    assert_eq!(std::fs::read(&old).unwrap(), b"new");
    assert!(!new.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&old).unwrap().permissions().mode() & 0o777, 0o755);
    }
}

#[test]
fn a_core_s_reported_installation_is_read_field_by_field() {
    let v = json!({ "kind": "deb", "os": "linux", "arch": "x86_64", "path": "/usr/bin/partnerit-core", "package": "partnerit-core", "repository": true, "writable": false, "extra": 1 });
    let i = install_from(&v).unwrap();
    assert_eq!((i.kind, i.repository, i.package.as_deref()), (Kind::Deb, true, Some("partnerit-core")));
    assert!(install_from(&json!({ "kind": "floppy", "os": "linux", "arch": "x86_64" })).is_none());
}

#[test]
fn the_target_of_a_core_is_the_window_s_version_or_the_newer_release() {
    assert_eq!(core_target("0.2.9", Some("0.3.0")), "0.3.0");
    assert_eq!(core_target("0.3.0", Some("0.3.0")), "0.3.0");
    assert_eq!(core_target("0.3.1", Some("0.3.0")), "0.3.1");
    assert_eq!(core_target("0.2.9", None), "0.2.9");
}

#[test]
fn the_failure_tail_keeps_the_last_lines() {
    let out: String = (1..=30).map(|i| format!("line {i}\n")).collect();
    let t = tail(out.as_bytes());
    assert!(t.starts_with("line 19\n") && t.ends_with("line 30"), "{t}");
}
