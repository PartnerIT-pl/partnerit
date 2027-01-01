//! The update logic against a fake release server on 127.0.0.1 (no real network) and described installations.

use super::*;
use std::sync::atomic::AtomicUsize;
use std::sync::OnceLock;
use tokio::io::AsyncReadExt as _;

fn install(kind: Kind, arch: &str) -> Install {
    let os = match kind {
        Kind::WindowsInstallerUser | Kind::WindowsInstallerMachine | Kind::WindowsFolder => "windows",
        _ => "linux",
    };
    Install { kind, os: os.into(), arch: arch.into(), path: "/usr/bin/partnerit-app".into(), package: Some("partnerit".into()), repository: true, store: false, writable: false, distro: None }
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
    Release { version: version.into(), page: RELEASE_PAGE.into(), assets: names.into_iter().map(|n| Asset { url: format!("{base}/{n}"), name: n, size: 1 }).collect(), protocols: None }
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
    assert_eq!(r.protocols, None, "notes without the protocol line");
    let mut body: Value = serde_json::from_str(&api_body("v0.3.0", false, false, &s.download)).unwrap();
    body["body"] = json!("PartnerIT v0.3.0\n\nLink protocol: 2 (oldest accepted: 1)\n\nChanges since v0.2.10:\n- Link protocol: 9 (oldest accepted: 9) (abc)");
    let r = parse_release(body.to_string().as_bytes(), &s).unwrap();
    assert_eq!(r.protocols, Some(partnerit_link::Protocols { current: 2, oldest: 1 }), "the first line counts");
}

#[test]
fn the_release_notes_name_the_protocols_in_one_form() {
    let p = |current, oldest| Some(partnerit_link::Protocols { current, oldest });
    assert_eq!(protocols_in_notes("Link protocol: 1 (oldest accepted: 1)"), p(1, 1));
    assert_eq!(protocols_in_notes("x\n  Link protocol: 3 (oldest accepted: 2)  \n"), p(3, 2));
    for bad in ["", "Link protocol: 1", "Link protocol: two (oldest accepted: 1)", "Link protocol: 1 (oldest accepted: 2)", "Link protocol: 1 (oldest accepted: 0)", "link protocol: 1 (oldest accepted: 1)"] {
        assert_eq!(protocols_in_notes(bad), None, "{bad:?}");
    }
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
pub(crate) async fn fake_server(answer: impl Fn(&str) -> (String, Vec<u8>) + Send + Sync + 'static) -> (String, Arc<Mutex<Vec<String>>>) {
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
    assert!(fetch_latest(&Source::test(&base)).await.unwrap_err().reached);
    let (base, _) = fake_server(|_| ("200 OK".into(), vec![b' '; RELEASE_MAX + 1])).await;
    assert!(fetch_latest(&Source::test(&base)).await.unwrap_err().detail.contains("too large"));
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

// ---------------------------------------------------------------- signed checksum files

/// A throwaway OpenPGP key made by this run of the tests (never a committed private key): its secret half signs the
/// fake release's checksum files, its public half stands in for the project's key.
pub(crate) struct TestKey {
    secret: pgp::composed::SignedSecretKey,
    pub(crate) public: Arc<pgp::composed::SignedPublicKey>,
}

fn new_test_key(name: &str) -> TestKey {
    use pgp::composed::{KeyType, SecretKeyParamsBuilder};
    let mut b = SecretKeyParamsBuilder::default();
    b.key_type(KeyType::Ed25519Legacy).can_certify(true).can_sign(true).primary_user_id(format!("{name} <test@example.invalid>"));
    let secret = b.build().unwrap().generate(rand::thread_rng()).unwrap();
    let public = Arc::new(secret.to_public_key());
    TestKey { secret, public }
}

/// The test key of the run (made once) and a second one, which the window does not trust.
pub(crate) fn test_key() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| new_test_key("Update Test Key"))
}

pub(crate) fn other_key() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| new_test_key("Not The Project"))
}

/// A detached armoured signature over `data` with `key`, as `gpg --armor --detach-sign` makes it.
pub(crate) fn sign_with(key: &TestKey, data: &[u8]) -> Vec<u8> {
    use pgp::composed::DetachedSignature;
    let sig = DetachedSignature::sign_binary_data(rand::thread_rng(), &*key.secret, &"".into(), pgp::crypto::hash::HashAlgorithm::Sha256, data).unwrap();
    sig.to_armored_bytes(Default::default()).unwrap()
}

#[test]
fn the_compiled_in_key_is_the_project_s() {
    let key = signature::project_key();
    assert_eq!(signature::fingerprint(&key), signature::PROJECT_FINGERPRINT);
    assert_eq!(signature::PROJECT_FINGERPRINT, "BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3", "the fingerprint the README names");
    assert_eq!(signature::fingerprint(&Source::github().key), signature::PROJECT_FINGERPRINT, "a release build checks with it");
}

#[test]
fn a_signature_verifies_only_over_the_same_bytes_with_the_trusted_key() {
    let (k, data) = (test_key(), b"0000  partnerit_0.3.0_amd64.deb\n".to_vec());
    let sig = sign_with(k, &data);
    signature::verify(&k.public, &data, &sig).unwrap();
    assert!(signature::verify(&k.public, b"0000  partnerit_0.3.0_amd64.deb\n\n", &sig).is_err(), "one byte more");
    assert!(signature::verify(&other_key().public, &data, &sig).is_err(), "another key");
    assert!(signature::verify(&signature::project_key(), &data, &sig).is_err(), "the project's key did not make it");
    assert!(signature::verify(&k.public, &data, b"not a signature").is_err());
    assert!(signature::verify(&k.public, &data, b"").is_err());
    // A text signature hashes normalised lines, not the bytes the window reads: refused.
    let text = pgp::composed::DetachedSignature::sign_text_data(rand::thread_rng(), &*k.secret, &"".into(), pgp::crypto::hash::HashAlgorithm::Sha256, &data[..]).unwrap();
    let e = signature::verify(&k.public, &data, &text.to_armored_bytes(Default::default()).unwrap()).unwrap_err();
    assert!(e.contains("binary"), "{e}");
    // Only SHA-256, SHA-384 and SHA-512 (an Ed25519 key cannot even make a SHA-1 signature; the RSA case is in the
    // gpg test below): SHA3-256 stands for any other.
    let other = pgp::composed::DetachedSignature::sign_binary_data(rand::thread_rng(), &*k.secret, &"".into(), pgp::crypto::hash::HashAlgorithm::Sha3_256, &data[..]).unwrap();
    assert!(signature::verify(&k.public, &data, &other.to_armored_bytes(Default::default()).unwrap()).unwrap_err().contains("hash algorithm"));
}

/// The fake release of v0.3.0: a package, a tampered package, the checksum file and, by `sig`, its signature.
struct FakeRelease {
    source: Source,
    release: Release,
    file: Vec<u8>,
    heads: Arc<Mutex<Vec<String>>>,
}

async fn fake_release(sig: Option<Vec<u8>>, list_sig: bool, sums_override: Option<String>) -> FakeRelease {
    let file = b"the new package".to_vec();
    let sums = sums_override.unwrap_or_else(|| format!("{}  partnerit_0.3.0_amd64.deb\n{}  other\n", sha(&file), "0".repeat(64)));
    let f2 = file.clone();
    let (base, heads) = fake_server(move |path| match path.rsplit('/').next().unwrap() {
        "SHA256SUMS-linux" => ("200 OK".into(), sums.clone().into_bytes()),
        "SHA256SUMS-linux.asc" => match &sig {
            Some(s) => ("200 OK".into(), s.clone()),
            None => ("404 Not Found".into(), Vec::new()),
        },
        "partnerit_0.3.0_amd64.deb" => ("200 OK".into(), f2.clone()),
        "bad.deb" => ("200 OK".into(), b"tampered".to_vec()),
        _ => ("404 Not Found".into(), Vec::new()),
    })
    .await;
    let mut source = Source::test(&base);
    source.key = test_key().public.clone();
    let asset = |n: &str| Asset { name: n.into(), url: format!("{}/v0.3.0/{n}", source.download), size: 0 };
    let mut assets = vec![asset("SHA256SUMS-linux"), asset("partnerit_0.3.0_amd64.deb"), asset("bad.deb")];
    if list_sig {
        assets.push(asset("SHA256SUMS-linux.asc"));
    }
    FakeRelease { release: Release { version: "0.3.0".into(), page: RELEASE_PAGE.into(), assets, protocols: None }, source, file, heads }
}

fn the_sums(file: &[u8]) -> String {
    format!("{}  partnerit_0.3.0_amd64.deb\n{}  other\n", sha(file), "0".repeat(64))
}

#[tokio::test]
async fn a_download_is_checked_against_the_release_s_signed_checksum_file() {
    let file = b"the new package".to_vec();
    let r = fake_release(Some(sign_with(test_key(), the_sums(&file).as_bytes())), true, None).await;
    let (s, release) = (&r.source, &r.release);
    let dir = RunDir::new().unwrap();
    let hash = listed_hash(s, release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap();
    assert_eq!(hash, sha(&r.file));
    assert!(lock(&r.heads).iter().any(|h| h.starts_with("GET /PartnerIT-pl/partnerit/releases/download/v0.3.0/SHA256SUMS-linux.asc ")), "the signature is fetched from the release");
    let seen = Arc::new(AtomicUsize::new(0));
    let seen2 = seen.clone();
    download(s, &release.assets[1], &dir.0.join("a.deb"), &hash, &move |n, _| {
        seen2.store(n as usize, Ordering::SeqCst);
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read(dir.0.join("a.deb")).unwrap(), file);
    assert_eq!(seen.load(Ordering::SeqCst), file.len());
    let e = download(s, &release.assets[2], &dir.0.join("b.deb"), &hash, &|_, _| {}).await.unwrap_err();
    assert_eq!(e.code, "update_checksum_mismatch");
    assert!(!dir.0.join("b.deb").exists(), "a file that does not check is removed");
    let e = listed_hash(s, release, "SHA256SUMS-linux", "missing.deb").await.unwrap_err();
    assert_eq!(e.code, "update_no_asset");
}

#[tokio::test]
async fn a_checksum_file_without_a_signature_is_not_trusted() {
    let sig = sign_with(test_key(), the_sums(b"the new package").as_bytes());
    // The release lists no .asc.
    let r = fake_release(Some(sig), false, None).await;
    let e = listed_hash(&r.source, &r.release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap_err();
    assert_eq!(e.code, "update_signature_missing", "{e:?}");
    // It lists one, but the server has none.
    let r = fake_release(None, true, None).await;
    let e = listed_hash(&r.source, &r.release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap_err();
    assert_eq!(e.code, "update_signature_missing", "{e:?}");
}

#[tokio::test]
async fn a_checksum_file_whose_signature_does_not_verify_is_not_read() {
    let good = the_sums(b"the new package");
    // Swapped lines (the hash of a file an attacker put in the release) under the signature of the real file.
    let evil = the_sums(b"tampered");
    let r = fake_release(Some(sign_with(test_key(), good.as_bytes())), true, Some(evil.clone())).await;
    let e = listed_hash(&r.source, &r.release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap_err();
    assert_eq!(e.code, "update_signature_invalid", "{e:?}");
    // Signed, but by a key the window does not trust.
    let r = fake_release(Some(sign_with(other_key(), evil.as_bytes())), true, Some(evil.clone())).await;
    let e = listed_hash(&r.source, &r.release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap_err();
    assert_eq!(e.code, "update_signature_invalid", "{e:?}");
    // Not a signature at all.
    let r = fake_release(Some(b"<html>not found</html>".to_vec()), true, None).await;
    let e = listed_hash(&r.source, &r.release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap_err();
    assert_eq!(e.code, "update_signature_invalid", "{e:?}");
    // The window's own key does not accept the test key's signature either (a release build).
    let mut r = fake_release(Some(sign_with(test_key(), good.as_bytes())), true, None).await;
    r.source.key = signature::project_key();
    let e = listed_hash(&r.source, &r.release, "SHA256SUMS-linux", "partnerit_0.3.0_amd64.deb").await.unwrap_err();
    assert_eq!(e.code, "update_signature_invalid", "{e:?}");
}

/// A signature made by GnuPG (RSA, as the release workflow makes them) verifies here, and the shell check of a core's
/// command accepts it and refuses a changed file. Skipped where gpg or gpgv is missing.
#[cfg(unix)]
#[test]
fn gpg_made_signatures_verify_here_and_in_a_core_s_command() {
    use std::process::Command;
    let have = |t: &str| Command::new("sh").args(["-c", &format!("command -v {t}")]).output().is_ok_and(|o| o.status.success());
    if !have("gpg") || !have("gpgv") || !have("base64") {
        eprintln!("skipped: gpg, gpgv or base64 is missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("gnupg");
    std::fs::create_dir(&home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let gpg = |args: &[&str]| {
        let o = Command::new("gpg").arg("--homedir").arg(&home).args(["--batch", "--quiet", "--yes"]).args(args).current_dir(dir.path()).output().unwrap();
        assert!(o.status.success(), "gpg {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        o.stdout
    };
    gpg(&["--passphrase", "", "--quick-gen-key", "Update Test Key <test@example.invalid>", "rsa2048", "sign", "1d"]);
    let sums = format!("{}  partnerit-core_0.3.0_amd64.deb\n", "a".repeat(64));
    std::fs::write(dir.path().join("SHA256SUMS-linux"), &sums).unwrap();
    gpg(&["--armor", "--detach-sign", "-o", "SHA256SUMS-linux.asc", "SHA256SUMS-linux"]);
    let public = gpg(&["--armor", "--export"]);
    std::fs::write(dir.path().join("key.asc"), &public).unwrap();
    let colons = String::from_utf8(gpg(&["--with-colons", "--list-keys"])).unwrap();
    let fpr = colons.lines().find_map(|l| l.strip_prefix("fpr:").map(|r| r.trim_matches(':').to_string())).unwrap();

    // Here.
    let key = signature::parse_key(&String::from_utf8(public).unwrap()).unwrap();
    assert_eq!(signature::fingerprint(&key), fpr);
    let sig = std::fs::read(dir.path().join("SHA256SUMS-linux.asc")).unwrap();
    signature::verify(&key, sums.as_bytes(), &sig).unwrap();
    assert!(signature::verify(&key, format!("{sums}x").as_bytes(), &sig).is_err());
    // An RSA signature over SHA-1 is refused (when this gpg still makes one).
    let o = Command::new("gpg").arg("--homedir").arg(&home).args(["--batch", "--quiet", "--yes", "--digest-algo", "SHA1", "--armor", "--detach-sign", "-o", "sha1.asc", "SHA256SUMS-linux"]).current_dir(dir.path()).output().unwrap();
    if o.status.success() {
        let e = signature::verify(&key, sums.as_bytes(), &std::fs::read(dir.path().join("sha1.asc")).unwrap()).unwrap_err();
        assert!(e.contains("hash algorithm"), "{e}");
    }

    let _ = Command::new("gpgconf").arg("--homedir").arg(&home).args(["--kill", "all"]).status();

    // The core's command, with the key taken from the folder and this key's fingerprint instead of the project's.
    let check = signature::shell_check("SHA256SUMS-linux", "cp key.asc partnerit.gpg.asc")
        .replace(signature::PROJECT_FINGERPRINT, &fpr);
    assert!(check.contains("cp key.asc"), "{check}");
    let run = |cmd: &str| Command::new("sh").arg("-c").arg(cmd).current_dir(dir.path()).env("HOME", dir.path()).output().unwrap();
    let o = run(&check);
    assert!(o.status.success(), "the check refused a good signature: {}", String::from_utf8_lossy(&o.stderr));
    std::fs::write(dir.path().join("SHA256SUMS-linux"), format!("{sums}x")).unwrap();
    let o = run(&format!("rm -f partnerit.gpg; {check}"));
    assert!(!o.status.success(), "the check accepted a changed file");
    assert!(String::from_utf8_lossy(&o.stderr).contains("does not verify with the PartnerIT key"), "{}", String::from_utf8_lossy(&o.stderr));

    // As a step of the core installer runs it (`plan.rs`, `fetch_checked`): a refused file ends the step there.
    let step = format!("( set -e\nrm -f partnerit.gpg\n{check} || exit 1\necho installed\n)");
    let o = run(&step);
    assert!(!o.status.success() && !String::from_utf8_lossy(&o.stdout).contains("installed"), "the step went on after a refused signature");
    std::fs::write(dir.path().join("SHA256SUMS-linux"), &sums).unwrap();
    assert!(String::from_utf8_lossy(&run(&step).stdout).contains("installed"));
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
fn a_snap_is_left_to_the_store() {
    let r = published("0.3.0");
    let snap = install(Kind::Snap, "x86_64");
    // The release has a .deb for this computer and polkit works: neither is used.
    let p = window_part(&snap, "0.2.9", Some(&r), true, true, true);
    assert_eq!((p.freshness, p.method, p.elevation, p.can_update), (Freshness::Outdated, Method::Manual, None, false));
    assert_eq!((p.blocked, p.command), (Some("snap"), None));
    assert_eq!(window_file(Kind::Snap, "0.3.0", "x86_64"), None);
    assert_eq!(repository_argv(Kind::Snap, "0.3.0", &["partnerit"]), None);
    assert_eq!(file_argv(Kind::Snap, &[]), None);
    // Its core comes with the window; a core of another kind does not.
    assert!(local_with_window(&snap, Some(&snap)));
    assert!(!local_with_window(&snap, Some(&install(Kind::Deb, "x86_64"))));
    assert_eq!(core_command(&snap, "0.3.0"), (Method::Manual, None));
}

#[test]
fn a_package_of_a_store_is_updated_from_that_store() {
    let r = published("0.3.0");
    let of = |distro: &str, repository| Install { store: true, repository, distro: Some(distro.into()), ..install(Kind::Rpm, "x86_64") };
    // polkit works and the release has the files: neither they nor the project's repository replace the store's package.
    for repository in [false, true] {
        let p = window_part(&of("fedora", repository), "0.2.9", Some(&r), true, true, true);
        assert_eq!((p.method, p.elevation, p.can_update, p.blocked), (Method::Terminal, Some(Elevation::Sudo), true, None));
        assert_eq!(p.command.as_deref(), Some("sudo dnf upgrade --refresh partnerit partnerit-core"));
    }
    let suse = of("opensuse-tumbleweed", false);
    assert_eq!(window_part(&suse, "0.2.9", Some(&r), false, true, false).command.as_deref(), Some("sudo zypper refresh && sudo zypper update partnerit"));
    assert_eq!(core_command(&suse, "0.3.0"), (Method::Terminal, Some("sudo zypper refresh && sudo zypper update partnerit-core".into())));
    assert_eq!(core_command(&of("fedora", false), "0.3.0").1.as_deref(), Some("sudo dnf upgrade --refresh partnerit-core"));
    // A core of the store beside the project's window (or the other way round) is not replaced with the window.
    let core = Install { package: Some("partnerit-core".into()), ..suse.clone() };
    assert!(local_with_window(&suse, Some(&core)) && !local_with_window(&install(Kind::Rpm, "x86_64"), Some(&core)));
    // The core on this computer without the window's package, although polkit works.
    let c = core_part(crate::cores::LOCAL, Some("0.2.9".into()), Some(true), None, true, Some(suse), "0.3.0", Some(&r), false, true);
    assert_eq!((c.method, c.command.as_deref(), c.can_update), (Method::Terminal, Some("sudo zypper refresh && sudo zypper update partnerit-core"), true));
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
    assert!(c.contains("curl -fsSLO 'https://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/SHA256SUMS-linux-arm64.asc'"), "{c}");
    assert!(c.find("gpgv --status-fd 1 --keyring ./partnerit.gpg 'SHA256SUMS-linux-arm64.asc' 'SHA256SUMS-linux-arm64'").unwrap() < c.find("sha256sum -c").unwrap(), "the signature is checked before the sums: {c}");
    assert!(c.contains(&format!("VALIDSIG .* {}$'", signature::PROJECT_FINGERPRINT)), "{c}");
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
    let p = core_part("ssh:op@jump", Some(window.into()), Some(true), None, true, Some(install(Kind::Rpm, "x86_64")), "0.3.0", Some(&r), false, true);
    assert_eq!((p.method, p.tab_core.as_deref(), p.elevation), (Method::Terminal, Some("ssh:op@jump"), Some(Elevation::Sudo)));
    assert_eq!(p.command.as_deref(), Some("sudo dnf upgrade --refresh 'partnerit-core-0.3.0'"));
    // Refused for its protocol: no tab on it, the command for copying.
    let p = core_part("ssh:op@jump", Some("0.0.1".into()), Some(false), Some(partnerit_link::Side::Core), false, Some(install(Kind::Rpm, "x86_64")), window, Some(&r), false, true);
    assert_eq!((p.matches_window, p.tab_core, p.can_update), (Some(false), None, true));
    // Refused because the window is too old for it: the core needs no update of its own.
    let p = core_part("ssh:op@jump", Some("9.0.0".into()), Some(false), Some(partnerit_link::Side::Window), false, Some(install(Kind::Rpm, "x86_64")), window, Some(&r), false, true);
    assert_eq!((p.matches_window, p.update, p.can_update), (Some(false), Some(partnerit_link::Side::Window), false));
    // Linked with another version (a compatible protocol): it matches; current against the newest release, no update.
    let p = core_part("ssh:op@jump", Some("0.3.0".into()), Some(true), None, true, Some(install(Kind::Rpm, "x86_64")), "0.3.0", Some(&r), false, true);
    assert_eq!((p.version.as_deref(), p.matches_window, p.freshness, p.can_update), (Some("0.3.0"), Some(true), Freshness::Current, false));
    // Unknown installation: nothing to propose.
    let p = core_part("wss:op@jump:7443", None, None, None, false, None, window, Some(&r), false, true);
    assert_eq!((p.method, p.can_update, p.freshness), (Method::Manual, false, Freshness::Unknown));
    // The local core of a package window goes with it; beside an AppImage it has its own package update.
    let p = core_part(crate::cores::LOCAL, Some(window.into()), Some(true), None, true, Some(install(Kind::Deb, "x86_64")), "0.3.0", Some(&r), true, true);
    assert_eq!(p.method, Method::WithWindow);
    let p = core_part(crate::cores::LOCAL, Some(window.into()), Some(true), None, true, Some(install(Kind::Deb, "x86_64")), "0.3.0", Some(&r), false, true);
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
        logout_left: false,
    }
}

fn linked_as(version: &str, protocol: u32, min_protocol: u32) -> LinkState {
    LinkState::Linked {
        instance: "i".into(),
        host: "h".into(),
        account: "a".into(),
        outlives_logout: false,
        paired: false,
        key_changes: 0,
        resumed: false,
        x11: None,
        version: version.into(),
        protocol,
        min_protocol,
        capabilities: Vec::new(),
        other_build: false,
    }
}

fn linked() -> LinkState {
    linked_as("0.2.10", 1, 1)
}

fn proto(current: u32, oldest: u32) -> Option<partnerit_link::Protocols> {
    Some(partnerit_link::Protocols { current, oldest })
}

#[test]
fn the_cores_that_would_stop_linking_are_the_linked_ones_of_an_incompatible_protocol() {
    let mismatch = partnerit_link::HandshakeError::VersionMismatch { core: "0.2.8".into(), window: "0.2.10".into(), core_protocol: 0, window_protocol: 1, update: partnerit_link::Side::Core };
    let rows = vec![
        row(crate::cores::LOCAL, "local", Some(linked())),
        row("ssh:op@jump", "ssh", Some(linked())),
        row("ssh:op@older", "ssh", Some(linked_as("0.2.11", 1, 1))),
        row("wss:op@old:7443", "wss", Some(LinkState::failed("version_mismatch", mismatch.to_string()))),
        row("rdp:op@win", "rdp", Some(LinkState::failed("core_link_lost", "d"))),
        row("ssh:op@never", "ssh", None),
    ];
    // The new window speaks 3 and still accepts 1: every linked core goes on linking, whatever its version.
    assert!(mismatching(&rows, "0.2.10", "0.4.0", proto(3, 1), false).is_empty());
    // The new window dropped protocol 1: the linked cores of protocol 1 are listed, with their own versions.
    let m = mismatching(&rows, "0.2.10", "0.4.0", proto(3, 2), true);
    assert_eq!(
        m,
        vec![
            Mismatch { core: "ssh:op@jump".into(), transport: "ssh".into(), name: Some("ssh:op@jump name".into()), host: Some("jump.example.test".into()), version: "0.2.10".into(), known: true },
            Mismatch { core: "ssh:op@older".into(), transport: "ssh".into(), name: Some("ssh:op@older name".into()), host: Some("jump.example.test".into()), version: "0.2.11".into(), known: true },
        ]
    );
    let m = mismatching(&rows, "0.2.10", "0.4.0", proto(3, 2), false);
    assert_eq!(m.iter().map(|m| m.core.as_str()).collect::<Vec<_>>(), [crate::cores::LOCAL, "ssh:op@jump", "ssh:op@older"], "the local core when the update does not cover it");
    // A release that names no protocols: the linked cores of another version than the new one may stop linking.
    let m = mismatching(&rows, "0.2.10", "0.2.11", None, true);
    assert_eq!(m.iter().map(|m| (m.core.as_str(), m.known)).collect::<Vec<_>>(), [("ssh:op@jump", false)], "the core already of the new version is not listed");
    assert!(mismatching(&rows, "0.3.0", "0.3.0", proto(9, 9), false).is_empty(), "no update, no list");
}

#[test]
fn the_privileged_command_lines_name_only_partnerit_s_packages() {
    let a = repository_argv(Kind::Rpm, "0.3.0", &["partnerit", "partnerit-core"]).unwrap();
    assert_eq!(&a[1..], ["upgrade", "-y", "--refresh", "partnerit-0.3.0", "partnerit-core-0.3.0"]);
    let a = repository_argv(Kind::Deb, "0.3.0", &["partnerit"]).unwrap();
    assert_eq!(a[..2], ["/bin/sh", "-c"]);
    assert_eq!(a[2], "export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --only-upgrade 'partnerit=0.3.0'");
    assert_eq!(repository_argv(Kind::Arch, "0.3.0", &["partnerit"]), None, "pacman is never run by the window");
    let sha = "ab".repeat(32);
    let f = file_argv(Kind::Deb, &[(PathBuf::from("/tmp/x/partnerit_0.3.0_amd64.deb"), sha.clone())]).unwrap();
    assert_eq!((&f[..2], &f[3..]), (["/bin/sh", "-c"].map(String::from).as_slice(), ["sh", "deb", &sha, "/tmp/x/partnerit_0.3.0_amd64.deb"].map(String::from).as_slice()));
    assert!(f[2].contains("apt-get install -y \"$@\"") && f[2].contains("dnf install -y \"$@\""));
    assert_eq!(file_argv(Kind::Arch, &[]), None);
}

/// Root's part of an update from files, run by the test's account with stand-ins for the package managers: it installs
/// its own copies, checked after the password, in a folder that is gone afterwards.
#[cfg(target_os = "linux")]
#[test]
fn root_installs_the_files_that_were_checked_and_no_others() {
    use std::os::unix::fs::PermissionsExt as _;
    let t = tempfile::tempdir().unwrap();
    let bin = t.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let ran = t.path().join("ran");
    // The stand-in changes the account's files, as they could change at any moment, before it reads what it was given.
    let account = t.path().join("down load");
    std::fs::create_dir(&account).unwrap();
    for m in ["apt-get", "dnf"] {
        let body = format!("#!/bin/sh\n{{ echo \"${{0##*/}} $*\"; pwd; for f in '{a}'/*; do echo changed >\"$f\"; done; shift 2; cat -- \"$@\"; }} >'{r}'\n", a = account.display(), r = ran.display());
        std::fs::write(bin.join(m), body).unwrap();
        std::fs::set_permissions(bin.join(m), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sha = |b: &[u8]| -> String { Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect() };
    let run = |kind: Kind, files: &[(PathBuf, String)]| {
        let argv = file_argv(kind, files).unwrap();
        let script = argv[2].replacen("PATH=/usr/sbin", &format!("PATH='{}':/usr/sbin", bin.display()), 1);
        assert_ne!(script, argv[2]);
        std::process::Command::new(&argv[0]).arg(&argv[1]).arg(script).args(&argv[3..]).output().unwrap()
    };
    let (window, core) = (account.join("partnerit_0.3.0_amd64.deb"), account.join("partnerit-core_0.3.0_amd64.deb"));
    let files = [(window.clone(), sha(b"window\n")), (core.clone(), sha(b"core\n"))];
    for (kind, manager) in [(Kind::Deb, "apt-get"), (Kind::Rpm, "dnf")] {
        std::fs::write(&window, "window\n").unwrap();
        std::fs::write(&core, "core\n").unwrap();
        let o = run(kind, &files);
        assert!(o.status.success(), "{o:?}");
        let said = std::fs::read_to_string(&ran).unwrap();
        let l: Vec<&str> = said.lines().collect();
        assert_eq!(l[0], format!("{manager} install -y ./partnerit_0.3.0_amd64.deb ./partnerit-core_0.3.0_amd64.deb"));
        assert_eq!(l[2..], ["window", "core"], "the copies, whatever happens to the account's files");
        assert!(l[1].starts_with("/tmp/partnerit-update.") && !Path::new(l[1]).exists(), "{said}");
        std::fs::remove_file(&ran).unwrap();
        // A file changed after its check is not installed.
        let o = run(kind, &files);
        assert_eq!(o.status.code(), Some(COPY_MISMATCH), "{o:?}");
        assert!(!ran.exists(), "no package manager ran");
    }
}

#[test]
fn the_windows_hand_over_runs_the_installer_then_the_window() {
    let h = HandoverTo { report: PathBuf::from("C:\\U\\cfg\\update-handover.json"), from: "0.2.9".into(), to: "0.3.0".into() };
    let sha = "ab".repeat(32);
    let s = installer_script(Path::new("C:\\T\\p u\\PartnerIT_0.3.0_x64-setup.exe"), &sha, Path::new("C:\\T\\p u"), Path::new("C:\\Program Files\\it's\\partnerit-app.exe"), true, true, &h).unwrap();
    // Elevated: PowerShell with a script in its command line, never the file in the account's folder.
    assert!(!s.contains("setup.exe"), "{s}");
    let elevated = |s: &str| {
        let (_, rest) = s.split_once("$si.FileName = Join-Path $PSHOME 'powershell.exe'; $si.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ").unwrap();
        let (word, then) = rest.split_once('\'').unwrap();
        let wide = base64::engine::general_purpose::STANDARD.decode(word).unwrap();
        (String::from_utf16(&wide.chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect::<Vec<_>>()).unwrap(), then.to_string())
    };
    let (e, _) = elevated(&s);
    let at = |w: &str| e.find(w).unwrap_or_else(|| panic!("{w}: {e}"));
    let order = [
        "$env:PSModulePath = \"$PSHOME\\Modules\"",
        "SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')",
        "[void][IO.Directory]::CreateDirectory($work, $__pitAcl)",
        "[IO.File]::Copy('C:\\T\\p u\\PartnerIT_0.3.0_x64-setup.exe', $copy)",
        "(Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash -ne 'ABABAB",
        "$env:TEMP = $work",
        "$si.FileName = $copy;",
        // `/D=` last and unquoted inside (the installer reads the rest of its command line), the window's own folder.
        "$si.Arguments = '/P /UPDATE /NOCORE /D=C:\\Program Files\\it''s'\n",
        "[System.Diagnostics.Process]::Start($si)",
        "exit $code",
    ];
    assert!(order.windows(2).all(|w| at(w[0]) < at(w[1])), "{e}");
    assert!(s.contains("$p.ExitCode -eq 1097) { $code = 'update_checksum_mismatch'"), "{s}");
    assert!(s.contains("$si.UseShellExecute = $true; $si.Verb = 'runas'; $p = [System.Diagnostics.Process]::Start($si); $p.WaitForExit();"), "{s}");
    assert!(s.trim_end().ends_with("Start-Process -FilePath 'C:\\Program Files\\it''s\\partnerit-app.exe'"), "{s}");
    assert!(s.contains(&format!("Wait-Process -Id {}", std::process::id())), "{s}");
    assert!(s.contains("Remove-Item -LiteralPath 'C:\\T\\p u' -Recurse"), "{s}");
    // A declined prompt (1223) and a failed installer leave their outcome for the restarted window.
    assert!(s.contains("NativeErrorCode -eq 1223) { $code = 'update_cancelled'"), "{s}");
    assert!(s.contains("$p.ExitCode -ne 0) { $code = 'update_install_failed'"), "{s}");
    assert!(s.contains("[IO.File]::WriteAllText('C:\\U\\cfg\\update-handover.json', (@{ code = $code; detail = $detail; from = '0.2.9'; to = '0.3.0' }"), "{s}");
    // A folder the window can write: the file is started as it is only without administrator rights. A window that has
    // them starts the same checked copy, without a prompt.
    let s = installer_script(Path::new("C:\\s.exe"), &sha, Path::new("C:\\d"), Path::new("C:\\w\\w.exe"), false, false, &h).unwrap();
    assert!(!s.contains("runas") && !s.contains("/NOCORE"), "{s}");
    assert_eq!(s.matches("s.exe").count(), 1, "{s}");
    let (_, admin) = s.split_once(".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { ").unwrap();
    let (e, then) = elevated(admin);
    assert!(admin.starts_with("$si.FileName = Join-Path $PSHOME"), "{s}");
    assert!(then.starts_with("; $si.UseShellExecute = $false; $si.CreateNoWindow = $true } else { $si.FileName = 'C:\\s.exe'; $si.Arguments = '/P /UPDATE /D=C:\\w'; $si.UseShellExecute = $true }; $p = "), "{s}");
    assert_eq!(e, elevated_installer_script("C:\\s.exe", &sha, "/P /UPDATE /D=C:\\w").unwrap());
}

/// job-hg7x: the script around the installer may have administrator rights too. No command stands before `PSModulePath` is the
/// system's own, and the window that starts again has the value that this one has.
#[test]
fn the_windows_hand_over_loads_only_the_system_s_modules() {
    let h = HandoverTo { report: PathBuf::from("C:\\r.json"), from: "0.2.9".into(), to: "0.3.0".into() };
    for elevate in [true, false] {
        let s = installer_script(Path::new("C:\\s.exe"), "", Path::new("C:\\d"), Path::new("C:\\w\\w.exe"), elevate, false, &h).unwrap();
        assert!(s.starts_with("$ErrorActionPreference = 'Stop'; $had = $env:PSModulePath; $env:PSModulePath = \"$PSHOME\\Modules\"; Wait-Process "), "{s}");
        // The test has no such variable.
        assert!(std::env::var_os("PSModulePath").is_some() || s.ends_with("; $env:PSModulePath = $null; Start-Process -FilePath 'C:\\w\\w.exe'"), "{s}");
        assert_eq!(s.matches("$env:PSModulePath").count(), 3, "{s}");
    }
    let word = |v: &str| module_path_word(Some(std::ffi::OsStr::new(v)));
    assert_eq!(module_path_word(None), "$null");
    assert_eq!(word("C:\\D'Arcy\\Modules;D:\\m"), "'C:\\D''Arcy\\Modules;D:\\m'");
    assert_eq!([word("a\nb"), word(&"C:\\m;".repeat(4000))], ["$had", "$had"]);
}

/// job-hg7x: the same for the start of the program without an installer, and the PowerShell itself is not searched for.
#[test]
fn the_windows_restart_loads_only_the_system_s_modules() {
    let s = program_script(Path::new("C:\\D'Arcy\\w.exe")).unwrap();
    assert!(s.starts_with("$had = $env:PSModulePath; $env:PSModulePath = \"$PSHOME\\Modules\"; Import-Module Microsoft.PowerShell.Management; $env:PSModulePath = "), "{s}");
    assert!(s.ends_with("; Start-Process -FilePath 'C:\\D''Arcy\\w.exe'"), "{s}");
    let shell = |root: Option<&str>| system_powershell(root.map(std::ffi::OsStr::new)).into_string().unwrap();
    assert_eq!(shell(Some("D:\\Windows")), "D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    assert_eq!([shell(None), shell(Some(""))], ["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"]);
}

/// Reads a single-quoted PowerShell word back as PowerShell does (its tokenizer: any of the five characters is a quote,
/// and two of them in a row are the first one): the value and what follows the word.
fn read_ps_word(s: &str) -> (String, &str) {
    let quote = |c: char| matches!(c, '\'' | '\u{2018}'..='\u{201b}');
    let mut value = String::new();
    let mut it = s.char_indices().peekable();
    assert!(it.next().is_some_and(|(_, c)| quote(c)));
    while let Some((i, c)) = it.next() {
        if quote(c) && it.next_if(|(_, n)| quote(*n)).is_none() {
            return (value, &s[i + c.len_utf8()..]);
        }
        value.push(c);
    }
    panic!("the word does not end: {s}");
}

#[test]
fn a_path_with_any_of_powershell_s_quotation_marks_stays_one_word() {
    for path in ["C:\\D'Arcy\\w.exe", "C:\\D\u{2019}Arcy\\w.exe", "C:\\\u{2018}a\u{2019}\u{201a}\u{201b}'; calc #\\w.exe", "C:\\ends\u{2019}"] {
        let q = ps_quote(path).unwrap();
        assert_eq!(read_ps_word(&q), (path.to_string(), ""), "{q}");
    }
    assert_eq!(ps_quote("D\u{2019}Arcy").unwrap(), "'D\u{2019}\u{2019}Arcy'");
    let h = HandoverTo { report: PathBuf::from("C:\\D\u{2019}Arcy\\r.json"), from: "0.2.9".into(), to: "0.3.0".into() };
    let window = "C:\\D\u{2019}Arcy\\w.exe";
    let s = installer_script(Path::new("C:\\s.exe"), "", Path::new("C:\\d"), Path::new(window), false, false, &h).unwrap();
    assert_eq!(read_ps_word(s.split_once("Start-Process -FilePath ").unwrap().1), (window.to_string(), ""));
    assert_eq!(read_ps_word(s.rsplit_once("$si.Arguments = ").unwrap().1).0, "/P /UPDATE /D=C:\\D\u{2019}Arcy");
    assert_eq!(read_ps_word(s.split_once("WriteAllText(").unwrap().1).0, "C:\\D\u{2019}Arcy\\r.json");
    // A line end or another control character makes no script.
    for bad in ["a\nb", "a\rb", "a\u{2028}b", "a\u{2029}b", "a\0b", "a\u{85}b"] {
        assert!(ps_quote(bad).is_err(), "{bad:?}");
        assert!(installer_script(Path::new("C:\\s.exe"), "", Path::new("C:\\d"), Path::new(&format!("C:\\{bad}\\w.exe")), false, false, &h).is_err(), "{bad:?}");
    }
}

#[test]
fn only_a_change_after_the_typed_command_is_its_work() {
    let file = |n| (1u64, n, 10u64, None);
    let soon = Duration::from_secs(60);
    assert!(by_the_command(soon, Some(&file(1)), &file(2)));
    assert!(!by_the_command(soon, Some(&file(2)), &file(2)), "that version was installed before the command");
    assert!(!by_the_command(TYPED_LIMIT + soon, Some(&file(1)), &file(2)), "too long ago");
}

/// The shell that starts the new version, on a process of the test: `program` writes that it ran.
#[cfg(target_os = "linux")]
fn relaunch_after(dir: &Path, pid: u32, limit_s: u32) -> std::process::Child {
    use std::os::unix::fs::PermissionsExt as _;
    let program = dir.join("new version");
    std::fs::write(&program, format!("#!/bin/sh\necho ran >'{}'\n", dir.join("ran").display())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::process::Command::new("/bin/sh").args(["-c", RELAUNCH, "sh", &pid.to_string(), &limit_s.to_string()]).arg(program).spawn().unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn the_new_version_starts_when_the_old_process_has_ended_or_the_limit_is_over() {
    let sleeper = || std::process::Command::new("sleep").arg("60").spawn().unwrap();
    // Not while it runs; at its end, also while nobody has collected it (a zombie).
    let d = tempfile::tempdir().unwrap();
    let mut old = sleeper();
    let mut shell = relaunch_after(d.path(), old.id(), 30);
    std::thread::sleep(Duration::from_millis(800));
    assert!(!d.path().join("ran").exists());
    old.kill().unwrap();
    assert!(shell.wait().unwrap().success());
    assert!(d.path().join("ran").exists());
    old.wait().unwrap();
    // One that does not end is ended after the limit.
    let d = tempfile::tempdir().unwrap();
    let mut old = sleeper();
    let t0 = Instant::now();
    assert!(relaunch_after(d.path(), old.id(), 1).wait().unwrap().success());
    assert!(d.path().join("ran").exists() && t0.elapsed() < Duration::from_secs(20));
    assert!(!old.wait().unwrap().success());
}

#[test]
fn a_verbatim_windows_path_is_made_ordinary() {
    assert_eq!(plain_path(PathBuf::from(r"\\?\C:\Users\me\AppData\Local\Programs\PartnerIT\partnerit-app.exe")), PathBuf::from(r"C:\Users\me\AppData\Local\Programs\PartnerIT\partnerit-app.exe"));
    assert_eq!(plain_path(PathBuf::from(r"\\?\UNC\srv\share\PartnerIT\partnerit-app.exe")), PathBuf::from(r"\\srv\share\PartnerIT\partnerit-app.exe"));
    assert_eq!(plain_path(PathBuf::from(r"\\?\Volume{0}\x.exe")), PathBuf::from(r"\\?\Volume{0}\x.exe"), "no drive letter: kept");
    assert_eq!(plain_path(PathBuf::from("/usr/bin/partnerit-app")), PathBuf::from("/usr/bin/partnerit-app"));
}

#[test]
fn a_failed_hand_over_is_read_once_and_removed() {
    let dir = RunDir::new().unwrap();
    let f = dir.0.join(HANDOVER_FILE);
    // PowerShell may write a byte-order mark.
    std::fs::write(&f, "\u{feff}{\"code\":\"update_cancelled\",\"detail\":\"the UAC prompt was declined\",\"from\":\"0.2.98\",\"to\":\"0.2.99\"}").unwrap();
    let (job, failure) = take_handover(&f).unwrap();
    assert_eq!((job.target, job.from.as_str(), job.to.as_str(), job.method), ("window", "0.2.98", "0.2.99", Method::Installer));
    assert_eq!((failure.code, failure.detail.as_str()), ("update_cancelled", "the UAC prompt was declined"));
    assert!(!f.exists());
    assert!(take_handover(&f).is_none());
    std::fs::write(&f, "{\"code\":\"rm -rf\",\"detail\":\"x\"}").unwrap();
    assert_eq!(take_handover(&f).unwrap().1.code, "update_install_failed", "an unknown code is a failed install");
    std::fs::write(&f, "not json").unwrap();
    assert!(take_handover(&f).is_none());
    assert!(!f.exists(), "removed even when unreadable");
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

// ---------------------------------------------------------------- the notes of a release

fn notes_body(tag: &str) -> String {
    json!({
        "tag_name": tag,
        "name": "PartnerIT 0.2.11",
        "html_url": format!("https://github.com/PartnerIT-pl/partnerit/releases/tag/{tag}"),
        "draft": false,
        "prerelease": false,
        "published_at": "2026-12-22T10:00:00Z",
        "body": "## Features\n- Shiny thing\n\nLink protocol: 2 (oldest accepted: 1)\n",
    })
    .to_string()
}

#[test]
fn the_notes_of_a_release_are_read() {
    let n = parse_notes(notes_body("v0.2.11").as_bytes(), "0.2.11").unwrap();
    assert_eq!(n.version, "0.2.11");
    assert_eq!(n.name, "PartnerIT 0.2.11");
    assert!(n.body.starts_with("## Features\n- Shiny thing"));
    assert_eq!(n.url, "https://github.com/PartnerIT-pl/partnerit/releases/tag/v0.2.11");
    assert_eq!(n.published_at, "2026-12-22T10:00:00Z");
    let j = serde_json::to_value(&n).unwrap();
    assert_eq!(j["publishedAt"], "2026-12-22T10:00:00Z", "camelCase for the page");

    // A missing title is the tag; a page outside the repository is replaced by the tag's page; a missing body is empty.
    let n = parse_notes(br#"{"tag_name":"v0.2.11","name":null,"html_url":"https://evil.test/x","body":null}"#, "0.2.11").unwrap();
    assert_eq!((n.name.as_str(), n.body.as_str(), n.published_at.as_str()), ("v0.2.11", "", ""));
    assert_eq!(n.url, "https://github.com/PartnerIT-pl/partnerit/releases/tag/v0.2.11");

    assert_eq!(parse_notes(notes_body("v0.2.10").as_bytes(), "0.2.11"), Err("not_found"), "another tag");
    assert_eq!(parse_notes(br#"{"tag_name":"v0.2.11","draft":true}"#, "0.2.11"), Err("not_found"));
    assert_eq!(parse_notes(br#"{"tag_name":"v0.2.11","prerelease":true}"#, "0.2.11"), Err("not_found"));
    assert_eq!(parse_notes(b"<html>", "0.2.11"), Err("failed"));
}

#[test]
fn only_a_plain_version_goes_into_the_notes_url() {
    assert_eq!(notes_version("0.2.11"), Some("0.2.11"));
    assert_eq!(notes_version("v0.2.11"), Some("0.2.11"));
    for bad in ["", "v", "../x", "0.2.11/../../x", "a b", "0.2.11?x=1"] {
        assert_eq!(notes_version(bad), None, "{bad:?}");
    }
}

#[tokio::test]
async fn the_notes_are_asked_by_tag_with_a_generic_agent_and_errors_have_codes() {
    let (base, heads) = fake_server(|path| match path {
        "/repos/PartnerIT-pl/partnerit/releases/tags/v0.2.11" => ("200 OK".into(), notes_body("v0.2.11").into_bytes()),
        "/repos/PartnerIT-pl/partnerit/releases/tags/v0.0.2" => ("429 Too Many Requests".into(), b"{}".to_vec()),
        "/repos/PartnerIT-pl/partnerit/releases/tags/v0.0.3" => ("500 Internal Server Error".into(), b"{}".to_vec()),
        _ => ("404 Not Found".into(), b"{}".to_vec()),
    })
    .await;
    let s = Source::test(&base);
    let n = fetch_notes(&s, "0.2.11").await.unwrap();
    assert_eq!(n.version, "0.2.11");
    let head = lock(&heads)[0].to_ascii_lowercase();
    assert!(head.starts_with("get /repos/partnerit-pl/partnerit/releases/tags/v0.2.11 "), "{head}");
    assert!(head.contains("user-agent: partnerit-update-check\r\n"), "{head}");
    assert_eq!(fetch_notes(&s, "0.0.1").await, Err("not_found"));
    assert_eq!(fetch_notes(&s, "0.0.2").await, Err("rate_limited"));
    assert_eq!(fetch_notes(&s, "0.0.3").await, Err("failed"));
    assert_eq!(fetch_notes(&s, "../x").await, Err("not_found"));
    // Nothing listens there: no connection.
    let dead = Source::test("http://127.0.0.1:1");
    assert_eq!(fetch_notes(&dead, "0.2.11").await, Err("offline"));
}

/// Owner's decision, 2026-12-25: PartnerIT makes no connection of its own accord. The window asks for a release only when the person does.
#[tokio::test]
async fn nobody_is_asked_for_a_release_until_the_person_asks() {
    let body = Arc::new(Mutex::new(String::new()));
    let b2 = body.clone();
    let (base, heads) = fake_server(move |_| ("200 OK".into(), lock(&b2).clone().into_bytes())).await;
    let s = Source::test(&base);
    *lock(&body) = api_body("v99.0.0", false, false, &s.download);
    let told = Arc::new(Mutex::new(Vec::new()));
    let kept = told.clone();
    let dir = tempfile::tempdir().unwrap();
    let u = Updates::asking(Some(s), Arc::new(move |_, v| lock(&kept).push(v["check"].clone())), dir.path());
    u.start();
    assert_eq!(u.status(false).check, "not_asked");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!((u.status(false).check, u.status(false).latest, lock(&heads).len()), ("not_asked", None, 0));

    // Two presses at once are one question.
    tokio::join!(u.check_now(), u.check_now());
    assert_eq!((u.status(false).check, u.status(false).latest.as_deref(), lock(&heads).len()), ("done", Some("99.0.0"), 1));
    assert_eq!(*lock(&told), ["checking", "done"]);

    // Not while an update runs.
    u.busy.store(true, Ordering::SeqCst);
    u.check_now().await;
    assert_eq!(lock(&heads).len(), 1);
}

/// A repeat that fails takes back neither the release that is known nor the offer to update to it, and says whether GitHub answered.
#[tokio::test]
async fn a_failed_repeat_keeps_the_release_that_is_known() {
    let answer = Arc::new(Mutex::new(("200 OK", String::new())));
    let a2 = answer.clone();
    let (base, heads) = fake_server(move |_| {
        let (status, body) = lock(&a2).clone();
        (status.into(), body.into_bytes())
    })
    .await;
    let s = Source::test(&base);
    lock(&answer).1 = api_body("v99.0.0", false, false, &s.download);
    let told = Arc::new(Mutex::new(Vec::new()));
    let kept = told.clone();
    let dir = tempfile::tempdir().unwrap();
    let u = Updates::asking(Some(s), Arc::new(move |_, v| lock(&kept).push((v["check"].clone(), v["latest"].clone()))), dir.path());
    u.check_now().await;
    let found = u.status(false);
    assert_eq!((found.check, found.problem, found.window.freshness), ("done", None, Freshness::Outdated));

    // GitHub's limit for requests without a login: an answer, but no release.
    *lock(&answer) = ("403 Forbidden", "{}".into());
    lock(&told).clear();
    u.check_now().await;
    let after = u.status(false);
    assert_eq!((after.check, after.problem), ("failed", Some("no_release")));
    assert_eq!((&after.latest, &after.release_page, &after.window), (&found.latest, &found.release_page, &found.window));
    assert_eq!(*lock(&told), [(json!("checking"), json!("99.0.0")), (json!("failed"), json!("99.0.0"))]);
    assert_eq!(lock(&heads).len(), 2);
}

#[tokio::test]
async fn a_check_without_a_connection_says_that_github_was_not_reached() {
    let dir = tempfile::tempdir().unwrap();
    let u = Updates::asking(Some(Source::test("http://127.0.0.1:1")), Arc::new(|_, _| {}), dir.path());
    u.check_now().await;
    let s = u.status(false);
    assert_eq!((s.check, s.problem, s.latest, s.window.freshness), ("failed", Some("not_reached"), None, Freshness::Unknown));
}

/// A core's installation is kept also when no settings were ever saved, so the settings' folder does not exist yet.
#[test]
fn a_core_s_installation_is_saved_where_no_settings_were_saved_before() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("new").join("config");
    let info = json!({ "version": "0.3.1", "install": { "kind": "binary" } });
    Updates::asking(None, Arc::new(|_, _| {}), &config).remember("core-1", &info);
    let kept = Updates::asking(None, Arc::new(|_, _| {}), &config);
    assert_eq!(lock(&kept.cores)["core-1"].version, "0.3.1");
}
