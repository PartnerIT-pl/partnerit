//! The window's side of the files (`core_install`): the checksum file, read only when the project's signature over it
//! verifies (`updates/signature.rs`, as for an update), the release file downloaded by the window, and the SHA-256 of a
//! file the person picked.

use crate::updates::signature::{self, Untrusted};
use pgp::composed::SignedPublicKey;
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;

/// How long the window gives the release's checksum file (it also tells whether the window reaches the release).
const SUMS_LIMIT: Duration = Duration::from_secs(10);
/// How long a download may take in all.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(15 * 60);
/// The largest checksum file the window reads.
const SUMS_MAX: usize = 64 * 1024;

static TLS: Once = Once::new();

fn client(limit: Duration) -> Result<reqwest::Client, String> {
    // The one TLS provider of the application (as `partnerit-auth` installs it); another one installed first stays.
    TLS.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    reqwest::Client::builder().connect_timeout(Duration::from_secs(8)).timeout(limit).build().map_err(|e| e.to_string())
}

/// The SHA-256 a checksum file lists for `name` (`<hex>  <name>` or `<hex> *<name>`), lower-case.
pub fn listed(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (hash, file) = l.trim_end().split_once(' ')?;
        let file = file.trim_start_matches(' ').trim_start_matches('*');
        (file == name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())).then(|| hash.to_ascii_lowercase())
    })
}

/// Why the window has no checksum file of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoSums {
    /// The window does not reach the release, or the release is not published.
    Unreachable(String),
    /// The checksum file is there, and nothing in it may be used.
    Untrusted(Untrusted),
}

/// A small file at `url`, at most `max` bytes; `None` when the server has none (HTTP 404).
async fn small(url: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
    let mut r = client(SUMS_LIMIT)?.get(url).send().await.map_err(|e| e.to_string())?;
    if r.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err(format!("{url} is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// The checksum file at `url`, whose detached signature `<url>.asc` verifies with `key`.
pub async fn sums(url: &str, key: &SignedPublicKey) -> Result<String, NoSums> {
    let body = small(url, SUMS_MAX).await.map_err(NoSums::Unreachable)?.ok_or_else(|| NoSums::Unreachable("HTTP 404".into()))?;
    let sig = small(&format!("{url}.asc"), signature::SIG_MAX).await.map_err(NoSums::Unreachable)?;
    signature::signed_text(key, &body, sig.as_deref()).map_err(NoSums::Untrusted)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Downloads `url` into `dest`, reporting progress through `progress` (bytes so far), and checks its SHA-256.
pub async fn download(url: &str, dest: &Path, sha256: &str, progress: &(dyn Fn(u64) + Send + Sync)) -> Result<u64, String> {
    let mut r = client(DOWNLOAD_LIMIT)?.get(url).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status().as_u16()));
    }
    let mut f = tokio::fs::File::create(dest).await.map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut n: u64 = 0;
    let mut reported: u64 = 0;
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        h.update(&chunk);
        f.write_all(&chunk).await.map_err(|e| e.to_string())?;
        n += chunk.len() as u64;
        if n - reported >= 4 << 20 {
            reported = n;
            progress(n);
        }
    }
    f.flush().await.map_err(|e| e.to_string())?;
    progress(n);
    let got = hex(&h.finalize());
    if got != sha256 {
        return Err(format!("the SHA-256 of the downloaded file is {got}, the checksum file lists {sha256}"));
    }
    Ok(n)
}

/// The SHA-256 and the size of a local file.
pub fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        n += k as u64;
        h.update(&buf[..k]);
    }
    Ok((hex(&h.finalize()), n))
}

/// A private folder of one run on this workstation, removed with it.
pub struct RunDir(pub PathBuf);

impl RunDir {
    pub fn new() -> std::io::Result<RunDir> {
        // The counter keeps two runs of one process apart when they start within the clock's resolution (the clock
        // alone collided between parallel tests: `File exists`).
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("partnerit-install-{}-{n}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        // Only Unix sets a mode, so the builder is changed only there (job-rg92).
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
        Ok(RunDir(dir))
    }

    /// The folder without its removal, for a program that outlives this one and removes it itself.
    pub fn keep(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if self.0.as_os_str().is_empty() {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_checksum_file_lists_a_file_by_its_exact_name() {
        let sums = "5b4c89754f1648d213568d0614e2e9f30e226f30e12c58766ba7ec530949d82d  partnerit-core-0.2.2-1-x86_64.pkg.tar.zst\n\
                    c78a965932cd94c0aba3afb03b2fec7c36d498bafc3328cf0a0ddf52d212b058  partnerit-core-0.2.2-1-x86_64.pkg.tar.zst.sig\n\
                    1F18374265C19CD02067D302E6D80441BB692D4B31677DC5EBBB3820E2B505C6 *partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip\r\n";
        assert_eq!(listed(sums, "partnerit-core-0.2.2-1-x86_64.pkg.tar.zst").unwrap(), "5b4c89754f1648d213568d0614e2e9f30e226f30e12c58766ba7ec530949d82d");
        assert_eq!(listed(sums, "partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip").unwrap(), "1f18374265c19cd02067d302e6d80441bb692d4b31677dc5ebbb3820e2b505c6");
        assert_eq!(listed(sums, "partnerit-core-0.2.2-1-x86_64.pkg"), None);
    }

    #[test]
    fn a_file_s_hash_is_its_sha256() {
        let d = RunDir::new().unwrap();
        let p = d.0.join("f");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(hash_file(&p).unwrap(), ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(), 3));
        let kept = d.0.clone();
        drop(d);
        assert!(!kept.exists(), "the run's folder goes with it");
    }

    /// A download from a local HTTP server: the bytes arrive, the hash is checked, a wrong hash is refused.
    #[tokio::test]
    async fn a_download_is_checked_against_the_listed_hash() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").await;
                });
            }
        });
        let d = RunDir::new().unwrap();
        let url = format!("http://{addr}/f");
        let n = download(&url, &d.0.join("f"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &|_| {}).await.unwrap();
        assert_eq!(n, 3);
        let e = download(&url, &d.0.join("g"), &"0".repeat(64), &|_| {}).await.unwrap_err();
        assert!(e.contains("SHA-256"), "{e}");
    }
}
