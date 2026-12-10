//! The application's known certificates of web pages: one line per origin, `<origin> <SHA-256 fingerprint>`, in a file
//! the caller names (the window keeps it next to the RDP tools' known certificates). As RDP's `KnownHostsFile`: one
//! fingerprint per origin, a changed certificate is a question again, the file is rewritten whole through a temporary
//! file. An accepted certificate is remembered for its origin only: another origin with the same certificate is asked.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct KnownCertificates {
    path: PathBuf,
    lock: Mutex<()>,
}

impl KnownCertificates {
    pub fn new(path: impl Into<PathBuf>) -> KnownCertificates {
        KnownCertificates { path: path.into(), lock: Mutex::new(()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> BTreeMap<String, String> {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return BTreeMap::new() };
        text.lines()
            .filter_map(|l| {
                let (origin, fp) = l.trim().split_once(' ')?;
                let fp = fp.trim();
                (!origin.is_empty() && is_fingerprint(fp)).then(|| (origin.to_owned(), fp.to_owned()))
            })
            .collect()
    }

    /// Every remembered origin with its fingerprint.
    pub fn all(&self) -> Vec<(String, String)> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.read().into_iter().collect()
    }

    pub fn get(&self, origin: &str) -> Option<String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.read().get(origin).cloned()
    }

    pub fn set(&self, origin: &str, fingerprint: &str) -> io::Result<()> {
        if origin.contains(char::is_whitespace) || !is_fingerprint(fingerprint) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an origin and a SHA-256 fingerprint"));
        }
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut all = self.read();
        all.insert(origin.to_owned(), fingerprint.to_owned());
        let text: String = all.iter().map(|(o, f)| format!("{o} {f}\n")).collect();
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)
    }
}

/// `AA:BB:…` with 32 bytes.
fn is_fingerprint(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 32 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembered_per_origin() {
        let d = tempfile::tempdir().unwrap();
        let k = KnownCertificates::new(d.path().join("sub/known_web_certificates"));
        let fp = vec!["AB"; 32].join(":");
        let fp2 = vec!["CD"; 32].join(":");
        assert_eq!(k.get("https://127.0.0.1:8702"), None);
        k.set("https://127.0.0.1:8702", &fp).unwrap();
        k.set("https://localhost:8702", &fp2).unwrap();
        assert_eq!(k.get("https://127.0.0.1:8702").as_deref(), Some(fp.as_str()));
        k.set("https://127.0.0.1:8702", &fp2).unwrap();
        assert_eq!(k.get("https://127.0.0.1:8702").as_deref(), Some(fp2.as_str()));
        assert_eq!(k.all().len(), 2);
        assert!(k.set("https://x", "not a fingerprint").is_err());
    }
}
