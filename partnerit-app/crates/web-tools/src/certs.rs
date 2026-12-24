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

    /// No file is no certificate; a file that cannot be read is an error, never an empty list.
    fn read(&self) -> io::Result<BTreeMap<String, String>> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        Ok(text
            .lines()
            .filter_map(|l| {
                let (origin, fp) = l.trim().split_once(' ')?;
                let fp = fp.trim();
                (!origin.is_empty() && is_fingerprint(fp)).then(|| (origin.to_owned(), fp.to_owned()))
            })
            .collect())
    }

    /// Every remembered origin with its fingerprint.
    pub fn all(&self) -> io::Result<Vec<(String, String)>> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.into_iter().collect())
    }

    pub fn get(&self, origin: &str) -> io::Result<Option<String>> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.get(origin).cloned())
    }

    /// Remembers the certificate of an origin. The file is left as it is when it cannot be read: the others would be lost.
    pub fn set(&self, origin: &str, fingerprint: &str) -> io::Result<()> {
        if origin.contains(char::is_whitespace) || !is_fingerprint(fingerprint) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an origin and a SHA-256 fingerprint"));
        }
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut all = self.read()?;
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
        assert_eq!(k.get("https://127.0.0.1:8702").unwrap(), None);
        k.set("https://127.0.0.1:8702", &fp).unwrap();
        k.set("https://localhost:8702", &fp2).unwrap();
        assert_eq!(k.get("https://127.0.0.1:8702").unwrap().as_deref(), Some(fp.as_str()));
        k.set("https://127.0.0.1:8702", &fp2).unwrap();
        assert_eq!(k.get("https://127.0.0.1:8702").unwrap().as_deref(), Some(fp2.as_str()));
        assert_eq!(k.all().unwrap().len(), 2);
        assert!(k.set("https://x", "not a fingerprint").is_err());
    }

    #[test]
    fn a_file_that_cannot_be_read_is_no_empty_list_and_is_not_replaced() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("known_web_certificates");
        let kept = [b"https://a.test AB\n".as_slice(), &[0xff, 0xfe]].concat();
        std::fs::write(&path, &kept).unwrap();
        let k = KnownCertificates::new(&path);
        assert!(k.all().is_err() && k.get("https://a.test").is_err());
        assert!(k.set("https://b.test", &vec!["AB"; 32].join(":")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), kept);
    }
}
