//! Trust in the server's certificate: the caller's decision by fingerprint, like the host-key question of SSH.
//!
//! The library stores nothing. [`TrustDecision`] gives the known fingerprint of a host, asks the human, and remembers
//! an accepted one. [`KnownHostsFile`] is a simple file-backed store for tests and for callers without their own.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use crate::error::ConnectError;
use crate::target::Target;
use crate::tls::{EntraDevice, Fingerprint};

/// A question for the human about a certificate: one that no trusted chain vouches for, or one that differs from the
/// certificate known for the host (also when a trusted chain vouches for the new one, see [`decide`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustQuestion {
    pub target: Target,
    /// The certificate the server presented (its handshake signature was verified with this certificate's key).
    pub presented: Fingerprint,
    /// `None`: the host is unknown. `Some`: the host is known with another certificate, so the certificate changed;
    /// the window should say so plainly and default to refusing.
    pub known: Option<Fingerprint>,
    /// An Entra device was accepted for this host before. With `known` and `device` it is another one; without it `known` is the
    /// computer's own certificate.
    pub known_device: bool,
    /// The certificate's subject common name, for display (Windows puts the computer name there).
    pub subject: Option<String>,
    /// A certificate chain to the system's roots validated for the host name. Only `true` for a changed certificate
    /// (`known` is `Some`): an unknown host with a valid chain is not asked about.
    pub chain_valid: bool,
    /// The certificate is the one of an Entra device. Windows gets a new one each day, so for the device accepted before `known`
    /// is `None`: another fingerprint than yesterday's is no sign of anything. The names in it are what the server says of itself.
    pub device: Option<EntraDevice>,
}

/// The accepted certificate of a host's Entra device, and the device ([`EntraDevice::fingerprint`]), which stays when Windows
/// renews the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownDevice {
    pub certificate: Fingerprint,
    pub device: Fingerprint,
}

/// The human's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAnswer {
    /// Trust this certificate for this host (for a changed certificate: accept the change).
    Accept,
    /// Do not trust it.
    Reject,
    /// The window was closed.
    Cancel,
}

pub type TrustFuture = Pin<Box<dyn Future<Output = TrustAnswer> + Send>>;

/// The caller's trust decision. Asked for a certificate whose chain does not validate for the host name, and for one
/// that differs from the certificate known for the host.
pub trait TrustDecision: Send + Sync {
    /// The fingerprint known for this host and port, if any. An error (the store cannot be read) ends the attempt: a known
    /// certificate must not turn into an unknown one.
    fn known(&self, target: &Target) -> Result<Option<Fingerprint>, String>;
    /// The same for the certificate of the host's Entra device ([`EntraDevice`]), which stands beside the computer's own and must
    /// not take its place. Without a store for it the person is asked each time.
    fn known_device(&self, _target: &Target) -> Result<Option<KnownDevice>, String> {
        Ok(None)
    }
    fn remember_device(&self, _target: &Target, _device: &KnownDevice) {}
    /// Asks the human. Dropped when the connection attempt ends first.
    fn ask(&self, question: TrustQuestion) -> TrustFuture;
    /// Remembers an accepted fingerprint for this host and port.
    fn remember(&self, target: &Target, fingerprint: &Fingerprint);
}

/// How the certificate came to be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustOutcome {
    /// A certificate chain to the system's roots validated for the host name, and no other certificate was known for
    /// the host.
    Chain,
    /// The fingerprint known for this host matched.
    Known,
    /// The host was unknown and the human accepted the certificate.
    AcceptedNew,
    /// The certificate had changed and the human accepted the change explicitly.
    AcceptedChange,
}

/// The decision for one presented certificate. `prompt_timeout` bounds the human's answer (then: cancelled).
///
/// Decision for job-yd4.5 (5): a certificate with a valid public chain used to be trusted at once, even when the human
/// had accepted another certificate for this host before. The human's earlier acceptance is a pin, as an SSH host
/// key is: a different certificate for that host is now asked about as a changed certificate (the window's
/// `certificate_changed` question, refusal by default), whatever vouches for it. A valid chain for a host with no
/// known certificate, or with the same one, is trusted without a question and nothing is stored, as before.
pub(crate) async fn decide(
    trust: &dyn TrustDecision,
    target: &Target,
    presented: Fingerprint,
    chain_valid: bool,
    subject: Option<String>,
    device: Option<EntraDevice>,
    prompt_timeout: Duration,
) -> Result<TrustOutcome, ConnectError> {
    if let Some(d) = device {
        let id = d.fingerprint();
        let stored = || trust.known_device(target).map_err(ConnectError::InvalidOptions);
        loop {
            let device_known = stored()?;
            // The daily certificate of the same device is asked about as an unknown one. Another device, or a device where only
            // the computer's own certificate was accepted so far, is a change: a made-up certificate looks like this one.
            let known = match device_known {
                Some(k) if k.certificate == presented && k.device == id => return Ok(TrustOutcome::Known),
                Some(k) if k.device == id => None,
                Some(k) => Some(k.certificate),
                None => trust.known(target).map_err(ConnectError::InvalidOptions)?,
            };
            let question = TrustQuestion { target: target.clone(), presented, known, known_device: device_known.is_some(), subject: subject.clone(), chain_valid, device: Some(d.clone()) };
            match (tokio::time::timeout(prompt_timeout, trust.ask(question)).await.unwrap_or(TrustAnswer::Cancel), known) {
                (TrustAnswer::Accept, _) => {
                    // As below: another connection may have been answered meanwhile.
                    if stored()?.map(|k| k.device) != device_known.map(|k| k.device) {
                        continue;
                    }
                    trust.remember_device(target, &KnownDevice { certificate: presented, device: id });
                    return Ok(if known.is_none() { TrustOutcome::AcceptedNew } else { TrustOutcome::AcceptedChange });
                }
                (TrustAnswer::Reject, None) => return Err(ConnectError::CertificateNotTrusted { fingerprint: presented }),
                (TrustAnswer::Reject, Some(known)) => return Err(ConnectError::CertificateChanged { known, presented }),
                (TrustAnswer::Cancel, _) => return Err(ConnectError::Cancelled),
            }
        }
    }
    let stored = || trust.known(target).map_err(ConnectError::InvalidOptions);
    let mut known = stored()?;
    loop {
        if chain_valid && known.is_none_or(|k| k == presented) {
            return Ok(TrustOutcome::Chain);
        }
        if known == Some(presented) {
            return Ok(TrustOutcome::Known);
        }
        let question = TrustQuestion { target: target.clone(), presented, known, known_device: false, subject: subject.clone(), chain_valid, device: None };
        let answer = tokio::time::timeout(prompt_timeout, trust.ask(question)).await.unwrap_or(TrustAnswer::Cancel);
        match (answer, known) {
            (TrustAnswer::Accept, _) => {
                // Another connection may have been answered meanwhile: this answer was given to a question that is no
                // longer the right one, so it is asked again.
                let now = stored()?;
                if now != known {
                    known = now;
                    continue;
                }
                trust.remember(target, &presented);
                return Ok(if known.is_none() { TrustOutcome::AcceptedNew } else { TrustOutcome::AcceptedChange });
            }
            (TrustAnswer::Reject, None) => return Err(ConnectError::CertificateNotTrusted { fingerprint: presented }),
            (TrustAnswer::Reject, Some(known)) => return Err(ConnectError::CertificateChanged { known, presented }),
            (TrustAnswer::Cancel, _) => return Err(ConnectError::Cancelled),
        }
    }
}

/// Known certificates in a text file, one `host:port SHA256:<hex>` line per server, and for its Entra device a `host:port#entra` line
/// (the certificate) and a `host:port#entra-id` line (the device). Written atomically (a temporary file of
/// its own and a rename), one change at a time in this process, whoever opened the file. Public data only: fingerprints
/// are not secrets.
#[derive(Debug)]
pub struct KnownHostsFile {
    path: PathBuf,
}

/// Every connection has its own [`KnownHostsFile`] of the same path, so the lock is not in it.
static CHANGES: Mutex<()> = Mutex::new(());

/// A server is one entry in every spelling of its name: the case and the dot at the end do not matter to the network either.
fn key(label: &str) -> String {
    let (host, port) = label.rsplit_once(':').unwrap_or((label, ""));
    format!("{}:{port}", host.trim_end_matches('.').to_ascii_lowercase())
}

impl KnownHostsFile {
    pub fn new(path: impl Into<PathBuf>) -> KnownHostsFile {
        KnownHostsFile { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// No file means that nothing is known. Any other failure is one, and so is a line that says nothing: written back, the file
    /// would lose what could not be read.
    fn read(&self) -> io::Result<BTreeMap<String, Fingerprint>> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e),
        };
        text.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(n, l)| {
                l.trim()
                    .split_once(' ')
                    .and_then(|(host, fp)| Some((key(host), Fingerprint::parse(fp)?)))
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("line {} is not a server and a fingerprint", n + 1)))
            })
            .collect()
    }

    pub fn get(&self, target: &Target) -> io::Result<Option<Fingerprint>> {
        self.at(&target.label())
    }

    fn at(&self, label: &str) -> io::Result<Option<Fingerprint>> {
        let _g = CHANGES.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.get(&key(label)).copied())
    }

    fn device_labels(target: &Target) -> [String; 2] {
        ["entra", "entra-id"].map(|what| format!("{}#{what}", target.label()))
    }

    /// [`TrustDecision::known_device`].
    pub fn known_device(&self, target: &Target) -> Result<Option<KnownDevice>, String> {
        let _g = CHANGES.lock().unwrap_or_else(|p| p.into_inner());
        let all = self.read().map_err(|e| self.unreadable(&e))?;
        let [certificate, device] = Self::device_labels(target).map(|l| all.get(&key(&l)).copied());
        Ok(certificate.zip(device).map(|(certificate, device)| KnownDevice { certificate, device }))
    }

    pub fn set_device(&self, target: &Target, known: &KnownDevice) -> io::Result<()> {
        let [certificate, device] = Self::device_labels(target);
        self.put(&[(&certificate, &known.certificate), (&device, &known.device)])
    }

    /// [`KnownHostsFile::get`] for a [`TrustDecision`]: the error says what to do.
    pub fn known(&self, target: &Target) -> Result<Option<Fingerprint>, String> {
        self.get(target).map_err(|e| self.unreadable(&e))
    }

    fn unreadable(&self, e: &io::Error) -> String {
        format!("the file of the known RDP certificates, {}, could not be read ({e}). The server's certificate was not checked and nothing was sent. Repair the file, or remove it to be asked about every server again", self.path.display())
    }

    pub fn set(&self, target: &Target, fingerprint: &Fingerprint) -> io::Result<()> {
        self.put(&[(&target.label(), fingerprint)])
    }

    fn put(&self, entries: &[(&str, &Fingerprint)]) -> io::Result<()> {
        static TEMPORARY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let _g = CHANGES.lock().unwrap_or_else(|p| p.into_inner());
        let mut all = self.read()?;
        all.extend(entries.iter().map(|(label, f)| (key(label), **f)));
        let text: String = all.iter().map(|(h, f)| format!("{h} {f}\n")).collect();
        let n = TEMPORARY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self.path.with_extension(format!("{}-{n}.tmp", std::process::id()));
        let written = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &self.path));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }
}

type Asker = Box<dyn Fn(TrustQuestion) -> TrustFuture + Send + Sync>;

/// A [`TrustDecision`] on a [`KnownHostsFile`], with the question answered by `ask` (the window, or a test script).
pub struct FileTrust {
    pub file: KnownHostsFile,
    ask: Asker,
}

impl FileTrust {
    pub fn new(file: KnownHostsFile, ask: impl Fn(TrustQuestion) -> TrustFuture + Send + Sync + 'static) -> FileTrust {
        FileTrust { file, ask: Box::new(ask) }
    }
}

impl TrustDecision for FileTrust {
    fn known(&self, target: &Target) -> Result<Option<Fingerprint>, String> {
        self.file.known(target)
    }

    fn known_device(&self, target: &Target) -> Result<Option<KnownDevice>, String> {
        self.file.known_device(target)
    }

    fn remember_device(&self, target: &Target, device: &KnownDevice) {
        if let Err(e) = self.file.set_device(target, device) {
            tracing::warn!("could not store the certificate of the Entra device at {target}: {e}");
        }
    }

    fn ask(&self, question: TrustQuestion) -> TrustFuture {
        (self.ask)(question)
    }

    fn remember(&self, target: &Target, fingerprint: &Fingerprint) {
        if let Err(e) = self.file.set(target, fingerprint) {
            tracing::warn!("could not store the certificate of {target}: {e}");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Answers every question the same way and counts the calls; stores in memory.
    pub(crate) struct Scripted {
        pub answer: TrustAnswer,
        pub asked: AtomicUsize,
        pub known_calls: AtomicUsize,
        pub last: Mutex<Option<TrustQuestion>>,
        pub store: Mutex<BTreeMap<String, Fingerprint>>,
    }

    impl Scripted {
        pub(crate) fn new(answer: TrustAnswer) -> Scripted {
            Scripted {
                answer,
                asked: AtomicUsize::new(0),
                known_calls: AtomicUsize::new(0),
                last: Mutex::new(None),
                store: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl TrustDecision for Scripted {
        fn known(&self, target: &Target) -> Result<Option<Fingerprint>, String> {
            self.known_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.store.lock().unwrap().get(&target.label()).copied())
        }
        fn ask(&self, question: TrustQuestion) -> TrustFuture {
            self.asked.fetch_add(1, Ordering::SeqCst);
            *self.last.lock().unwrap() = Some(question);
            let a = self.answer;
            Box::pin(async move { a })
        }
        fn remember(&self, target: &Target, fingerprint: &Fingerprint) {
            self.store.lock().unwrap().insert(target.label(), *fingerprint);
        }
    }

    fn t() -> Target {
        Target::new("127.0.0.1", 33890).unwrap()
    }

    /// Each day's certificate of the accepted device is asked about as an unknown one, and the computer's own stays known. The
    /// first device after the computer's own certificate, and another device, are asked about as a change (security audit of
    /// v0.3.4): the certificate proves nothing, so whoever answers in the server's place could show one like it.
    #[tokio::test]
    async fn the_certificate_of_a_device_stands_beside_the_computers_own() {
        let dir = tempfile::tempdir().unwrap();
        let [own, day1, day2, day3] = [&b"own"[..], b"day 1", b"day 2", b"day 3"].map(Fingerprint::of_der);
        let asked = std::sync::Arc::new(Mutex::new(Vec::new()));
        let answer = std::sync::Arc::new(Mutex::new(TrustAnswer::Accept));
        let (seen, says) = (asked.clone(), answer.clone());
        let trust = FileTrust::new(KnownHostsFile::new(dir.path().join("known")), move |q| {
            seen.lock().unwrap().push((q.known, q.known_device));
            let a = *says.lock().unwrap();
            Box::pin(async move { a })
        });
        let device = |n: u8| EntraDevice { id: format!("00000000-aaaa-bbbb-cccc-00000000000{n}"), tenant: "00000000-aaaa-bbbb-cccc-000000000009".into(), name: Some("SRV01".into()) };
        let d = Duration::from_secs(1);
        trust.remember(&t(), &own);
        for (cert, outcome) in [(day1, TrustOutcome::AcceptedChange), (day1, TrustOutcome::Known), (day2, TrustOutcome::AcceptedNew)] {
            assert_eq!(decide(&trust, &t(), cert, false, None, Some(device(1)), d).await, Ok(outcome));
        }
        *answer.lock().unwrap() = TrustAnswer::Reject;
        assert_eq!(decide(&trust, &t(), day3, false, None, Some(device(2)), d).await, Err(ConnectError::CertificateChanged { known: day2, presented: day3 }));
        assert_eq!(std::mem::take(&mut *asked.lock().unwrap()), [(Some(own), false), (None, true), (Some(day2), true)]);
        assert_eq!(decide(&trust, &t(), own, false, None, None, d).await, Ok(TrustOutcome::Known));
        assert_eq!(trust.known_device(&t()), Ok(Some(KnownDevice { certificate: day2, device: device(1).fingerprint() })), "a refused one changes nothing");
        // A server that was never seen: nothing to compare with.
        let other = Target::new("other.example.test", 3389).unwrap();
        assert_eq!(decide(&trust, &other, day1, false, None, Some(device(1)), d).await, Err(ConnectError::CertificateNotTrusted { fingerprint: day1 }));
        assert_eq!(*asked.lock().unwrap(), [(None, false)]);
    }

    #[tokio::test]
    async fn decisions() {
        let (a, b) = (Fingerprint::of_der(b"a"), Fingerprint::of_der(b"b"));
        let d = Duration::from_secs(1);
        // Chain valid: no question, nothing stored.
        let s = Scripted::new(TrustAnswer::Reject);
        assert_eq!(decide(&s, &t(), a, true, None, None, d).await, Ok(TrustOutcome::Chain));
        assert_eq!((s.asked.load(Ordering::SeqCst), s.known(&t())), (0, Ok(None)));
        // Chain valid and the same certificate known: no question.
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), a, true, None, None, d).await, Ok(TrustOutcome::Chain));
        assert_eq!(s.asked.load(Ordering::SeqCst), 0);
        // Chain valid, another certificate known (job-yd4.5 (5)): asked as a changed certificate, refused by the answer.
        assert_eq!(decide(&s, &t(), b, true, None, None, d).await, Err(ConnectError::CertificateChanged { known: a, presented: b }));
        let q = s.last.lock().unwrap().clone().unwrap();
        assert_eq!((q.known, q.presented, q.chain_valid), (Some(a), b, true));
        assert_eq!(s.known(&t()), Ok(Some(a)), "a refused change keeps the known certificate");
        // The same, accepted: the new certificate is remembered.
        let s = Scripted::new(TrustAnswer::Accept);
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), b, true, None, None, d).await, Ok(TrustOutcome::AcceptedChange));
        assert_eq!(s.known(&t()), Ok(Some(b)));
        // Unknown, accepted: remembered; the second time no question.
        let s = Scripted::new(TrustAnswer::Accept);
        assert_eq!(decide(&s, &t(), a, false, None, None, d).await, Ok(TrustOutcome::AcceptedNew));
        assert_eq!(decide(&s, &t(), a, false, None, None, d).await, Ok(TrustOutcome::Known));
        assert_eq!(s.asked.load(Ordering::SeqCst), 1);
        // Changed, not accepted: refused as changed.
        let s = Scripted::new(TrustAnswer::Reject);
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), b, false, None, None, d).await, Err(ConnectError::CertificateChanged { known: a, presented: b }));
        // Changed, accepted explicitly.
        let s = Scripted::new(TrustAnswer::Accept);
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), b, false, None, None, d).await, Ok(TrustOutcome::AcceptedChange));
        assert_eq!(s.known(&t()), Ok(Some(b)));
        // Unknown, rejected; cancelled.
        assert_eq!(
            decide(&Scripted::new(TrustAnswer::Reject), &t(), a, false, None, None, d).await,
            Err(ConnectError::CertificateNotTrusted { fingerprint: a })
        );
        assert_eq!(decide(&Scripted::new(TrustAnswer::Cancel), &t(), a, false, None, None, d).await, Err(ConnectError::Cancelled));
    }

    #[test]
    fn known_hosts_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let f = KnownHostsFile::new(dir.path().join("known_rdp"));
        let a = Fingerprint::of_der(b"a");
        assert_eq!(f.get(&t()).unwrap(), None);
        f.set(&t(), &a).unwrap();
        f.set(&Target::new("other", 3389).unwrap(), &Fingerprint::of_der(b"b")).unwrap();
        assert_eq!(KnownHostsFile::new(f.path()).get(&t()).unwrap(), Some(a));
        let text = std::fs::read_to_string(f.path()).unwrap();
        assert!(text.contains("127.0.0.1:33890 SHA256:"), "{text}");
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_read_is_not_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_rdp");
        let (a, d) = (Fingerprint::of_der(b"a"), Duration::from_secs(1));
        for broken in [&b"127.0.0.1:33890 SHA256:short\n"[..], b"\xff\xfe"] {
            std::fs::write(&path, broken).unwrap();
            let t1 = FileTrust::new(KnownHostsFile::new(&path), |_| Box::pin(async { panic!("asked as if the server were new") }));
            for chain in [true, false] {
                let e = decide(&t1, &t(), a, chain, None, None, d).await.unwrap_err();
                assert!(e.to_string().contains("known_rdp"), "{e}");
            }
            assert!(t1.file.set(&t(), &a).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), broken, "kept as it was");
        }
    }

    #[test]
    fn one_server_is_one_entry_and_connections_do_not_lose_each_others() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_rdp");
        let of = |h: &str| Target::new(h, 3389).unwrap();
        let (a, b) = (Fingerprint::of_der(b"a"), Fingerprint::of_der(b"b"));
        std::fs::write(&path, format!("SRV01.example.test:3389 {a}\n")).unwrap();
        for name in ["srv01.example.test", "srv01.example.test.", "Srv01.Example.Test"] {
            assert_eq!(KnownHostsFile::new(&path).get(&of(name)).unwrap(), Some(a), "{name}");
        }
        KnownHostsFile::new(&path).set(&of("srv01.EXAMPLE.test."), &b).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("srv01.example.test:3389 {b}\n"));
        std::thread::scope(|s| {
            for i in 0..16 {
                let path = &path;
                s.spawn(move || KnownHostsFile::new(path).set(&of(&format!("host{i}")), &a).unwrap());
            }
        });
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 17);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no temporary file is left");
    }

    /// The certificate was pinned by another connection while this question was open.
    #[tokio::test]
    async fn an_answer_to_an_old_question_is_asked_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_rdp");
        let (a, b) = (Fingerprint::of_der(b"a"), Fingerprint::of_der(b"b"));
        let questions = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (q, p) = (questions.clone(), path.clone());
        let trust = FileTrust::new(KnownHostsFile::new(&path), move |question| {
            q.lock().unwrap().push(question.known);
            let first = q.lock().unwrap().len() == 1;
            if first {
                KnownHostsFile::new(&p).set(&t(), &a).unwrap();
            }
            Box::pin(async move { if first { TrustAnswer::Accept } else { TrustAnswer::Reject } })
        });
        let r = decide(&trust, &t(), b, false, None, None, Duration::from_secs(1)).await;
        assert_eq!(r, Err(ConnectError::CertificateChanged { known: a, presented: b }));
        assert_eq!(*questions.lock().unwrap(), [None, Some(a)]);
        assert_eq!(trust.file.get(&t()).unwrap(), Some(a));
    }
}
