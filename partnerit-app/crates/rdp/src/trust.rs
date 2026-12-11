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
use crate::tls::Fingerprint;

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
    /// The certificate's subject common name, for display (Windows puts the computer name there).
    pub subject: Option<String>,
    /// A certificate chain to the system's roots validated for the host name. Only `true` for a changed certificate
    /// (`known` is `Some`): an unknown host with a valid chain is not asked about.
    pub chain_valid: bool,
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
    /// The fingerprint known for this host and port, if any.
    fn known(&self, target: &Target) -> Option<Fingerprint>;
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
    prompt_timeout: Duration,
) -> Result<TrustOutcome, ConnectError> {
    let known = trust.known(target);
    if chain_valid && known.is_none_or(|k| k == presented) {
        return Ok(TrustOutcome::Chain);
    }
    if known == Some(presented) {
        return Ok(TrustOutcome::Known);
    }
    let question = TrustQuestion { target: target.clone(), presented, known, subject, chain_valid };
    let answer = tokio::time::timeout(prompt_timeout, trust.ask(question)).await.unwrap_or(TrustAnswer::Cancel);
    match (answer, known) {
        (TrustAnswer::Accept, None) => {
            trust.remember(target, &presented);
            Ok(TrustOutcome::AcceptedNew)
        }
        (TrustAnswer::Accept, Some(_)) => {
            trust.remember(target, &presented);
            Ok(TrustOutcome::AcceptedChange)
        }
        (TrustAnswer::Reject, None) => Err(ConnectError::CertificateNotTrusted { fingerprint: presented }),
        (TrustAnswer::Reject, Some(known)) => Err(ConnectError::CertificateChanged { known, presented }),
        (TrustAnswer::Cancel, _) => Err(ConnectError::Cancelled),
    }
}

/// Known certificates in a text file, one `host:port SHA256:<hex>` line per server. Written atomically (temporary file
/// and rename). Public data only: fingerprints are not secrets.
#[derive(Debug)]
pub struct KnownHostsFile {
    path: PathBuf,
    lock: Mutex<()>,
}

impl KnownHostsFile {
    pub fn new(path: impl Into<PathBuf>) -> KnownHostsFile {
        KnownHostsFile { path: path.into(), lock: Mutex::new(()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> BTreeMap<String, Fingerprint> {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return BTreeMap::new() };
        text.lines()
            .filter_map(|l| {
                let (host, fp) = l.trim().split_once(' ')?;
                Some((host.to_owned(), Fingerprint::parse(fp)?))
            })
            .collect()
    }

    pub fn get(&self, target: &Target) -> Option<Fingerprint> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.read().get(&target.label()).copied()
    }

    pub fn set(&self, target: &Target, fingerprint: &Fingerprint) -> io::Result<()> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut all = self.read();
        all.insert(target.label(), *fingerprint);
        let text: String = all.iter().map(|(h, f)| format!("{h} {f}\n")).collect();
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)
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
    fn known(&self, target: &Target) -> Option<Fingerprint> {
        self.file.get(target)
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
        fn known(&self, target: &Target) -> Option<Fingerprint> {
            self.known_calls.fetch_add(1, Ordering::SeqCst);
            self.store.lock().unwrap().get(&target.label()).copied()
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

    #[tokio::test]
    async fn decisions() {
        let (a, b) = (Fingerprint::of_der(b"a"), Fingerprint::of_der(b"b"));
        let d = Duration::from_secs(1);
        // Chain valid: no question, nothing stored.
        let s = Scripted::new(TrustAnswer::Reject);
        assert_eq!(decide(&s, &t(), a, true, None, d).await, Ok(TrustOutcome::Chain));
        assert_eq!((s.asked.load(Ordering::SeqCst), s.known(&t())), (0, None));
        // Chain valid and the same certificate known: no question.
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), a, true, None, d).await, Ok(TrustOutcome::Chain));
        assert_eq!(s.asked.load(Ordering::SeqCst), 0);
        // Chain valid, another certificate known (job-yd4.5 (5)): asked as a changed certificate, refused by the answer.
        assert_eq!(decide(&s, &t(), b, true, None, d).await, Err(ConnectError::CertificateChanged { known: a, presented: b }));
        let q = s.last.lock().unwrap().clone().unwrap();
        assert_eq!((q.known, q.presented, q.chain_valid), (Some(a), b, true));
        assert_eq!(s.known(&t()), Some(a), "a refused change keeps the known certificate");
        // The same, accepted: the new certificate is remembered.
        let s = Scripted::new(TrustAnswer::Accept);
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), b, true, None, d).await, Ok(TrustOutcome::AcceptedChange));
        assert_eq!(s.known(&t()), Some(b));
        // Unknown, accepted: remembered; the second time no question.
        let s = Scripted::new(TrustAnswer::Accept);
        assert_eq!(decide(&s, &t(), a, false, None, d).await, Ok(TrustOutcome::AcceptedNew));
        assert_eq!(decide(&s, &t(), a, false, None, d).await, Ok(TrustOutcome::Known));
        assert_eq!(s.asked.load(Ordering::SeqCst), 1);
        // Changed, not accepted: refused as changed.
        let s = Scripted::new(TrustAnswer::Reject);
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), b, false, None, d).await, Err(ConnectError::CertificateChanged { known: a, presented: b }));
        // Changed, accepted explicitly.
        let s = Scripted::new(TrustAnswer::Accept);
        s.remember(&t(), &a);
        assert_eq!(decide(&s, &t(), b, false, None, d).await, Ok(TrustOutcome::AcceptedChange));
        assert_eq!(s.known(&t()), Some(b));
        // Unknown, rejected; cancelled.
        assert_eq!(
            decide(&Scripted::new(TrustAnswer::Reject), &t(), a, false, None, d).await,
            Err(ConnectError::CertificateNotTrusted { fingerprint: a })
        );
        assert_eq!(decide(&Scripted::new(TrustAnswer::Cancel), &t(), a, false, None, d).await, Err(ConnectError::Cancelled));
    }

    #[test]
    fn known_hosts_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let f = KnownHostsFile::new(dir.path().join("known_rdp"));
        let a = Fingerprint::of_der(b"a");
        assert_eq!(f.get(&t()), None);
        f.set(&t(), &a).unwrap();
        f.set(&Target::new("other", 3389).unwrap(), &Fingerprint::of_der(b"b")).unwrap();
        assert_eq!(KnownHostsFile::new(f.path()).get(&t()), Some(a));
        let text = std::fs::read_to_string(f.path()).unwrap();
        assert!(text.contains("127.0.0.1:33890 SHA256:"), "{text}");
    }
}
