//! Pairing: a window proves the one-time code and the core proves it back; a wrong code is counted and the fifth wrong
//! attempt spends it; a key the core accepts already pairs without spending the code; the core welcomes a pairing
//! window only once its program has added the key; the window keeps its key in its key store; on the local transport
//! the window pairs by itself.

mod common;

use common::*;
use partnerit_link::pairing::{CODE_ATTEMPTS, PAIRING_TIME_LIMIT};
use partnerit_link::*;
use std::collections::HashSet;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The keys a test core accepts; the test's "program" adds to it.
#[derive(Clone, Default)]
struct Keys(Arc<Mutex<HashSet<WindowKey>>>);

impl Keys {
    fn add(&self, key: &WindowKey) {
        self.0.lock().unwrap().insert(key.clone());
    }
}

impl WindowKeys for Keys {
    fn accepts(&self, key: &WindowKey) -> bool {
        self.0.lock().unwrap().contains(key)
    }
}

fn code_dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// One pairing attempt over an in-memory stream: the core's verified handshake (or its refusal) and the window's
/// result. `admit` is what the core's program does with a verified pairing.
async fn attempt(acceptor: &Acceptor, keys: &Keys, key: &WindowKeyPair, code: &PairingCode, admit: bool) -> (Result<bool, String>, Result<Welcomed, HandshakeError>) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (acceptor, keys2, public) = (acceptor.clone(), keys.clone(), key.public());
    let core = tokio::spawn(async move {
        let v = acceptor.accept_stream(a, incoming("local")).await.map_err(|e| e.code().to_string())?;
        let pairing = v.is_pairing();
        if pairing && admit {
            keys2.add(&public);
        }
        v.welcome(welcome(), Options::default()).await.map_err(|e| e.code().to_string())?;
        Ok(pairing)
    });
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    let window = window_pairing_handshake(&mut r, &mut w, &hello(key), code, Meant::Over(Transport::Local), &[], PAIRING_TIME_LIMIT).await;
    (core.await.unwrap(), window)
}

#[tokio::test]
async fn a_window_that_proves_the_code_is_paired_and_the_core_proves_it_back() {
    let dir = code_dir();
    let codes = CodeFile::in_dir(dir.path());
    let keys = Keys::default();
    let acceptor = Acceptor::new(config(), Arc::new(keys.clone()), Attempts::default()).with_pairing(codes.clone());
    let key = WindowKeyPair::generate().unwrap();

    // Without the code the window is refused as before.
    let e = attempt(&acceptor, &keys, &key, &PairingCode::generate().unwrap(), true).await.1.unwrap_err();
    assert_eq!(e.code(), "no_pairing_code", "{e}");

    let code = codes.issue().unwrap();
    let (core, window) = attempt(&acceptor, &keys, &key, &code, true).await;
    assert_eq!(core, Ok(true), "the core saw a pairing");
    let welcomed = window.expect("welcomed");
    assert!(welcomed.paired, "the core proved the code");
    assert!(keys.accepts(&key.public()));
    assert!(codes.current().unwrap().is_none(), "the code is spent");

    // The key is accepted now: a pairing hello is welcomed without a code being spent.
    let next = codes.issue().unwrap();
    let (core, window) = attempt(&acceptor, &keys, &key, &next, true).await;
    assert_eq!(core, Ok(false));
    assert!(!window.unwrap().paired);
    assert!(codes.current().unwrap().is_some(), "the new code stays");
}

#[tokio::test]
async fn five_wrong_codes_spend_the_code() {
    let dir = code_dir();
    let codes = CodeFile::in_dir(dir.path());
    let keys = Keys::default();
    let acceptor = Acceptor::new(config(), Arc::new(keys.clone()), Attempts::default()).with_pairing(codes.clone());
    let key = WindowKeyPair::generate().unwrap();
    let right = codes.issue().unwrap();
    for i in 0..CODE_ATTEMPTS {
        let wrong = PairingCode::generate().unwrap();
        let (core, window) = attempt(&acceptor, &keys, &key, &wrong, true).await;
        assert_eq!(core, Err("wrong_pairing_code".into()), "attempt {i}");
        assert_eq!(window.unwrap_err().code(), "wrong_pairing_code");
    }
    let (core, window) = attempt(&acceptor, &keys, &key, &right, true).await;
    assert_eq!(core, Err("no_pairing_code".into()), "the right code comes too late");
    assert_eq!(window.unwrap_err().code(), "no_pairing_code");
    assert!(!keys.accepts(&key.public()));
}

#[tokio::test]
async fn a_pairing_window_is_welcomed_only_once_its_key_is_added() {
    let dir = code_dir();
    let codes = CodeFile::in_dir(dir.path());
    let keys = Keys::default();
    let acceptor = Acceptor::new(config(), Arc::new(keys.clone()), Attempts::default()).with_pairing(codes.clone());
    let key = WindowKeyPair::generate().unwrap();
    let code = codes.issue().unwrap();
    let (core, window) = attempt(&acceptor, &keys, &key, &code, false).await;
    assert_eq!(core, Err("window_key_not_accepted".into()));
    assert_eq!(window.unwrap_err().code(), "window_key_not_accepted");
}

#[tokio::test]
async fn a_core_without_pairing_refuses_a_pairing_hello() {
    let keys = Keys::default();
    let acceptor = Acceptor::new(config(), Arc::new(keys.clone()), Attempts::default());
    let key = WindowKeyPair::generate().unwrap();
    let (core, _) = attempt(&acceptor, &keys, &key, &PairingCode::generate().unwrap(), true).await;
    assert_eq!(core, Err("no_pairing_code".into()));
}

#[tokio::test]
async fn a_core_that_does_not_know_the_code_cannot_fake_its_proof() {
    // A fake core: it answers the pairing hello with a challenge and then a `paired` whose proof was made with another
    // code. The window refuses it before any welcome.
    let (a, b) = tokio::io::duplex(64 * 1024);
    let fake = tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(a);
        let _hello = frame::read_frame(&mut r).await.unwrap().unwrap();
        let challenge = serde_json::json!({"type": "challenge", "nonce": "A".repeat(43), "instance": INSTANCE});
        w.write_all(&frame::encode(0, frame::DATA, challenge.to_string().as_bytes())).await.unwrap();
        let _proof = frame::read_frame(&mut r).await.unwrap().unwrap();
        let paired = serde_json::json!({"type": "paired", "proof": "B".repeat(43)});
        w.write_all(&frame::encode(0, frame::DATA, paired.to_string().as_bytes())).await.unwrap();
        let mut rest = Vec::new();
        let _ = r.read_to_end(&mut rest).await;
    });
    let key = WindowKeyPair::generate().unwrap();
    let (mut r, mut w) = tokio::io::split(b);
    let e = window_pairing_handshake(&mut r, &mut w, &hello(&key), &PairingCode::generate().unwrap(), Meant::Over(Transport::Local), &[], PAIRING_TIME_LIMIT).await.unwrap_err();
    assert_eq!(e.code(), "bad_pairing_proof", "{e}");
    drop((r, w));
    fake.await.unwrap();
}

#[derive(Default)]
struct MemoryKeyStore(Mutex<Option<Secret>>);

impl WindowKeyStore for MemoryKeyStore {
    fn load(&self) -> io::Result<Option<Secret>> {
        Ok(self.0.lock().unwrap().as_ref().map(|s| Secret::new(s.expose())))
    }
    fn save(&self, secret: &Secret) -> io::Result<()> {
        *self.0.lock().unwrap() = Some(Secret::new(secret.expose()));
        Ok(())
    }
}

#[test]
fn the_window_key_is_made_at_first_use_and_kept_in_its_store() {
    let store = MemoryKeyStore::default();
    let first = WindowKeyPair::load_or_create(&store).unwrap();
    assert!(store.0.lock().unwrap().is_some(), "stored at first use");
    let again = WindowKeyPair::load_or_create(&store).unwrap();
    assert_eq!(first.public(), again.public(), "the same key every time after");
    *store.0.lock().unwrap() = Some(Secret::new("not-a-key"));
    assert_eq!(WindowKeyPair::load_or_create(&store).unwrap_err().kind(), io::ErrorKind::InvalidData, "a damaged entry is not replaced");
}

#[cfg(unix)]
#[tokio::test]
async fn on_the_local_transport_the_window_pairs_by_itself() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().prefix("pl-").tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("core.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let keys = Keys::default();
    let acceptor = Acceptor::new(config(), Arc::new(keys.clone()), Attempts::default()).with_pairing(CodeFile::in_dir(dir.path()));
    let core_keys = keys.clone();
    let core = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (acceptor, keys) = (acceptor.clone(), core_keys.clone());
            tokio::spawn(async move {
                let Ok(v) = acceptor.accept_stream(stream, Incoming { stated: Stated::OnStream, binding: Vec::new(), source: "local".into(), authority: None }).await else { return };
                if v.is_pairing() {
                    keys.add(&v.hello().key);
                }
                if let Ok((_, end, _)) = v.welcome(welcome(), Options::default()).await {
                    end.closed().await;
                }
            });
        }
    });
    let key = WindowKeyPair::generate().unwrap();
    let (welcomed, _end, _q) = link_local(&socket, dir.path(), &hello(&key), Options::default()).await.expect("linked");
    assert!(welcomed.paired, "the first link paired");
    assert!(keys.accepts(&key.public()));
    assert!(!dir.path().join(pairing::AUTOMATIC_CODE_FILE).exists(), "the code it issued is spent");
    let (welcomed, _end2, _q2) = link_local(&socket, dir.path(), &hello(&key), Options::default()).await.expect("linked again");
    assert!(!welcomed.paired, "the second link needs no pairing");

    // A socket in a directory others can enter is not this account's core.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let e = link_local(&socket, dir.path(), &hello(&key), Options::default()).await.unwrap_err();
    assert_eq!(e.code(), "foreign_core", "{e}");
    core.abort();
}

#[tokio::test]
async fn an_automatic_pairing_leaves_the_code_a_person_is_typing() {
    let dir = code_dir();
    let keys = Keys::default();
    let acceptor = Acceptor::new(config(), Arc::new(keys.clone()), Attempts::default()).with_pairing(CodeFile::in_dir(dir.path()));
    let shown = CodeFile::in_dir(dir.path()).issue().unwrap();
    let automatic = CodeFile::automatic_in_dir(dir.path()).current_or_issue().unwrap();
    assert_ne!(shown.as_str(), automatic.as_str());

    let (by_machine, by_person) = (WindowKeyPair::generate().unwrap(), WindowKeyPair::generate().unwrap());
    let (core, window) = attempt(&acceptor, &keys, &by_machine, &automatic, true).await;
    assert_eq!(core, Ok(true));
    assert!(window.unwrap().paired);
    assert!(CodeFile::in_dir(dir.path()).current().unwrap().is_some(), "the person's code is still outstanding");

    let (core, window) = attempt(&acceptor, &keys, &by_person, &shown, true).await;
    assert_eq!(core, Ok(true), "the person's attempt succeeds after the automatic pairing");
    assert!(window.unwrap().paired);
    assert!(keys.accepts(&by_machine.public()) && keys.accepts(&by_person.public()));
}

/// The automatic code belongs to windows on the core's computer and behind the account's login: a WSS connection neither
/// pairs with it nor uses up its attempts.
#[tokio::test]
async fn a_wss_connection_does_not_touch_the_automatic_code() {
    let dir = code_dir();
    let keys = Keys::default();
    let mut c = config();
    c.transports.push(Transport::Wss);
    let acceptor = Acceptor::new(c, Arc::new(keys.clone()), Attempts::default()).with_pairing(CodeFile::in_dir(dir.path()));
    let automatic = CodeFile::automatic_in_dir(dir.path()).current_or_issue().unwrap();
    let wrong = PairingCode::generate().unwrap();
    for i in 0..=CODE_ATTEMPTS as usize {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let from = Incoming { stated: Stated::ByCore(Transport::Wss), binding: b"exporter".to_vec(), source: format!("source-{i}"), authority: None };
        let core = tokio::spawn({
            let acceptor = acceptor.clone();
            async move { acceptor.accept_stream(a, from).await.map(|_| ()) }
        });
        let (mut r, mut w) = tokio::io::split(b);
        let stranger = WindowKeyPair::generate().unwrap();
        let code = if i == 0 { &automatic } else { &wrong };
        let e = window_pairing_handshake(&mut r, &mut w, &hello(&stranger), code, Meant::Over(Transport::Wss), b"exporter", PAIRING_TIME_LIMIT).await.unwrap_err();
        assert_eq!(e.code(), "no_pairing_code", "{i}: {e}");
        assert!(core.await.unwrap().is_err(), "{i}");
    }
    let (core, window) = attempt(&acceptor, &keys, &WindowKeyPair::generate().unwrap(), &automatic, true).await;
    assert_eq!(core, Ok(true), "the window on this computer still pairs");
    assert!(window.unwrap().paired);
}

/// Wrong proofs over WSS come from anybody who reaches the port. They are limited by their source and take nothing from the
/// person who holds the code.
#[tokio::test]
async fn wrong_codes_over_wss_leave_the_person_s_code() {
    let dir = code_dir();
    let keys = Keys::default();
    let mut c = config();
    c.transports.push(Transport::Wss);
    let codes = CodeFile::in_dir(dir.path());
    let acceptor = Acceptor::new(c, Arc::new(keys.clone()), Attempts::default()).with_pairing(codes.clone());
    let right = codes.issue().unwrap();
    let max = partnerit_link::AttemptLimits::default().max_failures;
    let proof = |source: &'static str, code: PairingCode| {
        let acceptor = acceptor.clone();
        async move {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let from = Incoming { stated: Stated::ByCore(Transport::Wss), binding: b"exporter".to_vec(), source: source.into(), authority: None };
            let core = tokio::spawn(async move { acceptor.accept_stream(a, from).await.map(|_| ()).map_err(|e| e.code().to_string()) });
            let (mut r, mut w) = tokio::io::split(b);
            let _ = window_pairing_handshake(&mut r, &mut w, &hello(&WindowKeyPair::generate().unwrap()), &code, Meant::Over(Transport::Wss), b"exporter", PAIRING_TIME_LIMIT).await;
            drop((r, w));
            core.await.unwrap()
        }
    };
    assert!(max > CODE_ATTEMPTS as usize);
    for i in 0..max {
        assert_eq!(proof("stranger", PairingCode::generate().unwrap()).await, Err("wrong_pairing_code".into()), "{i}");
    }
    assert_eq!(proof("stranger", PairingCode::generate().unwrap()).await, Err("too_many_attempts".into()), "the source is held");
    assert_eq!(codes.current().unwrap().expect("the code is still valid").as_str(), right.as_str());
    let e = proof("person", right).await.err();
    assert!(!matches!(e.as_deref(), Some("wrong_pairing_code" | "no_pairing_code" | "too_many_attempts")), "{e:?}");
    assert!(codes.current().unwrap().is_none(), "the right code is spent by its pairing");
}
