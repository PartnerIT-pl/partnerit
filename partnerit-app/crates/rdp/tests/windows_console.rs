//! What a Windows 11 RDP server says while a logon takes over the account's session from the computer's console
//! (job-4lj.117): the probe behind the decision in `src-tauri/src/rdp_link.rs` ("A signal before the takeover").
//! The owner's libvirt machine `win11` (`CLAUDE.md`, "Windows test host"); `#[ignore]`d, and SKIP unless
//! `PARTNERIT_RDP_WIN_HOST` names the machine.
//!
//! ```sh
//! PARTNERIT_RDP_WIN_HOST=<VM address> cargo test -p partnerit-rdp --test windows_console -- --ignored --nocapture
//! ```
//!
//! The probe connects as the account (`PARTNERIT_RDP_WIN_USER`, `User`) with NLA and prints, with the time since the
//! connect began: every INFO line of the library (among them each logon notification of the server and the session
//! id it reports), when `connect` returned, when the logon was seen, and the end. `PARTNERIT_RDP_WIN_OUT` saves the
//! picture after `PARTNERIT_RDP_WIN_HOLD` seconds (8) as PPM. Run it once with the account signed in at the console
//! and once without, and compare.
#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use partnerit_rdp::{
    ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Credentials, Fingerprint, Secret, Target, TrustAnswer,
    TrustDecision, TrustFuture, TrustQuestion,
};

/// The VM's test password (owner's decision of 2026-12-11, as `tests/windows.rs`).
const DEFAULT_PASSWORD: &str = "testtest";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct AcceptAll(Mutex<Option<Fingerprint>>);

impl TrustDecision for AcceptAll {
    fn known(&self, _target: &Target) -> Result<Option<Fingerprint>, String> {
        Ok(*self.0.lock().unwrap())
    }
    fn ask(&self, _question: TrustQuestion) -> TrustFuture {
        Box::pin(async { TrustAnswer::Accept })
    }
    fn remember(&self, _target: &Target, fingerprint: &Fingerprint) {
        *self.0.lock().unwrap() = Some(*fingerprint);
    }
}

struct Creds(String, String);

impl CredentialSource<CredentialRequest, CredentialAnswer> for Creds {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        let c = Credentials { username: self.0.clone(), domain: None, password: Secret::new(self.1.clone()) };
        Box::pin(async move { CredentialAnswer::Provided(c) })
    }
}

fn save_ppm(s: &partnerit_rdp::Session, path: &Path) {
    let f = s.frame();
    let mut out = format!("P6\n{} {}\n255\n", f.width, f.height).into_bytes();
    for px in f.rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&px[..3]);
    }
    std::fs::write(path, out).unwrap();
}

#[test]
#[ignore]
fn windows_console_takeover_probe() {
    let Some(host) = env("PARTNERIT_RDP_WIN_HOST") else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST is not set");
        return;
    };
    let user = env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into());
    let password = env("PARTNERIT_RDP_WIN_PASSWORD").unwrap_or_else(|| DEFAULT_PASSWORD.into());
    let hold = Duration::from_secs(env("PARTNERIT_RDP_WIN_HOLD").map(|h| h.parse().expect("PARTNERIT_RDP_WIN_HOLD")).unwrap_or(8));
    // INFO only: sspi's DEBUG lines can hold the CredSSP plaintext (`tests/windows.rs`, SSPI_HITS).
    let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).with_ansi(false).with_writer(std::io::stdout).try_init();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let target = Target::new(&host, 3389).expect("target");
        let options = ConnectOptions { desktop: (1280, 800), ..ConnectOptions::default() };
        let t = Instant::now();
        println!("[probe] connect as {user} to {}", target.label());
        let session = partnerit_rdp::connect(&target, &options, &Creds(user, password), &AcceptAll(Mutex::new(None))).await.expect("connected");
        println!("[probe] +{} ms: connect returned", t.elapsed().as_millis());
        let _ = std::io::stdout().flush();
        let mut logged_on = false;
        while t.elapsed() < hold {
            if !logged_on && session.logged_on() {
                logged_on = true;
                println!("[probe] +{} ms: logon seen", t.elapsed().as_millis());
            }
            if let Some(e) = session.end_reason() {
                println!("[probe] +{} ms: the session ended: {}", t.elapsed().as_millis(), e.message());
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if let Some(out) = env("PARTNERIT_RDP_WIN_OUT") {
            let path = Path::new(&out).join("117-console-probe.ppm");
            save_ppm(&session, &path);
            println!("[probe] picture: {}", path.display());
        }
        session.disconnect().await;
        println!("[probe] +{} ms: disconnected (logged_on={logged_on})", t.elapsed().as_millis());
    });
}
