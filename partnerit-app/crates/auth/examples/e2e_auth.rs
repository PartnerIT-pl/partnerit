//! The driver of `tests/e2e-auth.sh`: one phase of the end-to-end test per invocation, against the real server.
//! Usage: e2e_auth <phase>. Environment: E2E_BASE_URL, E2E_WORK, E2E_HELPER (path of tests/auth/helper.mjs), E2E_NODE.
//! Every assertion prints one `PASS:` or `FAIL:` line; the exit code is 1 when any failed.
//!
//! The key store is a file in the work directory (never the owner's key store). The "browser" is `helper.mjs`, started
//! as a separate process by the `BrowserOpener`. The clock is the system clock: the ticket lifetime is 60 s.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_auth::{AuthConfig, AuthError, AuthEvent, AuthManager, BrowserOpener, CancelToken, EndReason, Refusal, Secret, SessionState, SystemClock, TokenStore};
use serde_json::Value;

static FAILURES: AtomicBool = AtomicBool::new(false);

fn check(ok: bool, message: &str) {
    if ok {
        println!("PASS: {message}");
    } else {
        FAILURES.store(true, Ordering::SeqCst);
        println!("FAIL: {message}");
    }
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// The key store of the test: one file with the refresh token, mode 0600. With `fail_save` it refuses to save, like a
/// process that dies before the key store took the new token.
struct FileStore {
    path: PathBuf,
    fail_save: bool,
}

impl TokenStore for FileStore {
    fn load(&self) -> Result<Option<Secret>, AuthError> {
        match fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(Secret::new(text.trim()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(AuthError::Storage("test store".into())),
        }
    }

    fn save(&self, token: &Secret) -> Result<(), AuthError> {
        if self.fail_save {
            return Err(AuthError::Storage("test store: simulated crash before the write".into()));
        }
        use std::io::Write;
        let temporary = self.path.with_extension("tmp");
        let _ = fs::remove_file(&temporary);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|_| AuthError::Storage("test store".into()))?;
        file.write_all(token.expose().as_bytes()).map_err(|_| AuthError::Storage("test store".into()))?;
        fs::rename(&temporary, &self.path).map_err(|_| AuthError::Storage("test store".into()))
    }

    fn delete(&self) -> Result<(), AuthError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(AuthError::Storage("test store".into())),
        }
    }
}

/// Starts the helper as the browser. It must not block: the helper's last step is a request to the listener that this
/// very login is about to serve.
struct HelperBrowser {
    email: String,
    /// The helper command that plays the browser: `browser` (plain HTTP requests) or `chromium` (headless Chromium).
    command: &'static str,
    children: Mutex<Vec<Child>>,
    /// The answers of the helper processes, in the order `finish` collected them.
    answers: Mutex<Vec<Value>>,
    opened: AtomicUsize,
}

impl HelperBrowser {
    fn new(email: &str) -> Self {
        Self::with_command("browser", email)
    }

    fn with_command(command: &'static str, email: &str) -> Self {
        HelperBrowser { email: email.into(), command, children: Mutex::new(vec![]), answers: Mutex::new(vec![]), opened: AtomicUsize::new(0) }
    }

    /// Waits for the helper processes and returns whether all of them completed the callback.
    fn finish(&self) -> bool {
        let mut all_ok = true;
        for child in self.children.lock().unwrap().drain(..) {
            let output = child.wait_with_output().expect("the helper ends");
            let answer: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
            all_ok &= answer["ok"] == true;
            self.answers.lock().unwrap().push(answer.clone());
            if answer["ok"] != true {
                println!("# the browser helper reported: {}", String::from_utf8_lossy(&output.stdout).trim());
                println!("# {}", String::from_utf8_lossy(&output.stderr).trim());
            }
        }
        all_ok
    }
}

impl BrowserOpener for HelperBrowser {
    fn open(&self, url: &str) -> Result<(), String> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let child = Command::new(env("E2E_NODE")).arg(env("E2E_HELPER")).args([self.command, url, &self.email]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
        self.children.lock().unwrap().push(child);
        Ok(())
    }
}

fn helper(args: &[&str]) -> Value {
    let output = Command::new(env("E2E_NODE")).arg(env("E2E_HELPER")).args(args).output().expect("the helper starts");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("helper {args:?} failed: {}", String::from_utf8_lossy(&output.stderr)))
}

struct Profile {
    dir: PathBuf,
    events: Arc<Mutex<Vec<AuthEvent>>>,
}

impl Profile {
    fn new(name: &str) -> Profile {
        let dir = Path::new(&env("E2E_WORK")).join(name);
        fs::create_dir_all(&dir).unwrap();
        Profile { dir, events: Arc::new(Mutex::new(vec![])) }
    }

    fn store_path(&self) -> PathBuf {
        self.dir.join("refresh-token")
    }

    fn data_path(&self, name: &str) -> PathBuf {
        self.dir.join("data").join(name)
    }

    fn manager(&self, fail_save: bool) -> AuthManager {
        let mut config = AuthConfig::new(env("E2E_BASE_URL"), self.dir.join("data"));
        config.device_name = format!("e2e-{}", self.dir.file_name().unwrap().to_string_lossy());
        config.leeway_secs = 2;
        config.retry_interval_secs = 5;
        config.login_timeout = Duration::from_secs(60);
        let events = self.events.clone();
        AuthManager::new(config, Arc::new(SystemClock), Arc::new(FileStore { path: self.store_path(), fail_save }), Arc::new(move |e| events.lock().unwrap().push(e))).expect("the manager opens")
    }

    fn token(&self) -> Option<String> {
        fs::read_to_string(self.store_path()).ok().map(|t| t.trim().to_string())
    }

    fn save_copy(&self, name: &str) {
        fs::copy(self.store_path(), self.dir.join(name)).unwrap();
    }

    fn copy_text(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.dir.join(name)).ok().map(|t| t.trim().to_string())
    }

    fn take_events(&self) -> Vec<AuthEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

fn now() -> i64 {
    use partnerit_auth::Clock;
    SystemClock.now()
}

fn login(profile: &Profile, manager: &AuthManager, email: &str) -> Result<partnerit_auth::Ticket, AuthError> {
    let browser = HelperBrowser::new(email);
    let result = manager.login(&browser, &CancelToken::new());
    check(browser.finish(), "the browser helper completed the redirect to the loopback listener");
    let _ = profile;
    result
}

fn end_reasons(events: &[AuthEvent]) -> Vec<EndReason> {
    events.iter().filter_map(|e| if let AuthEvent::EndAllSessions { reason } = e { Some(*reason) } else { None }).collect()
}

fn browser_runs() -> usize {
    fs::read_to_string(Path::new(&env("E2E_WORK")).join("browser.log")).map(|t| t.lines().count()).unwrap_or(0)
}

// ---- phases ----

fn phase_login() {
    let p = Profile::new("main");
    let m = p.manager(false);
    check(m.state() == SessionState::LoggedOut, "a fresh installation starts logged out");
    let ticket = login(&p, &m, "alice@example.invalid");
    let ticket = match ticket {
        Ok(t) => t,
        Err(e) => return check(false, &format!("the first login succeeded ({})", e.code())),
    };
    check(true, "the first login (registration, browser, loopback callback, code exchange) succeeded");
    check(ticket.roles == ["manager", "operator"], &format!("the ticket carries the roles of the account: {:?}", ticket.roles));
    check(ticket.device_id.starts_with("partnerit_dev_") && m.device_id().as_deref() == Some(ticket.device_id.as_str()), "the ticket names this installation's registered device");
    check(m.state() == SessionState::Valid && m.may_start_work().is_ok(), "the state is Valid and work may start");
    let lifetime = ticket.expires_at - now();
    check((55..=62).contains(&lifetime), &format!("the ticket lifetime is the 60 s set through the manager route (observed {lifetime} s)"));
    check(p.token().is_some_and(|t| !t.is_empty()), "the refresh token is in the key store");
    check(p.data_path("ticket.json").exists() && p.data_path("jwks.json").exists() && p.data_path("device.json").exists(), "the ticket, the public keys and the device id are cached");
    let devices = helper(&["devices"]);
    let listed = devices.as_array().and_then(|list| list.iter().find(|d| d["id"] == ticket.device_id.as_str())).cloned();
    check(listed.as_ref().is_some_and(|d| d["userEmail"] == "alice@example.invalid" && d["revokedAt"].is_null()), "the device appears in the administrator's device list with its user");
    p.save_copy("rt-login");
}

fn phase_offline() {
    let p = Profile::new("main");
    let started = Instant::now();
    let m = p.manager(false);
    check(m.state() == SessionState::Valid, "an offline start inside the validity of the ticket gives Valid from the cache");
    check(m.may_start_work().is_ok(), "work may start offline inside the validity");
    while m.may_start_work().is_ok() && started.elapsed() < Duration::from_secs(100) {
        std::thread::sleep(Duration::from_millis(500));
    }
    check(m.may_start_work().err() == Some(Refusal::TicketExpired), &format!("after the expiry new work is refused (waited {} s)", started.elapsed().as_secs()));
    let late = p.manager(false);
    check(late.state() == SessionState::ExpiredRenewing && late.may_start_work().is_err(), "an offline start after the expiry is not Valid");
    p.take_events();
    late.tick();
    let events = p.take_events();
    check(events.iter().any(|e| matches!(e, AuthEvent::RenewalFailed { will_retry: true, code: "network" })), "the failed renewal is reported as retrying");
    check(p.token().is_some(), "a network error leaves the stored token alone");
}

fn phase_renew_expired() {
    let p = Profile::new("main");
    let browsers_before = browser_runs();
    let m = p.manager(false);
    check(m.state() == SessionState::ExpiredRenewing, "the application starts with an expired ticket");
    m.tick();
    check(m.state() == SessionState::Valid && m.may_start_work().is_ok(), "an expired ticket with the server reachable renews and work may start");
    check(matches!(p.take_events().as_slice(), [AuthEvent::Renewed { .. }]), "the only event is Renewed");
    check(browser_runs() == browsers_before, "the renewal needed no browser step");
    check(p.token() != p.copy_text("rt-login"), "the refresh token was rotated");
    p.save_copy("rt-renewed");
}

fn phase_restart_rotation() {
    let p = Profile::new("main");
    let m = p.manager(false);
    let stored = p.token();
    check(m.renew_now().is_ok(), "after a restart the application renews with the rotated token it stored");
    check(p.token() != stored && p.token().is_some(), "the token was rotated again and stored");
    p.save_copy("rt-latest");
}

fn phase_crash_write() {
    let p = Profile::new("main");
    let m = p.manager(true);
    check(m.renew_now().is_ok(), "a key store that refuses to save does not break the running application");
    check(p.token() == p.copy_text("rt-latest"), "the key store still holds the token from before the rotation (the crash window)");
}

fn phase_crash_recover() {
    let p = Profile::new("main");
    let m = p.manager(false);
    p.take_events();
    m.tick();
    let events = p.take_events();
    check(matches!(events.as_slice(), [AuthEvent::Renewed { .. }]) && m.state() == SessionState::Valid, "the restart recovers inside the server's reuse window: the old token still renews");
    check(p.token().is_some() && p.token() != p.copy_text("rt-latest"), "the answer of the first rotation was stored");
}

fn phase_revoke_device() {
    let p = Profile::new("dev");
    let m = p.manager(false);
    let Ok(ticket) = login(&p, &m, "alice@example.invalid") else { return check(false, "the login of the second device succeeded") };
    p.take_events();
    let revoked = helper(&["revoke-device", &ticket.device_id]);
    check(revoked["status"] == 200, "the manager revoked the device through the server's route");
    let error = m.renew_now().err();
    println!("# the server answered the refresh of the revoked device with: {error:?}");
    check(error.as_ref().is_some_and(|e| e.is_revocation()), "the refresh of a revoked device is refused as a revocation");
    let events = p.take_events();
    check(end_reasons(&events) == [EndReason::Revoked] && events.contains(&AuthEvent::LoginRequired), "the next renewal emits \"end all sessions\" at once");
    check(p.token().is_none() && !p.data_path("ticket.json").exists(), "the stored tokens are gone");
    check(m.state() == SessionState::LoginRequired && m.may_start_work().err() == Some(Refusal::LoginRequired), "new work is refused");
    let Ok(again) = login(&p, &m, "alice@example.invalid") else { return check(false, "a new interactive login after the revocation succeeded") };
    check(again.device_id != ticket.device_id, "the application registered a new device at the next login");
}

fn phase_revoke_sessions() {
    let p = Profile::new("sess");
    let m = p.manager(false);
    let Ok(ticket) = login(&p, &m, "erin@example.invalid") else { return check(false, "the login of the second user succeeded") };
    p.take_events();
    let revoked = helper(&["revoke-sessions", &ticket.user_id]);
    check(revoked["status"] == 200, "the administrator revoked the user's sessions");
    let error = m.renew_now().err();
    println!("# the server answered the refresh after the revocation of the sessions with: {error:?}");
    let events = p.take_events();
    check(end_reasons(&events) == [EndReason::Revoked], "the next renewal emits \"end all sessions\"");
    check(p.token().is_none() && !p.data_path("ticket.json").exists(), "the stored tokens are gone");
}

fn phase_logout() {
    let p = Profile::new("main");
    let m = p.manager(false);
    let device = m.device_id().expect("a device id");
    p.save_copy("rt-before-logout");
    p.take_events();
    let outcome = m.logout();
    check(outcome.as_ref().is_ok_and(|o| o.server_revoked), "logout revoked the refresh token at the server's revocation endpoint");
    check(p.take_events() == [AuthEvent::EndAllSessions { reason: EndReason::Logout }, AuthEvent::LoggedOut], "logout emitted \"end all sessions\" and \"logged out\"");
    check(p.token().is_none() && !p.data_path("ticket.json").exists(), "the stored token and the cached ticket are deleted");
    check(m.state() == SessionState::LoggedOut && m.may_start_work().err() == Some(Refusal::NotLoggedIn), "the state is LoggedOut and work is refused");
    let answer = helper(&["refresh", &device, p.dir.join("rt-before-logout").to_str().unwrap()]);
    println!("# the server answered the old refresh token after the logout with: {answer}");
    check(answer["status"].as_i64().is_some_and(|s| s >= 400) && answer["has_access_token"] == false, "the refresh token no longer works at the server");
    check(p.manager(false).state() == SessionState::LoggedOut, "a restart after the logout finds nothing to restore");
}

/// The login in a real browser: headless Chromium opens the authorization URL, the server's login page renders, the two
/// steps are completed and the browser lands on the application's return page.
fn phase_browser_login() {
    let p = Profile::new("chromium");
    let m = p.manager(false);
    let browser = HelperBrowser::with_command("chromium", "alice@example.invalid");
    let result = m.login(&browser, &CancelToken::new());
    let completed = browser.finish();
    let answer = browser.answers.lock().unwrap().first().cloned().unwrap_or(Value::Null);
    check(completed, &format!("headless Chromium went through the login page to the return page (answer: {})", if completed { "ok".to_string() } else { answer.to_string() }));
    let seen = &answer["seen"];
    check(seen["login"]["heading"] == "Sign in" && seen["login"]["title"].as_str().is_some_and(|t| t.contains("Sign in")), &format!("the login page rendered with its heading and title ({})", seen["login"]["heading"]));
    check(seen["login"]["device_notice"] == true, "the login page names the device that asks (the notice is in the rendered page)");
    check(seen["login"]["step"].as_str().is_some_and(|t| t.contains("Step 1 of 2")), "the first step is the password");
    check(seen["code_step"].as_str().is_some_and(|t| t.contains("Step 2 of 2")), "the second step, the code, followed the password in the same page");
    check(seen["return"]["path"] == "/callback" && seen["return"]["heading"] == "Signed in", &format!("the application's return page rendered its success heading ({})", seen["return"]["heading"]));
    check(seen["return"]["text"].as_str().is_some_and(|t| t.contains("You can close this tab")), "the return page tells the user to close the tab");
    check(seen["exceptions"] == 0, "the login page threw no script exception");
    match result {
        Ok(ticket) => check(m.state() == SessionState::Valid && ticket.device_id.starts_with("partnerit_dev_"), "the application's login completed: a valid ticket for the registered device"),
        Err(e) => check(false, &format!("the application's login completed ({})", e.code())),
    }
}

/// Login and refresh over HTTPS. The server's address is https and its certificate is signed by a throwaway CA that the
/// script put into SSL_CERT_FILE (the platform verifier of rustls reads it on Linux).
fn phase_tls_login() {
    check(env("E2E_BASE_URL").starts_with("https://"), "the server is reached over https");
    let p = Profile::new("tls");
    let m = p.manager(false);
    let Ok(ticket) = login(&p, &m, "alice@example.invalid") else { return check(false, "the login over TLS succeeded") };
    check(m.state() == SessionState::Valid && ticket.device_id.starts_with("partnerit_dev_"), "the full login over TLS (registration, key set, code exchange) gave a valid ticket");
    check(p.data_path("jwks.json").exists() && p.token().is_some(), "the key set was fetched and the refresh token stored over TLS");
    let before = p.token();
    check(m.renew_now().is_ok() && p.token() != before && p.token().is_some(), "the refresh over TLS renewed the ticket and rotated the token");
    p.save_copy("rt-tls");
}

fn phase_tls_logout() {
    let p = Profile::new("tls");
    let m = p.manager(false);
    check(m.logout().is_ok_and(|o| o.server_revoked), "the logout over TLS revoked the token at the server");
    check(p.token().is_none(), "the stored token is gone after the logout");
}

/// The same server, a certificate the application does not trust (a CA that did not sign it, or none given): the
/// requests are refused as a network error and nothing stored is touched.
fn phase_tls_untrusted() {
    let case = std::env::var("E2E_TLS_CASE").unwrap_or_default();
    let p = Profile::new(&format!("tls-bad-{case}"));
    let m = p.manager(false);
    let browser = HelperBrowser::new("alice@example.invalid");
    let before = browser_runs();
    let error = m.login(&browser, &CancelToken::new()).err();
    println!("# {case}: the login was refused with: {error:?}");
    check(error.as_ref().is_some_and(|e| e.code() == "certificate"), &format!("{case}: the login to a server with an untrusted certificate fails with the error code \"certificate\""));
    check(error.as_ref().is_some_and(|e| e.to_string().contains("certificate")), &format!("{case}: the message names the certificate"));
    check(browser.opened.load(Ordering::SeqCst) == 0 && browser_runs() == before, &format!("{case}: no browser was opened for a server that cannot be trusted"));
    check(p.token().is_none() && m.state() == SessionState::LoggedOut, &format!("{case}: nothing was stored"));
    // The installation that logged in over TLS earlier: its renewal is refused the same way and its token is left alone.
    let known = Profile::new("tls");
    let kept = known.token();
    let manager = known.manager(false);
    let renewal = manager.renew_now().err();
    check(renewal.as_ref().is_some_and(|e| e.code() == "certificate") && kept.is_some() && known.token() == kept, &format!("{case}: a renewal over an untrusted certificate is a certificate error and leaves the stored token alone"));
}

fn main() {
    let phase = std::env::args().nth(1).unwrap_or_default();
    match phase.as_str() {
        "login" => phase_login(),
        "offline" => phase_offline(),
        "renew-expired" => phase_renew_expired(),
        "restart-rotation" => phase_restart_rotation(),
        "crash-write" => phase_crash_write(),
        "crash-recover" => phase_crash_recover(),
        "revoke-device" => phase_revoke_device(),
        "revoke-sessions" => phase_revoke_sessions(),
        "logout" => phase_logout(),
        "browser-login" => phase_browser_login(),
        "tls-login" => phase_tls_login(),
        "tls-untrusted" => phase_tls_untrusted(),
        "tls-logout" => phase_tls_logout(),
        other => {
            eprintln!("unknown phase {other:?}");
            std::process::exit(2);
        }
    }
    if FAILURES.load(Ordering::SeqCst) {
        std::process::exit(1);
    }
}
