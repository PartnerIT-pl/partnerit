//! Test-only parts of the login for the window self-test. This module exists only with the `ui-selftest` feature
//! (see `main.rs`), and `scripts/check-release-has-no-test-driver.sh` fails when it is reachable without it.
//!
//! * [`ScriptedBrowser`] replaces the system browser: it hands the authorization URL to a script
//!   (`PARTNERIT_SELFTEST_BROWSER`), which plays the user in the browser over HTTP with the fake test account.
//! * [`FileTokenStore`] keeps the refresh token in a file of the self-test's private directory (`PARTNERIT_SELFTEST_DIR`), so a
//!   second run of the self-test can start with a stored login. The owner's key store is never touched.
//! * [`Tuning`] shortens the renewal timers, so a revocation is noticed within seconds.
//!
//! Everything is switched on only when `PARTNERIT_UI_SELFTEST=1` and `PARTNERIT_SELFTEST_DIR` are set; otherwise the application
//! uses the product's browser opener and key store even in a build that has the feature.

use partnerit_auth::{AuthConfig, AuthError, BrowserOpener, Secret, TokenStore};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static BROWSER_CALLS: AtomicUsize = AtomicUsize::new(0);

/// How many times the application asked for a browser in this run.
pub fn browser_calls() -> usize {
    BROWSER_CALLS.load(Ordering::SeqCst)
}

pub struct ScriptedBrowser {
    program: PathBuf,
}

impl BrowserOpener for ScriptedBrowser {
    fn open(&self, url: &str) -> Result<(), String> {
        BROWSER_CALLS.fetch_add(1, Ordering::SeqCst);
        // The script plays a user: it finishes the login over HTTP and the redirect reaches the application's loopback
        // listener. Its output goes to the null device; the test judges the result by what the window shows.
        let mut child = Command::new(&self.program)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.program.display()))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

/// A refresh token in a file, for tests only.
pub struct FileTokenStore {
    path: PathBuf,
}

impl FileTokenStore {
    pub fn new(path: PathBuf) -> Self {
        FileTokenStore { path }
    }
}

impl TokenStore for FileTokenStore {
    fn load(&self) -> Result<Option<Secret>, AuthError> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) if !text.trim().is_empty() => Ok(Some(Secret::new(text.trim()))),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(AuthError::Storage("the test token file is unreadable".into())),
        }
    }

    fn save(&self, token: &Secret) -> Result<(), AuthError> {
        let temp = self.path.with_extension("tmp");
        std::fs::write(&temp, token.expose()).and_then(|()| std::fs::rename(&temp, &self.path)).map_err(|_| AuthError::Storage("the test token file cannot be written".into()))
    }

    fn delete(&self) -> Result<(), AuthError> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(AuthError::Storage("the test token file cannot be removed".into())),
        }
    }
}

/// Timers of the test run, in seconds. Unset members keep the product's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tuning {
    pub tick: Option<u64>,
    pub renew: Option<i64>,
    pub retry: Option<i64>,
    pub leeway: Option<i64>,
    pub grace: Option<i64>,
    /// How long the window waits for the browser's callback (the product's is 300 s), so the time-out can be driven.
    pub login: Option<u64>,
}

impl Tuning {
    /// Parses `tick=1,renew=3,retry=2,leeway=0,grace=600,login=3`; unknown names and bad numbers are ignored.
    pub fn parse(text: &str) -> Tuning {
        let mut t = Tuning::default();
        for part in text.split(',') {
            let Some((name, value)) = part.split_once('=') else { continue };
            let Ok(n) = value.trim().parse::<i64>() else { continue };
            if n < 0 {
                continue;
            }
            match name.trim() {
                "tick" if n > 0 => t.tick = Some(n as u64),
                "renew" => t.renew = Some(n),
                "retry" => t.retry = Some(n),
                "leeway" => t.leeway = Some(n),
                "grace" => t.grace = Some(n),
                "login" if n > 0 => t.login = Some(n as u64),
                _ => {}
            }
        }
        t
    }

    pub fn apply(&self, config: &mut AuthConfig) {
        if let Some(v) = self.renew {
            config.renew_interval_secs = v;
        }
        if let Some(v) = self.retry {
            config.retry_interval_secs = v;
        }
        if let Some(v) = self.leeway {
            config.leeway_secs = v;
        }
        if let Some(v) = self.grace {
            config.offline_grace_secs = v;
        }
        if let Some(v) = self.login {
            config.login_timeout = Duration::from_secs(v);
        }
    }
}

/// Everything the self-test replaces.
pub struct Overrides {
    pub opener: Arc<dyn BrowserOpener>,
    pub store: Arc<dyn TokenStore>,
    pub tuning: Tuning,
    pub tick: Option<Duration>,
}

/// The self-test's private directory: set whenever the self-test is on, with or without the scripted browser.
pub fn dir() -> Option<PathBuf> {
    if !crate::selftest::enabled() {
        return None;
    }
    std::env::var_os("PARTNERIT_SELFTEST_DIR").map(PathBuf::from)
}

pub fn overrides() -> Option<Overrides> {
    let dir = dir()?;
    let program = PathBuf::from(std::env::var_os("PARTNERIT_SELFTEST_BROWSER")?);
    let tuning = Tuning::parse(&std::env::var("PARTNERIT_SELFTEST_TUNING").unwrap_or_default());
    Some(Overrides {
        store: Arc::new(FileTokenStore::new(token_file(&dir))),
        opener: Arc::new(ScriptedBrowser { program }),
        tick: tuning.tick.map(Duration::from_secs),
        tuning,
    })
}

pub fn token_file(dir: &Path) -> PathBuf {
    dir.join("refresh-token")
}

/// Marks a point of the run for the script that drives it (it waits for the file, then acts on the server).
pub fn signal(name: &str) {
    if let Some(dir) = std::env::var_os("PARTNERIT_SELFTEST_DIR") {
        let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        let _ = std::fs::write(Path::new(&dir).join(format!("signal-{safe}")), b"");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuning_reads_known_names_and_ignores_the_rest() {
        let t = Tuning::parse("tick=1, renew=3,retry=2,leeway=0,grace=600,login=7,nonsense=5,renew=x,bad");
        assert_eq!(t, Tuning { tick: Some(1), renew: Some(3), retry: Some(2), leeway: Some(0), grace: Some(600), login: Some(7) });
        assert_eq!(Tuning::parse(""), Tuning::default());
        assert_eq!(Tuning::parse("tick=0,renew=-4,login=0"), Tuning::default());
    }

    #[test]
    fn tuning_changes_only_what_is_set() {
        let mut config = AuthConfig::new("http://127.0.0.1:1", "/nonexistent");
        let before = (config.retry_interval_secs, config.offline_grace_secs);
        Tuning::parse("renew=3,leeway=0").apply(&mut config);
        assert_eq!((config.renew_interval_secs, config.leeway_secs), (3, 0));
        assert_eq!((config.retry_interval_secs, config.offline_grace_secs), before);
        let login_before = config.login_timeout;
        Tuning::parse("login=3").apply(&mut config);
        assert_eq!((login_before, config.login_timeout), (Duration::from_secs(300), Duration::from_secs(3)));
    }

    #[test]
    fn the_file_store_keeps_a_token_until_it_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileTokenStore::new(token_file(dir.path()));
        assert!(store.load().unwrap().is_none());
        store.save(&Secret::new("fake-refresh-token")).unwrap();
        assert_eq!(store.load().unwrap().unwrap().expose(), "fake-refresh-token");
        store.delete().unwrap();
        store.delete().unwrap();
        assert!(store.load().unwrap().is_none());
    }
}
