//! The window's log files, in its log directory (on Linux `~/.local/share/pl.partnerit.app/logs`, on Windows
//! `%LOCALAPPDATA%\pl.partnerit.app\logs`; the self-test's directory during a self-test): `views.log` (`views.rs`) and
//! `window.log`, the window's own messages ([`window_log!`]). Started from the menu, the window's standard error goes
//! nowhere, so a failed link could not be diagnosed (job-lgz6).
//!
//! The files stay on this computer: nothing sends them anywhere. They have mode 0600 on Unix, and each is moved to
//! `<name>.1` (the one older copy kept) when it is full.
//!
//! **What may stand in `window.log`.** Host and account names and ids, codes, paths. No secret: a caller passes none
//! (no password, token, code, key, output of a command), and every line is still cleaned before it is written, because
//! the detail of a failed link quotes what `ssh` or the other computer said: detected secrets are redacted, a URL loses
//! its user, query and fragment, control characters are escaped and a long line is cut.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `window.log`'s size at which it is moved to `window.log.1`.
const WINDOW_LOG_MAX: u64 = 1024 * 1024;
/// The most characters of one message that are written.
const MESSAGE_MAX: usize = 2000;

/// The directory of `window.log`, once [`start`] set it.
static DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
/// One writer at a time, so that the move of a full file and the lines after it do not cross.
static WRITING: Mutex<()> = Mutex::new(());

/// Writes one line of the window's own messages to standard error and, once [`start`] ran, to `window.log`. The
/// arguments are `format!`'s; no secret may be among them (see the module).
macro_rules! window_log {
    ($($arg:tt)*) => {
        $crate::log_file::message(format_args!($($arg)*))
    };
}
pub(crate) use window_log;

/// The log directory of this window: the self-test's during a self-test.
pub fn dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    use tauri::Manager;
    match std::env::var_os("PARTNERIT_SELFTEST_DIR") {
        Some(d) => Some(PathBuf::from(d)),
        None => app.path().app_log_dir().ok(),
    }
}

/// From now on the window's messages also go to `window.log` in `dir`; the first line names the version.
pub fn start(dir: PathBuf, version: &str) {
    *DIR.lock().unwrap_or_else(PoisonError::into_inner) = Some(dir);
    // Not through [`clean`]: nothing in this line comes from outside, and the first redaction builds the rules, which
    // must not hold up the start of the window.
    emit(&format!("the window started, version {version}"));
}

/// [`window_log!`]. A failure to write (to either place) is ignored.
pub fn message(args: std::fmt::Arguments<'_>) {
    emit(&clean(&args.to_string()));
}

/// Writes a line that is fit to be kept.
fn emit(line: &str) {
    // Not `eprintln!`, which panics when standard error cannot be written.
    let _ = writeln!(std::io::stderr(), "[PartnerIT] {line}");
    let dir = DIR.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(dir) = dir {
        write_line(&dir, SystemTime::now(), line);
    }
}

fn write_line(dir: &Path, at: SystemTime, line: &str) {
    let at = utc(at.duration_since(UNIX_EPOCH).unwrap_or_default());
    let _ = append(dir, "window.log", WINDOW_LOG_MAX, &format!("{at} {line}\n"));
}

/// `message` as one line that may be kept: see the module.
fn clean(message: &str) -> String {
    let redacted = partnerit_secrets::redact(message).text;
    let plain = plain_urls(&redacted);
    let mut line = String::with_capacity(plain.len().min(MESSAGE_MAX));
    for (n, c) in plain.chars().enumerate() {
        if n == MESSAGE_MAX {
            line.push_str(" [cut]");
            break;
        }
        match c {
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\t' => line.push(' '),
            // Controls, and the characters that end a line or turn its direction.
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') => {
                line.extend(c.escape_unicode());
            }
            c => line.push(c),
        }
    }
    line
}

/// `text` with every URL (`scheme://…`) reduced to its scheme, host and path: a download's redirect carries its
/// access in the query.
fn plain_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        out.push_str(before);
        let end = after.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')')).unwrap_or(after.len());
        let (url, tail) = after.split_at(end);
        let host_end = url.find(['/', '?', '#']).unwrap_or(url.len());
        let (authority, path) = url.split_at(host_end);
        out.push_str(authority.rsplit('@').next().unwrap_or_default());
        match path.find(['?', '#']) {
            Some(q) => {
                out.push_str(&path[..q]);
                out.push_str("?…");
            }
            None => out.push_str(path),
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// Appends `line` to the log `name` in `dir`, moving a log of `max` bytes or more to `<name>.1` first.
pub fn append(dir: &Path, name: &str, max: u64, line: &str) -> std::io::Result<()> {
    let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() >= max) {
        std::fs::rename(&path, dir.join(format!("{name}.1")))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    // A file an earlier version made with the account's default mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    file.write_all(line.as_bytes())
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` of a time since the epoch (UTC; days to a civil date as in Howard Hinnant's algorithm).
pub fn utc(since_epoch: Duration) -> String {
    let secs = since_epoch.as_secs();
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3600, rem / 60 % 60, rem % 60, since_epoch.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_one_line_without_controls_and_of_limited_length() {
        assert_eq!(clean("a\nb\r\nc\td\u{1b}[31m\u{2028}e"), "a\\nb\\r\\nc d\\u{1b}[31m\\u{2028}e");
        let long = clean(&"ż".repeat(5000));
        assert_eq!(long.chars().count(), MESSAGE_MAX + " [cut]".len());
        assert!(long.ends_with(" [cut]"));
    }

    #[test]
    fn a_secret_and_the_access_in_a_url_do_not_reach_the_log() {
        // Visibly fake, and assembled so that no scanner takes this file for a leak.
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "WindowLogCase001"].concat();
        let line = clean(&format!("no link: the computer said {token}"));
        assert!(!line.contains(&token) && line.starts_with("no link: the computer said "), "{line}");
        assert_eq!(
            clean("error sending request for url (https://op:fake-pw@example.test:8443/a/b?sig=fake&x=1#f) and http://example.test/c"),
            "error sending request for url (https://example.test:8443/a/b?…) and http://example.test/c"
        );
        assert_eq!(clean("no link to the core ssh:op@jump.test: ssh_auth_failed"), "no link to the core ssh:op@jump.test: ssh_auth_failed", "account and host names stay");
    }

    #[test]
    fn a_line_has_its_time_and_the_full_log_is_moved_once() {
        let dir = tempfile::tempdir().unwrap();
        write_line(dir.path(), UNIX_EPOCH + Duration::from_millis(1_798_286_400_123), "one");
        let log = dir.path().join("window.log");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "2026-12-26T12:00:00.123Z one\n");
        std::fs::write(&log, vec![b'x'; WINDOW_LOG_MAX as usize]).unwrap();
        write_line(dir.path(), UNIX_EPOCH, "two");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "1970-01-01T00:00:00.000Z two\n");
        assert_eq!(std::fs::metadata(dir.path().join("window.log.1")).unwrap().len(), WINDOW_LOG_MAX);
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_the_account_s_alone_and_a_failure_to_write_is_silent() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("window.log");
        let mode = || std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
        write_line(dir.path(), UNIX_EPOCH, "one");
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_line(dir.path(), UNIX_EPOCH, "two");
        assert_eq!(mode(), 0o600);
        // A file where the directory should be.
        write_line(&log, UNIX_EPOCH, "nowhere");
    }
}
