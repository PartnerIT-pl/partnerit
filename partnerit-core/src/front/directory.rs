//! Which accounts the front serves: the account named by the server name `<account>.<jumphost>`, when it exists, is not
//! root, has a login shell, and belongs to the group the administrator allows (`group` in the `[front]` section of the
//! system file), as its primary group or as a member.
//!
//! Before each hand-over the front also asks whether the system lets the account log in now
//! ([`Directory::may_log_in`]): an expired account and one the PAM account phase refuses get no core, also when their
//! core already runs. The front's own user may not read the account's expiry (`/etc/shadow`), so systemd asks PAM for
//! it: the unit `partnerit-core-account@<account>.service` runs `true` as the account behind the same PAM service as
//! the account's core.

use std::ffi::{CStr, CString};
use std::io;
use std::path::Path;

/// What the front makes of an account name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// The front serves this account; its uid identifies its core on the hand-off socket.
    Uid(u32),
    /// No such account.
    Unknown,
    /// The account exists and the front does not serve it.
    NotAllowed,
}

/// The accounts the front looks up. The system's is [`Group`]; the tests use their own.
pub trait Directory: Send + Sync {
    fn served(&self, account: &str) -> Served;

    /// Whether the front serves an account with this uid: its core may link itself to the front.
    fn serves_uid(&self, uid: u32) -> bool;

    /// Whether the system lets `account` log in now. It may take a few seconds. An error means that it could not be
    /// asked; the front then hands nothing over.
    fn may_log_in(&self, account: &str) -> io::Result<bool>;
}

/// The account a server name names: its first label, when the name has at least two labels and that label could be an
/// account name (lower-case letters, digits, `_` and `-`, not starting with `-` or a digit). The window sets the name
/// itself, so no DNS entry is needed for it.
pub fn account_of(server_name: &str) -> Option<&str> {
    let (account, jumphost) = server_name.split_once('.')?;
    let first = account.bytes().next()?;
    let ok = account.len() <= 32
        && !jumphost.is_empty()
        && (first.is_ascii_lowercase() || first == b'_')
        && account.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    ok.then_some(account)
}

/// The accounts of one group of the account database.
pub struct Group {
    pub name: String,
}

impl Group {
    /// Fails when the group does not exist: a front without its group would serve nobody, and says so at its start.
    pub fn new(name: &str) -> io::Result<Group> {
        match group(name)? {
            Some(_) => Ok(Group { name: name.to_string() }),
            None => Err(io::Error::new(io::ErrorKind::NotFound, format!("the group {name:?} does not exist"))),
        }
    }
}

impl Group {
    fn serves(&self, account: &Entry) -> bool {
        // root is never served: its core would be the machine's.
        account.uid != 0
            && logs_in(&account.shell)
            && matches!(group(&self.name), Ok(Some((gid, members))) if gid == account.gid || members.contains(&account.name))
    }
}

impl Directory for Group {
    fn served(&self, account: &str) -> Served {
        match entry(Who::Name(account)) {
            Ok(Some(e)) if self.serves(&e) => Served::Uid(e.uid),
            Ok(Some(_)) => Served::NotAllowed,
            _ => Served::Unknown,
        }
    }

    fn serves_uid(&self, uid: u32) -> bool {
        matches!(entry(Who::Uid(uid)), Ok(Some(e)) if self.serves(&e))
    }

    fn may_log_in(&self, account: &str) -> io::Result<bool> {
        let unit = format!("partnerit-core-account@{account}.service");
        let Err(failed) = systemctl(&["start", "--no-ask-password", &unit]) else { return Ok(true) };
        let status = systemctl(&["show", "--property=ExecMainStatus", "--value", &unit])?;
        if refused(status.trim()) {
            return Ok(false);
        }
        Err(failed)
    }
}

/// Whether the exit status of `partnerit-core-account@.service` means that the account may not log in: 224 (`PAM`) is
/// PAM's refusal and 217 (`USER`) an account that is gone (systemd.exec(5), "Process Exit Codes").
fn refused(status: &str) -> bool {
    matches!(status, "224" | "217")
}

/// Whether an account with this login shell can log in at all. `nologin` and `false` are how administrators close an
/// account to people; over SSH they stop `partnerit-core stdio` too. An empty shell is `/bin/sh` (passwd(5)).
fn logs_in(shell: &str) -> bool {
    !matches!(shell.rsplit('/').next(), Some("nologin" | "false"))
}

/// Where `systemctl` may be. Fixed places, not the front's `PATH`.
const SYSTEMCTL: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];

/// Runs `systemctl` with `args`: what it printed, or its message as the error.
pub(super) fn systemctl(args: &[&str]) -> io::Result<String> {
    let program = SYSTEMCTL.iter().map(Path::new).find(|p| p.is_file()).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "systemctl is not installed"))?;
    let out = std::process::Command::new(program).args(args).env_clear().stdin(std::process::Stdio::null()).output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!("systemctl: {}", String::from_utf8_lossy(&out.stderr).trim())))
    }
}

/// One account of the account database.
struct Entry {
    name: String,
    uid: u32,
    gid: u32,
    shell: String,
}

enum Who<'a> {
    Name(&'a str),
    Uid(u32),
}

/// The account `who`, from the account database.
fn entry(who: Who<'_>) -> io::Result<Option<Entry>> {
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: plain data, filled by the calls below.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let r = match who {
        Who::Name(name) => {
            let c = CString::new(name).map_err(io::Error::other)?;
            // SAFETY: every pointer is valid for the stated size.
            unsafe { libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found) }
        }
        // SAFETY: every pointer is valid for the stated size.
        Who::Uid(uid) => unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found) },
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    if found.is_null() {
        return Ok(None);
    }
    let text = |p: *const libc::c_char| {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: the call succeeded, so the entry's strings are NUL-terminated and lie in `buf`.
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    };
    Ok(Some(Entry { name: text(pwd.pw_name), uid: pwd.pw_uid, gid: pwd.pw_gid, shell: text(pwd.pw_shell) }))
}

/// The gid and the member names of the group `name`.
fn group(name: &str) -> io::Result<Option<(u32, Vec<String>)>> {
    let c = CString::new(name).map_err(io::Error::other)?;
    let mut size = 16 * 1024;
    loop {
        let mut buf = vec![0 as libc::c_char; size];
        // SAFETY: plain data, filled by getgrnam_r.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the stated size.
        let r = unsafe { libc::getgrnam_r(c.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut found) };
        if r == libc::ERANGE && size < 1024 * 1024 {
            size *= 4;
            continue;
        }
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        if found.is_null() {
            return Ok(None);
        }
        let mut members = Vec::new();
        let mut p = grp.gr_mem;
        // SAFETY: gr_mem is a null-terminated array of NUL-terminated strings in `buf`.
        unsafe {
            while !p.is_null() && !(*p).is_null() {
                members.push(CStr::from_ptr(*p).to_string_lossy().into_owned());
                p = p.add(1);
            }
        }
        return Ok(Some((grp.gr_gid, members)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_is_the_first_label_of_the_server_name() {
        assert_eq!(account_of("operator.jump.example"), Some("operator"));
        assert_eq!(account_of("op_2-x.jump"), Some("op_2-x"));
        for bad in ["operator", "operator.", ".jump", "-op.jump", "2op.jump", "Op.jump", "o p.jump", "o*.jump", "a\u{e9}.jump"] {
            assert_eq!(account_of(bad), None, "{bad}");
        }
        assert_eq!(account_of(&format!("{}.jump", "a".repeat(33))), None);
    }

    #[test]
    fn root_and_unknown_accounts_are_not_served() {
        // Group 0 (root) exists on every Linux system.
        let root = group_name(0);
        let g = Group::new(&root).unwrap();
        assert_eq!(g.served("root"), Served::NotAllowed);
        assert_eq!(g.served("no-such-account-partnerit"), Served::Unknown);
        assert!(Group::new("no-such-group-partnerit").is_err());
        assert!(!g.serves_uid(0));
        assert!(!g.serves_uid(u32::MAX - 7), "nobody has this uid");
    }

    #[test]
    fn an_account_without_a_login_shell_is_not_served() {
        for shell in ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"] {
            assert!(!logs_in(shell), "{shell}");
        }
        for shell in ["/bin/bash", "/usr/bin/fish", ""] {
            assert!(logs_in(shell), "{shell}");
        }
    }

    #[test]
    fn only_a_refusal_by_the_system_counts_as_one() {
        assert!(refused("224") && refused("217"));
        for other in ["0", "1", "203", ""] {
            assert!(!refused(other), "{other}");
        }
    }

    #[test]
    fn an_account_is_served_by_its_primary_group_only_when_that_is_the_allowed_one() {
        let account = partnerit_link::start::Account::current().unwrap();
        let name = account.name.to_string_lossy().into_owned();
        // SAFETY: getegid has no preconditions.
        let gid = unsafe { libc::getegid() };
        if account.uid == 0 {
            return;
        }
        let own = Group::new(&group_name(gid)).unwrap();
        assert_eq!(own.served(&name), Served::Uid(account.uid));
        assert!(own.serves_uid(account.uid));
        let root = Group::new(&group_name(0)).unwrap();
        assert_eq!(root.served(&name), Served::NotAllowed);
        assert!(!root.serves_uid(account.uid));
    }

    fn group_name(gid: u32) -> String {
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        // SAFETY: as in `group`.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the stated size.
        unsafe { libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr(), buf.len(), &mut found) };
        assert!(!found.is_null());
        // SAFETY: getgrgid_r succeeded.
        unsafe { CStr::from_ptr(grp.gr_name) }.to_string_lossy().into_owned()
    }
}
