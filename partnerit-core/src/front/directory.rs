//! Which accounts the front serves: the account named by the server name `<account>.<jumphost>`, when it exists, is not
//! root, and belongs to the group the administrator allows (`group` in the `[front]` section of the system file), as
//! its primary group or as a member.

use std::ffi::{CStr, CString};
use std::io;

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

impl Directory for Group {
    fn served(&self, account: &str) -> Served {
        let Ok(Some((uid, gid))) = passwd(account) else { return Served::Unknown };
        // root is never served: its core would be the machine's.
        if uid == 0 {
            return Served::NotAllowed;
        }
        match group(&self.name) {
            Ok(Some((group_gid, members))) if group_gid == gid || members.iter().any(|m| m == account) => Served::Uid(uid),
            _ => Served::NotAllowed,
        }
    }
}

/// The uid and primary gid of `name`, from the account database.
fn passwd(name: &str) -> io::Result<Option<(u32, u32)>> {
    let c = CString::new(name).map_err(io::Error::other)?;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: plain data, filled by getpwnam_r.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the stated size.
    let r = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok((!found.is_null()).then_some((pwd.pw_uid, pwd.pw_gid)))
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
        let root = Group::new(&group_name(0)).unwrap();
        assert_eq!(root.served(&name), Served::NotAllowed);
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
