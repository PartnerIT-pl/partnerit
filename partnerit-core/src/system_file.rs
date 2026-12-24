//! Windows: whether the system's configuration file is an administrator's. It binds every account's core
//! (`lock = true`), and by default any local account may create folders and files under `%ProgramData%`, so the file
//! counts only when no one but SYSTEM, the Administrators group and TrustedInstaller could have written it. This is the
//! counterpart of the Unix check of the owner and the mode ([`crate::config::File::read_owned_by`]).
//!
//! The rules ([`refusal`]) are compiled and tested on every system; the Windows calls are in [`read`].
//!
//! A deliberate difference from Unix: there a file that fails the check stops the core, here it is ignored with a
//! warning. On Unix only root can put a file into `/etc`; here any account could, and must not be able to keep everyone's
//! core from starting.

use std::path::Path;

/// SYSTEM, `BUILTIN\Administrators`, `NT SERVICE\TrustedInstaller`.
const TRUSTED: [&str; 3] = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
/// OWNER RIGHTS: what the entry gives the owner, who is checked by itself.
const OWNER_RIGHTS: &str = "S-1-3-4";

/// The access rights with which an account could change a file, a folder or what is in it: write or add data, append or
/// add a folder, write extended attributes, delete a child, write attributes, delete, change the access list, take
/// ownership, and the generic and maximum rights that include them.
const WRITE: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x0200_0000 | 0x1000_0000 | 0x4000_0000;

/// ACE types that deny (`ACCESS_DENIED_ACE_TYPE` and its object and callback forms). They only take rights away.
const DENY: [u8; 4] = [1, 6, 10, 12];
/// `ACCESS_ALLOWED_ACE_TYPE`: the one allowing type a file's list normally has, and the one whose account is read.
const ALLOW: u8 = 0;
/// `INHERIT_ONLY_ACE`: the entry is for what is made in the folder later, not for the folder.
const INHERIT_ONLY: u8 = 0x8;

/// One entry of an access list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub kind: u8,
    pub flags: u8,
    pub mask: u32,
    /// The SID of the account or group; `None` for a type whose layout is not read.
    pub sid: Option<String>,
}

/// Why an object with this owner and access list is not an administrator's alone; `None` when it is. `list`: `None`
/// for an object without an access list, which everyone may write.
pub fn refusal(owner: &str, list: Option<&[Ace]>) -> Option<String> {
    refusal_except(owner, list, &[])
}

/// [`refusal`] of a folder that the accounts `also` (SIDs) may write as well.
fn refusal_except(owner: &str, list: Option<&[Ace]>, also: &[&str]) -> Option<String> {
    if !TRUSTED.contains(&owner) {
        return Some(format!("is owned by {owner}, not by SYSTEM, Administrators or TrustedInstaller"));
    }
    let Some(list) = list else { return Some("has no access list, so everyone can write it".into()) };
    for ace in list {
        if DENY.contains(&ace.kind) || ace.flags & INHERIT_ONLY != 0 {
            continue;
        }
        match &ace.sid {
            Some(sid) if ace.kind == ALLOW => {
                if ace.mask & WRITE != 0 && !TRUSTED.contains(&sid.as_str()) && sid != OWNER_RIGHTS && !also.contains(&sid.as_str()) {
                    return Some(format!("can be written by {sid}"));
                }
            }
            // An entry this check cannot read may give anything to anyone.
            _ => return Some(format!("has an access entry of type {} that is not understood", ace.kind)),
        }
    }
    None
}

/// What the check of the system file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// There is no such file.
    Absent,
    /// The text of a file only an administrator could have written.
    Trusted(String),
    /// The file is there and must not be used: why.
    Refused(String),
}

/// The warning for a system file that is ignored.
pub fn warning(path: &Path, why: &str) -> String {
    format!("the system file {} is ignored: {why}; only SYSTEM and Administrators may own and write it and its folders (see \"Configuration\" in the README of partnerit-core)", path.display())
}

/// Reads the system file at `path`, checking first the `folders` folders it is in (the outermost first), then the file
/// itself on the handle it is read from. The order matters: once a folder is known to be the administrators' alone, no
/// one else can swap what is in it.
#[cfg(windows)]
pub fn read(path: &Path, folders: usize) -> Checked {
    let mut chain: Vec<&Path> = path.ancestors().skip(1).take(folders).collect();
    chain.reverse();
    for folder in chain {
        match windows::open(folder, true).and_then(|f| windows::check(&f)) {
            Ok(None) => {}
            Ok(Some(why)) => return refused_if_present(path, format!("its folder {} {why}", folder.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Checked::Absent,
            Err(e) => return refused_if_present(path, format!("its folder {} could not be checked: {e}", folder.display())),
        }
    }
    let mut file = match windows::open(path, false) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Checked::Absent,
        Err(e) => return Checked::Refused(format!("it could not be opened: {e}")),
    };
    match windows::check(&file) {
        Ok(None) => {}
        Ok(Some(why)) => return Checked::Refused(format!("it {why}")),
        Err(e) => return Checked::Refused(format!("it could not be checked: {e}")),
    }
    let mut text = String::new();
    match std::io::Read::read_to_string(&mut file, &mut text) {
        Ok(_) => Checked::Trusted(text),
        Err(e) => Checked::Refused(format!("it could not be read: {e}")),
    }
}

/// A folder that others can write is worth a warning only when the file is in it.
#[cfg(windows)]
fn refused_if_present(path: &Path, why: String) -> Checked {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Checked::Absent,
        _ => Checked::Refused(why),
    }
}

/// Makes the folder `dir` the administrators' alone (`rules::shared_dir_sddl`): created with that owner and access list. A
/// folder that is there already is kept only when no other account owns or could write it so far, because a new access list takes
/// nothing back from who has the folder open, and does not vouch for what is in it. Any other folder is moved aside whole,
/// under a name of its own, which is returned, and a new one is made; when that cannot be done it is an error. A link in the
/// folder's place is refused, so nothing elsewhere is changed.
#[cfg(windows)]
pub fn protect_folder(dir: &Path) -> std::io::Result<Option<std::path::PathBuf>> {
    protect_folder_as(dir, &crate::front::rules::shared_dir_sddl(), &[])
}

/// Like [`protect_folder`], with the owner and the access list of `sddl`; `also`: the accounts that may write the folder by it.
#[cfg(windows)]
pub fn protect_folder_as(dir: &Path, sddl: &str, also: &[&str]) -> std::io::Result<Option<std::path::PathBuf>> {
    windows::protect(dir, sddl, also)
}

/// The names a folder can be moved aside to: beside it, so the move is a rename.
#[cfg_attr(not(windows), allow(dead_code))]
fn aside(dir: &Path, seconds: u64) -> impl Iterator<Item = std::path::PathBuf> + '_ {
    let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
    (0..8).map(move |n| dir.with_file_name(format!("{name}.untrusted-{seconds}-{n}")))
}

#[cfg(windows)]
mod windows {
    use super::{refusal, refusal_except, Ace, ALLOW};
    use crate::front::windows::sys::{sid_text, wide, Descriptor};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID};
    use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, WRITE_OWNER};

    fn open_with(path: &Path, access: u32) -> io::Result<File> {
        let file = OpenOptions::new().access_mode(access).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other("it is a link to another place"));
        }
        Ok(file)
    }

    /// Opens a folder for its access list, or a file for its text and its access list; a link is an error.
    pub fn open(path: &Path, folder: bool) -> io::Result<File> {
        open_with(path, if folder { READ_CONTROL | FILE_READ_ATTRIBUTES } else { FILE_GENERIC_READ })
    }

    /// [`refusal`] for an open file or folder.
    pub fn check(file: &File) -> io::Result<Option<String>> {
        check_with(file, refusal)
    }

    fn check_with(file: &File, refusal: impl FnOnce(&str, Option<&[Ace]>) -> Option<String>) -> io::Result<Option<String>> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: an open handle with READ_CONTROL; the descriptor is LocalAlloc'd by the call and freed below, and `owner`
        // and `dacl` point into it.
        unsafe {
            let rc = GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
            let read = (|| Ok(refusal(&sid_text(owner)?, entries(dacl)?.as_deref())))();
            LocalFree(sd);
            read
        }
    }

    /// The entries of an access list; `None` for no list.
    ///
    /// # Safety
    /// `dacl` is null or points to a valid access list.
    unsafe fn entries(dacl: *const ACL) -> io::Result<Option<Vec<Ace>>> {
        if dacl.is_null() {
            return Ok(None);
        }
        let mut list = Vec::new();
        for i in 0..u32::from((*dacl).AceCount) {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl, i, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = &*(ace as *const ACE_HEADER);
            // Only the plain allowing entry has the mask and the SID at these places.
            let (mask, sid) = if header.AceType == ALLOW {
                let allowed = ace as *const ACCESS_ALLOWED_ACE;
                ((*allowed).Mask, Some(sid_text(std::ptr::addr_of!((*allowed).SidStart).cast_mut().cast())?))
            } else {
                (0, None)
            };
            list.push(Ace { kind: header.AceType, flags: header.AceFlags, mask, sid });
        }
        Ok(Some(list))
    }

    /// See [`super::protect_folder`].
    pub fn protect(dir: &Path, sddl: &str, also: &[&str]) -> io::Result<Option<PathBuf>> {
        let descriptor = Descriptor::from_sddl(sddl)?;
        let sa = descriptor.attributes();
        let mut moved = None;
        // Again when another account makes the folder between the move and the new one.
        for _ in 0..3 {
            // SAFETY: a NUL-terminated path and security attributes valid for the call.
            if unsafe { CreateDirectoryW(wide(&dir.to_string_lossy()).as_ptr(), &sa) } != 0 {
                return Ok(moved);
            }
            let e = io::Error::last_os_error();
            // ERROR_ALREADY_EXISTS
            if e.raw_os_error() != Some(183) {
                return Err(e);
            }
            let folder = open(dir, true)?;
            if !folder.metadata()?.is_dir() {
                return Err(io::Error::other("it is not a folder"));
            }
            let Some(why) = check_with(&folder, |owner, list| refusal_except(owner, list, also))? else {
                give(dir, &descriptor)?;
                return Ok(moved);
            };
            drop(folder);
            moved = Some(move_aside(dir).map_err(|e| io::Error::new(e.kind(), format!("the folder {why}, so it is not used, and it could not be moved aside: {e}")))?);
        }
        Err(io::Error::other("another account makes the folder again each time it is moved aside"))
    }

    fn move_aside(dir: &Path) -> io::Result<PathBuf> {
        let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut last = io::Error::other("no name is free");
        for to in super::aside(dir, seconds) {
            if std::fs::symlink_metadata(&to).is_ok() {
                continue;
            }
            match std::fs::rename(dir, &to) {
                Ok(()) => return Ok(to),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Gives a folder that only administrators could change so far the owner and the list of `descriptor`.
    fn give(dir: &Path, descriptor: &Descriptor) -> io::Result<()> {
        let folder = open_with(dir, READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC | WRITE_OWNER)?;
        if !folder.metadata()?.is_dir() {
            return Err(io::Error::other("it is not a folder"));
        }
        let (mut owner, mut dacl): (PSID, *mut ACL) = (std::ptr::null_mut(), std::ptr::null_mut());
        let (mut present, mut defaulted) = (0, 0);
        // SAFETY: a valid descriptor that outlives the use of `owner` and `dacl`, which point into it; an open handle with
        // the rights the change needs.
        unsafe {
            if GetSecurityDescriptorOwner(descriptor.as_ptr(), &mut owner, &mut defaulted) == 0 || GetSecurityDescriptorDacl(descriptor.as_ptr(), &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
                return Err(io::Error::other("the folder's new access list could not be read"));
            }
            let rc = SetSecurityInfo(folder.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, owner, std::ptr::null_mut(), dacl, std::ptr::null_mut());
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = TRUSTED[0];
    const ADMINS: &str = TRUSTED[1];
    const USERS: &str = "S-1-5-32-545";
    const PERSON: &str = "S-1-5-21-1-2-3-1001";
    const FULL: u32 = 0x1f_01ff;
    const READ: u32 = 0x12_00a9;

    fn allow(sid: &str, mask: u32) -> Ace {
        Ace { kind: ALLOW, flags: 0, mask, sid: Some(sid.into()) }
    }

    #[test]
    fn only_the_administrators_own_and_write_the_system_file() {
        let closed = [allow(SYSTEM, FULL), allow(ADMINS, FULL), allow(USERS, READ), allow(OWNER_RIGHTS, FULL)];
        for owner in TRUSTED {
            assert_eq!(refusal(owner, Some(&closed)), None, "{owner}");
        }
        for owner in [PERSON, USERS, "S-1-1-0", ""] {
            assert!(refusal(owner, Some(&closed)).unwrap().contains("owned by"), "{owner}");
        }
        assert!(refusal(ADMINS, None).unwrap().contains("no access list"));
        assert_eq!(refusal(ADMINS, Some(&[])), None, "an empty list lets no one in");
    }

    #[test]
    fn a_right_to_change_the_object_given_to_anyone_else_refuses_it() {
        // What the default list of %ProgramData% gives Users on a folder made in it: add files and folders, write attributes.
        assert_eq!(refusal(ADMINS, Some(&[allow(SYSTEM, FULL), allow(USERS, 0x116)])), Some(format!("can be written by {USERS}")));
        for bit in [0x2, 0x4, 0x10, 0x40, 0x100, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000, 0x4000_0000] {
            for sid in [USERS, PERSON, "S-1-1-0", "S-1-5-11"] {
                assert!(refusal(ADMINS, Some(&[allow(ADMINS, FULL), allow(sid, READ | bit)])).is_some(), "{bit:#x} for {sid}");
            }
        }
    }

    /// The front's log folder: the front may write it, and nobody else beside the administrators.
    #[test]
    fn an_account_that_may_write_is_named_and_owns_nothing() {
        const FRONT: &str = "S-1-5-80-2";
        let list = [allow(ADMINS, FULL), allow(FRONT, FULL)];
        assert!(refusal(ADMINS, Some(&list)).is_some());
        assert_eq!(refusal_except(ADMINS, Some(&list), &[FRONT]), None);
        assert!(refusal_except(FRONT, Some(&list), &[FRONT]).is_some());
        assert!(refusal_except(ADMINS, Some(&[allow(USERS, 0x116)]), &[FRONT]).is_some());
    }

    #[test]
    fn a_folder_is_moved_aside_beside_itself() {
        let to: Vec<_> = aside(Path::new("data/PartnerIT"), 7).collect();
        assert_eq!((to[0].as_path(), to.len()), (Path::new("data/PartnerIT.untrusted-7-0"), 8));
        assert!(to.iter().all(|p| p.parent() == Some(Path::new("data"))));
    }

    #[test]
    fn entries_that_give_nothing_here_do_not_count_and_unknown_ones_refuse() {
        let inherit_only = Ace { flags: 0xb, ..allow("S-1-3-0", FULL) };
        let deny = Ace { kind: 1, flags: 0, mask: 0, sid: None };
        assert_eq!(refusal(SYSTEM, Some(&[deny, inherit_only, allow(ADMINS, FULL)])), None);
        for kind in [5, 9, 11, 42] {
            assert!(refusal(SYSTEM, Some(&[Ace { kind, flags: 0, mask: 0, sid: None }])).unwrap().contains("not understood"), "{kind}");
        }
    }

    /// An ordinary account's folder is not adopted: it is moved aside with what is in it, and the one in its place is new. (The
    /// new folder belongs to the test's account here, which cannot give it to the administrators.)
    #[cfg(windows)]
    #[test]
    fn a_folder_of_an_ordinary_account_is_replaced_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("PartnerIT");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("core.toml"), "lock = true\n").unwrap();
        let moved = protect_folder_as(&folder, "D:P(A;OICI;FA;;;WD)", &[]).unwrap().expect("moved aside");
        assert!(moved.join("core.toml").is_file());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0, "nothing of the old folder is in the new one");
        // What still has the old folder open keeps the old one.
        std::fs::write(moved.join("later"), "x").unwrap();
        assert!(!folder.join("later").exists());
    }

    /// A file the test's own account made, in a folder it may write, is refused; none is no warning.
    #[cfg(windows)]
    #[test]
    fn a_file_of_an_ordinary_account_is_refused_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.toml");
        assert_eq!(read(&path, 1), Checked::Absent);
        std::fs::write(&path, "lock = true\n").unwrap();
        assert!(matches!(read(&path, 1), Checked::Refused(_)));
    }
}
