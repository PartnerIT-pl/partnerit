//! The Windows calls the front and the core share: wide strings, SIDs, security descriptors, tokens, accounts and
//! their local groups.

use std::ffi::c_void;
use std::io;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetUserGetInfo, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_UserNotFound, USER_INFO_2};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{GetTokenInformation, LookupAccountNameW, LookupAccountSidW, SidTypeUser, TokenUser, PSID, SECURITY_ATTRIBUTES, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A NUL-terminated UTF-16 copy of `s`.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The text of a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` is null or points to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// The text form (`S-1-…`) of a SID.
///
/// # Safety
/// `sid` points to a valid SID.
pub unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut p: *mut u16 = std::ptr::null_mut();
    if ConvertSidToStringSidW(sid, &mut p) == 0 {
        return Err(io::Error::last_os_error());
    }
    let s = from_wide(p);
    LocalFree(p.cast());
    Ok(s)
}

/// A security descriptor built from SDDL, freed when dropped.
pub struct Descriptor(*mut c_void);

impl Descriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Descriptor> {
        let mut sd: *mut c_void = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string; `sd` receives a LocalAlloc'd descriptor this value frees.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Descriptor(sd))
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    /// Security attributes that point to this descriptor (not inheritable); valid while `self` lives.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.0, bInheritHandle: 0 }
    }
}

// SAFETY: the descriptor is plain memory this value owns; nothing else frees or changes it.
unsafe impl Send for Descriptor {}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// A SID made from its text, freed when dropped.
pub struct Sid(PSID);

impl Sid {
    pub fn from_text(text: &str) -> io::Result<Sid> {
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string; `sid` receives a LocalAlloc'd SID this value frees.
        if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sid(sid))
    }

    pub fn as_ptr(&self) -> PSID {
        self.0
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// The user SID of a token.
///
/// # Safety
/// `token` is a token handle opened with `TOKEN_QUERY`.
pub unsafe fn token_user(token: HANDLE) -> io::Result<String> {
    let mut len = 0u32;
    GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // u64 elements: TOKEN_USER holds a pointer and must be aligned for it.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
        return Err(io::Error::last_os_error());
    }
    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    sid_text(user.User.Sid)
}

/// The user SID of this process.
pub fn own_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle of this process; the token is closed below.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let r = token_user(token);
        CloseHandle(token);
        r
    }
}

/// What a name or SID resolves to in the account database.
pub struct Account {
    pub sid: String,
    /// The account's name without its domain.
    pub name: String,
    pub is_user: bool,
}

/// Looks up an account (or a group) by name; `None` when there is none.
pub fn lookup_name(name: &str) -> io::Result<Option<Account>> {
    let mut sid = vec![0u64; 16];
    let mut domain = [0u16; 256];
    let (mut sid_len, mut domain_len, mut usage): (u32, u32, SID_NAME_USE) = (128, 256, 0);
    // SAFETY: every buffer is valid for the stated size (the SID buffer is 128 bytes, more than any SID needs).
    let ok = unsafe { LookupAccountNameW(std::ptr::null(), wide(name).as_ptr(), sid.as_mut_ptr().cast(), &mut sid_len, domain.as_mut_ptr(), &mut domain_len, &mut usage) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        // ERROR_NONE_MAPPED: no such account.
        return if e.raw_os_error() == Some(1332) { Ok(None) } else { Err(e) };
    }
    // SAFETY: LookupAccountNameW wrote a valid SID.
    let sid_text = unsafe { sid_text(sid.as_mut_ptr().cast()) }?;
    Ok(Some(Account { name: lookup_sid(&sid_text)?.unwrap_or_else(|| name.to_string()), sid: sid_text, is_user: usage == SidTypeUser }))
}

/// The name (without its domain) of the account or group with SID `text`; `None` when nothing has it.
pub fn lookup_sid(text: &str) -> io::Result<Option<String>> {
    let sid = Sid::from_text(text)?;
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let (mut name_len, mut domain_len, mut usage): (u32, u32, SID_NAME_USE) = (256, 256, 0);
    // SAFETY: every buffer is valid for the stated size.
    let ok = unsafe { LookupAccountSidW(std::ptr::null(), sid.as_ptr(), name.as_mut_ptr(), &mut name_len, domain.as_mut_ptr(), &mut domain_len, &mut usage) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(1332) { Ok(None) } else { Err(e) };
    }
    // SAFETY: LookupAccountSidW wrote a NUL-terminated name.
    Ok(Some(unsafe { from_wide(name.as_ptr()) }))
}

/// The local groups of a user, also those it belongs to through a domain group (`LG_INCLUDE_INDIRECT`). Membership
/// through well-known groups (Authenticated Users, INTERACTIVE) is not listed: an allowed group needs explicit members.
pub fn local_groups(user: &str) -> io::Result<Option<Vec<String>>> {
    let mut buf: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    // SAFETY: the buffer is allocated by the call and freed below.
    let rc = unsafe { NetUserGetLocalGroups(std::ptr::null(), wide(user).as_ptr(), 0, LG_INCLUDE_INDIRECT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total) };
    if rc == NERR_UserNotFound {
        return Ok(None);
    }
    if rc != 0 {
        return Err(io::Error::other(format!("NetUserGetLocalGroups failed with {rc}")));
    }
    let mut groups = Vec::with_capacity(read as usize);
    for i in 0..read as usize {
        // SAFETY: the call wrote `read` LOCALGROUP_USERS_INFO_0 entries.
        groups.push(unsafe { from_wide((*(buf as *const LOCALGROUP_USERS_INFO_0).add(i)).lgrui0_name) });
    }
    // SAFETY: allocated by NetUserGetLocalGroups.
    unsafe { NetApiBufferFree(buf.cast()) };
    Ok(Some(groups))
}

/// The flags and the expiry of a local user account (`usri2_flags`, `usri2_acct_expires`); `None` when there is none.
pub fn account_state(user: &str) -> io::Result<Option<(u32, u32)>> {
    let mut buf: *mut u8 = std::ptr::null_mut();
    // SAFETY: the buffer is allocated by the call and freed below.
    let rc = unsafe { NetUserGetInfo(std::ptr::null(), wide(user).as_ptr(), 2, &mut buf) };
    if rc == NERR_UserNotFound {
        return Ok(None);
    }
    if rc != 0 || buf.is_null() {
        return Err(io::Error::other(format!("NetUserGetInfo failed with {rc}")));
    }
    // SAFETY: the call wrote a USER_INFO_2; the buffer is freed once.
    let state = unsafe {
        let info = &*(buf as *const USER_INFO_2);
        let state = (info.usri2_flags, info.usri2_acct_expires);
        NetApiBufferFree(buf.cast());
        state
    };
    Ok(Some(state))
}

/// Closes a handle when dropped.
pub struct Owned(pub HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            // SAFETY: a handle this value owns, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// SAFETY: a kernel handle may be used from any thread.
unsafe impl Send for Owned {}
// SAFETY: as above; the operations on it are synchronised by their callers.
unsafe impl Sync for Owned {}
