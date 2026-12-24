//! The account's core on Windows and the front listener: what the core prepares so that the front can start it and
//! hand it connections, and whether it runs where GUI programs can be shown.
//!
//! With the WSS switch set, the account's core, at its start:
//! 1. grants the front's virtual account `PROCESS_DUP_HANDLE` on its own process ([`rules::dup_handle_ace`]), which
//!    `WSADuplicateSocketW` needs. The grant gives the front control of this one process, no more than it already
//!    decides (which process receives a connection);
//! 2. registers (again) the account's task that lets the front start the core ([`super::task`]).
//!
//! With the switch off it grants nothing, so the front cannot put a socket into it, and it deletes the task, so the
//! front cannot start it. In both cases it links itself to the front's pipe ([`super::pipe::serve_handed`]): the front
//! then refuses a connection for this account at once instead of starting a second core, and a connection that reaches
//! a core whose switch is off is refused by the core too ([`crate::wss::WssLinks::hand`]).

use super::sys::{self, Descriptor};
use crate::front::rules;
use std::io;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::StationsAndDesktops::{GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// `WSF_VISIBLE`: the window station is interactive (it has a display, a keyboard and a mouse).
const WSF_VISIBLE: u32 = 1;

/// Whether this process runs in an interactive session of its account: not in session 0 (services, and logons
/// without a desktop), and in an interactive window station, so GUI programs it starts can be shown.
pub fn interactive_session() -> bool {
    let mut session = 0u32;
    // SAFETY: plain calls about this process.
    unsafe {
        if ProcessIdToSessionId(std::process::id(), &mut session) == 0 || session == 0 {
            return false;
        }
        let station = GetProcessWindowStation();
        if station.is_null() {
            return false;
        }
        let mut flags: USEROBJECTFLAGS = std::mem::zeroed();
        let mut needed = 0u32;
        if GetUserObjectInformationW(station, UOI_FLAGS, (&mut flags as *mut USEROBJECTFLAGS).cast(), std::mem::size_of::<USEROBJECTFLAGS>() as u32, &mut needed) == 0 {
            return false;
        }
        flags.dwFlags & WSF_VISIBLE != 0
    }
}

/// Adds `PROCESS_DUP_HANDLE` for the front's SID to this process's access list.
pub fn grant_front() -> io::Result<()> {
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: the pseudo-handle of this process; the descriptor is LocalAlloc'd by the call and freed below.
    let current = unsafe {
        let rc = GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, std::ptr::null_mut());
        LocalFree(sd);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let s = sys::from_wide(text);
        LocalFree(text.cast());
        s
    };
    let ace = rules::dup_handle_ace(&rules::front_sid());
    if current.contains(&ace) {
        return Ok(());
    }
    let wanted = Descriptor::from_sddl(&format!("{current}{ace}"))?;
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: a valid descriptor that outlives the use of `dacl`, which points into it.
    unsafe {
        if GetSecurityDescriptorDacl(wanted.as_ptr(), &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
            return Err(io::Error::other("the new access list could not be read"));
        }
        let rc = SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), dacl, std::ptr::null());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
    }
    Ok(())
}

/// The account's core prepares for the front and links itself to it (see the module). `wss_on` is the core's WSS
/// switch; `known` are the sources its links authenticated from; `handle` takes each connection the front hands over.
pub fn prepare_and_link<F>(wss_on: bool, known: std::sync::Arc<crate::front::limits::KnownSources>, handle: F)
where
    F: Fn(std::net::TcpStream) + Send + 'static,
{
    if wss_on {
        if let Err(e) = grant_front() {
            partnerit_pty::log(&format!("WSS links cannot be handed to this core: the front listener could not be given access to it: {e}"));
        }
    }
    // The task's PowerShell takes a second or so: off the core's start.
    let _ = std::thread::Builder::new().name("partnerit-core-task".into()).spawn(move || {
        if wss_on {
            match std::env::current_exe().and_then(|exe| super::task::register(&exe)) {
                Ok(()) => partnerit_pty::debug("the front listener may start this account's core (its task is registered)"),
                Err(e) => partnerit_pty::log(&format!("the front listener cannot start this account's core: its task could not be registered: {e}")),
            }
        } else if let Ok(true) = super::task::delete() {
            partnerit_pty::debug("the WSS switch is off: the front listener's task of this account was deleted");
        }
    });
    super::pipe::serve_handed(known, handle);
}
