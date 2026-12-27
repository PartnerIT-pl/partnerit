//! The plain Win32 functions the capture source calls, declared by hand as spike 9.16b declared them. DXGI and
//! Direct3D 11 come from the `windows` crate (`capture.rs`): their COM interfaces are long and easy to get wrong by
//! hand.
#![allow(non_snake_case, dead_code, clippy::upper_case_acronyms)]

use std::ffi::c_void;

pub type Handle = *mut c_void;
pub type Bool = i32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MouseInput {
    pub dx: i32,
    pub dy: i32,
    pub data: u32,
    pub flags: u32,
    pub time: u32,
    pub extra: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeybdInput {
    pub vk: u16,
    pub scan: u16,
    pub flags: u32,
    pub time: u32,
    pub extra: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union InputUnion {
    pub mi: MouseInput,
    pub ki: KeybdInput,
}

/// `INPUT`: 40 bytes on x64.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Input {
    pub ty: u32,
    pub u: InputUnion,
}

/// `PROCESSENTRY32W`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessEntry {
    pub size: u32,
    pub usage: u32,
    pub pid: u32,
    pub heap: usize,
    pub module: u32,
    pub threads: u32,
    pub parent: u32,
    pub priority: i32,
    pub flags: u32,
    /// NUL-terminated.
    pub exe: [u16; 260],
}

pub const TH32CS_SNAPPROCESS: u32 = 0x2;
pub const INVALID_HANDLE: isize = -1;

#[link(name = "kernel32")]
extern "system" {
    pub fn GetCurrentProcessId() -> u32;
    pub fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> Bool;
    pub fn WTSGetActiveConsoleSessionId() -> u32;
    pub fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
    /// The size of the block in bytes, at least what was asked for; 0 on an error.
    pub fn GlobalSize(h: Handle) -> usize;
    pub fn GlobalLock(h: Handle) -> *mut c_void;
    pub fn GlobalUnlock(h: Handle) -> Bool;
    pub fn GlobalFree(h: Handle) -> Handle;
    pub fn GetLastError() -> u32;
    pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    pub fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry) -> Bool;
    pub fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry) -> Bool;
    pub fn CloseHandle(h: Handle) -> Bool;
}

#[link(name = "wtsapi32")]
extern "system" {
    pub fn WTSFreeMemory(p: *mut c_void);
    pub fn WTSQuerySessionInformationW(server: Handle, session: u32, class: i32, buf: *mut *mut u16, len: *mut u32) -> Bool;
}

#[link(name = "user32")]
extern "system" {
    pub fn SendInput(n: u32, inputs: *const Input, size: i32) -> u32;
    pub fn VkKeyScanW(ch: u16) -> i16;
    pub fn OpenClipboard(hwnd: Handle) -> Bool;
    pub fn CloseClipboard() -> Bool;
    pub fn EmptyClipboard() -> Bool;
    pub fn GetClipboardData(format: u32) -> Handle;
    pub fn SetClipboardData(format: u32, h: Handle) -> Handle;
    pub fn GetClipboardSequenceNumber() -> u32;
    pub fn GetProcessWindowStation() -> Handle;
    pub fn GetUserObjectInformationW(h: Handle, index: i32, info: *mut c_void, len: u32, needed: *mut u32) -> Bool;
    pub fn SetProcessDpiAwarenessContext(ctx: isize) -> Bool;
    pub fn EnumWindows(each: unsafe extern "system" fn(Handle, isize) -> Bool, arg: isize) -> Bool;
    pub fn IsWindowVisible(h: Handle) -> Bool;
    /// `rect`: left, top, right, bottom.
    pub fn GetWindowRect(h: Handle, rect: *mut i32) -> Bool;
    pub fn GetWindowLongPtrW(h: Handle, index: i32) -> isize;
    pub fn GetClassNameW(h: Handle, buf: *mut u16, len: i32) -> i32;
    pub fn GetForegroundWindow() -> Handle;
    pub fn SetForegroundWindow(h: Handle) -> Bool;
}

#[link(name = "dwmapi")]
extern "system" {
    /// An HRESULT: 0 is success.
    pub fn DwmGetWindowAttribute(h: Handle, attribute: u32, value: *mut c_void, len: u32) -> i32;
}

pub const WTS_CURRENT_SESSION: u32 = 0xFFFF_FFFF;
pub const WTS_SESSION_INFO_EX: i32 = 25;
pub const INPUT_MOUSE: u32 = 0;
pub const INPUT_KEYBOARD: u32 = 1;
pub const MOUSEEVENTF_MOVE: u32 = 0x0001;
pub const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
pub const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
pub const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
pub const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
pub const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
pub const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
pub const MOUSEEVENTF_WHEEL: u32 = 0x0800;
pub const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;
pub const KEYEVENTF_EXTENDEDKEY: u32 = 0x1;
pub const KEYEVENTF_KEYUP: u32 = 0x2;
pub const KEYEVENTF_UNICODE: u32 = 0x4;
pub const CF_UNICODETEXT: u32 = 13;
pub const GMEM_MOVEABLE: u32 = 0x2;
pub const UOI_NAME: i32 = 2;
pub const GWL_EXSTYLE: i32 = -20;
pub const WS_EX_TOOLWINDOW: u32 = 0x80;
pub const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
pub const DWMWA_CLOAKED: u32 = 14;
/// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
pub const DPI_PER_MONITOR_V2: isize = -4;

/// A NUL-terminated UTF-16 copy of `s`.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
pub unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

/// The text of a block of `units` UTF-16 units, up to its NUL or its end; `None` when it is longer than `max` units.
///
/// # Safety
/// `p` points at `units` readable units.
pub unsafe fn text_of_block(p: *const u16, units: usize, max: usize) -> Option<String> {
    let block = unsafe { std::slice::from_raw_parts(p, units.min(max + 1)) };
    let end = block.iter().position(|u| *u == 0).unwrap_or(block.len());
    (end <= max).then(|| String::from_utf16_lossy(&block[..end]))
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blocks_text_ends_with_the_block() {
        let text = |b: &[u16], max| unsafe { text_of_block(b.as_ptr(), b.len(), max) };
        assert_eq!(text(&[97, 98, 0, 99], 10).as_deref(), Some("ab"));
        assert_eq!(text(&[97, 98], 10).as_deref(), Some("ab"), "no NUL in the block");
        assert_eq!(text(&[97, 98, 0], 2).as_deref(), Some("ab"));
        assert_eq!(text(&[97, 98, 99, 0], 2), None);
        assert_eq!(text(&[], 2).as_deref(), Some(""));
    }
}
