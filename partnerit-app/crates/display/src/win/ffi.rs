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

#[link(name = "kernel32")]
extern "system" {
    pub fn GetCurrentProcessId() -> u32;
    pub fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> Bool;
    pub fn WTSGetActiveConsoleSessionId() -> u32;
    pub fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
    pub fn GlobalLock(h: Handle) -> *mut c_void;
    pub fn GlobalUnlock(h: Handle) -> Bool;
    pub fn GlobalFree(h: Handle) -> Handle;
    pub fn GetLastError() -> u32;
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

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}
