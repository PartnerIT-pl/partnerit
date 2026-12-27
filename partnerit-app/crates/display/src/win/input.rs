//! RFB key and pointer events injected with `SendInput`, and the clipboard's text through the Win32 API (spike
//! 9.16b). The process is per-monitor DPI aware (set when the source starts), so the picture's pixels are the
//! desktop's physical pixels.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

use super::ffi::*;

/// Input events refused by the system (`SendInput` returned less than it was given): the input desktop is the secure
/// desktop (a locked session, a consent prompt) or the session has no input (disconnected). Counted for the log.
pub static REFUSED: AtomicU64 = AtomicU64::new(0);
pub static LAST_REFUSAL: AtomicU32 = AtomicU32::new(0);

fn send(inputs: &[Input]) -> bool {
    let n = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<Input>() as i32) };
    if n as usize == inputs.len() {
        true
    } else {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        LAST_REFUSAL.store(last_error(), Ordering::Relaxed);
        false
    }
}

fn mouse(dx: i32, dy: i32, data: u32, flags: u32) -> Input {
    Input { ty: INPUT_MOUSE, u: InputUnion { mi: MouseInput { dx, dy, data, flags, time: 0, extra: 0 } } }
}

fn key(vk: u16, scan: u16, flags: u32) -> Input {
    Input { ty: INPUT_KEYBOARD, u: InputUnion { ki: KeybdInput { vk, scan, flags, time: 0, extra: 0 } } }
}

/// An input that does nothing: a mouse move by no distance. It makes this process the one with the last input, which
/// Windows asks of a process that gives a window the keyboard (`focus.rs`).
pub fn nothing() {
    send(&[mouse(0, 0, 0, 0)]);
}

/// The pointer: RFB sends the whole button mask with every event, so the buttons that changed become down and up
/// events.
pub struct Pointer {
    mask: u8,
}

impl Pointer {
    pub fn new() -> Pointer {
        Pointer { mask: 0 }
    }

    /// `x`, `y` in the captured picture's pixels; `w`, `h` its size. `MOUSEEVENTF_ABSOLUTE` without `VIRTUALDESK` maps
    /// 0..65535 onto the primary monitor, which is the captured output of a session with one monitor. True when a button
    /// was pressed.
    pub fn event(&mut self, mask: u8, x: u16, y: u16, w: u32, h: u32) -> bool {
        let nx = (i64::from(x) * 65535 / (i64::from(w.max(2)) - 1)) as i32;
        let ny = (i64::from(y) * 65535 / (i64::from(h.max(2)) - 1)) as i32;
        let mut ev = vec![mouse(nx, ny, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE)];
        let changed = mask ^ self.mask;
        for (bit, down, up) in [(1u8, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP), (2, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP), (4, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)] {
            if changed & bit != 0 {
                ev.push(mouse(nx, ny, 0, (if mask & bit != 0 { down } else { up }) | MOUSEEVENTF_ABSOLUTE));
            }
        }
        // The wheel: buttons 4 (up) and 5 (down) are pressed and released; the press counts.
        if changed & 8 != 0 && mask & 8 != 0 {
            ev.push(mouse(0, 0, 120, MOUSEEVENTF_WHEEL));
        }
        if changed & 16 != 0 && mask & 16 != 0 {
            ev.push(mouse(0, 0, (-120i32) as u32, MOUSEEVENTF_WHEEL));
        }
        let pressed = changed & mask & 7 != 0;
        self.mask = mask;
        send(&ev) && pressed
    }
}

/// The keyboard: X keysyms of named keys become virtual keys, characters become Unicode input. While Ctrl, Alt or the
/// Windows key is held, an ASCII character goes as its virtual key instead, so that shortcuts such as Ctrl+C work
/// (Unicode input carries no modifiers).
pub struct Keyboard {
    held: Mutex<u8>,
}

const MOD_CTRL: u8 = 1;
const MOD_ALT: u8 = 2;
const MOD_WIN: u8 = 4;

/// (virtual key, extended, modifier bit) of a named key.
fn named(keysym: u32) -> Option<(u16, bool, u8)> {
    Some(match keysym {
        0xff08 => (0x08, false, 0),
        0xff09 => (0x09, false, 0),
        0xff0d | 0xff8d => (0x0D, false, 0),
        0xff1b => (0x1B, false, 0),
        0xff13 => (0x13, false, 0),
        0xff61 => (0x2C, true, 0),
        0xff50 => (0x24, true, 0),
        0xff51 => (0x25, true, 0),
        0xff52 => (0x26, true, 0),
        0xff53 => (0x27, true, 0),
        0xff54 => (0x28, true, 0),
        0xff55 => (0x21, true, 0),
        0xff56 => (0x22, true, 0),
        0xff57 => (0x23, true, 0),
        0xff63 => (0x2D, true, 0),
        0xffff => (0x2E, true, 0),
        0xffbe..=0xffc9 => (0x70 + (keysym - 0xffbe) as u16, false, 0),
        0xffe1 => (0xA0, false, 0),
        0xffe2 => (0xA1, false, 0),
        0xffe3 => (0xA2, false, MOD_CTRL),
        0xffe4 => (0xA3, true, MOD_CTRL),
        0xffe9 | 0xffe7 => (0xA4, false, MOD_ALT),
        0xffea | 0xffe8 => (0xA5, true, MOD_ALT),
        0xffeb => (0x5B, true, MOD_WIN),
        0xffec => (0x5C, true, MOD_WIN),
        _ => return None,
    })
}

fn keysym_char(keysym: u32) -> Option<char> {
    match keysym {
        0x20..=0x7e | 0xa0..=0xff => char::from_u32(keysym),
        0x0100_0000..=0x0110_ffff => char::from_u32(keysym - 0x0100_0000),
        _ => None,
    }
}

impl Keyboard {
    pub fn new() -> Keyboard {
        Keyboard { held: Mutex::new(0) }
    }

    pub fn event(&self, keysym: u32, down: bool) -> bool {
        let up = if down { 0 } else { KEYEVENTF_KEYUP };
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((vk, ext, m)) = named(keysym) {
            if down {
                *held |= m;
            } else {
                *held &= !m;
            }
            return send(&[key(vk, 0, up | if ext { KEYEVENTF_EXTENDEDKEY } else { 0 })]);
        }
        let Some(c) = keysym_char(keysym) else { return false };
        if *held != 0 && c.is_ascii() {
            let vk = unsafe { VkKeyScanW(c as u16) };
            if vk != -1 {
                return send(&[key((vk & 0xff) as u16, 0, up)]);
            }
        }
        let mut units = [0u16; 2];
        let ev: Vec<Input> = c.encode_utf16(&mut units).iter().map(|u| key(0, *u, KEYEVENTF_UNICODE | up)).collect();
        send(&ev)
    }
}

// ---- the clipboard

fn open_clipboard() -> bool {
    for _ in 0..20 {
        if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

/// Grows with every change of the clipboard.
pub fn clipboard_sequence() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

/// The clipboard's text, when it holds text. A text of more than `max` UTF-16 units is an error and is not copied: a program
/// (a browser, a remote desktop) puts there as much as the other side sent it.
pub fn get_clipboard(max: usize) -> Result<Option<String>, String> {
    if !open_clipboard() {
        return Err(format!("OpenClipboard: error {}", last_error()));
    }
    let r = unsafe {
        let h = GetClipboardData(CF_UNICODETEXT);
        if h.is_null() {
            Ok(None)
        } else {
            let p = GlobalLock(h) as *const u16;
            if p.is_null() {
                Err(format!("GlobalLock: error {}", last_error()))
            } else {
                let s = text_of_block(p, GlobalSize(h) / 2, max);
                GlobalUnlock(h);
                s.map(Some).ok_or_else(|| format!("a text of more than {max} characters is not passed on"))
            }
        }
    };
    unsafe { CloseClipboard() };
    r
}

/// Puts `text` on the clipboard.
pub fn set_clipboard(text: &str) -> Result<(), String> {
    let w = wide(text);
    let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, w.len() * 2) };
    if h.is_null() {
        return Err("GlobalAlloc failed".into());
    }
    unsafe {
        let p = GlobalLock(h) as *mut u16;
        if p.is_null() {
            GlobalFree(h);
            return Err(format!("GlobalLock: error {}", last_error()));
        }
        std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
        GlobalUnlock(h);
    }
    if !open_clipboard() {
        unsafe { GlobalFree(h) };
        return Err(format!("OpenClipboard: error {}", last_error()));
    }
    let r = unsafe {
        EmptyClipboard();
        if SetClipboardData(CF_UNICODETEXT, h).is_null() {
            GlobalFree(h);
            Err(format!("SetClipboardData: error {}", last_error()))
        } else {
            Ok(())
        }
    };
    unsafe { CloseClipboard() };
    r
}
