//! The keyboard focus of a program started on the desktop (job-4e9f). Windows does not let the window of a program that
//! a background process started come to the front, and the core is one: the window appears, and what is typed next goes
//! to what had the keyboard before (measured: the taskbar). So the windows there are before the start are noted
//! ([`Awaited`]), and the first new one gets the keyboard ([`Awaited::settled`]).
//!
//! The new window is found by its absence before the start, not by its process: packaged programs (Notepad, Paint) are
//! started by a system process, not by the terminal's shell.

use super::ffi::*;
use super::input;
use std::collections::HashSet;

/// The shell's own windows: the taskbar, the desktop, the Start menu and the search.
const SHELL_CLASSES: &[&str] = &["Shell_TrayWnd", "Shell_SecondaryTrayWnd", "Progman", "WorkerW", "Windows.UI.Core.CoreWindow", "XamlExplorerHostIslandWindow"];

/// Whether a person would call it a program's window: shown, of some size, able to have the keyboard, not the shell's.
fn is_program_window(h: Handle) -> bool {
    // SAFETY: plain system calls; a window that is gone makes them fail, which counts as "no".
    unsafe {
        let mut r = [0i32; 4];
        if IsWindowVisible(h) == 0 || GetWindowRect(h, r.as_mut_ptr()) == 0 || r[2] - r[0] < 2 || r[3] - r[1] < 2 {
            return false;
        }
        if GetWindowLongPtrW(h, GWL_EXSTYLE) as u32 & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE) != 0 {
            return false;
        }
        // A packaged program's frame is there, but not drawn, while the program loads.
        let mut cloaked = 0u32;
        if DwmGetWindowAttribute(h, DWMWA_CLOAKED, (&raw mut cloaked).cast(), 4) == 0 && cloaked != 0 {
            return false;
        }
        let mut class = [0u16; 128];
        GetClassNameW(h, class.as_mut_ptr(), class.len() as i32);
        let class = from_wide(class.as_ptr());
        !SHELL_CLASSES.contains(&class.as_str())
    }
}

/// The program windows of the desktop, the topmost first.
fn program_windows() -> Vec<isize> {
    unsafe extern "system" fn each(h: Handle, all: isize) -> Bool {
        // SAFETY: `all` is the vector below, alive for the whole enumeration.
        unsafe { (*(all as *mut Vec<isize>)).push(h as isize) };
        1
    }
    let mut all: Vec<isize> = Vec::new();
    // SAFETY: the callback only uses the vector given here.
    unsafe { EnumWindows(each, &raw mut all as isize) };
    all.retain(|h| is_program_window(*h as Handle));
    all
}

fn foreground() -> isize {
    unsafe { GetForegroundWindow() as isize }
}

/// Gives `h` the keyboard. Windows allows it to the process that made the last input, so an empty mouse event goes first:
/// it moves nothing and presses nothing.
fn bring_to_front(h: isize) -> bool {
    input::nothing();
    unsafe { SetForegroundWindow(h as Handle) };
    foreground() == h
}

/// A program that was started and whose window has not had the keyboard yet.
pub struct Awaited {
    before: HashSet<isize>,
    front: isize,
    /// The presses of a mouse button at the start ([`super::WinDesk`]): after one more, the one who pressed it chose.
    presses: u64,
}

impl Awaited {
    /// Call it before the program starts.
    pub fn start(presses: u64) -> Awaited {
        Awaited { before: program_windows().into_iter().collect(), front: foreground(), presses }
    }

    /// Looks for the program's window and gives it the keyboard. True when the keyboard is where it should be: in the new
    /// window, in a window of a program that ran already and came to the front by itself (the start only told it to open
    /// something), or where a click has put it since.
    pub fn settled(&self, presses: u64) -> bool {
        if presses != self.presses {
            return true;
        }
        let front = foreground();
        let now = program_windows();
        if front != self.front && now.contains(&front) {
            return true;
        }
        now.into_iter().find(|h| !self.before.contains(h)).is_some_and(bring_to_front)
    }
}
