//! Keeps the first size of the window inside the work area of its screen (the screen without the taskbar).
//!
//! Windows places a new window where it likes and does not shrink it, so on a 1280x800 screen the window of
//! `tauri.conf.json` (1200x800 and its title bar) had its status bar under the taskbar. Window managers on Linux do this
//! themselves, and on Wayland a window does not know its own position.

/// A rectangle in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    x: i32,
    y: i32,
    w: u32,
    h: u32,
}

/// Where the outer frame goes so that it lies in `work`: first moved, and made smaller only when it is larger.
fn fitted(outer: Rect, work: Rect) -> Rect {
    let (w, h) = (outer.w.min(work.w), outer.h.min(work.h));
    let place = |at: i32, size: u32, from: i32, room: u32| at.min(from.saturating_add_unsigned(room - size)).max(from);
    Rect { x: place(outer.x, w, work.x, work.w), y: place(outer.y, h, work.y, work.h), w, h }
}

/// Moves and shrinks the window when it does not fit. A value that cannot be read leaves the window as it is.
#[cfg(not(target_os = "linux"))]
pub fn fit(window: &tauri::WebviewWindow) {
    let (Ok(Some(monitor)), Ok(at), Ok(outer), Ok(inner)) = (window.current_monitor(), window.outer_position(), window.outer_size(), window.inner_size()) else { return };
    let area = monitor.work_area();
    let work = Rect { x: area.position.x, y: area.position.y, w: area.size.width, h: area.size.height };
    let now = Rect { x: at.x, y: at.y, w: outer.width, h: outer.height };
    let to = fitted(now, work);
    if work.w == 0 || work.h == 0 || to == now {
        return;
    }
    if (to.w, to.h) != (now.w, now.h) {
        // `set_size` takes the size without the frame.
        let _ = window.set_size(tauri::PhysicalSize::new(inner.width.saturating_sub(now.w - to.w), inner.height.saturating_sub(now.h - to.h)));
    }
    let _ = window.set_position(tauri::PhysicalPosition::new(to.x, to.y));
}

#[cfg(test)]
mod tests {
    use super::{fitted, Rect};

    const WORK: Rect = Rect { x: 0, y: 0, w: 1280, h: 752 };

    #[test]
    fn a_window_taller_than_the_work_area_is_shrunk_into_it() {
        assert_eq!(fitted(Rect { x: 26, y: 31, w: 1216, h: 839 }, WORK), Rect { x: 26, y: 0, w: 1216, h: 752 });
    }

    #[test]
    fn a_window_that_only_hangs_over_is_moved() {
        assert_eq!(fitted(Rect { x: 200, y: 100, w: 1200, h: 700 }, WORK), Rect { x: 80, y: 52, w: 1200, h: 700 });
    }

    #[test]
    fn a_window_inside_stays_also_on_a_screen_left_of_the_first() {
        let inside = Rect { x: -1800, y: 60, w: 1200, h: 800 };
        assert_eq!(fitted(inside, Rect { x: -1920, y: 0, w: 1920, h: 1040 }), inside);
    }
}
