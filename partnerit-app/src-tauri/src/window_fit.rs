//! Keeps the first size of the window inside the work area of its screen (the screen without the taskbar).
//!
//! Windows places a new window where it likes and does not shrink it, so on a 1280x800 screen the window of
//! `tauri.conf.json` (1200x800 and its title bar) had its status bar under the taskbar. Window managers on Linux do this
//! themselves, and on Wayland a window does not know its own position.
//!
//! A window opened for a tab (`tab_windows.rs`) is placed by the application on every system that allows it, so it uses
//! [`screen_of`] and [`fitted`] on Linux too.

/// A rectangle in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn holds(&self, (x, y): (i32, i32)) -> bool {
        self.distance((x, y)) == 0
    }

    /// How far a point is from the rectangle, squared; 0 inside it.
    fn distance(&self, (x, y): (i32, i32)) -> i64 {
        let off = |at: i32, from: i32, size: u32| {
            let (at, from, to) = (i64::from(at), i64::from(from), i64::from(from) + i64::from(size) - 1);
            (from - at).max(at - to).max(0)
        };
        let (dx, dy) = (off(x, self.x, self.w), off(y, self.y, self.h));
        dx * dx + dy * dy
    }
}

/// The screen a point is on, or the nearest one: its work area and scale. A screen without a size is not one.
pub fn screen_of(at: (i32, i32), screens: &[(Rect, f64)]) -> Option<(Rect, f64)> {
    screens.iter().filter(|(r, _)| r.w > 0 && r.h > 0).min_by_key(|(r, _)| r.distance(at)).copied()
}

/// Where the outer frame goes so that it lies in `work`: first moved, and made smaller only when it is larger.
pub fn fitted(outer: Rect, work: Rect) -> Rect {
    let (w, h) = (outer.w.min(work.w), outer.h.min(work.h));
    let place = |at: i32, size: u32, from: i32, room: u32| at.min(from.saturating_add_unsigned(room - size)).max(from);
    Rect { x: place(outer.x, w, work.x, work.w), y: place(outer.y, h, work.y, work.h), w, h }
}

/// Moves and shrinks the window when it does not fit. A value that cannot be read leaves the window as it is.
#[cfg(not(target_os = "linux"))]
pub fn fit<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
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
    use super::{fitted, screen_of, Rect};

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

    #[test]
    fn a_point_is_on_its_screen_or_on_the_nearest_one() {
        let (left, right) = ((Rect { x: -1920, y: 0, w: 1920, h: 1040 }, 1.0), (Rect { x: 0, y: 0, w: 2560, h: 1400 }, 1.5));
        let both = [left, right];
        assert_eq!(screen_of((-5, 10), &both), Some(left));
        assert_eq!(screen_of((0, 10), &both), Some(right), "the edge belongs to one screen");
        assert_eq!(screen_of((3000, 700), &both), Some(right), "past the last screen");
        assert_eq!(screen_of((-100, 1060), &both), Some(left), "over the taskbar");
        assert_eq!(screen_of((0, 0), &[(Rect { x: 0, y: 0, w: 0, h: 0 }, 1.0)]), None);
        assert_eq!(screen_of((0, 0), &[]), None);
    }
}
