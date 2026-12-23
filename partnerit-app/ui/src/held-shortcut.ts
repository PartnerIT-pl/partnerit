// A shortcut of the window runs once per press (job-2d9w). While its key is held, the repeats are the window's too: nothing
// of them reaches the program in the terminal or on the desktop, or the field that has the keyboard by then, also when Ctrl
// and Shift are let go first. Used by the main window (keyboard.ts) and by the separate window of a display session
// (DisplayWindow.vue), which has its own page.

type Key = Pick<KeyboardEvent, 'code' | 'repeat' | 'preventDefault' | 'stopPropagation'>

function take(e: Key): void {
  e.preventDefault()
  // Before the terminal or the desktop sees it: the shortcut is the window's, not the program's.
  e.stopPropagation()
}

/** The memory of one page's keydown handler: the key of the shortcut that ran last, until another key is pressed. */
export function heldShortcut() {
  let held: string | null = null
  return {
    /** A repeat, which never runs a shortcut: taken when it is the shortcut's own. Any other key press is a new one. */
    repeated(e: Key): boolean {
      if (e.repeat) {
        if (held !== null && e.code === held) take(e)
        return true
      }
      held = null
      return false
    },
    /** The press runs a shortcut: it is taken, and so are its repeats. */
    ran(e: Key): void {
      take(e)
      held = e.code
    },
  }
}
