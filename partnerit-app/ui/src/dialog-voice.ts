// What a modal dialog says to a screen reader itself. The page's own live regions are inert under it, and an announcement
// (notify.ts) waits until it closes, so a dialog that stays open has a region of its own, there from the start. No
// imports, so a script can run it (scripts/check-dialog-voice.mjs).

/** Says a text through the region `put` fills. The text goes first, so the same words said twice are a change. */
export function dialogVoice(put: (text: string) => void, later: (fn: () => void) => void = (fn) => void setTimeout(fn, 60)): (text: string) => void {
  return (text) => {
    put('')
    later(() => put(text))
  }
}

/** The form of a Connect dialog comes back after an attempt: once no question covers the dialog, the form takes the
 *  keyboard, and an attempt the person stopped is said (`stopped`; an error has its own alert). */
export function formBack(io: { uncovered: (then: () => void) => void; returned: () => void; say: (text: string) => void; stopped: string | null }): void {
  io.uncovered(() => {
    io.returned()
    if (io.stopped) io.say(io.stopped)
  })
}
