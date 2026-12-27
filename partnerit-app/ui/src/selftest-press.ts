import { regionOf } from './reached'

/** What `approve` had to do before a button approved: one entry for each press on "Show the rest", with what was cut. */
export const restShown: string[] = []

// The self-test presses a button that approves something as a person can: it first shows the rest of a question that does not
// fit (reached.ts), and presses once the button takes the press (settle.ts).
// `refused`: the button stands for "not yet" (a name still has to be typed) and is pressed all the same, to be told why.
export async function approve(button: HTMLElement | null | undefined, refused = false): Promise<void> {
  if (!button) throw new Error('no button to approve with')
  const start = performance.now()
  const end = start + 8000
  let shows = 0
  for (;;) {
    if (!button.isConnected) throw new Error(`${button.dataset.testid} left before it took a press`)
    if (performance.now() > end) throw new Error(`${button.dataset.testid} never took a press (${restShown.slice(-shows).join('; ')})`)
    // A question that has just come may still find its place: only what stays cut is shown with a press.
    if (button.dataset.step === 'show' && performance.now() - start > 600) {
      const r = regionOf(button)
      restShown.push(`${button.dataset.testid}: ${r?.className} ${r?.clientHeight} of ${r?.scrollHeight} px in ${window.innerWidth}x${window.innerHeight}`)
      if (++shows > 12) throw new Error(`${button.dataset.testid} asks for the rest without an end (${restShown.slice(-3).join('; ')})`)
      button.click()
    } else if (button.dataset.step !== 'show' && (refused || button.getAttribute('aria-disabled') !== 'true')) break
    await new Promise((r) => setTimeout(r, 50))
  }
  button.click()
}
