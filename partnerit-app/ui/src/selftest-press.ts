// The self-test presses a button that approves something as a person can: once it takes the press (settle.ts).
export async function approve(button: HTMLElement | null | undefined): Promise<void> {
  if (!button) throw new Error('no button to approve with')
  const end = performance.now() + 5000
  while (button.getAttribute('aria-disabled') === 'true') {
    if (!button.isConnected) throw new Error(`${button.dataset.testid} left before it took a press`)
    if (performance.now() > end) throw new Error(`${button.dataset.testid} never took a press`)
    await new Promise((r) => setTimeout(r, 50))
  }
  button.click()
}
