// A check of a computer in the core wizard that can be stopped (job-37qq): the quiet one of CoreRegister.vue, and the logins
// and sign-ins of CoreInstall.vue (`core_install_probe`, `core_install_probe_rdp`). A computer that does not answer keeps
// such a check for minutes, so Cancel, Back, Escape and closing the dialog end it at once: the window is told
// (`core_install_probe_cancel`), the page goes on without waiting for it, and whatever the old check still answers is
// not used. A question it asked goes from the screen with it; the window withdraws it too.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { asApiError, installApi } from './api'
import { services } from './services'
import { sshLink } from './ssh-link'

/** A second press meant for the check (a double click, a held Escape) closes nothing after it. */
const SAME_PRESS_MS = 500

export function useInstallCheck() {
  const running = ref(false)
  let current: { attempt: string; host: string; end: () => void } | null = null
  let stoppedAt = -Infinity

  /** Makes a check; null when it was stopped. `late`: an answer that came after that, for what it may have kept open. */
  function make<T>(host: string, ask: (attempt: string) => Promise<T>, late: (answer: T) => void): Promise<T | null> {
    stop()
    return new Promise<T | null>((resolve, reject) => {
      const mine = { attempt: crypto.randomUUID(), host, end: () => resolve(null) }
      current = mine
      running.value = true
      const over = () => {
        if (current !== mine) return false
        current = null
        running.value = false
        return true
      }
      ask(mine.attempt).then(
        (answer) => (over() ? resolve(answer) : late(answer)),
        (e) => {
          if (over()) asApiError(e).code === 'install_probe_cancelled' ? resolve(null) : reject(e)
        },
      )
    })
  }

  /** Stops the check. True when there was one, also when this press belongs to the one that has just stopped it. */
  function stop(): boolean {
    const c = current
    if (!c) return performance.now() - stoppedAt < SAME_PRESS_MS
    current = null
    running.value = false
    stoppedAt = performance.now()
    sshLink.questions = sshLink.questions.filter((q) => q.core !== `install:${c.host}`)
    services.rdpPrompts = services.rdpPrompts.filter((q) => q.core !== `install:rdp:${c.host}`)
    void installApi.probeCancel(c.attempt).catch(() => undefined)
    c.end()
    return true
  }

  onMounted(() => window.addEventListener('pagehide', stop))
  onBeforeUnmount(() => {
    window.removeEventListener('pagehide', stop)
    stop()
  })
  return { running, make, stop }
}

/**
 * Something starts to run: the line that says what comes into view, in the middle, because in a small window the docked
 * buttons cover the lower edge (one row of them or two). The keyboard, when it was on a button that is disabled meanwhile,
 * waits on that line.
 */
export function showRunning(line: HTMLElement | null): void {
  line?.scrollIntoView({ block: 'center' })
  const at = document.activeElement
  if (!at || at === document.body || (at as HTMLButtonElement).disabled) line?.focus({ preventScroll: true })
}
