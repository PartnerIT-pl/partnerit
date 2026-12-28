// One attempt to connect from a Connect dialog (ConnectDialog.vue for a recorded host, ConnectAddressDialog.vue for a
// typed address), so both behave alike:
//   - SSH goes on in a terminal's tab: the dialog closes at once, the tab shows the login and its question, and the way
//     back opens the dialog again with what was typed (workspace.ts `openPersonTerminal`, TerminalPanel.vue);
//   - RDP, VNC, web and a console have nothing to show until they are connected: the dialog shows the attempt (ConnectProgress.vue)
//     in the place of the form, steps aside for its question (`questionCovers`), and either opens the tab or comes back to
//     the form, which kept its values. What the person stopped themselves (Cancel, or No to a question) is no error.
import { nextTick, onBeforeUnmount, ref, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApiError, type ConsoleOpen } from './api'
import { isStaleEntry } from './access-confirm'
import { attemptEnded, cancelAttempt, connectPressed, endAttempt, followAttempt, startAttempt, type ConnectAttempt } from './connect-attempt'
import { connectError } from './connect-errors'
import { otherWay, type SignInWay } from './entra-rules'
import { dialogVoice, formBack } from './dialog-voice'
import { notify } from './notify'
import { showView } from './panels'
import { showFirst } from './scroll-ends'
import { whenUncovered } from './question-turn'
import { personApi, type RdpOpen, type SshOpen, type VncOpen, type WebOpen } from './person-sessions'
import { accountOf, groupCommand } from './serial-line'
import { errorText } from './text'
import { wayProblem, type RowTunnel } from './web-ways'
import { openDesktopTab, openPersonTerminal, openPersonView } from './workspace'

export type ConnectRequest = {
  /** What the person connects to, as the dialog's title names it. */
  host: string
  /** The address as it goes out, shown while the attempt runs. */
  target: string
  core: string | null
  /** A web panel's tunnel, said while the attempt runs (web-ways.ts). */
  tunnel?: RowTunnel | null
} & ({ kind: 'ssh'; open: SshOpen } | { kind: 'rdp'; open: RdpOpen } | { kind: 'vnc'; open: VncOpen } | { kind: 'web'; open: WebOpen } | { kind: 'console'; open: ConsoleOpen })

/** Gives the form's field the keyboard and, in a small window, scrolls so that the error above it is read from its start; the
 *  first letter typed brings the field into view again. */
export function focusWithProblem(selector: string): void {
  const field = document.querySelector<HTMLElement>(selector)
  field?.focus({ preventScroll: true })
  field?.scrollIntoView({ block: 'nearest' })
  const said = document.querySelector<HTMLElement>('[data-testid=connect-problem]')
  if (said) showFirst(said)
}

/**
 * `close`: closes the dialog; `back`: opens it again with its present values; `returned`: the form is shown again after an
 * attempt (the dialog gives it the keyboard). `recorded`: the dialog connects by a way in of the registry, which has no
 * field for the SSH server of a VNC connection: what needs one is done by editing the way in (`needsEdit`). `reread`: reads
 * the ways in again when the core says that the one shown changed, so the form shows what it is now.
 */
export function useConnectRun(dialog: { close: () => void; back: () => () => void; returned: () => void; recorded?: boolean; reread?: () => Promise<void> }) {
  const { t, te } = useI18n()
  const problem = ref<string | null>(null)
  /** A command the person runs in their own terminal to fix the problem (a login that expired), shown to copy. */
  const problemCommand = ref<string | null>(null)
  /** The way out of the problem is to edit the recorded way in. */
  const needsEdit = ref(false)
  /** The server takes only the other way to sign in: the form offers it. */
  const offer = ref<SignInWay | null>(null)
  const request = shallowRef<ConnectRequest | null>(null)
  const attempt = ref<ConnectAttempt | null>(null)
  /** Cancel could not be delivered: the attempt goes on. */
  const stuck = ref<string | null>(null)
  /** What the dialog says to a screen reader: the text of its own live region, which both dialogs keep outside the form. */
  const spoken = ref('')
  const say = dialogVoice((text) => (spoken.value = text))
  let gone = false
  onBeforeUnmount(() => (gone = true))

  /** Waits until the attempt is over; the name of the session to show, or null when there is none. */
  async function connected(r: ConnectRequest, a: ConnectAttempt): Promise<{ session: string; clear: boolean } | null> {
    if (r.kind === 'rdp') return { session: (await personApi.rdpOpen({ ...r.open, attempt: a.id }, r.core)).session, clear: false }
    if (r.kind === 'vnc') {
      const o = await personApi.vncOpen({ ...r.open, attempt: a.id }, r.core)
      return { session: o.session, clear: !o.encrypted && !o.route.startsWith('direct (loopback)') }
    }
    // The tab fits the terminal to itself as it opens.
    if (r.kind === 'console') return { session: (await api.consoleOpen({ ...r.open, attempt: a.id }, 80, 24, r.core)).session, clear: false }
    if (r.kind !== 'web') return null
    const o = await personApi.webOpen({ ...r.open, attempt: a.id }, r.core)
    a.session = o.session
    followAttempt(a)
    await attemptEnded(a)
    if (a.outcome !== 'connected') return null
    if (!a.declined) return { session: o.session, clear: false }
    // The certificate was refused: the session holds nothing but the browser's error page.
    await api.webSessionDisconnect(o.session, r.core).catch(() => {})
    return null
  }

  /** The command that lets the core's account use a serial port it was refused. */
  async function groupHelp(err: ApiError, on: string | null): Promise<string | null> {
    const d = (err.data ?? {}) as { kind?: string; group?: string }
    if (d.kind !== 'serial_port_denied') return null
    const label = await api.serialPorts(on).then((p) => p.core, () => null)
    return groupCommand(d.group ?? null, accountOf(label))
  }

  async function run(r: ConnectRequest): Promise<void> {
    connectPressed()
    problem.value = null
    problemCommand.value = null
    needsEdit.value = false
    offer.value = null
    if (r.kind === 'ssh') {
      openPersonTerminal(r.open, r.host, r.core, dialog.back())
      showView(null)
      dialog.close()
      return
    }
    const a = startAttempt(r.kind, r.core, r.target)
    attempt.value = a
    request.value = r
    stuck.value = null
    let opened: { session: string; clear: boolean } | null = null
    try {
      opened = await connected(r, a)
      if (!opened && !a.cancelling && !a.declined) problem.value = t('connect.run.ended', { target: r.target })
    } catch (e) {
      const err = asApiError(e)
      const kind = (err.data as { kind?: string } | undefined)?.kind
      if (kind !== 'cancelled' && !a.cancelling && !a.declined) {
        // Before the message: the form's fields follow the way in, and a new one clears the message of the old.
        if (dialog.reread && isStaleEntry(kind)) await dialog.reread()
        // A web panel's tunnel failed: words for the way the person chose (web-ways.ts), else the error's own.
        const way = r.kind === 'web' ? wayProblem(t, te, err, r.tunnel ?? null, r.open) : null
        const known = dialog.recorded && r.kind === 'vnc' ? connectError(String((err.data as { detail?: string } | undefined)?.detail ?? '')) : null
        needsEdit.value = known?.key === 'foreignListener'
        problem.value = known && needsEdit.value ? t('connect.dialog.foreignListener', known.named) : (way?.text ?? errorText(t, te, err))
        offer.value = r.kind === 'rdp' ? otherWay(kind) : null
        problemCommand.value = way?.command ?? (r.kind === 'console' ? await groupHelp(err, r.core) : null)
      } else if (r.kind === 'rdp' && r.open.entra && !a.cancelling && !a.declined) {
        // The core ends a sign-in nobody finished as a cancel.
        problem.value = t('rdp.entra.timeUp')
      }
    } finally {
      endAttempt(a)
    }
    if (gone) return
    if (opened) {
      if (r.kind === 'console') openPersonView(opened.session, r.host, r.core, 'console')
      else openDesktopTab(opened.session, r.kind, r.core)
      // The core chose the route: a direct connection that is not loopback crosses the network in the clear, said again
      // after the dialog's warning, since the person may not have read it.
      if (opened.clear)
        notify({ key: `vnc-clear-${opened.session}`, tone: 'warning', icon: 'alert', title: t('connect.vncClear.title', { name: opened.session }), text: t('connect.vncClear.text'), testid: 'toast-vnc-clear' })
      // The new tab is where the person goes: a view over the tabs steps aside.
      showView(null)
      dialog.close()
      return
    }
    attempt.value = null
    formBack({ uncovered: whenUncovered, returned: dialog.returned, say, stopped: problem.value ? null : t('connect.run.stopped', { target: r.target }) })
  }

  /** Stops the attempt; `run` then brings the form back, or opens the tab when it had connected just before. */
  async function stop(): Promise<void> {
    const a = attempt.value
    if (!a || a.cancelling) return
    stuck.value = null
    try {
      await cancelAttempt(a)
    } catch (e) {
      stuck.value = t('connect.run.notStopped', { detail: errorText(t, te, asApiError(e)) })
    }
  }

  /** Escape and Cancel: while an attempt runs they stop it, and the form comes back. */
  function dismiss(): void {
    if (attempt.value) void stop()
    else dialog.close()
  }

  /**
   * The browser closed the dialog without a cancel the page could stop (Chromium on a second Escape in a row). The
   * attempt does not go on out of sight: it is stopped, and the form opens again.
   */
  function dismissed(): void {
    const again = attempt.value ? dialog.back() : null
    if (attempt.value) void stop()
    dialog.close()
    if (again) void nextTick(again)
  }

  return { problem, problemCommand, needsEdit, offer, request, attempt, stuck, spoken, say, run, stop, dismiss, dismissed }
}
