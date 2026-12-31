// PREVIEW-ONLY: the update check and the updates of the window and its cores (src-tauri/src/updates.rs, job-q59c),
// answered with fake data, and the scenario that opens their dialogs the way a person does.
//
// Query parameters (with the others of preview/main.ts):
//   update=not_asked|checking|current|outdated|newer|unknown|off|busy  the window's state (default not_asked: nobody has
//                         pressed "Check for updates"; busy: an update runs and its dialog is hidden). checking answers
//                         with outdated after updlate=<ms> (default never)
//   updfound=current|outdated|newer|unknown|never  what a press on "Check for updates" finds (default current), after
//                         updlate=<ms> (default 60); updpress=1 presses it. A release that is known stays known when a
//                         repeat fails; updproblem=no_release: GitHub answers without one (default not_reached);
//                         updcorelate=<ms>: a core's status takes that long after a press
//   updmethod=installer|package|package_file|app_image|terminal|manual  how this window is updated (default package)
//   updelev=uac|polkit|sudo|none  what asks for rights (default: as the method's)
//   updblocked=appimage_not_writable|no_release_file|snap|manual  the window's update cannot start, for that reason
//   updmismatch=0|1|3     how many linked cores would stop matching (default 2); updlocal=0: the local core is not
//                         updated with the window; updknown=0|mixed: the release names no protocols, so none (or only
//                         the first) of them is known to stop linking, the others may
//   coreupd=current|outdated|mismatch|with_window|wizard|manual|package|unlinked|window  the status of the core in use
//                         (default: as the window's); unlinked: another version, its link refused, the command to copy;
//                         window: newer than the window's protocol, refused, the window's update is the fix
//   upddialog=confirm|loading|starting|downloading|installing|restarting|failed|blocked|command|wizard|tab|core-confirm|
//             done|toast-failed
//                         the dialogs: opened by a click on the status bar (or the core menu), then the plan confirmed
//                         and the progress events of that phase sent; failed: updfail=<code> (default
//                         update_download_failed), updcmd=1 with a command to run instead, upddetail=1 with the detail
//                         unfolded; toast-failed: the failure arrives while the dialog is hidden
//   updinstalled=1        the newest version is installed already, from outside the window: the restart is offered
//                         (upddialog=restart: its question; restart-waiting: confirmed, the window waits for its core;
//                         restart-closing: the window closes; restart-failed: refused with updfail, default
//                         update_not_needed)
//   upddialog=toast-restarting|restarting-over  the window's last words after a command in a terminal: a notification,
//                         or a dialog when another one (the command to copy) is open
//   updstart=fail|terminal  the window's answer to Update: refused with updfail, or a terminal command for a tab
//   notes=ready|old|long|empty|loading|offline|not_found|rate_limited|failed  "What's new?" (job-96h4) opened from the
//                         status bar: the notes in the current format, in the format before it, many of them, none; the
//                         read that never answers; a failure by its code. notescommits=1 unfolds the list of commits;
//                         notesopen=0 answers but leaves the dialog for the keyboard checks to open.
//                         TEMPORARY stand-in of the window's `release_notes` until its command lands.
import { emit as emitRaw } from '@tauri-apps/api/event'
import { nextTick } from 'vue'
import type { ReleaseNotes } from '../api'
import { releaseShown } from './fixtures'
import type { CorePart, InstallInfo, Mismatch, UpdatePlan, UpdateStatus } from '../updates'

const VERSION = '0.2.9'
const LATEST = releaseShown() ?? '0.3.0'
const RELEASE_PAGE = `https://github.com/PartnerIT-pl/partnerit/releases/tag/v${LATEST}`

// The notes of a release in the format of .claude/agents/release-notes-writer.md, and in the plain one before it.
const NOTES_CURRENT = `Cloud systems arrive in the window, with Azure resource groups as systems 🎉 Packages for Linux (rpm, deb, Arch, AppImage) and Windows.

**Update the cores on your jumphosts after the window: a core of 0.2.x does not link with this window.**

Link protocol: 7 (oldest accepted: 7)

## ✨ New
- **Azure systems**: add a resource group as a system and see its virtual machines as hosts, with their tags.
- **What's new?** in the status bar shows the notes of the version you run, straight from its GitHub release.
- **Several groups per system**: a system can belong to \`retail\` and \`warehouse\` at once.

## 🚀 Improved
- The picture of a desktop or a page tab is back in under 0.2 s when you switch back to it.
- **Connect** remembers the last way in per host, so a second connection is one key press.

## 🐛 Fixed
- An agent's terminal no longer loses its last lines below the status line in Claude Code.
- The password dialog of a VNC session kept the keyboard after it closed; it gives it back now.

## 🔒 Security
- The window refuses a link to a core whose certificate changed, and says which one. See https://github.com/PartnerIT-pl/partnerit/blob/main/README.md#protection-limits.

## ⚠️ Known issues
- On Wayland without XWayland the RDP view opens in a window of its own.

## 🧪 Tested
Window and server tests ran on Linux; the RDP tests on a Windows 11 virtual machine; Azure against a test subscription. The README changed. A security audit ran on the changes since v0.2.10.

<details><summary>Commits since v0.2.10</summary>

- Window: a terminal refitted while its agent starts gives the program its drawn size (dded52b)
- README: the pre-release version is v0.2.11 (e1c8751)
- Window: the view log times the first picture after an open or a show (763b415)
- Window: a desktop or page tab shown again shows its picture (be88315)
</details>`

const NOTES_OLD = `Direct connections from the workspace, and three new agent programs.

## New
- Connect to a host straight from the Systems list, without an agent.
- Codex, OpenCode and Pi start from the agent menu.

## Changed
- The status bar shows the work mode.

## Fixed
- A long host name no longer pushes the tab bar out of the window.

**Full Changelog**: https://github.com/PartnerIT-pl/partnerit/compare/v0.2.9...v0.2.10`

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
async function until(f: () => unknown, ms = 4000): Promise<void> {
  for (let i = 0; i < ms / 25 && !f(); i++) await sleep(25)
}
const click = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)?.click()

export function updatesPreview(q: URLSearchParams, activeCore: () => string | null) {
  let state = q.get('update') ?? 'not_asked'
  const found = q.get('updfound') ?? 'current'
  /** What the last check that answered found. */
  let known: string | null = ['not_asked', 'checking', 'unknown', 'off'].includes(state) ? null : state
  let pressed = false
  /** The version does not change with what a check finds. */
  const settled = state === 'not_asked' ? found : state
  const method = (q.get('updmethod') ?? 'package') as UpdateStatus['window']['method']
  const blocked = q.get('updblocked') as UpdateStatus['window']['blocked'] | null
  const ELEVATION: Record<string, 'uac' | 'polkit' | 'sudo' | undefined> = { installer: 'uac', package: 'polkit', package_file: 'polkit', terminal: 'sudo' }
  const elevation = q.get('updelev') === 'none' ? undefined : ((q.get('updelev') as 'uac' | 'polkit' | 'sudo' | null) ?? ELEVATION[method])
  const dialog = q.get('upddialog')
  let installed = q.get('updinstalled') === '1'
  const failCode = q.get('updfail') ?? 'update_download_failed'
  const COMMANDS: Record<string, string> = {
    terminal: 'sudo pacman -Syu',
    rpm: `sudo dnf upgrade --refresh partnerit-${LATEST} partnerit-core-${LATEST}`,
    deb: `sudo apt-get update && sudo apt-get install --only-upgrade partnerit=${LATEST} partnerit-core=${LATEST}`,
  }

  const install: InstallInfo = {
    kind: method === 'installer' ? (elevation === 'uac' ? 'windows_installer_machine' : 'windows_installer_user') : method === 'app_image' ? 'app_image' : method === 'terminal' ? 'arch' : blocked === 'snap' ? 'snap' : method === 'manual' ? 'manual' : 'rpm',
    os: method === 'installer' ? 'windows' : 'linux',
    arch: 'x86_64',
    path: method === 'installer' ? 'C:\\Program Files\\PartnerIT\\partnerit.exe' : blocked === 'snap' ? '/snap/partnerit/current/usr/bin/partnerit' : '/usr/bin/partnerit',
    repository: method === 'package',
    writable: blocked !== 'appimage_not_writable',
  }

  function status(check: UpdateStatus['check'] = state === 'not_asked' ? 'not_asked' : state === 'checking' ? 'checking' : state === 'unknown' ? 'failed' : state === 'off' ? 'off' : 'done'): UpdateStatus {
    const freshness = !known && check !== 'done' ? 'unknown' : known === 'current' ? 'current' : known === 'newer' ? 'newer' : 'outdated'
    const version = settled === 'newer' ? '0.3.1-dev' : settled === 'current' ? LATEST : VERSION
    return {
      check,
      problem: check === 'failed' ? ((q.get('updproblem') ?? 'not_reached') as UpdateStatus['problem']) : undefined,
      latest: known || check === 'done' ? LATEST : undefined,
      release_page: RELEASE_PAGE,
      window: {
        version,
        freshness,
        install,
        method: blocked === 'manual' ? 'manual' : method,
        elevation,
        can_update: freshness === 'outdated' && !blocked,
        blocked: freshness === 'outdated' && blocked ? blocked : undefined,
        command: method === 'terminal' ? COMMANDS.terminal : undefined,
      },
      busy: state === 'busy',
      ...(installed ? { restart: { version: LATEST } } : {}),
    }
  }
  const windowVersion = () => status().window.version

  const mismatching = (): Mismatch[] => {
    const n = Number(q.get('updmismatch') ?? 2)
    const all: Mismatch[] = [
      { core: 'wss:operator@jump.example.test:7443', transport: 'wss', name: 'Jumphost of the operations team', host: 'jump.example.test', version: VERSION, known: true },
      { core: 'ssh:deploy@build-01.example.test', transport: 'ssh', name: 'build-01', host: 'build-01.example.test', version: VERSION, known: true },
      { core: 'wss:User@win11.example.test:7443', transport: 'wss', name: 'Reception computer', host: 'win11.example.test', version: VERSION, known: true },
    ]
    const known = q.get('updknown')
    return all.slice(0, n).map((m, i) => (known === '0' || (known === 'mixed' && i > 0) ? { ...m, version: i ? '0.2.7' : m.version, known: false } : m))
  }

  /** As updates.rs answers while no release is known: no freshness, the window's version as the target, and an update of
   *  its own only for a core that does not link. */
  function corePart(core: string): CorePart {
    const p = releasePart(core)
    if (status().latest) return p
    const target = p.target && windowVersion()
    return { ...p, version: p.freshness === 'outdated' && p.method !== 'with_window' ? '0.2.8' : p.version, freshness: 'unknown', target, command: p.command?.replaceAll(LATEST, windowVersion()), can_update: p.can_update && p.matches_window === false }
  }

  function releasePart(core: string): CorePart {
    const local = core === 'local'
    const kind = q.get('coreupd') ?? (local ? 'with_window' : known === 'current' ? 'current' : known === 'outdated' || known === 'busy' ? 'outdated' : 'unknown')
    const window = windowVersion()
    const base: CorePart = { core, version: window, freshness: known === 'current' ? 'current' : 'unknown', matches_window: true, linked: true, method: 'terminal', can_update: false }
    const remote: InstallInfo = { kind: 'deb', os: 'linux', arch: 'x86_64', path: '/usr/bin/partnerit-core', repository: true, writable: false, package: 'partnerit-core' }
    switch (kind) {
      case 'current':
        return { ...base, version: LATEST, freshness: 'current' }
      case 'with_window':
        return { ...base, freshness: known === 'current' ? 'current' : known === 'outdated' || known === 'busy' ? 'outdated' : 'unknown', method: 'with_window' }
      case 'outdated':
        return { ...base, freshness: 'outdated', install: remote, target: LATEST, command: COMMANDS.deb, tab_core: core, elevation: 'sudo', can_update: true }
      case 'mismatch':
      case 'unlinked':
        return { ...base, version: '0.2.8', freshness: 'outdated', matches_window: false, linked: false, install: remote, target: window, command: COMMANDS.deb.replaceAll(LATEST, window), can_update: true, elevation: 'sudo' }
      case 'window':
        return { ...base, version: '0.4.0', freshness: 'newer', matches_window: false, linked: false, update: 'window', install: remote, can_update: false }
      case 'wizard':
        return { ...base, freshness: 'outdated', install: { ...remote, kind: 'user_local', package: undefined }, method: 'wizard', target: LATEST, can_update: true }
      case 'manual':
        return { ...base, freshness: 'outdated', install: { ...remote, kind: 'manual' }, method: 'manual', target: LATEST, can_update: false }
      case 'package':
        return { ...base, version: VERSION, freshness: 'outdated', install: { ...remote, kind: 'rpm' }, method: 'package', elevation: 'polkit', target: LATEST, can_update: true }
      default:
        return base
    }
  }

  const plan = (): UpdatePlan => ({
    from: windowVersion(),
    to: LATEST,
    method: blocked === 'manual' ? 'manual' : method,
    elevation,
    local_core_with_window: q.get('updlocal') !== '0' && method !== 'app_image',
    restarts: method !== 'manual',
    mismatching: mismatching(),
  })

  const progress = (p: Record<string, unknown>) => emitRaw('app-update-progress', { target: 'window', ...p })
  const failure = () => ({ phase: 'failed', code: failCode, detail: 'GET https://github.com/PartnerIT-pl/partnerit/releases/download/v0.3.0/partnerit-0.3.0-1.x86_64.rpm: connection reset by peer', command: q.get('updcmd') === '1' ? COMMANDS.rpm : undefined })

  return {
    handle(cmd: string, args: Record<string, unknown>): { value: unknown } | null {
      switch (cmd) {
        case 'update_status': {
          const s = status()
          const late = Number(q.get('updlate'))
          if (s.check === 'checking' && late) setTimeout(() => void emitRaw('app-update-status', { ...status('done'), window: { ...status('done').window, freshness: 'outdated', can_update: true } }), late)
          return { value: s }
        }
        case 'update_check': {
          state = 'checking'
          pressed = true
          void emitRaw('app-update-status', status())
          if (found === 'never') return { value: new Promise(() => {}) }
          return {
            value: sleep(Number(q.get('updlate') ?? 60)).then(() => {
              state = found
              if (found !== 'unknown') known = found
              void emitRaw('app-update-status', status())
              return status()
            }),
          }
        }
        case 'update_core_status':
          if (pressed && q.get('updcorelate')) return { value: sleep(Number(q.get('updcorelate'))).then(() => corePart(String(args.onCore))) }
          return { value: corePart(String(args.onCore)) }
        case 'update_window_plan':
          if (dialog === 'loading') return { value: new Promise(() => {}) }
          return { value: plan() }
        case 'update_window_start':
          if (dialog === 'starting') return { value: new Promise(() => {}) }
          if (q.get('updstart') === 'fail') return { value: Promise.reject({ code: failCode, data: { detail: 'pkexec: not found' } }) }
          if (method === 'terminal' || q.get('updstart') === 'terminal') return { value: { started: 'terminal', command: COMMANDS.terminal, tab_core: q.get('updstart') === 'terminal' ? undefined : 'local' } }
          return { value: { started: 'running' } }
        case 'update_window_restart':
          if (dialog === 'restart-failed') {
            const code = q.get('updfail') ?? 'update_not_needed'
            if (code === 'update_not_needed') installed = false
            return { value: Promise.reject({ code, data: null }) }
          }
          return { value: null }
        case 'release_notes': {
          const kind = q.get('notes') ?? 'ready'
          if (kind === 'loading') return { value: new Promise(() => {}) }
          if (['offline', 'not_found', 'rate_limited', 'failed'].includes(kind)) return { value: Promise.reject({ code: kind, data: null }) }
          const version = windowVersion()
          const body = kind === 'old' ? NOTES_OLD : kind === 'empty' ? '' : kind === 'long' ? NOTES_CURRENT.replace('## 🚀 Improved', `${Array.from({ length: 24 }, (_, i) => `- **Feature ${i + 1}**: a line of what it lets you do, about as long as a real one.`).join('\n')}\n\n## 🚀 Improved`) : NOTES_CURRENT
          const notes: ReleaseNotes = { version: `v${version}`, name: `PartnerIT v${version}`, body, url: `https://github.com/PartnerIT-pl/partnerit/releases/tag/v${version}`, publishedAt: '2026-12-22T14:05:00Z' }
          return { value: sleep(120).then(() => notes) }
        }
        case 'update_core_start':
          return { value: corePart(String(args.onCore)).method === 'package' ? { started: 'running' } : { started: 'terminal', command: COMMANDS.deb, tab_core: String(args.onCore) } }
        default:
          return null
      }
    },

    async scenario(): Promise<void> {
      if (q.get('notes') && q.get('notesopen') !== '0') {
        await until(() => document.querySelector('[data-testid=whats-new-entry]'))
        click('whats-new-entry')
        await until(() => document.querySelector('[data-testid=whats-new-dialog]:not([data-state=loading])') || q.get('notes') === 'loading')
        if (q.get('notescommits') === '1') document.querySelector<HTMLDetailsElement>('[data-testid=whats-new-commits]')?.setAttribute('open', '')
        await sleep(100)
        return
      }
      if (q.get('updpress') === '1') {
        await until(() => document.querySelector('[data-testid=update-check]'))
        click('update-check')
        await until(() => found === 'never' || status().check !== 'checking')
        await sleep(150)
      }
      if (!dialog) return
      await until(() => document.querySelector('[data-testid=update-window]') || document.querySelector('[data-testid=core-link-failed]'))
      await sleep(150)
      const core = activeCore()
      if (dialog === 'command' || dialog === 'wizard' || dialog === 'tab' || dialog === 'core-confirm' || dialog === 'done') {
        // The core menu's item, as a person reaches it; the failed-link screen has a button of its own.
        if (document.querySelector('[data-testid=core-failed-update-core]')) click('core-failed-update-core')
        else {
          await until(() => core && document.querySelector('[data-testid=update-core]'))
          click('core-indicator')
          await until(() => document.querySelector('[data-testid=core-menu-update]'))
          click('core-menu-update')
        }
        await until(() => document.querySelector('[data-testid=update-command-dialog], [data-testid=update-wizard-dialog], [data-testid=update-dialog]') || document.querySelector('[data-testid=toast-update-tab]'))
        if (dialog === 'done') {
          click('update-ok')
          await until(() => document.querySelector('[data-testid=update-dialog][data-step=running]'))
          await progress({ target: 'local_core', phase: 'installing' })
          await sleep(50)
          await progress({ target: 'local_core', phase: 'done' })
          await until(() => document.querySelector('[data-testid=update-dialog][data-step=done]'))
        }
        return
      }
      if (dialog === 'toast-restarting') {
        await progress({ phase: 'restarting' })
        await until(() => document.querySelector('[data-testid=toast-update-restarting]'))
        return
      }
      if (dialog.startsWith('restart-') || dialog === 'restart') {
        click('update-window')
        await until(() => document.querySelector('[data-testid=update-dialog][data-step=restart]'))
        if (dialog === 'restart') return
        click('update-restart-ok')
        await until(() => document.querySelector('[data-testid=update-dialog]:not([data-step=restart])'))
        if (dialog === 'restart-closing') await progress({ phase: 'restarting' })
        await sleep(100)
        return
      }
      if (document.querySelector('[data-testid=core-failed-update-window]')) click('core-failed-update-window')
      else click('update-window')
      if (dialog === 'blocked' || dialog === 'loading') {
        await until(() => document.querySelector('[data-testid=update-dialog]'))
        if (q.get('updagain') === '1') {
          click('update-check-first')
          await until(() => document.querySelector('[data-testid=toast-update-check]'))
          await sleep(150)
        }
        return
      }
      await until(() => document.querySelector('[data-testid=update-dialog][data-step=confirm]'))
      if (dialog === 'confirm') return
      click('update-ok')
      // A small window at a large text: the button first shows the rest of the confirmation, a page at a press.
      for (let i = 0; i < 20 && document.querySelector('[data-testid=update-dialog][data-step=confirm]'); i++) {
        await sleep(200)
        click('update-ok')
      }
      if (dialog === 'restarting-over') {
        await until(() => document.querySelector('[data-testid=update-command-dialog]'))
        await progress({ phase: 'restarting' })
        await until(() => document.querySelector('[data-testid=update-dialog][data-step=restarting]'))
        return
      }
      if (dialog === 'tab-window') return void (await until(() => document.querySelector('[data-testid=toast-update-tab]')))
      if (dialog === 'starting' || q.get('updstart')) return
      await until(() => document.querySelector('[data-testid=update-dialog][data-step=running]'))
      await nextTick()
      if (dialog === 'downloading') await progress({ phase: 'downloading', file: `partnerit-${LATEST}-1.x86_64.rpm`, bytes: 31_457_280, total: 74_502_144 })
      if (dialog === 'installing') await progress({ phase: 'installing' })
      if (dialog === 'restarting') await progress({ phase: 'restarting' })
      if (dialog === 'failed') {
        await progress(failure())
        await until(() => document.querySelector('[data-testid=update-failure]'))
        if (q.get('upddetail') === '1') document.querySelector<HTMLDetailsElement>('[data-testid=update-details]')?.setAttribute('open', '')
      }
      if (dialog === 'toast-failed') {
        click('update-hide')
        await sleep(100)
        await progress(failure())
        await until(() => document.querySelector('[data-testid=toast-update-failed]'))
      }
      await sleep(100)
    },
  }
}
