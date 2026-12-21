// PREVIEW-ONLY: the update check and the updates of the window and its cores (src-tauri/src/updates.rs, job-q59c),
// answered with fake data, and the scenario that opens their dialogs the way a person does.
//
// Query parameters (with the others of preview/main.ts):
//   update=checking|current|outdated|newer|unknown|off|busy  the window's state (default current; busy: an update runs
//                         and its dialog is hidden). checking answers with outdated after updlate=<ms> (default never)
//   updmethod=installer|package|package_file|app_image|terminal|manual  how this window is updated (default package)
//   updelev=uac|polkit|sudo|none  what asks for rights (default: as the method's)
//   updblocked=appimage_not_writable|no_release_file|manual  the window's update cannot start, for that reason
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
//   updstart=fail|terminal  the window's answer to Update: refused with updfail, or a terminal command for a tab
import { emit as emitRaw } from '@tauri-apps/api/event'
import { nextTick } from 'vue'
import type { CorePart, InstallInfo, Mismatch, UpdatePlan, UpdateStatus } from '../updates'

const VERSION = '0.2.9'
const LATEST = '0.3.0'
const RELEASE_PAGE = `https://github.com/PartnerIT-pl/partnerit/releases/tag/v${LATEST}`

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
async function until(f: () => unknown, ms = 4000): Promise<void> {
  for (let i = 0; i < ms / 25 && !f(); i++) await sleep(25)
}
const click = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)?.click()

export function updatesPreview(q: URLSearchParams, activeCore: () => string | null) {
  const state = q.get('update') ?? 'current'
  const method = (q.get('updmethod') ?? 'package') as UpdateStatus['window']['method']
  const blocked = q.get('updblocked') as UpdateStatus['window']['blocked'] | null
  const ELEVATION: Record<string, 'uac' | 'polkit' | 'sudo' | undefined> = { installer: 'uac', package: 'polkit', package_file: 'polkit', terminal: 'sudo' }
  const elevation = q.get('updelev') === 'none' ? undefined : ((q.get('updelev') as 'uac' | 'polkit' | 'sudo' | null) ?? ELEVATION[method])
  const dialog = q.get('upddialog')
  const failCode = q.get('updfail') ?? 'update_download_failed'
  const COMMANDS: Record<string, string> = {
    terminal: 'sudo pacman -Syu',
    rpm: `sudo dnf upgrade --refresh partnerit-${LATEST} partnerit-core-${LATEST}`,
    deb: `sudo apt-get update && sudo apt-get install --only-upgrade partnerit=${LATEST} partnerit-core=${LATEST}`,
  }

  const install: InstallInfo = {
    kind: method === 'installer' ? (elevation === 'uac' ? 'windows_installer_machine' : 'windows_installer_user') : method === 'app_image' ? 'app_image' : method === 'terminal' ? 'arch' : method === 'manual' ? 'manual' : 'rpm',
    os: method === 'installer' ? 'windows' : 'linux',
    arch: 'x86_64',
    path: method === 'installer' ? 'C:\\Program Files\\PartnerIT\\partnerit.exe' : '/usr/bin/partnerit',
    repository: method === 'package',
    writable: blocked !== 'appimage_not_writable',
  }

  function status(check: UpdateStatus['check'] = state === 'checking' ? 'checking' : state === 'unknown' ? 'failed' : state === 'off' ? 'off' : 'done'): UpdateStatus {
    const freshness = check !== 'done' ? 'unknown' : state === 'current' ? 'current' : state === 'newer' ? 'newer' : 'outdated'
    const version = state === 'newer' ? '0.3.1-dev' : state === 'current' ? LATEST : VERSION
    return {
      check,
      latest: check === 'done' ? LATEST : undefined,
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

  function corePart(core: string): CorePart {
    const local = core === 'local'
    const kind = q.get('coreupd') ?? (local ? 'with_window' : state === 'current' ? 'current' : state === 'outdated' || state === 'busy' ? 'outdated' : 'unknown')
    const window = windowVersion()
    const base: CorePart = { core, version: window, freshness: state === 'current' ? 'current' : 'unknown', matches_window: true, linked: true, method: 'terminal', can_update: false }
    const remote: InstallInfo = { kind: 'deb', os: 'linux', arch: 'x86_64', path: '/usr/bin/partnerit-core', repository: true, writable: false, package: 'partnerit-core' }
    switch (kind) {
      case 'current':
        return { ...base, version: LATEST, freshness: 'current' }
      case 'with_window':
        return { ...base, freshness: state === 'current' ? 'current' : state === 'outdated' || state === 'busy' ? 'outdated' : 'unknown', method: 'with_window' }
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
    restarts: method !== 'terminal',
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
        case 'update_core_status':
          return { value: corePart(String(args.onCore)) }
        case 'update_window_plan':
          if (dialog === 'loading') return { value: new Promise(() => {}) }
          return { value: plan() }
        case 'update_window_start':
          if (dialog === 'starting') return { value: new Promise(() => {}) }
          if (q.get('updstart') === 'fail') return { value: Promise.reject({ code: failCode, data: { detail: 'pkexec: not found' } }) }
          if (method === 'terminal' || q.get('updstart') === 'terminal') return { value: { started: 'terminal', command: COMMANDS.terminal, tab_core: q.get('updstart') === 'terminal' ? undefined : 'local' } }
          return { value: { started: 'running' } }
        case 'update_core_start':
          return { value: corePart(String(args.onCore)).method === 'package' ? { started: 'running' } : { started: 'terminal', command: COMMANDS.deb, tab_core: String(args.onCore) } }
        default:
          return null
      }
    },

    async scenario(): Promise<void> {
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
      if (document.querySelector('[data-testid=core-failed-update-window]')) click('core-failed-update-window')
      else click('update-window')
      if (dialog === 'blocked' || dialog === 'loading') {
        await until(() => document.querySelector('[data-testid=update-dialog]'))
        return
      }
      await until(() => document.querySelector('[data-testid=update-dialog][data-step=confirm]'))
      if (dialog === 'confirm') return
      click('update-ok')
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
