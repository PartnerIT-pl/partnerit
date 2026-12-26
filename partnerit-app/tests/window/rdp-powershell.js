// The case rdp-powershell of tests/e2e-window.sh (job-w4xb): the PowerShell view of an RDP session shows an agent's new
// command without being opened again. src-tauri/src/selftest.rs runs this text in the window's page
// (PARTNERIT_SELFTEST_SCRIPT), against the Windows test VM. The page asks for new commands only when the core's event
// `rdp-powershell` tells it to, and that event was missing from the window's list until 2026-12-25 (80f34bbd).
;(async () => {
  const invoke = window.__TAURI_INTERNALS__.invoke
  const report = { ok: false, steps: [] }
  const byId = (id) => document.querySelector(`[data-testid=${id}]`)
  const seen = (el) => (el && el.getClientRects().length ? el : null)
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
  const waitFor = async (what, fn, ms) => {
    const end = performance.now() + ms
    for (;;) {
      const v = await fn()
      if (v) return v
      if (performance.now() > end) throw new Error(`waited ${ms / 1000} s for ${what}`)
      await sleep(100)
    }
  }
  const step = async (name, fn) => {
    const s = { name, ok: false, detail: '' }
    report.steps.push(s)
    await invoke('selftest_progress', { report })
    try {
      s.detail = String((await fn()) ?? '')
      s.ok = true
    } catch (e) {
      s.detail = e instanceof Error ? e.message : JSON.stringify(e)
      throw e
    } finally {
      await invoke('selftest_progress', { report })
    }
  }
  // As ui/src/selftest-press.ts: the rest of a long question is shown first, then the button takes the press.
  const approve = async (id) => {
    await waitFor(`${id} to take a press`, () => {
      const b = byId(id)
      if (b?.dataset.step === 'show') b.click()
      return b && b.dataset.step !== 'show' && b.getAttribute('aria-disabled') !== 'true'
    }, 10000)
    byId(id).click()
  }
  const call = (tool, args) => invoke('selftest_tool_call', { tool, arguments: args, second: false })
  const exec = async (session, command) => {
    const r = await call('tmux_rdp_exec', { session, command })
    if (r.is_error) throw new Error(`tmux_rdp_exec failed: ${r.text.slice(0, 300)}`)
    return r.text
  }
  const entry = (text) => [...document.querySelectorAll('[data-testid=powershell-entry]')].find((e) => e.querySelector('[data-testid=powershell-entry-command]')?.textContent.includes(text))
  const output = (e) => e?.querySelector('[data-testid=powershell-entry-output]')?.textContent ?? ''

  let name = ''
  let view = null
  try {
    await step('the workspace opens and the RDP layer answers', async () => {
      await waitFor('the workspace', () => byId('tabs'), 30000)
      await waitFor('the RDP layer', () => invoke('rdp_prompts_pending').then(() => true, () => false), 30000)
    })
    await step('an agent connects to Windows, and PowerShell starts there', async () => {
      const target = await invoke('selftest_rdp_target')
      const [account, host] = target.target.split('@')
      let done = null
      const pending = call('tmux_rdp_connect', { host, port: target.port, account }).then((r) => (done = r), (e) => (done = { is_error: true, text: JSON.stringify(e) }))
      await waitFor('the certificate question', () => done || byId('rdp-prompt')?.dataset.kind === 'certificate_unknown', 60000)
      if (done) throw new Error(`connect ended early: ${done.text.slice(0, 300)}`)
      await approve('rdp-prompt-accept')
      const field = await waitFor('the password question', () => byId('rdp-prompt')?.dataset.kind === 'password' && byId('rdp-prompt-field'), 30000)
      field.value = target.password
      await approve('rdp-prompt-submit')
      const r = await pending
      if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
      const v = JSON.parse(r.text.slice(r.text.indexOf('{'), r.text.lastIndexOf('}') + 1))
      if (v.worker !== true) throw new Error(`PowerShell did not start: ${v.worker_state}`)
      name = v.session
      return name
    })
    await step('the PowerShell view of the session is opened from its row, once', async () => {
      byId('bar-menu').click()
      await waitFor('the entry of the sessions panel', () => seen(document.querySelector('[data-testid=bar-menu-items] [data-testid=sessions-entry]')), 5000)
      document.querySelector('[data-testid=bar-menu-items] [data-testid=sessions-entry]').click()
      const open = await waitFor('PowerShell in the row', () => seen(document.querySelector(`[data-testid=session-row][data-kind=rdp][data-name="${name}"] [data-testid=session-powershell-open]`)), 30000)
      open.click()
      view = await waitFor('the PowerShell view', () => seen(byId('powershell-view')), 10000)
      await waitFor('the view to have read the list', () => byId('powershell-empty') || byId('powershell-entry'), 15000)
      if (byId('powershell-error')) throw new Error(byId('powershell-error').textContent)
    })
    await step('a command the agent sends now appears in the open view with its output', async () => {
      const text = await exec(name, "Write-Output ('live-' + (6 * 7))")
      if (!text.includes('live-42')) throw new Error(`the command answered ${text.slice(0, 200)}`)
      const e = await waitFor('the command in the view', () => { const e = entry("'live-' + (6 * 7)"); return output(e).includes('live-42') && e }, 10000)
      if (e.dataset.by !== 'agent') throw new Error(`the view says that the command is of "${e.dataset.by}"`)
    })
    await step('the next command is shown while it runs, and then with its output', async () => {
      const before = document.querySelectorAll('[data-testid=powershell-entry]').length
      const pending = exec(name, "Start-Sleep 6; Write-Output ('live-' + (7 * 7))")
      await waitFor('the running command in the view', () => entry("'live-' + (7 * 7)")?.dataset.state === 'running', 5000)
      await pending
      await waitFor('its output in the view', () => output(entry("'live-' + (7 * 7)")).includes('live-49'), 10000)
      const after = document.querySelectorAll('[data-testid=powershell-entry]').length
      if (after !== before + 1) throw new Error(`the list went from ${before} to ${after} commands`)
      if (byId('powershell-view') !== view || !view.isConnected) throw new Error('the view was opened anew')
    })
    report.ok = true
  } catch {
    // The step says it.
  }
  if (name) await call('tmux_rdp_disconnect', { session: name }).catch(() => {})
  await invoke('selftest_report', { report })
})()
