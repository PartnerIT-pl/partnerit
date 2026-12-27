// How a record reads: its outcome (the badge and the outcome filter) and its summary text. The window derives the same
// two values for its filters (`outcome_of` and `summary_of` in `crates/services/src/audit_view.rs`); both implementations run
// the cases of `tests/fixtures/audit-derive.json` (`cargo test -p partnerit-services audit_view` and `npm run
// check:audit-rules`), so they cannot drift apart unnoticed (job-8vg.51). This file imports nothing, so a script can run it.

/** The part of a record these rules read. */
export interface Derivable {
  kind: string
  data?: Record<string, unknown> | null
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

/**
 * The outcome of a record, for the kinds that have one. The window derives the same value for its filter
 * (`outcome_of` in `crates/services/src/audit_view.rs`); the shared cases of `tests/fixtures/audit-derive.json` keep the two in
 * step, or the badge and the filter would disagree.
 *
 * Without an outcome on purpose: records of something that began or merely happened (`tool_call_started`,
 * `ssh_connect`, `ssh_command_sent`, sessions, leases, agents, login and logout, pauses, renames, `work_mode_changed`,
 * incident decisions), the details of a held command whose outcome is on its `approval_*` record (`approval_hold`,
 * `approval_decision`, `approval_used`), `askpass_prompt` (how a question was answered; the outcome of the connection
 * or of `su` is on its own record) and `secret_detected` (it has its own mark). The RDP and VNC kinds follow the same split (job-10b): a failed connection, a
 * PowerShell command's exit code or time-out, the worker's start, the drive's answer, and the refusals have an outcome;
 * prompts, connections, sends, ends, pauses, resizes and `rdp_put` do not.
 */
export function outcomeOf(r: Derivable): 'ok' | 'failed' | 'refused' | 'held' | null {
  const d = r.data ?? {}
  switch (r.kind) {
    case 'tool_call_finished': {
      const o = d.outcome as { status?: string; code?: string } | undefined
      if (o?.status === 'ok') return 'ok'
      if (o?.status === 'refused') return 'refused'
      // Since job-mltw a hold is `pending`; older records carry it as an error with the same code. Another pending
      // state (a job still running, a login waiting for the user, a paused session) has no outcome: it did not fail.
      if (o?.status === 'pending') return o.code === 'held_for_approval' ? 'held' : null
      if (o?.status === 'error') return o.code === 'held_for_approval' ? 'held' : 'failed'
      return null
    }
    case 'ssh_command_result':
    // The exit code of a job is a field since job-10b; an older record has it only inside `state`, and no outcome.
    case 'ssh_job_result':
    case 'rdp_exec_result':
      return typeof d.exit_code === 'number' ? (d.exit_code === 0 ? 'ok' : 'failed') : null
    case 'ssh_connect_failed':
    case 'ticket_renewal_failed':
    case 'rdp_connect_failed':
    case 'vnc_connect_failed':
    case 'console_connect_failed':
    case 'rdp_exec_timeout':
    case 'ssh_forward_failed':
    case 'tools_start_failed':
    case 'web_crashed':
    case 'app_update_failed':
    // A tunnel of a web session the core runs that did not open (job-kps7, job-m9st, job-3ie8, job-jh8v). Its restarts and
    // its close are steps of a session, without an outcome.
    case 'kube_forward_failed':
    case 'ssm_forward_failed':
    case 'iap_forward_failed':
    case 'bastion_forward_failed':
      return 'failed'
    case 'rdp_worker': {
      const w = str(d.what)
      if (w === 'start failed' || w === 'no heartbeat') return 'failed'
      return w === 'running' ? 'ok' : null
    }
    case 'rdp_drive': {
      const s = str(d.status)
      if (s === 'Accepted') return 'ok'
      return s.startsWith('Refused') ? 'failed' : null
    }
    case 'ssh_su': {
      // One call writes two records: `started`, which has no outcome yet, and then how it ended. Everything that is
      // not `ok` means the account was not switched (no password question, no answer in time, cancelled, wrong
      // password, no login shell), as a cancelled or timed-out question does for `ssh_connect_failed`.
      // `user_took_over`: the password was typed, and nobody looked what came of it.
      const o = str(d.outcome)
      if (!o || o === 'started' || o === 'user_took_over') return null
      return o === 'ok' ? 'ok' : 'failed'
    }
    case 'ssh_command_blocked':
    case 'ssh_paused_refused':
    case 'ssh_lease_refused':
    case 'ssh_refused':
    case 'rdp_input_blocked':
    case 'vnc_input_blocked':
    case 'rdp_lease_refused':
    case 'vnc_lease_refused':
    case 'approval_cancelled':
    case 'approval_timed_out':
    // Every other kind that says by its name that something was refused (job-10b, job-7qhx.20): the check of
    // `scripts/audit-kinds.mjs` finds the kinds in the Rust sources and wants each of them here and in `outcome_of`.
    case 'app_connection_refused':
    case 'approval_redeem_refused':
    case 'operator_step_refused':
    case 'clipboard_blocked':
    case 'display_input_blocked':
    case 'rdp_exec_refused':
    case 'rdp_person_refused':
    case 'ssh_person_refused':
    case 'vnc_person_refused':
    case 'console_input_blocked':
    case 'console_lease_refused':
    case 'console_person_refused':
    case 'web_person_refused':
    case 'web_input_blocked':
    case 'web_lease_refused':
    case 'web_origin_refused':
    case 'web_relay_refused':
    case 'web_host_refused':
      return 'refused'
    // The person's answer to a question about a secret: not entered because the question failed, or because it was
    // cancelled, timed out or no window was there to ask.
    case 'web_secret_cancelled':
      return str(d.outcome) === 'failed' ? 'failed' : 'refused'
    case 'web_secret_provided':
    case 'web_origin_allowed':
    case 'web_host_allowed':
      return 'ok'
    // A command of the core for a cluster or an account: what the account may not read, or what is not there, is an
    // ordinary answer and has no outcome.
    case 'kb_local_command': {
      const o = str(d.outcome)
      if (!o || o === 'not_readable' || o === 'not_found') return null
      return o === 'ok' ? 'ok' : 'failed'
    }
    case 'approval_requested':
      return 'held'
    case 'approval_approved':
      return 'ok'
    default:
      return null
  }
}

/** The first of these data fields that holds a text (the window's `summary_of` in the same order). */
const SUMMARY_FIELDS = ['arguments_summary', 'command', 'text', 'impact_summary', 'reason', 'purpose', 'rule', 'tool', 'cli']

export function summaryOf(r: Derivable): string {
  const d = r.data ?? {}
  // The same text the window's text filter looks in; the page words a command's exit code itself (AuditView.vue) before
  // it asks for this one.
  if ((r.kind === 'ssh_command_result' || r.kind === 'ssh_job_result' || r.kind === 'rdp_exec_result') && typeof d.exit_code === 'number') return `exit code ${d.exit_code}`
  for (const f of SUMMARY_FIELDS) {
    const v = str(d[f])
    if (v) return v
  }
  return ''
}

