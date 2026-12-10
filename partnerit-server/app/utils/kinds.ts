// The values the pages offer in filters. The server has no endpoint that lists the kinds, routes or statuses that
// occur in the data, so the lists are the ones the desktop application writes; a filter field still takes any value,
// and a value outside these lists is shown as it is.

/** Kinds of audit records (the catalogue group `auditKind` names them). */
export const AUDIT_KINDS = [
  'tool_call_started',
  'tool_call_finished',
  'approval_requested',
  'approval_hold',
  'approval_approved',
  'approval_cancelled',
  'approval_timed_out',
  'approval_decision',
  'approval_used',
  'lease_acquired',
  'lease_released',
  'lease_taken_over',
  'session_opened',
  'session_closed',
  'agent_launched',
  'agent_launch_not_guarded',
  'agent_stopped',
  'agent_hook',
  'login',
  'logout',
  'ticket_renewal_failed',
  'secret_detected',
  'log_recovered',
  'ssh_connect',
  'ssh_connect_waiting',
  'ssh_connected',
  'ssh_connect_failed',
  'ssh_connection_ended',
  'ssh_command_sent',
  'ssh_command_result',
  'ssh_command_blocked',
  'ssh_refused',
  'web_opened',
  'web_navigated',
  'web_origin_allowed',
  'web_origin_refused',
  'web_click',
  'web_key',
  'web_text',
  'web_select',
  'web_dialog',
  'web_certificate',
  'web_secret_provided',
  'web_secret_cancelled',
  'web_file_chooser',
  'web_download',
  'web_tab',
  'web_paused',
  'web_resumed',
  'web_user_asked',
  'web_input_blocked',
  'web_lease_refused',
  'web_crashed',
  'web_disconnect',
  'web_ended',
  'incident_confirmed',
  'incident_dismissed',
  'work_mode_changed',
] as const

export const AUDIT_OUTCOMES = ['ok', 'error', 'refused', 'approved', 'cancelled', 'timed_out'] as const
export const INCIDENT_STATES = ['open', 'confirmed', 'dismissed', 'rejected'] as const
export const INCIDENT_ROUTES = ['tool_result', 'command', 'claude_code_tool', 'copilot_tool', 'user_prompt'] as const
export const REACH_VALUES = ['yes', 'no', 'unknown'] as const
export const ISSUE_STATUSES = ['open', 'in_progress', 'blocked', 'deferred', 'closed'] as const
export const FLAG_KINDS = ['conflict', 'chain_break', 'secret_suspected'] as const
export const ROLES = ['admin', 'manager', 'operator'] as const
