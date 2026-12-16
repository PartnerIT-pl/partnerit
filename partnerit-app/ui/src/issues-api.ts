// Typed wrappers of the commands over the issue databases of the core in use (crates/services/src/issues.rs). Its top
// comment is the contract; nothing here adds to it. Every text of an issue may have been written by an agent: the page
// shows it as plain text, never as markup, and a detected secret arrives already replaced by its marker.
import { invoke } from '@tauri-apps/api/core'
import type { ApiError } from './api'

/** The database an issue is in: of a system, of a group of systems, or the one for what belongs to no system. */
export interface TargetRef {
  kind: 'system' | 'group' | 'general'
  id: string | null
}

export interface DbInfo {
  target: TargetRef
  prefix: string
  system: { id: string; name: string; prefix: string } | null
  group: string | null
}

export interface Actor {
  name: string
  kind: 'person' | 'agent' | 'other'
  /** Of an agent: its CLI and its conversation. */
  cli: string | null
  conversation: string | null
}

export type IssueStatus = 'open' | 'in_progress' | 'blocked' | 'deferred' | 'closed'
/** The statuses `issue_update` takes; closing needs a reason and reopening has its own command. */
export const SETTABLE = ['open', 'in_progress', 'blocked', 'deferred'] as const

export interface IssueRow {
  target: TargetRef
  db: DbInfo
  id: string
  title: string
  issue_type: string
  /** 0 (the most urgent) to 4. */
  priority: number
  /** One of `IssueStatus`, or a status of a newer database: shown as it is. */
  status: string
  host: { short_id: string; host_id: string | null; name: string | null } | null
  labels: string[]
  created_by: Actor | null
  assignee: Actor | null
  created_at: string
  updated_at: string
  closed_at: string | null
  parent: string | null
  depends_on: { id: string; kind: string }[]
  /** The open issues this one waits for. */
  blocked_by: string[]
  blocked: boolean
  ready: boolean
  dependent_count: number
  comment_count: number
}

export interface Counts {
  total: number
  /** Every status but `closed`. */
  open: number
  ready: number
  blocked: number
  closed: number
  by_status: Record<string, number>
}

export interface DatabaseCounts {
  db: DbInfo
  counts: Counts
}

/** A database that could not be read: its issues are missing from the answer. */
export interface FailedDatabase {
  db: DbInfo
  error: ApiError
}

export interface IssuesAnswer {
  issues: IssueRow[]
  /** How many match; `cut` when more match than `limit`. */
  total: number
  limit: number
  cut: boolean
  /** Over every issue of the databases that were read, whatever the filter. */
  counts: Counts
  databases: DatabaseCounts[]
  failed: FailedDatabase[]
  revision: number
}

export interface IssueQuery {
  status?: 'ready' | 'open' | 'blocked' | 'closed' | 'all'
  target?: TargetRef
  host?: string
  issueType?: string
  priority?: number
  text?: string
  limit?: number
  /** Only the databases of the systems in this workspace and those inside it. */
  workspace?: string
}

export interface DepRef {
  id: string
  title: string
  status: string
  priority: number
  issue_type: string
  kind: string
}

export interface IssueComment {
  id: string
  author: Actor
  text: string
  created_at: string | null
}

export interface IssueDetail extends IssueRow {
  description: string | null
  notes: string | null
  design: string | null
  acceptance: string | null
  close_reason: string | null
  comments: IssueComment[]
  dependencies: DepRef[]
  dependents: DepRef[]
  /** A secret was replaced in one of the texts. */
  redacted: boolean
}

export interface NewIssue {
  target: TargetRef
  title: string
  description?: string
  issueType?: string
  priority?: number
  host?: string
  parent?: string
}

export interface IssueChange {
  title?: string
  description?: string
  issueType?: string
  priority?: number
  status?: (typeof SETTABLE)[number]
  /** `''` takes the host away. */
  host?: string
}

export const ISSUES_EVENT = 'issues_changed'
/** The most one answer may hold. */
export const ISSUES_LIMIT = 2000
export const ISSUE_TYPES = ['task', 'bug', 'feature', 'epic', 'chore'] as const
export const TITLE_MAX = 200

export const issuesApi = {
  list: (query: IssueQuery = {}) => invoke<IssuesAnswer>('issues_list', { ...query }),
  show: (target: TargetRef, id: string) => invoke<IssueDetail>('issue_show', { target, id }),
  create: (issue: NewIssue) => invoke<IssueDetail>('issue_create', { ...issue }),
  update: (target: TargetRef, id: string, change: IssueChange) => invoke<IssueDetail>('issue_update', { target, id, ...change }),
  comment: (target: TargetRef, id: string, text: string) => invoke<IssueDetail>('issue_comment', { target, id, text }),
  close: (target: TargetRef, id: string, reason: string) => invoke<IssueDetail>('issue_close', { target, id, reason }),
  reopen: (target: TargetRef, id: string, reason?: string) => invoke<IssueDetail>('issue_reopen', { target, id, ...(reason ? { reason } : {}) }),
}
