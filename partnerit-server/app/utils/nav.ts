// The views of the signed-in area and the roles that can use each. This list only decides which links are drawn: the
// server checks the role on every request (server/utils/guard.ts), and a view opened without the role shows the
// server's refusal. Keep it in step with the `requireRole` calls of the endpoints each view reads.

export interface NavItem {
  to: string
  /** Catalogue key of the link text. */
  label: string
  roles: readonly string[]
  /** First link of the administration group (drawn after a divider). */
  groupStart?: boolean
}

const ALL = ['admin', 'manager', 'operator'] as const
const MANAGE = ['admin', 'manager'] as const

export const NAV_ITEMS: readonly NavItem[] = [
  { to: '/incidents', label: 'nav.incidents', roles: ALL },
  { to: '/audit', label: 'nav.audit', roles: ALL },
  { to: '/issues', label: 'nav.issues', roles: ALL },
  { to: '/knowledge', label: 'nav.knowledge', roles: ALL },
  { to: '/flags', label: 'nav.flags', roles: ALL },
  { to: '/admin/users', label: 'nav.users', roles: ['admin'], groupStart: true },
  { to: '/admin/devices', label: 'nav.devices', roles: MANAGE },
  { to: '/admin/settings', label: 'nav.settings', roles: MANAGE },
]

export function navFor(roles: readonly string[]): NavItem[] {
  const items = NAV_ITEMS.filter((item) => item.roles.some((role) => roles.includes(role)))
  // The divider belongs to the first administration link the role has, whichever it is.
  const first = items.findIndex((item) => item.to.startsWith('/admin/'))
  return items.map((item, index) => ({ ...item, groupStart: index === first && index > 0 }))
}

/** Where a role starts after signing in: the administrator with the users, everybody else with the incidents. */
export function homeFor(roles: readonly string[]): string {
  return roles.includes('admin') ? '/admin/users' : '/incidents'
}

/** The views of the audit section, as the links under the heading of each of them. */
export function auditSection(t: (key: string) => string) {
  return {
    label: t('nav.audit'),
    views: [
      { to: '/audit', label: t('audit.records') },
      { to: '/audit/chains', label: t('audit.chains') },
      { to: '/audit/delegations', label: t('audit.delegations') },
    ],
  }
}

/** The roles a view needs, for the text of a refusal. */
export function rolesOf(path: string): readonly string[] {
  const item = NAV_ITEMS.filter((candidate) => path === candidate.to || path.startsWith(candidate.to + '/')).sort((a, b) => b.to.length - a.to.length)[0]
  return item?.roles ?? ALL
}
