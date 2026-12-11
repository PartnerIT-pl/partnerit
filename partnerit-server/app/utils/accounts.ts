// The state of an account and of a device as the pages name it. The server gives the facts (banned, second factor
// enrolled, revoked at); the catalogue groups `userState` and `deviceState` give the words.

/** banned; pending while the user has not finished the setup (no second factor yet); active otherwise. */
export const userStateOf = (user: { banned: boolean; twoFactorEnabled: boolean }): 'banned' | 'pending' | 'active' =>
  user.banned ? 'banned' : user.twoFactorEnabled ? 'active' : 'pending'

export const deviceStateOf = (device: { revokedAt: string | null }): 'revoked' | 'active' => (device.revokedAt ? 'revoked' : 'active')

/** The `revokedBy` of a device that was revoked because its user was deleted (server/lib/devices.ts). */
export const USER_DELETED_REVOKER = 'system:user-deleted'

/** The address pattern the server accepts for a new account (server/api/admin/users/index.post.ts). */
export const EMAIL_SHAPE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/

// ---- lengths of time ----
export const TIME_UNITS = { seconds: 1, minutes: 60, hours: 3600, days: 86400 } as const
export type TimeUnit = keyof typeof TIME_UNITS

/** The largest unit that holds the number of seconds exactly: 86400 is 1 day, 5400 is 90 minutes. */
export function wholeUnit(seconds: number): { amount: number; unit: TimeUnit } {
  for (const unit of ['days', 'hours', 'minutes'] as const) {
    if (seconds >= TIME_UNITS[unit] && seconds % TIME_UNITS[unit] === 0) return { amount: seconds / TIME_UNITS[unit], unit }
  }
  return { amount: seconds, unit: 'seconds' }
}

/**
 * A length of time in the words of the language ("24 hours", "24 godziny"): the browser knows the plural forms.
 * Null where the browser cannot format units; the caller then writes the number with the unit's catalogue name.
 */
export function durationWords(seconds: number, locale: string): string | null {
  const { amount, unit } = wholeUnit(seconds)
  try {
    return new Intl.NumberFormat(locale, { style: 'unit', unit: unit.slice(0, -1), unitDisplay: 'long' }).format(amount)
  } catch {
    return null
  }
}
