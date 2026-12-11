import { listDevicesPage } from '../../../lib/manager/accounts'

// GET /api/admin/devices: the devices that have signed in. Roles: admin and manager.
// Query (all optional): q (part of the device name, host or account, the owner's name or address, or an identifier), state (active, revoked),
//   user (owner id), sort (name, user, first_seen, last_seen; default last_seen), order (default desc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{id, name, host and account (the labels the device reported at registration, or null: untrusted text), userId, userName, userEmail (null for a deleted user: userId still names the former
//   owner), firstSeenAt, lastSeenAt, revokedAt, revokedBy (the administrator's id, or "system:user-deleted" when the device
//   was revoked because its user was deleted), revokedByName (null when that account is gone), signedInThrough ({id, name, redeemedAt} of the core that signed this
//   device in by delegation, from the newest redeemed delegation, and the time that delegation was redeemed; null when it signed in interactively only)}], page, limit, total, sort, order}.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin', 'manager'])
  return listDevicesPage(app.db, getQuery(event))
}))
