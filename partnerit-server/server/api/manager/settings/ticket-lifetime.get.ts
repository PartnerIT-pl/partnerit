// GET /api/manager/settings/ticket-lifetime: the lifetime of the offline ticket (the access token), in seconds.
// Roles: admin and manager (an operator gets 403). Answer: {seconds, min, max}. The same handler serves
// /api/admin/settings/ticket-lifetime; the other administrator settings stay admin-only (`requireRole(['admin'])`).
export { default } from '../../admin/settings/ticket-lifetime.get'
