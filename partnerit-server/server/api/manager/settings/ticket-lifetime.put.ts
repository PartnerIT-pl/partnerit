import handler from '../../admin/settings/ticket-lifetime.put'

// PUT /api/manager/settings/ticket-lifetime: sets the lifetime of the offline ticket. Body: {"seconds": integer from 60 to
// 2592000 (30 days)}; anything else is 400. Roles: admin and manager (an operator gets 403). Applies to tokens issued afterwards.
// Answer: {seconds}. The same handler serves /api/admin/settings/ticket-lifetime. Refusals have the manager API's error
// shape (see `shaped`).
export default defineEventHandler((event) => shaped(event, async () => handler(event)))
