// PUT /api/manager/settings/ticket-lifetime: sets the lifetime of the offline ticket. Body: {"seconds": integer from 60 to
// 2592000 (30 days)}; anything else is 400. Roles: admin and manager (an operator gets 403). Applies to tokens issued afterwards.
// Answer: {seconds}. The same handler serves /api/admin/settings/ticket-lifetime.
export { default } from '../../admin/settings/ticket-lifetime.put'
