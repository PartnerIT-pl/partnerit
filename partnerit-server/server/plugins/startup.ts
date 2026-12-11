import { purgeGrantSessions } from '../lib/delegation-records'
import { cleanupAbandonedDevices } from '../lib/devices'

// Nitro opens the port before an asynchronous plugin finishes (seen in the spike, docs/spikes/oauth.md), so nothing here
// is relied on to run "before the first request". Requests wait on getApp(); when start-up fails the process exits.
export default defineNitroPlugin(() => {
  getApp()
    .then(({ db }) => {
      const sweep = () =>
        Promise.all([cleanupAbandonedDevices(db), purgeGrantSessions(db)]).catch((error) => console.error('device clean-up failed:', error.message))
      sweep()
      setInterval(sweep, 10 * 60 * 1000).unref()
    })
    .catch((error: Error) => {
      console.error(`partnerit-server cannot start: ${error.message}`)
      process.exit(1)
    })
})
