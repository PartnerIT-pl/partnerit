// The devices a visitor can filter by, as options of a select. There is no endpoint that lists devices for every role:
// an administrator and a manager read the device list of the administration; an operator reads the devices of their
// own audit streams (GET /api/manager/audit/chains), which is every device of theirs that has uploaded a record.
import type { AdminDevice, ChainRow, Page } from '~/utils/api-types'

export interface DeviceOption {
  value: string
  label: string
}

let pending: Promise<void> | null = null

export function useDevices() {
  const options = useState<DeviceOption[] | null>('device-options', () => null)
  const session = useSession()
  const { t } = useI18n()

  onMounted(() => {
    if (options.value || pending) return
    pending = (async () => {
      let found: DeviceOption[] = []
      try {
        const me = await session.ensure()
        if (!me) return
        if (me.roles.includes('admin') || me.roles.includes('manager')) {
          // Every device, by pages of the largest size the server gives.
          const devices: AdminDevice[] = []
          for (let page = 1; ; page++) {
            const answer = await $fetch<Page<AdminDevice>>('/api/admin/devices', { query: { limit: 200, page, sort: 'name', order: 'asc' } })
            devices.push(...answer.items)
            if (devices.length >= answer.total || answer.items.length === 0) break
          }
          // A device of a deleted user keeps the user's identifier but not the name: the option says so instead.
          const whose = (device: AdminDevice) => device.userName ?? (device.userId ? t('devices.deletedUser') : null)
          // The same name on two computers: the one the device reported tells them apart, where the name does not say it.
          const where = (device: AdminDevice) => (device.host && !device.name.toLowerCase().includes(device.host.toLowerCase()) ? device.host : null)
          found = devices.map((device) => {
            const more = [whose(device), where(device)].filter(Boolean).join(', ')
            return { value: device.id, label: more ? `${device.name} (${more})` : device.name }
          })
        } else {
          const chains = await $fetch<Page<ChainRow>>('/api/manager/audit/chains', { query: { limit: 200 } })
          found = chains.items.flatMap((chain) => (chain.device ? [{ value: chain.device.id, label: chain.device.name ?? chain.device.id }] : []))
        }
      } catch {
        // No list: the select then offers only the device that is already in the address.
      } finally {
        options.value = found.sort((a, b) => a.label.localeCompare(b.label))
        pending = null
      }
    })()
  })

  return computed(() => options.value ?? [])
}
