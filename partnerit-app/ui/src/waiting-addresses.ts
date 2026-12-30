// The addresses of a host that wait for the person (job-rcj5): an agent's merge brought them on its word alone, so PartnerIT
// shows them and does nothing by them (services `host_addresses.rs`). Wherever a host's addresses are listed, one that waits
// says so; the person decides on the host's page (WaitingAddresses.vue).
import { invoke } from '@tauri-apps/api/core'
import type { ComposerTranslation } from 'vue-i18n'
import { hostRow } from './kb'
import type { HostRow } from './kb-api'

export interface AddressDecided {
  host_id: string
  short_id: string
  address: string
  /** What still waits afterwards. */
  waiting: string[]
}

/** The person says that the host is at the address, or that it is not; each as the row writes it (`host:port`). */
export const acceptAddress = (hostId: string, address: string) => invoke<AddressDecided>('host_address_accept', { hostId, address })
export const removeAddress = (hostId: string, address: string) => invoke<AddressDecided>('host_address_remove', { hostId, address })

export const addressWaits = (host: HostRow | undefined, address: string): boolean => host?.waiting_addresses?.includes(address) ?? false

/** An address of a list, with the word for one that waits. */
export function addressWords(t: ComposerTranslation, host: HostRow | string, address: string): string {
  return addressWaits(typeof host === 'string' ? hostRow(host) : host, address) ? t('waitingAddress.marked', { address }) : address
}
