export type Scheme = 'light' | 'dark'
export const ROLES: string[]
export function toOklab(hex: string): [number, number, number]
export function fromOklab(lab: [number, number, number]): string
export function mix(a: string, b: string, share: number): string
export function lift(colour: string, against: [string, number][]): string | null
export function resolvePalette(colors: Record<string, string>): Record<string, string>
export function sources(scheme: Scheme): Record<string, string[]>
export interface PaletteMapping {
  scheme: Scheme
  /** Role (without the leading `--`) to `#rrggbb`. */
  tokens: Record<string, string>
  /** Roles the theme has no key for: they keep the window's own value. */
  fallback: string[]
  /** Roles whose lightness was moved to meet a contrast pair. */
  adjusted: { role: string; from: string; to: string }[]
  /** Pairs still under their limit (then the page keeps the window's own colours). */
  failures: string[]
}
export function mapPalette(
  palette: { mode: Scheme; colors: Record<string, string> },
  own: (role: string, scheme: 'l' | 'd') => string | undefined,
  limits?: { text?: number; nonText?: number },
): PaletteMapping
