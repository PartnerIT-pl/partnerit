// The icons of the pages: line drawings on a 16 x 16 grid, drawn with the text colour. Each is a list of SVG shapes;
// AppIcon renders them as elements (never as markup text). An icon is decoration next to words, or carries a text
// alternative given by its user: a state is never an icon alone.

type Shape = ['path', { d: string; class?: string }] | ['circle', { cx: number; cy: number; r: number; class?: string }] | ['rect', { x: number; y: number; width: number; height: number; rx?: number }]

const ring: Shape = ['circle', { cx: 8, cy: 8, r: 5.75 }]

export const ICONS = {
  check: [['path', { d: 'M3 8.5l3.2 3.2L13 4.8' }]],
  'check-circle': [ring, ['path', { d: 'M5.4 8.2l1.8 1.8 3.4-3.6' }]],
  x: [['path', { d: 'M4 4l8 8M12 4l-8 8' }]],
  'x-circle': [ring, ['path', { d: 'M6 6l4 4M10 6l-4 4' }]],
  alert: [['path', { d: 'M8 2.2l6.3 11.1H1.7z' }], ['path', { d: 'M8 6.4v3.3' }], ['circle', { cx: 8, cy: 11.5, r: 0.5, class: 'solid' }]],
  circle: [ring],
  'circle-dot': [ring, ['circle', { cx: 8, cy: 8, r: 2.2, class: 'solid' }]],
  'minus-circle': [ring, ['path', { d: 'M5.3 8h5.4' }]],
  ban: [ring, ['path', { d: 'M3.95 3.95l8.1 8.1' }]],
  question: [ring, ['path', { d: 'M6.3 6.5a1.75 1.75 0 1 1 2.6 1.5c-.6.35-.9.7-.9 1.4' }], ['circle', { cx: 8, cy: 11.3, r: 0.5, class: 'solid' }]],
  info: [ring, ['path', { d: 'M8 7.3v3.9' }], ['circle', { cx: 8, cy: 5, r: 0.5, class: 'solid' }]],
  clock: [ring, ['path', { d: 'M8 4.8V8l2.1 1.4' }]],
  link: [['path', { d: 'M6.6 5H5a3 3 0 0 0 0 6h1.6' }], ['path', { d: 'M9.4 5H11a3 3 0 0 1 0 6H9.4' }], ['path', { d: 'M5.6 8h4.8' }]],
  'link-break': [['path', { d: 'M5.6 5H4.5a3 3 0 0 0 0 6h1.1' }], ['path', { d: 'M10.4 5h1.1a3 3 0 0 1 0 6h-1.1' }], ['path', { d: 'M8 2.6v1.8M8 11.6v1.8' }]],
  conflict: [['path', { d: 'M3.5 6h9M3.5 10h9' }], ['path', { d: 'M10.6 3.2L5.4 12.8' }]],
  shield: [['path', { d: 'M8 1.9l4.8 1.7v4c0 3-1.9 5.2-4.8 6.5-2.9-1.3-4.8-3.500-4.8-6.5v-4z' }], ['path', { d: 'M8 5.3v3.2' }], ['circle', { cx: 8, cy: 10.6, r: 0.5, class: 'solid' }]],
  'chevron-down': [['path', { d: 'M4 6l4 4 4-4' }]],
  'chevron-left': [['path', { d: 'M10 4L6 8l4 4' }]],
  'chevron-right': [['path', { d: 'M6 4l4 4-4 4' }]],
  'sort-asc': [['path', { d: 'M8 12.8V3.4M4.6 6.8L8 3.4l3.4 3.400' }]],
  'sort-desc': [['path', { d: 'M8 3.2v9.4M4.6 9.200L8 12.6l3.4-3.400' }]],
  sort: [['path', { d: 'M5.2 6.3L8 3.500l2.8 2.800M5.2 9.700L8 12.500l2.8-2.800' }]],
  copy: [['rect', { x: 5.5, y: 5.5, width: 8, height: 8, rx: 1.2 }], ['path', { d: 'M3.5 10.5H3a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1h6.500a1 1 0 0 1 1 1v.5' }]],
  menu: [['path', { d: 'M2.5 4.5h11M2.5 8h11M2.5 11.500h11' }]],
  user: [['circle', { cx: 8, cy: 5.4, r: 2.600 }], ['path', { d: 'M3 13.6c.6-2.400 2.600-3.700 5-3.700s4.400 1.300 5 3.700' }]],
  print: [['path', { d: 'M4.5 6V2.5h7V6' }], ['rect', { x: 2, y: 6, width: 12, height: 5.5, rx: 1 }], ['path', { d: 'M4.500 9.500h7v4h-7z' }]],
  device: [['rect', { x: 2.5, y: 3, width: 11, height: 7.5, rx: 1 }], ['path', { d: 'M1.500 13h13' }]],
  // A Kubernetes cluster: the hexagon its users know, with nodes around one centre. A cloud account: a cloud.
  cluster: [['path', { d: 'M8 1.9l5.300 3.050v6.100L8 14.100l-5.300-3.050v-6.100z' }], ['circle', { cx: 8, cy: 8, r: 1.500, class: 'solid' }], ['path', { d: 'M8 6.500V4.600M6.700 8.800L5 9.700M9.300 8.800l1.700.9' }]],
  cloud: [['path', { d: 'M4.900 12.300h6.200a2.700 2.700 0 0 0 .5-5.350A3.800 3.800 0 0 0 4.350 6.300a3 3 0 0 0 .55 6z' }]],
  filter: [['path', { d: 'M2.500 3.500h11L9.300 8.600v3.900l-2.600 1V8.600z' }]],
  eye: [['path', { d: 'M1.500 8c1.700-3 3.900-4.500 6.500-4.500s4.800 1.500 6.500 4.500c-1.700 3-3.900 4.500-6.500 4.500S3.200 11 1.500 8z' }], ['circle', { cx: 8, cy: 8, r: 1.900 }]],
  'eye-off': [['path', { d: 'M1.500 8c1.700-3 3.900-4.500 6.500-4.500s4.800 1.500 6.500 4.500c-1.700 3-3.900 4.500-6.500 4.500S3.200 11 1.500 8z' }], ['circle', { cx: 8, cy: 8, r: 1.900 }], ['path', { d: 'M3 2.500l10 11' }]],
  'arrow-right': [['path', { d: 'M3 8h10M9 4l4 4-4 4' }]],
  plus: [['path', { d: 'M8 3v10M3 8h10' }]],
  external: [['path', { d: 'M9 2.500h4.500V7M13.500 2.500L7.500 8.500' }], ['path', { d: 'M11.500 9.500v3a1 1 0 0 1-1 1h-7a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1h3' }]],
} as const satisfies Record<string, readonly Shape[]>

export type IconName = keyof typeof ICONS
