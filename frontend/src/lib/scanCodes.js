// The keys as Windows counts them, to the names that noVNC knows.
import codes from '../../node_modules/@novnc/novnc/core/input/xtscancodes.js'

const names = {}
for (const [name, scan] of Object.entries(codes)) names[scan] ??= name

export const codeOf = (scan) => names[scan]

// With Num Lock on, the keys at the right are digits; QEMU looks at this.
export const numpad = (key) => (key >= 0x60 && key <= 0x69 ? 0xffb0 + key - 0x60 : key === 0x6e ? 0xffae : 0)
