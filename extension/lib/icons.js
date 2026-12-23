import { BRANDS, brandColor } from './brands.js'

export const ICONS = {
  key: 'M14 10a4 4 0 1 1-4-4 4 4 0 0 1 4 4zm-1 3l7 7m-3-3l2-2m-5-1l2-2',
  clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-13v4l3 2',
  shield: 'M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z',
  refresh: 'M4 12a8 8 0 0 1 14-5.3L20 9M20 4v5h-5M20 12a8 8 0 0 1-14 5.3L4 15M4 20v-5h5',
  cog: 'M4 7h10m4 0h2M4 17h2m4 0h10M14 4v6M6 14v6',
  lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z',
  unlock: 'M7 11V8a5 5 0 0 1 9.5-2.2M5 11h14v9H5z',
  plus: 'M12 5v14M5 12h14',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  edit: 'M4 20h4L19 9l-4-4L4 16zM13 7l4 4',
  trash: 'M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3',
  eyeoff: 'M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.5 6.6C3.6 8.5 2 12 2 12s3.5 7 10 7a9.8 9.8 0 0 0 5-1.400M9.9 9.9a3 3 0 0 0 4.2 4.2',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  usb: 'M12 3v15m0 0a2 2 0 1 0 0 .01M9 6l3-3 3 3M7 10v3l5 3m5-8v5l-5 3',
  wifi: 'M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0M12 19h.01',
  chip: 'M7 7h10v10H7zM9 3v4m6-4v4M9 17v4m6-4v4M3 9h4m-4 6h4m10-6h4m-4 6h4',
  link: 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1',
  more: 'M5 12h.01M12 12h.01M19 12h.01',
  search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zm5-2l4 4',
  expand: 'M14 4h6v6M10 20H4v-6M20 4l-7 7M4 20l7-7',
  check: 'M5 12l5 5L20 7',
  download: 'M12 4v11m0 0l-4-4m4 4l4-4M4 20h16',
}

export function icon(name, size = 16) {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', width: size, height: size })) svg.setAttribute(k, v)
  const path = document.createElementNS(ns, 'path')
  path.setAttribute('d', ICONS[name] ?? '')
  svg.append(path)
  return svg
}

export function brandIcon(slug, size = 16) {
  const brand = BRANDS[slug]
  if (!brand) return null
  if (brand.img) {
    const img = document.createElement('img')
    img.src = brand.img
    img.width = size
    img.height = size
    img.style.cssText = 'object-fit:contain;border-radius:3px'
    return img
  }
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', fill: brandColor(slug), width: size, height: size })) svg.setAttribute(k, v)
  const path = document.createElementNS(ns, 'path')
  path.setAttribute('d', brand.p)
  svg.append(path)
  return svg
}

// A password field with an eye to show or hide what is typed.
export function withEye(input) {
  const box = document.createElement('span')
  const button = document.createElement('button')
  box.className = 'pw'
  button.type = 'button'
  button.tabIndex = -1
  const draw = () => {
    const hidden = input.type === 'password'
    button.title = hidden ? 'Show' : 'Hide'
    button.setAttribute('aria-label', button.title)
    button.replaceChildren(icon(hidden ? 'eye' : 'eyeoff'))
  }
  button.addEventListener('click', (event) => { event.preventDefault(); input.type = input.type === 'password' ? 'text' : 'password'; input.focus() })
  new MutationObserver(draw).observe(input, { attributes: true, attributeFilter: ['type'] })
  draw()
  box.append(input, button)
  return box
}
