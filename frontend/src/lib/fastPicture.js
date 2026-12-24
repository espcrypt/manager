// The picture of a machine straight from its memory, as a window over the page.
// The page keeps the mouse, the keys and the cursor, through VNC.
import RFB from '@novnc/novnc'

const ask = RFB.messages.fbUpdateRequest
const box = (r) => ({ x: r.x, y: r.y, w: r.width, h: r.height, scale: devicePixelRatio })
const nothing = { x: 0, y: 0, w: 0, h: 0, scale: 1 }

/** null when this machine cannot do it. */
export async function fastPicture(rfb, area) {
  const Go = window.go.desktop.Screen
  const place = () => Go.FastPicture(box(area.getBoundingClientRect())).catch(() => false)
  if (!(await place())) return null

  let on = true
  const canvas = area.querySelector('canvas')
  RFB.messages.fbUpdateRequest = () => {}
  rfb.resizeSession = false
  if (canvas) canvas.style.opacity = 0
  // It sends the mouse 60 times a second at most, counted from this.
  Object.defineProperty(rfb, '_mouseLastMoveTime', { get: () => 0, set: () => {}, configurable: true })
  const seen = new ResizeObserver(place)
  seen.observe(area)
  window.addEventListener('resize', place)

  function stop() {
    if (!on) return
    on = false
    seen.disconnect()
    window.removeEventListener('resize', place)
    off?.()
    RFB.messages.fbUpdateRequest = ask
  }
  const off = window.runtime.EventsOn('screen:slow', () => {
    stop()
    delete rfb._mouseLastMoveTime
    rfb._mouseLastMoveTime = 0
    if (canvas) canvas.style.opacity = ''
    try {
      ask(rfb._sock, false, 0, 0, rfb._fbWidth, rfb._fbHeight)
      rfb.resizeSession = true
    } catch { /* the machine stopped */ }
  })

  return {
    stop,
    /** The page is seen where this element is; nothing: nowhere. */
    showThrough(el) {
      if (!el) return Go.ShowThrough(nothing, 0)
      const w = el.offsetWidth
      Go.ShowThrough({ x: (innerWidth - w) / 2, y: el.offsetTop, w, h: el.offsetHeight, scale: devicePixelRatio }, parseFloat(getComputedStyle(el).borderRadius) || 0)
    },
  }
}
