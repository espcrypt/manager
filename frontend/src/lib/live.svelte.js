// Live speed and delay of vaults and machine disks on a server. Read once a
// second, only while a meter is on screen.
import { Go } from './store.svelte.js'

export const BARS = 48
export const live = $state({})
export const liveKey = (kind, server, id) => `${kind}/${server}/${id}`

const EVERY = 1000
const last = {}
let watchers = 0
let timer = null
let reading = false

async function read() {
  if (reading || document.hidden) return
  reading = true
  let list
  try { list = (await Go.LiveTraffic()) ?? [] } catch { reading = false; return }
  reading = false
  const seen = new Set()
  for (const t of list) {
    const key = liveKey(t.kind, t.server, t.id)
    seen.add(key)
    const before = last[key]
    last[key] = t
    live[key] ??= { down: 0, up: 0, ms: 0, on: true, read: 0, written: 0, bars: [] }
    const now = live[key]
    Object.assign(now, { ms: t.ms, on: t.up, read: t.read, written: t.written })
    const secs = before ? (t.at - before.at) / 1000 : 0
    // Opened again, or the window was away for a while: start fresh.
    if (secs <= 0 || secs > 5 || t.read < before.read || t.written < before.written) {
      if (secs) { now.down = now.up = 0; now.bars = [] }
      continue
    }
    const down = (t.read - before.read) / secs
    const up = (t.written - before.written) / secs
    now.bars = [...now.bars, [down, up]].slice(-BARS)
    // The number is a short average, so that it can be read; it drops to
    // nothing at once when the traffic stops.
    const calm = (was, is) => (is < 1024 ? 0 : was ? was * 0.4 + is * 0.6 : is)
    now.down = calm(now.down, down)
    now.up = calm(now.up, up)
  }
  for (const key in live) if (!seen.has(key)) { delete live[key]; delete last[key] }
}

export function watchLive() {
  if (!watchers++) { read(); timer = setInterval(read, EVERY) }
  return () => { if (!--watchers) clearInterval(timer) }
}

const MB = 1024 ** 2
// 0 nothing, 1 slow, 2 normal, 3 fast
export const speedLevel = (n) => (n < 1024 ? 0 : n < 2 * MB ? 1 : n < 20 * MB ? 2 : 3)
// 0 unknown, 1 bad, 2 fair, 3 good, 4 excellent
export const delayLevel = (ms) => (!ms ? 0 : ms < 15 ? 4 : ms < 50 ? 3 : ms < 150 ? 2 : 1)
export function fmtSpeed(n) {
  if (n < 1024) return ['0', 'KB/s']
  const [v, unit] = n < MB ? [n / 1024, 'KB/s'] : n < 1024 * MB ? [n / MB, 'MB/s'] : [n / 1024 / MB, 'GB/s']
  return [v < 10 ? v.toFixed(1) : String(Math.round(v)), unit]
}
