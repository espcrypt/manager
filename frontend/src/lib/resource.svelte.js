import { untrack } from 'svelte'
import { app, cleanError, isLocked, refreshStatus } from './store.svelte.js'

const OLD = 5 * 60 * 1000
const cache = new Map()
const kept = new Map()

export const forgetCached = (...names) => {
  for (const key of [...cache.keys()]) if (names.some((name) => key.startsWith(name + '|'))) cache.delete(key)
}
export const cached = (name) => {
  for (const [key, entry] of cache) if (key.startsWith(name + '|')) return entry.data
  return undefined
}
export const remember = (key, value) => {
  if (value !== null && value !== undefined) kept.set(key, structuredClone(value))
  return value
}
export const remembered = (key) => (kept.has(key) ? structuredClone(kept.get(key)) : null)

export function resource(name, fetch, { watch = () => app.status.serial, stamp = () => '', ready = () => true, every = 0 } = {}) {
  let state = $state({ data: undefined, loading: false, error: '' })
  let sequence = 0
  let current = ''
  let wanted = $derived(`${name}|${watch() ?? ''}`)
  let version = $derived(String(stamp() ?? ''))
  let allowed = $derived(!!ready())

  async function reload() {
    if (!allowed) return
    const id = ++sequence
    const key = current
    const at = version
    const edit = app.reload
    state.loading = true
    try {
      const data = (await fetch()) ?? []
      if (id !== sequence) return
      if (JSON.stringify(data) !== JSON.stringify(cache.get(key)?.data)) state.data = data
      else if (state.data === undefined) state.data = data
      state.error = ''
      cache.set(key, { data, stamp: at, edit, time: Date.now() })
    } catch (e) {
      if (id !== sequence) return
      if (isLocked(e)) refreshStatus()
      else state.error = cleanError(e?.message ?? e)
    } finally {
      if (id === sequence) state.loading = false
    }
  }

  $effect(() => {
    const key = wanted
    const now = version
    const go = allowed
    const asked = app.reload
    untrack(() => {
      const entry = cache.get(key)
      if (key !== current) {
        current = key
        state.data = entry?.data
        state.error = ''
      }
      if (!go) {
        sequence++
        state.loading = false
        return
      }
      if (!entry || entry.edit !== asked || entry.stamp !== now || Date.now() - entry.time > OLD) reload()
      else state.data = entry.data
    })
  })

  $effect(() => {
    if (!every) return
    const timer = setInterval(() => { if (document.visibilityState === 'visible' && !untrack(() => state.loading)) untrack(reload) }, every)
    return () => clearInterval(timer)
  })

  return {
    get data() { return state.data },
    get loading() { return state.loading },
    get error() { return state.error },
    get pending() { return state.data === undefined && !state.error },
    reload,
  }
}
