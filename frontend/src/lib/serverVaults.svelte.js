// The vaults on every server, kept for the whole app: loading starts as soon as
// the espvault is unlocked, whichever page is open.
import { Go } from './store.svelte.js'

/** A server in a list to choose from: its name with the address behind it. */
export function serverTitle(s) {
  const at = s.port && s.port !== 22 ? `${s.host}:${s.port}` : s.host
  return !s.host || s.name === s.host ? s.name : `${s.name} (${at})`
}

export const remote = $state({ listing: false, listed: false, error: '', servers: [] })

const clean = (e) => String(e?.message ?? e).replace(/^[A-Z]+(_[A-Z]+)+: /, '')
const wait = (ms) => new Promise((done) => setTimeout(done, ms))
const running = {}
const again = {}
let session = 0
let listAgain = false

export function forgetServerVaults() {
  session++
  Object.assign(remote, { listing: false, listed: false, error: '', servers: [] })
}

async function loadOne(id, connected) {
  if (running[id]) { again[id] = true; return }
  running[id] = true
  const mine = session
  const set = (values) => {
    const entry = mine === session && remote.servers.find((x) => x.id === id)
    if (entry) Object.assign(entry, values)
  }
  set({ loading: true })
  try {
    if (!connected) await Go.CheckServer(id)
    const found = await Go.ServerVaults(id)
    set({ items: found?.containers ?? [], folders: found?.folders ?? [], error: '' })
  } catch (e) {
    set({ items: null, error: clean(e) })
  }
  set({ loading: false })
  delete running[id]
  if (again[id]) {
    delete again[id]
    if (remote.servers.some((x) => x.id === id)) loadOne(id, true)
  }
}

export async function loadServerVaults() {
  if (remote.listing) { listAgain = true; return }
  const mine = session
  remote.listing = true
  let list
  let error = ''
  // The espvault can be busy right after it is unlocked, so try a few times.
  for (let i = 0; i < 5 && !list; i++) {
    if (i) await wait(1000)
    if (mine !== session) return
    try { list = (await Go.ListServers()) ?? [] } catch (e) { error = clean(e) }
  }
  if (mine !== session) return
  remote.listing = false
  remote.listed = true
  remote.error = list ? '' : error
  if (list) {
    remote.servers = list.map((s) => {
      const have = remote.servers.find((x) => x.id === s.id)
      return { id: s.id, name: s.name, loading: true, items: have?.items ?? null, folders: have?.folders ?? [], error: have?.error ?? '' }
    })
    for (const s of list) loadOne(s.id, s.connected)
  }
  if (listAgain) { listAgain = false; loadServerVaults() }
}

// Read one server again, for example after a change.
export const loadServer = (id) => (remote.servers.some((s) => s.id === id) ? loadOne(id, true) : loadServerVaults())
