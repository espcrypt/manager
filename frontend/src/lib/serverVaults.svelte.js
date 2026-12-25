import { Go } from './store.svelte.js'

const address = (host, port) => (port && port !== 22 ? `${host}:${port}` : host)

/** The address of a server that is in use, or else its first one. */
export const serverAddress = (s) => (s.via === 'outside' ? address(s.outside, s.outsidePort) : address(s.host, s.port))

/** The addresses of a server that has two of them. */
export const serverAddresses = (s) => (s.outside ? [address(s.host, s.port), address(s.outside, s.outsidePort)] : [])

/** A server in a list to choose from: its name with the address behind it. */
export function serverTitle(s) {
  const at = serverAddress(s)
  return !s.host || s.name === s.host ? s.name : `${s.name} (${at})`
}

export const remote = $state({ listing: false, listed: false, error: '', servers: [] })

export const plainError = (e) => String(e?.message ?? e).replace(/^[A-Z]+(_[A-Z]+)+: /, '')
const wait = (ms) => new Promise((done) => setTimeout(done, ms))
export const within = (work, ms, message) => {
  let timer
  return Promise.race([work, new Promise((_, no) => { timer = setTimeout(() => no(message), ms) })]).finally(() => clearTimeout(timer))
}
export const listServers = () => within(Go.ListServers(), 20000, 'Your espvault takes too long to answer').then((l) => l ?? [])

const running = new Set()
const again = new Set()
let session = 0
let listAgain = false

export function forgetServerVaults() {
  session++
  listAgain = false
  running.clear()
  again.clear()
  Object.assign(remote, { listing: false, listed: false, error: '', servers: [] })
}

async function loadOne(id, connected) {
  if (running.has(id)) { again.add(id); return }
  running.add(id)
  const mine = session
  const set = (values) => {
    const entry = mine === session && remote.servers.find((x) => x.id === id)
    if (entry) Object.assign(entry, values)
  }
  set({ loading: true })
  try {
    if (!connected) await within(Go.CheckServer(id), 30000, 'The server takes too long to answer')
    const found = await within(Go.ServerVaults(id), 30000, 'The server takes too long to answer')
    set({ items: found?.containers ?? [], folders: found?.folders ?? [], error: '' })
  } catch (e) {
    set({ items: null, error: plainError(e) })
  }
  if (mine !== session) return
  set({ loading: false })
  running.delete(id)
  if (again.delete(id) && remote.servers.some((x) => x.id === id)) loadOne(id, true)
}

export async function loadServerVaults() {
  if (remote.listing) { listAgain = true; return }
  const mine = session
  remote.listing = true
  let list
  let error = ''
  for (let i = 0; i < 5 && !list; i++) {
    if (i) await wait(1000)
    if (mine !== session) return
    try { list = await listServers() } catch (e) { error = plainError(e) }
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

export const loadServer = (id) => (remote.servers.some((s) => s.id === id) ? loadOne(id, true) : loadServerVaults())
