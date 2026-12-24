// The servers and the machines, here and on every server, kept for the whole app: a page that
// opens shows what is known right away and then reads it again.
import { Go } from './store.svelte.js'

export const machines = $state({ overview: null, servers: null, remote: [], errors: {}, listed: false })

const clean = (e) => String(e?.message ?? e).replace(/^[A-Z]+(_[A-Z]+)+: /, '')
let session = 0
let read = 0

/** The espvault was locked or changed: what is on its servers is not known any more. */
export function forgetMachines() {
  session++
  read = 0
  Object.assign(machines, { servers: null, remote: [], errors: {}, listed: false })
}

async function loadRemote() {
  const mine = session
  let list
  try { list = (await Go.ListServers()) ?? [] } catch { /* the espvault is busy */ }
  if (mine !== session) return
  if (!list) { read = 0; return }
  machines.servers = list
  const got = await Promise.all(list.map(async (s) => {
    try { return { id: s.id, found: (await Go.ServerMachines(s.id)) ?? [] } } catch (e) { return { id: s.id, error: clean(e) } }
  }))
  if (mine !== session) return
  machines.errors = Object.fromEntries(got.filter((x) => x.error).map((x) => [x.id, x.error]))
  machines.remote = got.flatMap((x) => x.found ?? machines.remote.filter((m) => m.server === x.id))
  machines.listed = true
}

let reading = false

export async function loadMachines(now = false) {
  if (now || (!reading && Date.now() - read > 12000)) {
    read = Date.now()
    reading = true
    loadRemote().finally(() => { reading = false })
  }
  machines.overview = (await Go.VMOverview().catch(() => null)) ?? machines.overview
}
