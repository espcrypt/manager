// What is being sent and received. It stays when another page is opened.
import { app, Go, run, withVaultPIN, go } from './store.svelte.js'

export const send = $state({
  way: '', code: '', to: null, wrong: '', kind: 'files', paths: [], text: '', busy: false, done: null, message: '',
  codes: null, made: null, pasted: '', got: null, saved: '',
})

export async function loadCodes() {
  try { send.codes = (await Go.ListReceiveCodes()) ?? [] } catch { send.codes = [] }
}

// What came from somebody else is shown on the page Send, wherever it was opened.
export function showReceived(got) {
  Object.assign(send, { way: 'receive', got, saved: '', pasted: '', made: null })
  go('send')
}

export async function checkCode() {
  const code = send.code
  if (!code.trim()) return Object.assign(send, { to: null, wrong: '' })
  try {
    const to = await Go.CheckReceiveCode(code)
    if (send.code === code) Object.assign(send, { to, wrong: '' })
  } catch (e) {
    if (send.code === code) Object.assign(send, { to: null, wrong: String(e?.message ?? e) })
  }
}

export async function encrypt() {
  if (send.busy || !send.to) return
  send.busy = true
  try {
    if (send.kind === 'text') {
      const message = await run(() => Go.SendText(send.code, send.text))
      if (typeof message === 'string') Object.assign(send, { message, text: '' })
      return
    }
    const list = await run(() => Go.SendFiles(send.code, [...send.paths]))
    if (!Array.isArray(list)) return
    send.done = [...(send.done ?? []), ...list.filter((d) => !d.error)]
    send.paths = send.paths.filter((p) => list.some((d) => d.path === p && d.error))
    for (const d of list) if (d.error) await run(() => { throw d.error })
  } finally { send.busy = false }
}

export const addPaths = (paths) => { send.paths = [...new Set([...send.paths, ...paths])] }

export function another() { Object.assign(send, { code: '', to: null, wrong: '', paths: [], text: '', done: null, message: '' }) }

export async function openText(text) {
  if (!text.trim() || send.busy) return
  send.busy = true
  try {
    const got = await withVaultPIN(() => Go.OpenReceivedText(text), null, 'Unlock your espvault to open this message.')
    if (got?.text) Object.assign(send, { got, pasted: '', saved: '' })
  } finally { send.busy = false }
}

export async function makeCode(name) {
  const made = await withVaultPIN(() => Go.MakeReceiveCode(name), null, 'Unlock your espvault to make a receive code.')
  if (made?.code) { send.made = made; await loadCodes() }
  return !!made?.code
}

export const canReceive = () => app.status.connected && app.status.send
