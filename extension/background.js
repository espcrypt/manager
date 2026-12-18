import { pick } from './lib/backend.js'
import { matches, hostOf, registrable } from './lib/domain.js'
import { generatePassword } from './lib/generate.js'

let backend = null
const getBackend = async () => (backend ??= await pick())

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.settings) { backend?.close?.(); backend = null }
})

function sameSite(account, url) {
  const host = hostOf(url)
  return (account.urls ?? []).some((u) => registrable(hostOf(u)) === registrable(host))
}

async function lookup(url) {
  const b = await getBackend()
  const state = await b.state()
  if (state.state !== 'unlocked') return { state: state.state, mode: state.mode, items: [] }
  const items = matches(await b.list(), url)
  return { state: 'unlocked', mode: state.mode, items }
}

async function handle(message, sender) {
  const url = sender.url || sender.tab?.url || ''
  if (message.type === 'lookup') return lookup(url)
  if (message.type === 'secret' || message.type === 'code') {
    const b = await getBackend()
    const list = await b.list()
    const account = list.find((a) => a.id === message.id)
    if (!account || !sameSite(account, url)) throw new Error('This account does not belong to this site')
    if (message.type === 'code') return b.code(message.id)
    const full = await b.reveal(message.id)
    return { username: full.username || full.email, email: full.email, password: full.password }
  }
  if (message.type === 'generate') {
    const b = await getBackend()
    return generatePassword(b, Math.min(64, Math.max(8, message.length | 0 || 24)))
  }
  if (message.type === 'popup') {
    try { await chrome.action.openPopup() } catch {}
    return {}
  }
  throw new Error('Unknown request')
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !message?.type || message.type === 'popup-internal') return false
  handle(message, sender).then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== 'fill-login') return
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (tab?.id) chrome.tabs.sendMessage(tab.id, { type: 'fillBest' }).catch(() => {})
})
