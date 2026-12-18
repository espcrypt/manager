import { pick } from './lib/backend.js'
import { matches, hostOf, registrable } from './lib/domain.js'
import { generatePassword } from './lib/generate.js'

let backend = null

async function usage() {
  const { used } = await chrome.storage.local.get('used')
  return used ?? { accounts: {}, emails: {} }
}

async function touch(kind, key) {
  const used = await usage()
  used[kind][key] = Date.now()
  const keep = Object.entries(used[kind]).sort((x, y) => y[1] - x[1]).slice(0, 500)
  used[kind] = Object.fromEntries(keep)
  await chrome.storage.local.set({ used })
}
const getBackend = async () => (backend ??= await pick())

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.settings) { backend?.close?.(); backend = null }
})

function topEmails(list, recent = {}) {
  const seen = new Map()
  for (const a of list) {
    for (const value of [a.email, /@/.test(a.username) ? a.username : '']) {
      if (!value) continue
      const key = value.toLowerCase()
      const hit = seen.get(key) ?? { value, count: 0, last: 0 }
      hit.count++
      hit.last = Math.max(hit.last, a.updated || 0)
      seen.set(key, hit)
    }
  }
  return [...seen.values()].sort((x, y) => (recent[y.value.toLowerCase()] ?? 0) - (recent[x.value.toLowerCase()] ?? 0) || y.count - x.count || y.last - x.last).slice(0, 5).map((e) => e.value)
}

function sameSite(account, url) {
  const host = hostOf(url)
  return (account.urls ?? []).some((u) => registrable(hostOf(u)) === registrable(host))
}

async function lookup(url) {
  const b = await getBackend()
  const state = await b.state()
  if (state.state !== 'unlocked') return { state: state.state, mode: state.mode, items: [] }
  const all = await b.list()
  const used = await usage()
  const items = matches(all, url).sort((x, y) => (used.accounts[y.id] ?? 0) - (used.accounts[x.id] ?? 0))
  return { state: 'unlocked', mode: state.mode, items, emails: topEmails(all, used.emails) }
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
    await touch('accounts', message.id)
    return { username: full.username || full.email, email: full.email, password: full.password }
  }
  if (message.type === 'used-account') {
    await touch('accounts', message.id)
    return {}
  }
  if (message.type === 'used-email') {
    await touch('emails', String(message.email).toLowerCase())
    return {}
  }
  if (message.type === 'generate') {
    const b = await getBackend()
    return generatePassword(b, Math.min(64, Math.max(8, message.length | 0 || 24)))
  }
  if (message.type === 'popup') {
    if (sender.tab?.id) await chrome.tabs.sendMessage(sender.tab.id, { type: 'toggle', show: true }, { frameId: 0 }).catch(() => {})
    return {}
  }
  throw new Error('Unknown request')
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !message?.type || false) return false
  handle(message, sender).then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== 'fill-login') return
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (tab?.id) chrome.tabs.sendMessage(tab.id, { type: 'fillBest' }).catch(() => {})
})

chrome.action.onClicked.addListener(async (tab) => {
  try {
    if (!tab.id || !/^https?:/.test(tab.url ?? '')) throw new Error('no page')
    await chrome.tabs.sendMessage(tab.id, { type: 'toggle' }, { frameId: 0 })
  } catch {
    chrome.tabs.create({ url: chrome.runtime.getURL('app.html') })
  }
})

chrome.runtime.onInstalled.addListener(async () => {
  for (const tab of await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] })) {
    chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: ['content.js'] }).catch(() => {})
  }
})
