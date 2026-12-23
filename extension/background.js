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

async function getBackend() {
  // The app can have been started, or the board plugged in, since the last time.
  if (backend && (await backend.state()).state === 'offline') { await backend.close(); backend = null }
  return (backend ??= await pick())
}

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

async function pendingDecision(url) {
  const { pendingSave: p } = await chrome.storage.session.get('pendingSave')
  if (!p || Date.now() - p.at > 120000 || registrable(hostOf(p.url)) !== registrable(hostOf(url))) return { action: 'none' }
  const b = await getBackend()
  const state = await b.state()
  const title = registrable(hostOf(p.url)) || hostOf(p.url)
  if (state.state !== 'unlocked') return { action: 'locked', title, username: p.username }
  const same = (await b.list()).find((a) => sameSite(a, p.url) && [a.username, a.email].some((v) => v && v.toLowerCase() === p.username.toLowerCase()))
  if (same) {
    const full = await b.reveal(same.id)
    return full.password === p.password ? { action: 'none' } : { action: 'update', title: same.title, username: p.username, id: same.id }
  }
  return { action: 'new', title, username: p.username }
}

async function saveLogin() {
  const { pendingSave: p } = await chrome.storage.session.get('pendingSave')
  if (!p) throw new Error('Nothing to save')
  const decision = await pendingDecision(p.url)
  const b = await getBackend()
  if (decision.action === 'update') {
    const full = await b.reveal(decision.id)
    await b.save({ ...full, password: p.password })
  } else if (decision.action === 'new') {
    const mail = /@/.test(p.username)
    await b.save({ id: 0, title: decision.title, urls: [p.origin], username: mail ? '' : p.username, email: mail ? p.username : '', password: p.password, notes: '', folder: '', totp: null, fields: [] })
  } else throw new Error('Unlock espcrypt first')
  await chrome.storage.session.remove('pendingSave')
  return { action: decision.action, title: decision.title }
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
  if (message.type === 'pending-save') {
    const origin = new URL(url).origin
    if (!message.password || message.password.length < 4) return {}
    await chrome.storage.session.set({ pendingSave: { username: String(message.username ?? ''), password: message.password, url, origin, at: Date.now() } })
    return {}
  }
  if (message.type === 'get-pending') return pendingDecision(url)
  if (message.type === 'save-login') return saveLogin()
  if (message.type === 'dismiss-pending') {
    await chrome.storage.session.remove('pendingSave')
    return {}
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
  if (sender.id !== chrome.runtime.id || !message?.type || message.target) return false
  handle(message, sender).then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== 'fill-login') return
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (tab?.id) chrome.tabs.sendMessage(tab.id, { type: 'fillBest' }).catch(() => {})
})

const injectable = (url) => /^https?:\/\//.test(url ?? '') && !/^https:\/\/(chromewebstore\.google\.com|chrome\.google\.com\/webstore)/.test(url)

async function route(tab) {
  if (!tab?.id) return
  try { await chrome.action.setPopup({ tabId: tab.id, popup: injectable(tab.url) ? '' : 'popup.html' }) } catch {}
}

async function routeAll() {
  for (const tab of await chrome.tabs.query({})) route(tab)
}

chrome.tabs.onUpdated.addListener((id, info, tab) => { if (info.url || info.status === 'loading') route(tab) })
chrome.tabs.onActivated.addListener(async ({ tabId }) => route(await chrome.tabs.get(tabId).catch(() => null)))
chrome.tabs.onCreated.addListener(route)
chrome.runtime.onStartup.addListener(routeAll)
routeAll()

async function showPanel(tab) {
  const send = () => chrome.tabs.sendMessage(tab.id, { type: 'toggle' }, { frameId: 0 })
  try { return await send() } catch {}
  try {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] })
    await new Promise((r) => setTimeout(r, 200))
    return await send()
  } catch {}
  try {
    await chrome.action.setPopup({ tabId: tab.id, popup: 'popup.html' })
    await chrome.action.openPopup()
  } catch {
    chrome.windows.create({ url: chrome.runtime.getURL('popup.html'), type: 'popup', width: 470, height: 640 })
  }
}

chrome.action.onClicked.addListener(showPanel)

chrome.runtime.onInstalled.addListener(async () => {
  routeAll()
  for (const tab of await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] })) {
    chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: ['content.js'] }).catch(() => {})
  }
})
