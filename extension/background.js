import { pick, getSettings, dropCache, Manager, WIPE_CACHE } from './lib/backend.js'
import { matches, sameSite, hostOf, registrable } from './lib/domain.js'
import { generatePassword } from './lib/generate.js'

// ---- the connection: one for the pages of the extension and all websites

let backend = null
let made = '' // the settings it was made with
let picking = null
let seen = null // the last state, and when

async function ready() {
  const settings = JSON.stringify(await getSettings())
  if (settings !== made) { made = settings; await drop() }
  if (backend) return backend
  picking ??= pick().finally(() => { picking = null })
  return (backend = await picking)
}

async function drop() {
  const last = backend
  backend = null
  seen = null
  await last?.close()
}

// A website asks at every field, so what was known a moment ago is enough. The
// app that is not there is not looked for again at once either.
let asking = null
async function current(recent = false) {
  if (recent && seen && Date.now() - seen.at < (seen.state.state === 'offline' ? 5000 : 1500)) return seen.state
  asking ??= (async () => {
    let state = await (await ready()).state()
    // The app can have been started, or the board plugged in, since the last time.
    if (state.state === 'offline' && !(backend instanceof Manager && backend.alive)) {
      const before = backend
      await drop()
      const next = await ready()
      if (next.constructor !== before?.constructor) state = await next.state()
    }
    seen = { state, at: Date.now() }
    return state
  })().finally(() => { asking = null })
  return asking
}

const OPS = {
  state: () => current(),
  approve: async (b) => { if (!b.approve) throw new Error('Unlock it with the passphrase'); await b.approve() },
  unlock: (b, passphrase) => b.unlock(passphrase),
  lock: (b) => b.lock(),
  list: (b) => b.list(),
  reveal: (b, id) => b.reveal(id),
  code: (b, id) => b.code(id),
  save: (b, account) => b.save(account),
  remove: (b, id) => b.remove(id),
  passkeys: (b) => b.passkeys(),
  generate: (b, length, options) => generatePassword(b, length ?? 24, options ?? {}),
  refresh: () => dropCache(),
  reset: async () => { await dropCache(); await drop() },
}

async function forPages({ op, args = [] }) {
  if (!Object.hasOwn(OPS, op)) throw new Error('Unknown request')
  const alone = op === 'state' || op === 'refresh' || op === 'reset'
  try {
    return await OPS[op](alone ? null : await ready(), ...args)
  } finally {
    if (['approve', 'unlock', 'lock'].includes(op)) seen = null
  }
}

// ---- what was used last

async function usage() {
  const { used } = await chrome.storage.local.get('used')
  return used ?? { accounts: {}, emails: {} }
}

async function touch(kind, key) {
  const used = await usage()
  used[kind][key] = Date.now()
  used[kind] = Object.fromEntries(Object.entries(used[kind]).sort((x, y) => y[1] - x[1]).slice(0, 500))
  await chrome.storage.local.set({ used })
}

function topEmails(list, recent = {}) {
  const found = new Map()
  for (const a of list) {
    for (const value of [a.email, /@/.test(a.username) ? a.username : '']) {
      if (!value) continue
      const key = value.toLowerCase()
      const hit = found.get(key) ?? { value, count: 0, last: 0 }
      hit.count++
      hit.last = Math.max(hit.last, a.updated || 0)
      found.set(key, hit)
    }
  }
  const at = (e) => recent[e.value.toLowerCase()] ?? 0
  return [...found.values()].sort((x, y) => at(y) - at(x) || y.count - x.count || y.last - x.last).slice(0, 5).map((e) => e.value)
}

// ---- websites

const site = (url) => registrable(hostOf(url))

async function lookup(url) {
  const { state, mode } = await current(true)
  if (state !== 'unlocked') return { state, mode, items: [] }
  const all = await (await ready()).list()
  const used = await usage()
  // A website gets the names, never a secret or a code.
  const items = matches(all, url).sort((x, y) => (used.accounts[y.id] ?? 0) - (used.accounts[x.id] ?? 0))
    .map(({ id, title, username, email, hasPassword, hasTotp }) => ({ id, title, username, email, hasPassword, hasTotp }))
  return { state, mode, items, emails: topEmails(all, used.emails) }
}

// ---- a login that was just typed: kept in memory until it is saved, for two minutes

const WIPE_TYPED = 'wipe-typed'
const KEEP = 120000

async function typed(name) {
  const got = (await chrome.storage.session.get(name))[name]
  return got && Date.now() - got.at < KEEP ? got : null
}

async function keepTyped(name, value) {
  await chrome.storage.session.set({ [name]: { ...value, at: Date.now() } })
  await chrome.alarms.create(WIPE_TYPED, { when: Date.now() + KEEP })
}

const forgetTyped = () => chrome.storage.session.remove(['pendingSave', 'typedUser'])

chrome.alarms.onAlarm.addListener(async ({ name }) => {
  if (name === WIPE_CACHE) await dropCache()
  if (name === WIPE_TYPED) await forgetTyped()
})

async function pendingDecision(url) {
  const p = await typed('pendingSave')
  if (!p || site(p.url) !== site(url)) return { action: 'none' }
  const title = site(p.url)
  const { state } = await current(true)
  if (state !== 'unlocked') return { action: 'locked', title, username: p.username }
  const b = await ready()
  const here = (await b.list()).filter((a) => sameSite(a, p.url))
  const name = p.username.toLowerCase()
  const mine = name ? here.filter((a) => [a.username, a.email].some((v) => v && v.toLowerCase() === name)) : here
  let change = null
  for (const a of mine.slice(0, 5)) {
    if (a.hasPassword && (await b.reveal(a.id)).password === p.password) { await forgetTyped(); return { action: 'none' } }
    change ??= a
  }
  // Without a name it is only clear which login it is when there is one.
  if (change && (name || mine.length === 1)) return { action: 'update', title: change.title, username: p.username, id: change.id }
  return { action: 'new', title, username: p.username }
}

async function saveLogin(url) {
  const decision = await pendingDecision(url)
  const p = await typed('pendingSave')
  if (!p || decision.action === 'none') throw new Error('Nothing to save')
  if (decision.action === 'locked') throw new Error('Unlock espcrypt first')
  const b = await ready()
  if (decision.action === 'update') {
    await b.save({ ...(await b.reveal(decision.id)), password: p.password })
  } else {
    const mail = /@/.test(p.username)
    await b.save({ id: 0, title: decision.title, urls: [p.origin], username: mail ? '' : p.username, email: mail ? p.username : '', password: p.password, notes: '', folder: '', totp: null, fields: [] })
  }
  await forgetTyped()
  return { action: decision.action, title: decision.title }
}

async function forWebsite(message, sender) {
  const url = sender.url || ''
  switch (message.type) {
    case 'lookup':
      // The shortcut fills the page, not the frame of another site in it.
      if (message.page && site(url) !== site(sender.tab?.url)) return { state: 'none', items: [] }
      return lookup(url)
    case 'secret':
    case 'code': {
      const b = await ready()
      const account = (await b.list()).find((a) => a.id === message.id)
      if (!account || !sameSite(account, url)) throw new Error('This account does not belong to this site')
      if (message.type === 'code') return { code: (await b.code(message.id)).code }
      const full = await b.reveal(message.id)
      await touch('accounts', message.id)
      return { username: full.username || full.email, email: full.email, password: full.password }
    }
    case 'pending-user':
      if (message.username) await keepTyped('typedUser', { username: String(message.username).slice(0, 256), url })
      return {}
    case 'pending-save': {
      const password = String(message.password ?? '')
      if (password.length < 4) return {}
      let username = String(message.username ?? '')
      if (!username) {
        // Many sites ask for the name on the page before.
        const before = await typed('typedUser')
        if (before && site(before.url) === site(url)) username = before.username
      }
      await keepTyped('pendingSave', { username, password, url, origin: new URL(url).origin })
      return {}
    }
    case 'get-pending': return pendingDecision(url)
    case 'save-login': return saveLogin(url)
    case 'dismiss-pending': await forgetTyped(); return {}
    case 'used-email': await touch('emails', String(message.email).toLowerCase()); return {}
    case 'generate': return generatePassword(await ready(), 24)
    case 'popup':
      if (sender.tab?.id) await chrome.tabs.sendMessage(sender.tab.id, { type: 'toggle', show: true }, { frameId: 0 }).catch(() => {})
      return {}
  }
  throw new Error('Unknown request')
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !message) return false
  let work
  if (message.target === 'backend') {
    // Only the pages of the extension itself, never the script in a website.
    if (sender.origin !== location.origin) return false
    work = forPages(message)
  } else if (message.type && !message.target) work = forWebsite(message, sender)
  else return false
  work.then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})

// ---- the button and the shortcut

chrome.commands.onCommand.addListener((command, tab) => {
  if (command === 'fill-login' && tab?.id) chrome.tabs.sendMessage(tab.id, { type: 'fillBest' }).catch(() => {})
})

async function showPanel(tab) {
  const send = () => chrome.tabs.sendMessage(tab.id, { type: 'toggle' }, { frameId: 0 })
  if (/^https?:/.test(tab.url ?? '')) {
    try { if ((await send())?.ok) return } catch {}
    try {
      await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] })
      if ((await send())?.ok) return
    } catch {}
  }
  // No panel in a page of the browser itself.
  try {
    await chrome.action.setPopup({ tabId: tab.id, popup: 'popup.html' })
    await chrome.action.openPopup()
  } catch {
    await chrome.windows.create({ url: chrome.runtime.getURL('popup.html'), type: 'popup', width: 470, height: 640 })
  } finally {
    await chrome.action.setPopup({ tabId: tab.id, popup: '' }).catch(() => {})
  }
}

chrome.action.onClicked.addListener(showPanel)

chrome.runtime.onInstalled.addListener(async () => {
  for (const tab of await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'], discarded: false })) {
    chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: ['content.js'] }).catch(() => {})
  }
})
