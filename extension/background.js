import { pick, getSettings, saveSettings, dropCache, byApp, Manager, WIPE_CACHE } from './lib/backend.js'
import { matches, sameSite, hostOf, registrable } from './lib/domain.js'
import { generatePassword, passwordFor } from './lib/generate.js'
import { passwordPage, begun, finished, dropped, undone } from './lib/change.js'
import { ownPage, openPages, inFrame } from './lib/browser.js'
import { ownsPort } from './lib/transport.js'
import { usbPort } from './lib/usbport.js'
import { make, use, mayUse, idOf, idFor, isOurs } from './lib/passkey.js'
import { sleep } from './lib/util.js'

if (!chrome.offscreen) ownsPort(usbPort)

// ---- the connection: one for the pages of the extension and all websites

let backend = null
let made = '' // the settings it was made with
let picking = null
let seen = null // the last state, and when
let approving = null // the question that is open in the app
let working = 0

async function ready() {
  // What a website may show does not change the connection.
  const { mode, link, host, pairing, autoLock } = await getSettings()
  const settings = JSON.stringify([mode, link, host, pairing, autoLock])
  if (settings !== made) { made = settings; await drop() }
  if (backend) return backend
  picking ??= pick().finally(() => { picking = null })
  return (backend = await picking)
}

async function drop() {
  const last = backend
  backend = null
  seen = null
  keys = null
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
    if (state.state !== 'unlocked') keys = null
    if (state.passkeys) await knowPasskeys(true)
    if (state.extension?.old) told()
    seen = { state, at: Date.now() }
    return state
  })().finally(() => { asking = null })
  return asking
}

// The app asks its question once, however often the button is clicked.
function approve() {
  return (approving ??= (async () => {
    const b = await ready()
    if (!b.approve) throw new Error('Unlock it with the passphrase')
    await b.approve()
  })().finally(() => { approving = null; seen = null }))
}

// The passkeys take a while to read and seldom change. The espvault counts that.
let keys = null
function passkeys() {
  const rev = seen?.state.passkeyRev
  if (!keys || keys.rev !== rev || Date.now() - keys.at > 300000) {
    const mine = keys = { rev, at: Date.now(), list: ready().then((b) => b.passkeys()).then((list) => list ?? []) }
    mine.list.catch(() => { if (keys === mine) keys = null })
  }
  return keys.list
}

const OPS = {
  state: async () => ({ ...(await current()), asking: !!approving, update: !!waiting }),
  approve: async (windowId) => { await approve(); checkTyped(); comeBack(windowId) },
  // close: a website asked for it, so that is where somebody goes on.
  unlock: async (passphrase, board) => {
    await (await ready()).unlock(passphrase, board)
    checkTyped()
    const close = Date.now() < forPage
    forPage = 0
    return { close }
  },
  lock: async () => { await (await ready()).lock() },
  choose: async (board) => { await (await ready()).choose(board) },
  show: async () => { await (await ready()).show() },
  list: async () => (await ready()).list(),
  reveal: async (id) => (await ready()).reveal(id),
  code: async (id) => (await ready()).code(id),
  codes: async () => (await ready()).codes(),
  copy: async (id, field) => { const b = await ready(); return b.copy ? b.copy(id, field) : false },
  fill: (tabId, id) => fillTab(tabId, id),
  used: () => usage(),
  save: async (account) => (await ready()).save(account),
  remove: async (id) => (await ready()).remove(id),
  passkeys: () => passkeys(),
  change: (id) => startChange(id),
  unfinished: async () => (await unfinished()),
  settle: (id, fresh) => settle(id, fresh),
  generate: async (length, options) => generatePassword(await ready(), length, options),
  refresh: async () => { keys = null; await dropCache() },
  reset: async () => { await dropCache(); await drop() },
  // The answer goes first: the page that asked closes with it.
  restart: async () => { setTimeout(restart, 100) },
}

async function forPages({ op, args = [] }) {
  if (!Object.hasOwn(OPS, op)) throw new Error('Unknown request')
  working++
  try {
    return await OPS[op](...args)
  } finally {
    working--
    if (['approve', 'unlock', 'lock', 'choose'].includes(op)) { seen = null; keys = null }
  }
}

// ---- what was used last

async function usage() {
  const { used } = await chrome.storage.local.get('used')
  return { accounts: {}, emails: {}, ...used }
}

async function touch(kind, key) {
  const used = await usage()
  used[kind][key] = Date.now()
  used[kind] = Object.fromEntries(Object.entries(used[kind]).sort((x, y) => y[1] - x[1]).slice(0, 500))
  await chrome.storage.local.set({ used })
}

function topEmails(list, recent) {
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
  return [...found.values()].sort((x, y) => at(y) - at(x) || y.count - x.count || y.last - x.last).slice(0, 3).map((e) => e.value)
}

// ---- websites

const site = (url) => registrable(hostOf(url))

async function lookup(url) {
  const now = await current(true)
  const { state, mode, quick } = now
  if (state !== 'unlocked') return { state, mode, quick, app: byApp(now), items: [] }
  const all = await (await ready()).list()
  const used = await usage()
  // A website gets the names, never a secret or a code.
  const items = matches(all, url).sort((x, y) => (used.accounts[y.id] ?? 0) - (used.accounts[x.id] ?? 0))
    .map(({ id, title, username, email, hasPassword, hasTotp }) => ({ id, title, username, email, hasPassword, hasTotp }))
  return { state, mode, items, emails: topEmails(all, used.emails) }
}

async function secretFor(id, url) {
  const b = await ready()
  const account = (await b.list()).find((a) => a.id === id)
  if (!account || !sameSite(account, url)) throw new Error('This account does not belong to this site')
  const full = await b.reveal(id)
  await touch('accounts', id)
  return { username: full.username || full.email, email: full.email, password: full.password }
}

// The frames of a tab, with the fields the script in them sees. A tab that was
// open before the extension was there gets the script first.
async function framesOf(tabId) {
  const target = { tabId, allFrames: true }
  try {
    await chrome.scripting.executeScript({ target, files: ['content.js'] })
    const found = await chrome.scripting.executeScript({ target, func: () => ({ url: location.href, ...globalThis.__espcrypt?.fields?.() }) })
    return found.filter((f) => f.result).map((f) => ({ frameId: f.frameId, documentId: f.documentId, ...f.result }))
  } catch {
    throw new Error('The browser does not let an extension fill this page')
  }
}

// fillTab fills an account in the page, or in the frame of the page that has
// the login. Each frame has to be of the site of the account itself.
async function fillTab(tabId, id, frames = null) {
  const b = await ready()
  const account = (await b.list()).find((a) => a.id === id)
  if (!account) throw new Error('Account not found')
  frames ??= await framesOf(tabId)
  const own = frames.filter((f) => sameSite(account, f.url))
  if (!own.length) throw new Error('This page is of another site')
  const best = (has) => own.filter(has).sort((x, y) => x.frameId - y.frameId)[0]
  const send = (frame, message) => chrome.tabs.sendMessage(tabId, { ...message, origin: new URL(frame.url).origin }, inFrame(frame)).catch(() => null)
  const login = account.hasPassword || account.username || account.email ? best((f) => f.password) ?? best((f) => f.user) : null
  const code = account.hasTotp ? best((f) => f.otp) : null
  let done = null
  if (login) done = await send(login, { type: 'fill', secret: await secretFor(id, login.url) })
  if (code) done = (await send(code, { type: 'fill', code: (await b.code(id)).code })) ?? done
  if (!done?.ok) throw new Error('There is no login on this page')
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

// Many sites log in at one address and go on at another, so it is of the tab.
const ofPage = (p, url, tabId) => !!p && (p.tab === tabId || site(p.url) === site(url))

// The page asks what to do with it, after it was unlocked too.
async function checkTyped() {
  const p = await typed('pendingSave')
  if (p?.tab) chrome.tabs.sendMessage(p.tab, { type: 'check' }, { frameId: 0 }).catch(() => {})
}

async function decide(p) {
  const title = site(p.url)
  const now = await current(true)
  const { state } = now
  if (state === 'locked' || state === 'approval') return { action: 'locked', app: byApp(now), title, username: p.username }
  if (state !== 'unlocked') return { action: 'none' }
  const b = await ready()
  const here = (await b.list()).filter((a) => sameSite(a, p.url))
  const name = p.username.toLowerCase()
  const mine = name ? here.filter((a) => [a.username, a.email].some((v) => v && v.toLowerCase() === name)) : here
  let change = null
  for (const a of mine.slice(0, 5)) {
    if (a.hasPassword && (await b.reveal(a.id)).password === p.password) return { action: 'same', title: a.title }
    change ??= a
  }
  // Without a name it is only clear which login it is when there is one.
  if (change && (name || mine.length === 1)) return { action: 'update', title: change.title, username: p.username || change.username || change.email, id: change.id }
  return { action: 'new', title, username: p.username }
}

async function pendingDecision(url, tabId) {
  const p = await typed('pendingSave')
  if (!ofPage(p, url, tabId)) return { action: 'none' }
  const decision = await decide(p)
  if (decision.action === 'same') await forgetTyped()
  return decision
}

async function saveLogin(url, tabId) {
  const p = await typed('pendingSave')
  if (!ofPage(p, url, tabId)) throw new Error('This login was kept for two minutes and is gone')
  let decision = await decide(p)
  if (decision.action === 'locked') {
    if (!decision.app) throw new Error('Unlock espcrypt first')
    await approve()
    decision = await decide(p)
  }
  if (decision.action === 'locked' || decision.action === 'none') throw new Error('Your espvault is not connected or locked')
  const b = await ready()
  if (decision.action === 'update') {
    await b.save({ ...(await b.reveal(decision.id)), password: p.password })
  } else if (decision.action === 'new') {
    const mail = /@/.test(p.username)
    await b.save({ id: 0, title: decision.title, urls: [p.origin], username: mail ? '' : p.username, email: mail ? p.username : '', password: p.password, notes: '', folder: '', totp: null, fields: [] })
  }
  await forgetTyped()
  return { action: decision.action, title: decision.title }
}

// ---- a new password for an account, made on the site and saved in one go
//
// This knows how far it is, for each tab. The script in the page tells what is
// on it and shows the next step in a card. Nothing goes to the page before
// somebody clicks in that card, and only to a page of the site of the account.

const CHANGE_FOR = 30 * 60000
const changeName = (tabId) => `change-${tabId}`

async function changing(tabId) {
  const name = changeName(tabId)
  const p = (await chrome.storage.session.get(name))[name]
  return p && Date.now() - p.at < CHANGE_FOR ? p : null
}
async function keepChange(tabId, p) {
  const next = { ...p, at: Date.now() }
  await chrome.storage.session.set({ [changeName(tabId)]: next })
  return next
}
const anyChange = async () => Object.entries(await chrome.storage.session.get(null)).some(([name, p]) => name.startsWith('change-') && Date.now() - p.at < CHANGE_FOR)
const endChange = (tabId) => chrome.storage.session.remove(changeName(tabId))
chrome.tabs.onRemoved.addListener((tabId) => endChange(tabId))

// Changes of which it is not known whether the site took them: names only.
const unfinished = async () => (await chrome.storage.local.get('unfinished')).unfinished ?? {}
async function setUnfinished(id, title) {
  const all = await unfinished()
  if (title) all[id] = { title, at: Date.now() }
  else delete all[id]
  await chrome.storage.local.set({ unfinished: all })
}

async function accountOf(id) {
  const account = (await (await ready()).list()).find((a) => a.id === id)
  if (!account) throw new Error('Account not found')
  return account
}

async function startChange(id, tabId = 0) {
  const account = await accountOf(id)
  const { url, sure } = await passwordPage(account)
  const p = { id, title: account.title, name: account.username || account.email, hasTotp: account.hasTotp, urls: account.urls, url, sure, phase: 'start', tries: 0 }
  if (tabId) {
    await keepChange(tabId, p)
    await chrome.tabs.update(tabId, { url })
  } else await keepChange((await chrome.tabs.create({ url })).id, p)
}

// The app opens the site with the number of the account behind it. Whoever
// makes such a link gets no further than the question in the card.
chrome.tabs.onUpdated.addListener(async (tabId, { url }) => {
  const id = Number(url?.match(/^https?:.*#espcrypt-change=(\d+)$/)?.[1])
  if (id) await keepChange(tabId, { id, title: site(url), name: '', urls: [new URL(url).origin], phase: 'open' })
})

async function changeFrames(tabId, p) {
  const target = { tabId, allFrames: true }
  const found = await chrome.scripting.executeScript({ target, func: () => ({ url: location.href, ...globalThis.__espcrypt?.change?.() }) }).catch(() => [])
  return found.filter((f) => f.result && sameSite(p, f.result.url)).map((f) => ({ frameId: f.frameId, documentId: f.documentId, ...f.result })).sort((x, y) => x.frameId - y.frameId)
}
const toFrame = (tabId, frame, message) => chrome.tabs.sendMessage(tabId, { ...message, origin: new URL(frame.url).origin }, inFrame(frame)).catch(() => null)

const card = (p, step, more = {}) => ({ step, title: p.title, name: p.name, ...more })
async function lookChange(tab) {
  let p = await changing(tab.id)
  if (!p) return {}
  if (p.phase === 'done') {
    if (Date.now() - p.at < 30000) return card(p, 'done')
    await endChange(tab.id)
    return {}
  }
  if (p.phase === 'open') {
    if ((await current(true)).state !== 'unlocked') return card(p, 'locked')
    if (sameSite(await accountOf(p.id), tab.url)) {
      await startChange(p.id, tab.id)
      return card(p, 'opening')
    }
    await endChange(tab.id)
    return {}
  }
  const frames = await changeFrames(tab.id, p)
  const form = frames.find((f) => f.form)
  if (p.phase === 'start') {
    if (form) return card(p, 'form')
    if (p.hasTotp && frames.some((f) => f.otp)) return card(p, 'code')
    if (frames.some((f) => f.login)) {
      if (!p.login) await keepChange(tab.id, { ...p, login: true })
      return card(p, 'login')
    }
    if (frames.some((f) => f.link)) return card(p, 'link')
    // Many sites go to their first page after the login.
    return card(p, p.sure && p.login ? 'again' : 'search')
  }
  // Text that was there before says nothing.
  if (!p.good && frames.some((f) => f.good)) {
    if ((await current(true)).state !== 'unlocked') return card(p, 'locked')
    await settle(p.id, true)
    await keepChange(tab.id, { ...p, phase: 'done' })
    return card(p, 'done')
  }
  const gone = !form
  if (gone !== !!p.gone) p = await keepChange(tab.id, { ...p, gone: gone ? Date.now() : 0 })
  if (p.gone) return card(p, Date.now() - p.gone > 2500 ? 'sure' : 'sent')
  if (p.phase === 'filled') return card(p, 'press')
  return card(p, Date.now() - p.since > 6000 ? 'refused' : 'sent')
}

// settle: the site took the new password, or it did not. A page that goes on
// meanwhile asks for the same.
const settling = new Map()
function settle(id, fresh) {
  if (!settling.has(id)) settling.set(id, (async () => {
    const b = await ready()
    const full = await b.reveal(id)
    await b.save(fresh ? finished(full) : dropped(full))
    await setUnfinished(id, '')
  })().finally(() => settling.delete(id)))
  return settling.get(id)
}

async function fillChange(tab, p) {
  const frames = await changeFrames(tab.id, p)
  const frame = frames.find((f) => f.form)
  if (!frame) throw new Error('There are no fields for a new password on this page')
  const b = await ready()
  const full = await b.reveal(p.id)
  const password = await passwordFor(b, { ...frame.form, tries: p.tries })
  await b.save(begun(full, password))
  await setUnfinished(p.id, p.title)
  const good = frames.some((f) => f.good)
  // Before the page can go on: the next one asks how far it is.
  await keepChange(tab.id, { ...p, phase: 'sent', since: Date.now(), good, gone: 0, tries: p.tries + 1 })
  const done = await toFrame(tab.id, frame, { type: 'change-fill', current: full.password, fresh: password })
  if (done && !done.ok) {
    // Nothing went to the site: as it was.
    await b.save(full)
    if (p.phase === 'start') await setUnfinished(p.id, '')
    await keepChange(tab.id, { ...p, tries: p.tries + 1 })
    throw new Error(done.cut ? 'This site takes a shorter password; try again' : 'The page changed; try again')
  }
  if (done && !done.sent) await keepChange(tab.id, { ...p, phase: 'filled', since: Date.now(), good, gone: 0, tries: p.tries + 1 })
  return {}
}

async function stepChange(tab, step) {
  const p = await changing(tab.id)
  if (!p) throw new Error('This took too long; start again')
  switch (step) {
    case 'form': case 'refused': case 'press': return fillChange(tab, p)
    case 'locked': {
      await openFor(tab)
      return {}
    }
    case 'login': case 'code': {
      const frames = await changeFrames(tab.id, p)
      const frame = frames.find((f) => (step === 'code' ? f.otp : f.login))
      if (!frame) throw new Error('There is no login on this page any more')
      const message = step === 'code' ? { type: 'fill', code: (await (await ready()).code(p.id)).code } : { type: 'fill', secret: await secretFor(p.id, frame.url) }
      if (!(await toFrame(tab.id, frame, message))?.ok) throw new Error('There is no login on this page any more')
      return {}
    }
    case 'link': {
      const link = (await changeFrames(tab.id, p)).find((f) => f.link)?.link
      if (!link || !sameSite(p, link)) throw new Error('That link is gone')
      await chrome.tabs.update(tab.id, { url: link })
      return {}
    }
    case 'again': await keepChange(tab.id, { ...p, login: false }); await chrome.tabs.update(tab.id, { url: p.url }); return {}
    case 'yes': await settle(p.id, true); await keepChange(tab.id, { ...p, phase: 'done' }); return {}
    case 'no': await settle(p.id, false); await endChange(tab.id); return {}
    case 'undo': {
      const b = await ready()
      await b.save(undone(await b.reveal(p.id)))
      await setUnfinished(p.id, p.title)
      await keepChange(tab.id, { ...p, phase: 'filled', good: true, gone: 1 })
      return {}
    }
    case 'stop': await endChange(tab.id); return {}
  }
  throw new Error('Unknown request')
}

// ---- passkeys, made and used on the espvault

// The browser says which website it is, never the website itself.
const originOf = (sender) => (sender.origin && sender.origin !== 'null' ? sender.origin : new URL(sender.url).origin)

// Whether an espvault with passkeys was ever seen here. Without one nobody is
// told that it is not connected, or takes long (passkeys.js).
let known = null
const noneHere = new Set() // the sites of which somebody heard that there is none
async function knowPasskeys(there) {
  known ??= !!(await chrome.storage.local.get('passkeysKnown')).passkeysKnown
  if (there && !known) await chrome.storage.local.set({ passkeysKnown: known = true })
  return known
}

// lookPasskey: what to show for the question of a website, or that it is for
// the browser. Of a locked espvault only whether there is one. asks: the site
// does it now, and does not only offer it under a field.
async function lookPasskey({ what, rpId, ids = [], fresh, asks }, sender) {
  const native = { native: true }
  if (!(await getSettings()).passkeys || !mayUse(rpId, originOf(sender))) return native
  // Those of another device: the browser finds that one.
  if (what !== 'create' && ids.length && !ids.some(isOurs)) return native
  const now = await current(!fresh)
  if (now.state === 'approval') return { state: 'approval', site: rpId }
  if (now.state === 'offline' && await knowPasskeys(false)) return { state: 'offline', site: rpId, why: now.error || 'Your espvault is not connected' }
  if (!now.passkeys || !['locked', 'unlocked'].includes(now.state)) return native
  const look = { state: now.state, quick: now.quick ?? '', press: now.passkeys === 'button', screen: !!now.screen, site: rpId }
  const wanted = ids.filter(isOurs).map(idOf)
  const own = async () => (await passkeys()).filter((c) => c.rpId === rpId && (!ids.length || wanted.includes(c.id)))
  if (what === 'create') {
    // The espvault refuses a second one for the same account by itself, so this
    // is not waited for long.
    const have = now.state === 'unlocked' && wanted.length && (await Promise.race([own().catch(() => []), sleep(1500)]))?.length
    return { ...look, have: !!have }
  }
  // Once for each site: it is only there to know that espcrypt looked.
  const none = () => {
    if (!asks || noneHere.has(rpId)) return native
    noneHere.add(rpId)
    return { native: true, none: true, site: rpId }
  }
  if (now.state === 'locked') return (await (await ready()).passkeyCount(rpId, wanted)) ? look : none()
  const found = (await own()).sort((x, y) => y.created - x.created)
  if (!found.length) return none()
  return { ...look, keys: found.map((c) => ({ id: idFor(c.id), name: c.userName || c.displayName || rpId, more: c.userName && c.displayName !== c.userName ? c.displayName : '' })) }
}

async function doPasskey(run, q, sender) {
  const origin = originOf(sender)
  if (!mayUse(q.rpId, origin)) return { native: true }
  working++
  try {
    const b = await ready()
    return await run((question) => b.passkey(q.rpId, question), origin, q)
  } finally {
    working--
    if (run === make) { seen = null; keys = null }
  }
}

let asked = 0 // when a website last wanted something
async function forWebsite(message, sender) {
  asked = Date.now()
  const url = sender.url || ''
  const tabId = sender.tab?.id
  switch (message.type) {
    case 'lookup':
      return (await getSettings()).menu ? lookup(url) : { state: 'off', items: [] }
    case 'secret': return secretFor(message.id, url)
    case 'code': {
      const b = await ready()
      const account = (await b.list()).find((a) => a.id === message.id)
      if (!account || !sameSite(account, url)) throw new Error('This account does not belong to this site')
      return { code: (await b.code(message.id)).code }
    }
    case 'pending-user':
      if (message.username) await keepTyped('typedUser', { username: String(message.username).slice(0, 256), url, tab: tabId })
      return {}
    case 'pending-save': {
      const password = String(message.password ?? '')
      // The new password of a change is on its way already.
      if (['sent', 'filled', 'done'].includes((await changing(tabId))?.phase)) return {}
      const { ask, never } = await getSettings()
      if (password.length < 4 || !ask || never.includes(site(url))) return {}
      let username = String(message.username ?? '')
      if (!username) {
        // Many sites ask for the name on the page before.
        const before = await typed('typedUser')
        if (ofPage(before, url, tabId)) username = before.username
      }
      await keepTyped('pendingSave', { username, password, url, tab: tabId, origin: new URL(url).origin })
      // The question is in the page itself, not in a small frame of it.
      if (sender.frameId) setTimeout(checkTyped, 1500)
      return {}
    }
    case 'get-pending': return pendingDecision(url, tabId)
    case 'save-login': return saveLogin(url, tabId)
    case 'dismiss-pending': {
      const p = await typed('pendingSave')
      if (message.never && ofPage(p, url, tabId)) {
        const { never } = await getSettings()
        await saveSettings({ never: [...new Set([...never, site(p.url)])].sort() })
      }
      await forgetTyped()
      return {}
    }
    case 'change-look': return sender.frameId ? {} : lookChange(sender.tab)
    case 'change-step': return stepChange(sender.tab, String(message.step))
    case 'used-email': await touch('emails', String(message.email).toLowerCase()); return {}
    case 'generate': return generatePassword(await ready(), 24)
    case 'unlock': return openFor(sender.tab)
    case 'passkey-look': return lookPasskey(message, sender)
    // One that is away or busy for a moment still counts: the card says so.
    case 'passkey-ready': {
      if (!(await getSettings()).passkeys) return { ready: false }
      const now = await Promise.race([current(true).catch(() => null), sleep(1500)])
      return { ready: now && now.state !== 'offline' ? !!now.passkeys && ['locked', 'unlocked'].includes(now.state) : await knowPasskeys(false) }
    }
    case 'passkey-create': return doPasskey(make, message.q, sender)
    case 'passkey-get': return doPasskey(use, message.q, sender)
    // The site asks for a passkey before the page is there.
    case 'card': await chrome.scripting.executeScript({ target: { tabId, frameIds: [sender.frameId ?? 0] }, files: ['content.js'], injectImmediately: true }); return {}
    case 'popup': await openPanel(sender.tab); return {}
    // Something to tell from a frame of the page.
    case 'notice': chrome.tabs.sendMessage(tabId, { type: 'notice', text: String(message.text), ico: message.ico }, { frameId: 0 }).catch(() => {}); return {}
  }
  throw new Error('Unknown request')
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !message) return false
  let work
  if (message.target === 'backend') {
    if (!ownPage(sender)) return false
    work = forPages(message)
  } else if (message.target === 'usb' && !chrome.offscreen) {
    if (!ownPage(sender)) return false
    work = usbPort(message)
  } else if (message.type && !message.target && sender.tab) work = forWebsite(message, sender)
  else return false
  work.then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})

// ---- the panel and the shortcut

// Unlocks for a page. The app does it when it can; otherwise the panel asks for
// the passphrase and closes again.
let forPage = 0
async function openFor(tab) {
  const now = await current()
  if (now.state === 'unlocked') return {}
  if (byApp(now)) { await approve(); return {} }
  forPage = Date.now() + 180000
  await openPanel(tab)
  return { waiting: true }
}

async function openPanel(tab) {
  try {
    await chrome.action.openPopup({ windowId: tab.windowId })
  } catch {
    await chrome.windows.create({ url: chrome.runtime.getURL(`popup.html?tab=${tab.id}`), type: 'popup', width: 396, height: 600 })
  }
}

// The panel closes when the app comes to the front with its question. It opens
// again when somebody comes back to the browser.
let back = null
async function comeBack(windowId) {
  if (!windowId || await openPages('POPUP')) return
  const win = await chrome.windows.get(windowId).catch(() => null)
  if (win?.focused) chrome.action.openPopup({ windowId }).catch(() => {})
  else if (win) back = { windowId, until: Date.now() + 60000 }
}
chrome.windows.onFocusChanged.addListener((windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE || !back) return
  const { until, windowId: wanted } = back
  back = null
  if (windowId === wanted && Date.now() < until) chrome.action.openPopup({ windowId }).catch(() => {})
})

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== 'fill-login') return
  tab ??= (await chrome.tabs.query({ active: true, currentWindow: true }))[0]
  if (!tab?.id) return
  try {
    if (['locked', 'approval'].includes((await current()).state) && (await openFor(tab)).waiting) return
    const { items } = await lookup(tab.url)
    if (!items.length) return await openPanel(tab)
    const frames = await framesOf(tab.id)
    const onlyCode = frames.some((f) => f.otp) && !frames.some((f) => f.password)
    await fillTab(tab.id, (items.find((i) => (onlyCode ? i.hasTotp : i.hasPassword)) ?? items[0]).id, frames)
  } catch (error) {
    chrome.tabs.sendMessage(tab.id, { type: 'notice', text: error.message }, { frameId: 0 }).catch(() => {})
  }
})

// ---- a new version

// A copy out of a store is renewed by the browser: it has the new one ready and
// waits until this one stops, which the connection with the app never does. In
// the folder of the other copy the app writes a new version. Pages would then be
// new and this background old. Both ways all of it starts again.
const CHECK_VERSION = 'check-version'
const TRY_AGAIN = 'try-again'
const MINUTE = 60000
const own = chrome.runtime.getManifest()
const nameOf = (m) => `${m.version} ${m.version_name ?? ''}`
let waiting = '' // the new version that is ready
let restarting = false

async function found(name) {
  const { reloadedFor } = await chrome.storage.local.get('reloadedFor')
  if (reloadedFor !== name) waiting = name // otherwise it was tried
}

async function lookInFolder() {
  const disk = await fetch(chrome.runtime.getURL('manifest.json'), { cache: 'no-store' }).then((r) => r.json()).catch(() => null)
  if (disk?.version && nameOf(disk) !== nameOf(own)) await found(nameOf(disk))
}

// Somebody is in the panel, saves something, or just clicked in a login field.
const busy = async () => working || approving || Date.now() - asked < MINUTE / 3 || (await typed('pendingSave')) || (await anyChange()) || (await openPages('POPUP', 'TAB'))

async function restart() {
  if (!waiting || restarting) return
  restarting = true
  await chrome.storage.local.set({ reloadedFor: waiting })
  chrome.runtime.reload()
}

async function renew() {
  if (!waiting) await lookInFolder()
  if (!waiting) return
  if (await busy()) await chrome.alarms.create(TRY_AGAIN, { delayInMinutes: 1 })
  else await restart()
}

// The browser looks in the store by itself a few times a day. It does not like
// to be asked often. Only a copy of the store has an address for it.
async function askStore(every) {
  if (!own.update_url || !chrome.runtime.requestUpdateCheck) return
  const { askedStore = 0 } = await chrome.storage.local.get('askedStore')
  if (Math.abs(Date.now() - askedStore) < every) return
  await chrome.storage.local.set({ askedStore: Date.now() })
  await chrome.runtime.requestUpdateCheck().catch(() => {})
}

// The app has a newer one. It says so with every answer about the state.
let toldAt = 0
function told() {
  if (waiting || Date.now() - toldAt < MINUTE) return
  toldAt = Date.now()
  renew()
  askStore(30 * MINUTE)
}

chrome.runtime.onUpdateAvailable?.addListener(async ({ version }) => { await found(version); await renew() })
chrome.alarms.get(CHECK_VERSION).then((set) => set ?? chrome.alarms.create(CHECK_VERSION, { delayInMinutes: 5, periodInMinutes: 15 }))

// Each page keeps a line open, so this hears it when the last one closes.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name === 'page' && ownPage(port.sender)) port.onDisconnect.addListener(() => setTimeout(renew, 500))
})

chrome.alarms.onAlarm.addListener(async ({ name }) => {
  if (name === WIPE_CACHE) await dropCache()
  if (name === WIPE_TYPED) await forgetTyped()
  if (name === CHECK_VERSION) { await renew(); await askStore(240 * MINUTE) }
  if (name === TRY_AGAIN) await renew()
})

// The pages that are open do not get the scripts of a new version by themselves.
chrome.runtime.onInstalled.addListener(async () => {
  for (const tab of await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'], discarded: false })) {
    const target = { tabId: tab.id, allFrames: true }
    chrome.scripting.executeScript({ target, files: ['content.js', 'passkeys.js'] })
      .then(() => chrome.scripting.executeScript({ target, files: ['page.js'], world: 'MAIN' })).catch(() => {})
  }
})
