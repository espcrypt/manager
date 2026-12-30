import { b64, unb64, oneByOne, sleep, withTimeout } from './util.js'
import { decode, encode, addAccount, removeAccount, normalize } from './codec.js'
import { code as totpCode } from './totp.js'
import { WifiLink, UsbLink, NO_PORT } from './transport.js'
import { SAFARI, nativePort, browserName } from './browser.js'

export const HOST_NAME = 'com.espcrypt.manager'
// menu: show the logins under a field. ask: offer to save a login that was
// typed, but not on the sites in never.
// passkeys: make and use them on the espvault when a website asks for one.
const DEFAULTS = { mode: 'auto', link: 'wifi', host: '', pairing: null, autoLock: 5, menu: true, ask: true, never: [], passkeys: true }

export async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings')
  const now = { ...DEFAULTS, ...(settings ?? {}) }
  // Before 0.2.1 the panel offered "directly" whenever the app could not be
  // found, and it could never be found on Windows. The app goes first again.
  if (settings && !settings.appFirst && now.mode === 'direct') now.mode = 'auto'
  return { ...now, appFirst: true }
}

export async function saveSettings(patch) {
  const next = { ...(await getSettings()), ...patch }
  await chrome.storage.local.set({ settings: next })
  return next
}

// What was read from the espvault stays in memory for the minutes of the
// settings. An alarm wipes it then, also when nothing asks for it any more.
export const WIPE_CACHE = 'wipe-cache'
let memo = null

async function writeCache(db, minutes) {
  const until = Date.now() + minutes * 60000
  memo = { db, until }
  await chrome.storage.session.set({ cache: { db: b64(encode(db)), until } })
  await chrome.alarms.create(WIPE_CACHE, { when: until })
}

export async function dropCache() {
  memo = null
  await chrome.storage.session.remove('cache')
}

async function cachedDb() {
  if (!memo) {
    const { cache } = await chrome.storage.session.get('cache')
    if (cache) memo = { db: decode(unb64(cache.db)), until: cache.until }
  }
  if (memo && Date.now() > memo.until) await dropCache()
  return memo?.db ?? null
}

function view(a) {
  return { id: a.id, title: a.title, username: a.username, email: a.email, urls: a.urls, folder: a.folder, hasPassword: !!a.password, hasTotp: !!a.totp, hasNotes: !!a.notes, fields: a.fields.length, updated: a.updated ?? 0 }
}

export class Direct {
  constructor(settings) { this.settings = settings; this.kept = null; this.opening = null; this.turn = oneByOne() }

  // Commands that come together wait for the same connection.
  link() {
    if (this.kept) return Promise.resolve(this.kept)
    return (this.opening ??= this.open().finally(() => { this.opening = null }))
  }

  async open() {
    let link
    if (this.settings.link === 'usb') {
      link = new UsbLink()
      try {
        await link.open()
      } catch (error) {
        await link.close().catch(() => {})
        if (error.message === NO_PORT) throw error
        if (this.settings.pairing && this.settings.host) {
          this.settings = { ...this.settings, link: 'wifi' }
          return this.open()
        }
        throw new Error('The USB port is in use by another program. Close that one, or start the espcrypt app: then the extension uses the app.')
      }
      this.kept = link
      return link
    } else {
      if (!this.settings.host || !this.settings.pairing) throw new Error('Pair this browser with your espvault first')
      link = new WifiLink(this.settings.host, this.settings.pairing)
    }
    await link.open()
    this.kept = link
    return link
  }

  async close() {
    const link = this.kept
    this.kept = null
    if (link) await link.close()
  }

  async call(command, params, timeout) {
    for (let attempt = 0; ; attempt++) {
      const link = await this.link()
      try {
        return await link.call(command, params, timeout)
      } catch (error) {
        if (attempt === 0 && !command.startsWith('pw_write') && /unplugged|closed|reach|did not answer/i.test(error.message) && this.settings.link === 'wifi') { await this.close(); continue }
        throw error
      }
    }
  }

  async state() {
    try {
      const st = await this.call('status', {}, 6000)
      return { mode: 'direct', state: !st.initialized || !st.storageReady ? 'setup' : st.unlocked ? 'unlocked' : 'locked', name: `${st.chip} · ${st.deviceId || st.serial}`, version: st.version, via: this.settings.link === 'usb' ? 'USB' : 'Wi-Fi', passkeys: st.passkeyUse ?? '', passkeyRev: st.passkeyRev, screen: !!st.screen }
    } catch (error) {
      return { mode: 'direct', state: 'offline', error: error.message }
    }
  }

  async unlock(passphrase) {
    await this.call('unlock', { pin: passphrase }, 60000)
    await this.refresh()
  }

  async lock() {
    await dropCache()
    try { await this.call('lock') } catch {}
  }

  // A save of another computer in the middle would mix two versions: then it
  // starts again.
  async read() {
    for (let i = 0; i < 4; i++) {
      const data = await this.readOnce()
      if (data) return decode(data)
    }
    throw new Error('Another computer is saving passwords; try again in a moment')
  }

  async readOnce() {
    const chunks = []
    let total = 0
    let rev = null
    for (let offset = 0; ; ) {
      let part
      try { part = await this.call('pw_read', { offset }, 20000) } catch (error) {
        if (/unknown command/i.test(error.message)) throw new Error('Update the firmware of this espvault to keep passwords on it')
        throw error
      }
      if (rev !== null && part.rev !== rev) return null
      rev = part.rev
      const bytes = unb64(part.data)
      chunks.push(bytes)
      total = part.total
      offset += bytes.length
      if (offset >= total) break
      if (!bytes.length) throw new Error('Invalid password data from the espvault')
    }
    const data = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0))
    let at = 0
    for (const c of chunks) { data.set(c, at); at += c.length }
    return data
  }

  async write(db) {
    const data = encode(db)
    await this.call('pw_write_begin', { size: data.length })
    for (let off = 0; off < data.length; off += 6144) await this.call('pw_write', { offset: off, data: b64(data.subarray(off, off + 6144)) })
    await this.call('pw_write_end', {}, 30000)
  }

  async refresh() {
    const db = await this.read()
    await writeCache(db, this.settings.autoLock)
    return db
  }

  // Together with a save, or with another reader, there is one read.
  async db() {
    return (await cachedDb()) ?? this.turn(async () => (await cachedDb()) ?? this.refresh())
  }

  // change reads what is on the board now, so that nothing another computer
  // saved is lost.
  change(edit) {
    return this.turn(async () => {
      await dropCache()
      const db = await this.read()
      const result = edit(db)
      await this.write(db)
      await writeCache(db, this.settings.autoLock)
      return result
    })
  }

  async list() { return (await this.db()).accounts.map(view).sort((x, y) => x.title.localeCompare(y.title)) }

  async reveal(id) {
    const a = (await this.db()).accounts.find((x) => x.id === id)
    if (!a) throw new Error('Account not found')
    return a
  }

  async code(id) {
    const a = await this.reveal(id)
    if (!a.totp) throw new Error('This account has no one-time code')
    return totpCode(a.totp)
  }

  // Every code at once; one that cannot be made is left out.
  async codes() {
    const out = []
    for (const a of (await this.db()).accounts) {
      if (a.totp) out.push({ id: a.id, ...(await totpCode(a.totp).catch(() => ({ code: '' }))) })
    }
    return out
  }

  save(account) { return this.change((db) => addAccount(db, account)) }
  remove(id) { return this.change((db) => removeAccount(db, id)) }

  async passkeys() {
    const out = await this.call('passkey_list', {}, 10000)
    return out.credentials ?? []
  }

  async passkeyCount(site, ids) {
    return (await this.passkeys()).filter((c) => c.rpId === site && (!ids.length || ids.includes(c.id))).length
  }

  async passkey(site, question) {
    const out = await this.call('passkey_use', { data: b64(question) }, 45000)
    return unb64(out.data)
  }

  async random(size) {
    const out = await this.call('random', { size }, 10000)
    return unb64(out.data)
  }

  async pairBrowser(name) {
    const link = await this.link()
    const pairing = await link.call('radio_pair', { label: name }, 40000)
    const info = await link.call('radio_get', {}, 8000).catch(() => ({}))
    return { pairing, info }
  }
}

// Whether the app opens the espvault by itself: with Windows Hello or Touch ID,
// or after its own question. An app of before 0.0.155 always does. Otherwise
// somebody types the passphrase in the panel.
export const byApp = (state) => state.mode === 'manager' && (state.state === 'approval' || state.quick !== '')

// Chrome, and Firefox when it does not know the program or cannot find it.
const NO_APP = /host not found|no such native application|does not exist, or is not executable/i
const FORBIDDEN = /forbidden|does not have permission to use native/i

// What the browser says about the program of the app, in words that help.
function plain(text) {
  if (NO_APP.test(text)) return 'The espcrypt app is not on this computer, or was never started here. Start it once and try again.'
  if (FORBIDDEN.test(text)) return 'The espcrypt app does not know this extension. Install it again from the settings of the app.'
  if (/host has exited|failed to start|error when communicating/i.test(text)) return 'The espcrypt app stopped. Start it and try again.'
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export class Manager {
  constructor() { this.port = null; this.pending = new Map(); this.next = 0; this.last = null; this.saving = 0 }

  get alive() { return !!this.port }

  connect() {
    if (this.port) return this.port
    const port = nativePort(HOST_NAME)
    port.onMessage.addListener((msg) => {
      const waiter = this.pending.get(msg.rid)
      if (waiter) { this.pending.delete(msg.rid); waiter(msg) }
    })
    port.onDisconnect.addListener(() => {
      // Firefox has the reason with the connection.
      const reason = chrome.runtime.lastError?.message || port.error?.message || 'The espcrypt app is not running'
      if (this.port !== port) return // closed here, and maybe opened again
      this.port = null
      this.drop(reason)
    })
    this.port = port
    return port
  }

  drop(reason) {
    const waiting = [...this.pending.values()]
    this.pending.clear()
    for (const waiter of waiting) waiter({ ok: false, error: reason })
  }

  async call(op, params = {}, timeout = 15000) {
    const port = this.connect()
    const id = ++this.next
    const reply = new Promise((resolve) => {
      this.pending.set(id, resolve)
      port.postMessage({ rid: id, op, params })
    })
    const msg = await withTimeout(reply, timeout, 'The espcrypt app did not answer').finally(() => this.pending.delete(id))
    if (!msg.ok) throw Object.assign(new Error(plain(msg.error || 'The espcrypt app refused')), { reason: msg.error, lost: !!msg.lost })
    return msg.result
  }

  // Whether the app is on this computer. When it is, it is the only way: it
  // holds the USB port and the Wi-Fi session of the board. It is started when
  // it does not run, which takes a while.
  async installed() {
    try {
      await this.call('hello', {}, 25000)
      return true
    } catch (error) {
      if (!NO_APP.test(error.reason ?? '') && !FORBIDDEN.test(error.reason ?? '') && !/failed to start/i.test(error.reason ?? '')) return true
      await this.close()
      return false
    }
  }

  // One connection does one thing at a time. While an account is written to
  // the board the state has to wait, and is still what it was. The app hears
  // which version this is, and says whether it has a newer one; an app of
  // before that does neither.
  async state() {
    if (this.saving && this.last) return this.last
    const { version, version_name } = chrome.runtime.getManifest()
    try {
      this.last = { mode: 'manager', ...(await this.call('state', { version: version_name ?? version, browser: browserName() }, 8000)) }
    } catch (error) {
      this.last = { mode: 'manager', state: 'offline', error: error.message }
    }
    return this.last
  }

  async write(op, params) {
    this.saving++
    try { return await this.call(op, params, 60000) } finally { this.saving-- }
  }

  // What takes long, or waits for somebody, does not hold up the rest: it gets
  // a connection of its own.
  async aside(op, timeout, params = {}) {
    const own = new Manager()
    try { return await own.call(op, params, timeout) } finally { await own.close() }
  }

  unlock(passphrase, board = '') { return this.aside('unlock', 100000, { pin: passphrase, board }) }
  async choose(board) { await this.call('choose', { board }, 20000) }
  async show() { await this.call('show') }

  async approve() {
    const until = Date.now() + 180000
    try { await this.aside('approve', 180000) } catch (error) {
      if (!error.lost) throw error
      // Safari can give up on an answer that takes long, while the app is
      // still asking. What came of it is in the state.
      for (;;) {
        await sleep(1500)
        const { state, asking } = await this.state()
        if (state === 'unlocked') return
        if (!asking || Date.now() > until) throw error
      }
    }
  }

  async lock() { await this.aside('lock', 60000) }
  list() { return this.call('list') }
  reveal(id) { return this.call('reveal', { id }, 30000) }
  save(account) { return this.write('save', { account: normalize(account) }) }
  remove(id) { return this.write('remove', { id }) }
  passkeys() { return this.aside('passkeys', 30000) }
  passkeyCount(site, ids) { return this.aside('passkey-count', 30000, { site, ids }) }
  async passkey(site, question) { return unb64((await this.aside('passkey', 60000, { site, data: b64(question) })).data) }
  async random(size) { return unb64(await this.call('random', { size }, 15000)) }
  async code(id) { return this.call('code', { id }, 30000) }

  async codes() {
    return (await this.list()).filter((a) => a.hasTotp).map(({ id, code, remaining, period }) => ({ id, code, remaining, period }))
  }

  // The app copies it and takes it off the clipboard again after 30 seconds;
  // a browser cannot. An older app does not know this yet.
  async copy(id, field) {
    try { await this.call('copy', { id, field }); return true } catch (error) {
      if (/unknown request/i.test(error.message)) return false
      throw error
    }
  }

  async close() {
    const port = this.port
    this.port = null
    port?.disconnect()
    this.drop('The connection was closed')
  }
}

// The background of the extension keeps the one connection; its pages use that.
export const shared = Object.fromEntries(['state', 'approve', 'unlock', 'lock', 'choose', 'show', 'list', 'reveal', 'code', 'codes', 'copy', 'fill', 'used', 'change', 'unfinished', 'settle', 'save', 'remove', 'passkeys', 'generate', 'refresh', 'reset', 'restart'].map((op) => [op, async (...args) => {
  const reply = await chrome.runtime.sendMessage({ target: 'backend', op, args }).catch(() => null)
  if (!reply?.ok) throw new Error(reply?.error || 'The extension did not answer')
  return reply.result
}]))

export async function pick() {
  const settings = await getSettings()
  if (SAFARI) return new Manager() // it has no USB, also not to pair for Wi-Fi
  if (settings.mode !== 'direct') {
    const manager = new Manager()
    if (settings.mode === 'manager' || (await manager.installed())) return manager
  }
  return new Direct(settings)
}
