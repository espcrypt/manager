import { Go, onProgress } from './jobs.svelte.js'
import { EventsOn } from '../../wailsjs/runtime/runtime.js'
import { tr } from './i18n.js'

export { Go }

// The shortcut key as it is written on this computer's keyboard.
export const mod = /Mac/.test(navigator.userAgent) ? '⌘' : 'Ctrl+'

export const app = $state({
  tab: 'home',
  screen: '',
  sheet: null,
  busy: {},
  askedFor: '',
  status: { connected: false, pin: {}, soPin: {}, dkek: {}, agent: {} },
  devices: [],
  // What the app is searching for over Wi-Fi right now.
  search: { wifi: false, connecting: '', next: 0, waiting: [] },
  toasts: [],
  logs: [],
  dialog: null,
  pinPrompt: null,
  openRequest: null,
  filesWaiting: 0,
  machineRequest: null,
  serverRequest: null,
  vaultTab: 'vaults',
  ports: [],
  flashPort: '',
  flashFirmware: '',
  // IDs of the boards the app is unlocking right now (by itself or for you).
  unlocking: [],
  booted: false,
  reload: 0,
  restartingUntil: 0,
  setupRunning: false,
  setupDone: false,
  setupFor: '',
  setupRound: 0,
})

let toastId = 0
export const dismissToast = (id) => { app.toasts = app.toasts.filter((t) => t.id !== id) }
export function toast(msg, kind = 'ok') {
  const id = ++toastId
  const text = tr(String(msg).replace(/^Error: /, ''))
  app.toasts = [...app.toasts.filter((t) => t.msg !== text), { id, msg: text, kind }].slice(-4)
  setTimeout(() => dismissToast(id), kind === 'err' ? 8000 : 3200)
}

export async function act(fn, ok) {
  try {
    const r = await fn()
    if (ok) toast(ok)
    return r === undefined || r === null ? true : r
  } catch (e) {
    const msg = String(e?.message ?? e)
    if (isLocked(msg)) refreshStatus()
    const restarting = Date.now() < app.restartingUntil && /not configured|reading ESP32|unplugged|did not respond|no such device|closed/i.test(msg)
    if (msg !== 'cancelled' && !restarting) toast(cleanError(msg), 'err')
    throw e
  }
}

export async function run(fn, ok) {
  try { return await act(fn, ok) } catch { return undefined }
}

export function isLocked(e) {
  return String(e?.message ?? e).startsWith('VAULT_LOCKED')
}

export async function refreshStatus() {
  try {
    app.status = await Go.GetStatus()
    app.devices = (await Go.ListVaultDevices()) ?? []
    app.ports = (await Go.ListSerialPorts().catch(() => [])) ?? []
    const search = await Go.GetWirelessSearch().catch(() => null)
    if (search) app.search = { ...search, waiting: search.waiting ?? [] }
  } catch {}
  app.booted = true
}

export const shortPort = (p) => (p ?? '').replace(/^\/dev\/(cu\.|tty\.?)?/, '').replace(/^wifi:\/\//, '')

export const activeDevice = () => app.devices.find((d) => d.active)
// Whether a board (the active one when no ID is given) is being unlocked now.
export const isUnlocking = (id) => { const d = id ?? activeDevice()?.id; return !!d && app.unlocking.includes(d) }
export async function selectBoardByPort(port) {
  const dev = app.devices.find((d) => d.port === port)
  if (!dev || dev.active) return
  if (await run(() => Go.SetActiveVaultDevice(dev.id))) await refreshStatus()
}

// board: 'confirm' = the espvault confirms (BOOT press, then BOOT held 2 s)
// before the step, falling back to the button on boards that cannot;
// 'after' = the board itself asks for it after the button (the dialog says so).
export function ask({ title, message, confirmText = 'Confirm', danger = false, board = '' }) {
  return new Promise((resolve) => {
    app.dialog = { title, message, confirmText, danger, board, resolve }
  })
}

export function choose(title, choices, message = '', confirmText = 'Continue') {
  return new Promise((resolve) => {
    app.dialog = { title, message, confirmText, input: choices[0]?.[0] ?? '', choices, resolve }
  })
}

export function promptText(title, value = '', message = '', { secret = false, confirmText = 'Save' } = {}) {
  return new Promise((resolve) => {
    app.dialog = { title, message, confirmText, input: value, secret, resolve }
  })
}

// "used 12× · 3 h ago over Wi-Fi", or "never used"; '' when the board keeps
// no usage log (firmware before 0.1.58).
export function fmtUsage(u) {
  if (!u || !app.status.usage) return ''
  if (!u.uses) return 'never used'
  const parts = [`used ${u.uses}×`]
  if (u.lastUsed) parts.push(fmtAgo(u.lastUsed))
  const via = u.lastVia === 'wifi' ? 'over Wi-Fi' : u.lastVia === 'usb' ? 'over USB' : ''
  return parts.join(' · ') + (via ? ` ${via}` : '')
}

export function fmtAgo(unix) {
  const s = Math.max(0, Date.now() / 1000 - unix)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 172800) return `${Math.floor(s / 3600)} h ago`
  if (s < 5184000) return `${Math.floor(s / 86400)} days ago`
  return new Date(unix * 1000).toLocaleDateString()
}

export function fmtBytes(n) {
  if (!n && n !== 0) return ''
  if (n < 1024) return n + ' B'
  const units = ['KB', 'MB', 'GB', 'TB', 'PB', 'EB']
  let i = 0
  // What would round to 1024.00 is written in the next unit.
  for (n /= 1024; n >= 1023.995 && i < units.length - 1; i++) n /= 1024
  return `${n.toFixed(2)} ${units[i]}`
}

export const folderOf = (path) => (path ?? '').replace(/[^\\/]*$/, '')

export const isMachineFile = (path) => /\.vm32$/i.test(path ?? '')
function openFromComputer(path) {
  if (isMachineFile(path)) { go('machines'); app.machineRequest = path }
  else { go('vaults'); app.openRequest = path }
}

let started = false
export function startEvents() {
  if (started) return
  started = true
  EventsOn('log', (e) => {
    app.logs.push(e)
    if (app.logs.length > 1000) app.logs.splice(0, app.logs.length - 1000)
  })
  EventsOn('progress', onProgress)
  EventsOn('wireless:search', (v) => { app.search = { ...v, waiting: v.waiting ?? [], paired: v.paired || app.search.paired } })
  Go.GetWirelessSearch?.().then((v) => { if (v) app.search = { ...v, waiting: v.waiting ?? [] } }).catch(() => {})
  EventsOn('unlocking:changed', (ids) => { app.unlocking = ids ?? [] })
  Go.GetUnlocking().then((ids) => { app.unlocking = ids ?? [] }).catch(() => {})
  EventsOn('device:changed', () => refreshStatus())
  EventsOn('devices:changed', () => refreshStatus())
  EventsOn('quickunlock:saved', (text) => toast(text))
  EventsOn('quickunlock:failed', (text) => toast(text, 'err'))
  // Nobody is there: do not leave a password on the screen.
  EventsOn('app:away', () => { if (['account', 'slot', 'key', 'password-import'].includes(app.sheet?.type)) app.sheet = null })
  EventsOn('app:unlock', () => { if (!app.status.pin?.verified) app.pinPrompt = { reason: '' } })
  EventsOn('vault:open-file', openFromComputer)
  EventsOn('files:pending', () => { app.filesWaiting++ })
  EventsOn('server:note', (text) => toast(text))
  EventsOn('machine:note', (text) => toast(text, 'err'))
  EventsOn('app:navigate', (page) => { if (page) go(page) })
  Go.TakePendingVaultOpen().then((p) => { if (p) openFromComputer(p) })
  EventsOn('agent:needpin', (k) => {
    app.pinPrompt = { reason: `SSH wants to use key ${k}. Unlock your espvault.` }
  })
  EventsOn('agent:needdevice', (e) => {
    app.pinPrompt = { reason: `SSH wants to use key ${e.comment}. Unlock ${e.label} too.`, deviceId: e.deviceId, label: e.label }
  })
}

function requireUnlock(reason = '') {
  if (app.status.pin?.verified) return Promise.resolve(true)
  return new Promise((resolve) => { app.pinPrompt = { reason, resolve } })
}

function requireDeviceUnlock(dev, reason = '') {
  if (dev.unlocked) return Promise.resolve(true)
  if (dev.active) return requireUnlock(reason)
  return new Promise((resolve) => { app.pinPrompt = { reason: reason.charAt(0).toUpperCase() + reason.slice(1), deviceId: dev.id, label: dev.label, resolve } })
}

export function cleanError(msg) {
  return tr(String(msg).replace(/^(VAULT_DEVICE_MISSING|VAULT_LOCKED|VAULT_DEVICE_MISMATCH|PASSWORD_REQUIRED|VAULT_IN_USE|VAULT_DEVICE_LOCKED\[[^\]]*\]): /, '').replace(/^SERVER_[A-Z_]+: /, ''))
}

export async function withVaultPIN(fn, ok, reason = 'Unlock your espvault to continue.', attempts = 3) {
  try {
    const r = await fn()
    if (ok) toast(ok)
    return r ?? true
  } catch (e) {
    const msg = String(e?.message ?? e)
    if (msg.startsWith('VAULT_LOCKED') && attempts > 0) {
      if (await requireUnlock(reason)) return withVaultPIN(fn, ok, reason, attempts - 1)
      return undefined
    }
    const locked = msg.match(/^VAULT_DEVICE_LOCKED\[([^\]]*)\]: (.*)$/)
    if (locked && attempts > 0) {
      await refreshStatus()
      const dev = app.devices.find((d) => d.key === locked[1])
      if (dev && (await requireDeviceUnlock(dev, tr(locked[2])))) return withVaultPIN(fn, ok, reason, attempts - 1)
      if (!dev) toast(cleanError(msg), 'err')
      return undefined
    }
    if (msg !== 'cancelled' && !msg.startsWith('PASSWORD_REQUIRED')) toast(cleanError(msg), 'err')
    if (msg.startsWith('PASSWORD_REQUIRED')) throw e
    return undefined
  }
}

// Firmware names as users see them: espcrypt (ESP32-S3, with passkeys and
// slots) and espcrypt lite (ESP32-C3/C6). The device itself is an espvault.
export function firmwareName(fw) {
  return fw === 'vaultkey' || fw === 'espcrypt' ? 'espcrypt' : fw === 'passkey' ? 'legacy passkey firmware' : 'espcrypt lite'
}

export const deviceLabel = (d) => (d ? `${d.chip} · ${d.serial ? d.serial.slice(-6) : shortPort(d.port)}` : '')

export function transportLabel(transport) {
  return transport === 'wifi' ? 'Wi-Fi' : 'USB'
}

export function boardState() {
  const st = app.status
  if (!app.booted) return 'boot'
  if (!st.connected) return app.search.connecting || app.search.wifi || app.search.waiting.length || app.search.paired ? 'searching' : 'none'
  if (!st.serial && !st.firmwareVersion) return 'reading'
  if (st.pin?.notInitialized) return 'setup'
  if (!st.vaultStorageReady) return 'storage'
  return st.pin?.verified ? 'unlocked' : 'locked'
}

export const overWifi = () => app.status.transport === 'wifi'

export async function lockBoard() {
  await run(async () => { await Go.Logout(); await refreshStatus() }, 'espvault locked')
}

export const askUnlock = (reason = '') => { app.pinPrompt = { reason: typeof reason === 'string' ? reason : '' } }

export async function copyVia(fn, message) {
  return (await run(fn, message)) !== undefined
}

const places = {
  machines: ['machines'], servers: ['servers'], send: ['send'],
  home: ['home'], dashboard: ['home'], accounts: ['codes'], codes: ['codes'], vaults: ['vaults'], keyfiles: ['vaults'], files: ['vaults'], slots: ['codes'], totp: ['codes'], keys: ['keys'], ssh: ['ssh'], rsa: ['rsa'], codesign: ['codesign'], passkeys: ['passkeys'],
  esp32: ['device', 'firmware'], security: ['device', 'passphrase'], mirror: ['device', 'backup'], wireless: ['device', 'wireless'], agent: ['device', 'agent'],
  settings: ['settings'], log: ['settings', 'activity'],
}
export function go(page) {
  const place = places[page]
  if (!place) return
  app.sheet = null
  if (place[0] === 'vaults') app.vaultTab = page
  app.tab = place[0]
  app.screen = place[1] ?? ''
}

export const changed = () => { app.reload++; refreshStatus() }

export const contentStamp = () => {
  const st = app.status
  return [st.containerHash, st.revision, st.storage?.usedEntries, st.storage?.containerBytes].join('.')
}
