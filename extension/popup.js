import { pick, getSettings, saveSettings, Direct, dropCache } from './lib/backend.js'
import { chooseSerialPort, grantedPorts } from './lib/transport.js'
import { code as totpCode } from './lib/totp.js'
import { matches } from './lib/domain.js'
import { generatePassword } from './lib/generate.js'

const view = document.getElementById('view')
const chip = document.getElementById('chip')
const lockButton = document.getElementById('lock')
let backend = null
let settings = null
let tabUrl = ''
let accounts = []
let keys = []
let tab = 'site'
let query = ''
let timer = null
const inTab = location.hash === '#tab'
const openTab = () => chrome.tabs.create({ url: chrome.runtime.getURL('popup.html#tab') })

const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v)
    else if (v !== false && v !== undefined) e.setAttribute(k, v === true ? '' : v)
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) e.append(kid.nodeType ? kid : document.createTextNode(kid))
  return e
}

const render = (...nodes) => {
  clearInterval(timer)
  view.replaceChildren(...nodes)
}

if (inTab) document.body.classList.add('tab')
const note = (title, text, ...actions) => el('div', { class: 'center' }, el('h2', {}, title), el('p', { class: 'mute small' }, text), el('div', { class: 'stack' }, actions))

async function copy(text) {
  await navigator.clipboard.writeText(text)
  chip.textContent = 'Copied'
  setTimeout(() => refreshChip(), 1200)
}

let lastState = null
function refreshChip() {
  const s = lastState
  chip.className = 'chip' + (s?.state === 'unlocked' ? ' ok' : '')
  chip.textContent = !s ? 'Connecting…' : s.state === 'unlocked' ? `Unlocked · ${s.mode === 'manager' ? 'app' : s.via ?? ''}`.replace(/ · $/, '') : s.state === 'locked' ? 'Locked' : s.state === 'offline' ? 'Not connected' : s.state === 'setup' ? 'Not set up' : 'Waiting'
  lockButton.hidden = s?.state !== 'unlocked'
}

async function start() {
  settings = await getSettings()
  const [active] = await chrome.tabs.query({ active: true, currentWindow: true })
  tabUrl = active?.url ?? ''
  render(note('Connecting…', 'Looking for your espvault.'))
  backend = await pick()
  await show()
}

async function show() {
  lastState = await backend.state()
  refreshChip()
  const s = lastState
  if (s.state === 'offline') return offline(s)
  if (s.state === 'setup') return render(note('Set up your espvault', 'This espvault has no passphrase yet. Open the ESP Crypt app to set it up.'))
  if (s.state === 'locked' || s.state === 'approval') return locked(s)
  return unlocked()
}

function offline(s) {
  const direct = backend instanceof Direct
  const nodes = [note(direct ? 'Connect your espvault' : 'ESP Crypt app', s.error || 'No espvault found.')]
  if (!direct) nodes.push(el('button', { class: 'primary', onclick: () => saveSettings({ mode: 'direct' }).then(() => location.reload()) }, 'Connect directly instead'))
  else nodes.push(connectPanel())
  render(...nodes)
}

function connectPanel() {
  const host = el('input', { placeholder: 'espcrypt-xxxxxxxxxxxx.local or IP address', value: settings.host })
  const status = el('p', { class: 'err' })
  const usbButton = el('button', { class: 'primary', onclick: async () => {
    status.textContent = ''
    if (!inTab) { openTab(); window.close(); return }
    try {
      await chooseSerialPort()
      await saveSettings({ link: 'usb' })
      render(note('Connected', 'Your espvault is connected over USB. This tab closes by itself.'))
      setTimeout(() => window.close(), 1200)
    } catch (error) { status.textContent = /No port selected/.test(error.message) ? 'No device was chosen. Pick the espcrypt device in the list. If it is missing, quit the ESP Crypt app: it holds the USB port.' : error.message }
  } }, 'Connect by USB')
  const pairButton = el('button', { onclick: async () => {
    status.textContent = ''
    if (!inTab) { openTab(); window.close(); return }
    pairButton.disabled = true
    pairButton.textContent = 'Press BOOT on the espvault…'
    try {
      const ports = await grantedPorts()
      if (!ports.length) await chooseSerialPort()
      const usb = new Direct({ ...settings, link: 'usb' })
      const { pairing } = await usb.pairBrowser(`Browser ${navigator.userAgent.includes('Edg') ? 'Edge' : 'Chrome'}`)
      await usb.close()
      await saveSettings({ link: 'wifi', pairing, host: host.value.trim() || `espcrypt-${pairing.id.toLowerCase()}.local` })
      render(note('Paired', 'This browser is paired for Wi-Fi. This tab closes by itself.'))
      setTimeout(() => window.close(), 1200)
    } catch (error) {
      status.textContent = /busy|in use|Failed to open/i.test(error.message) ? 'The USB port is in use. Quit the ESP Crypt app or other tools, then try again.' : error.message
      pairButton.disabled = false
      pairButton.textContent = 'Pair this browser for Wi-Fi (USB, once)'
    }
  } }, 'Pair this browser for Wi-Fi (USB, once)')
  const useWifi = el('button', { onclick: async () => { await saveSettings({ link: 'wifi', host: host.value.trim() }); location.reload() } }, 'Use Wi-Fi')
  return el('div', { class: 'stack' }, usbButton, pairButton, settings.pairing ? el('div', { class: 'stack' }, label('Wi-Fi address', host), useWifi) : null, status,
    el('p', { class: 'hint' }, inTab ? 'Choose the espcrypt device in the list that Chrome shows.' : 'Connecting opens a tab, because Chrome closes this popup when it shows its device list.'),
    el('p', { class: 'hint' }, 'USB needs no setup. Wi-Fi is paired once over USB with a BOOT press, then works without a cable.'))
}

const label = (text, input) => el('label', {}, text, input)

function locked(s) {
  if (backend.approve) {
    const status = el('p', { class: 'err' })
    const button = el('button', { class: 'primary', onclick: async () => {
      button.disabled = true
      button.textContent = 'Waiting for the ESP Crypt app…'
      try { await backend.approve(); await show() } catch (error) { status.textContent = error.message; button.disabled = false; button.textContent = 'Allow in the ESP Crypt app' }
    } }, 'Allow in the ESP Crypt app')
    return render(note('Locked', 'The ESP Crypt app asks for your fingerprint or passphrase. Nothing is kept in the browser.'), el('div', { class: 'stack' }, button, status))
  }
  const input = el('input', { type: 'password', placeholder: 'Passphrase', autocomplete: 'off' })
  const status = el('p', { class: 'err' })
  const button = el('button', { class: 'primary', type: 'submit' }, 'Unlock')
  const form = el('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault()
    if (!input.value) return
    button.disabled = true
    button.textContent = 'Unlocking…'
    try { await backend.unlock(input.value); input.value = ''; await show() } catch (error) { status.textContent = error.message.replace(/^VAULT_LOCKED:?\s*/, ''); button.disabled = false; button.textContent = 'Unlock' }
  } }, input, button, status)
  render(note('Locked', 'Enter the passphrase of your espvault.'), form)
  input.focus()
}

async function unlocked() {
  try {
    accounts = await backend.list()
    keys = await backend.passkeys().catch(() => [])
  } catch (error) {
    return render(note('Cannot read passwords', error.message, el('button', { onclick: () => show() }, 'Try again')))
  }
  drawList()
}

function visible() {
  const q = query.trim().toLowerCase()
  let list = accounts
  if (tab === 'site') list = matches(accounts, tabUrl)
  else if (tab === 'codes') list = accounts.filter((a) => a.hasTotp)
  if (q) list = accounts.filter((a) => `${a.title} ${a.username} ${a.email} ${a.urls.join(' ')}`.toLowerCase().includes(q))
  return list
}

function drawList() {
  const search = el('input', { placeholder: 'Search', value: query, oninput: (e) => { query = e.target.value; fillRows() } })
  const tabs = el('div', { class: 'tabs' }, ...[['site', 'This site'], ['all', 'All'], ['codes', '2FA'], ['passkeys', 'Passkeys']].map(([id, text]) =>
    el('button', { class: tab === id ? 'on' : '', onclick: () => { tab = id; drawList() } }, text)))
  const rows = el('div', { class: 'list' })
  const footer = el('div', { class: 'row2', style: 'margin-top:10px' }, el('button', { onclick: () => edit(null) }, 'New account'), el('button', { class: 'quiet', onclick: () => refresh() }, 'Refresh'))
  render(search, tabs, rows, footer)
  fillRows()
  if (tab !== 'passkeys') search.focus()

  async function fillRows() {
    if (tab === 'passkeys') return passkeys(rows)
    const list = visible()
    const q = query.trim().toLowerCase()
    const found = tab === 'all' || q ? keys.filter((c) => !q || `${c.rpId} ${c.userName} ${c.displayName}`.toLowerCase().includes(q)) : []
    const nodes = [...list.map(row), ...found.map(passkeyRow)]
    rows.replaceChildren(...(nodes.length ? nodes : [el('div', { class: 'item' }, el('span', { class: 'mute small' }, q ? 'Nothing matches.' : tab === 'site' ? 'No account for this site. Search all accounts.' : 'Nothing here yet.'))]))
    tickCodes()
  }
}

async function refresh() {
  try {
    await dropCache()
    accounts = await backend.list()
    drawList()
  } catch (error) { render(note('Cannot read passwords', error.message)) }
}

function row(a) {
  const who = a.username || a.email
  const codeBox = a.hasTotp ? el('span', { class: 'code', 'data-code': a.id }, '······') : null
  const onSite = matches([a], tabUrl).length > 0
  return el('div', { class: 'item' },
    el('div', { class: 'text' }, el('div', { class: 'title' }, a.title), el('div', { class: 'sub' }, [who, a.hasTotp ? '2FA' : ''].filter(Boolean).join(' · '))),
    codeBox,
    el('div', { class: 'acts' },
      onSite && a.hasPassword ? el('button', { class: 'primary', onclick: () => fillPage(a) }, 'Fill') : null,
      a.hasPassword ? el('button', { title: 'Copy password', onclick: async () => copy((await backend.reveal(a.id)).password) }, 'Pass') : null,
      who ? el('button', { title: 'Copy username', onclick: () => copy(who) }, 'User') : null,
      a.hasTotp ? el('button', { title: 'Copy code', onclick: async () => copy((await backend.code(a.id)).code) }, 'Code') : null,
      el('button', { class: 'quiet', title: 'Edit', onclick: () => edit(a) }, '…')))
}

async function tickCodes() {
  clearInterval(timer)
  const update = async () => {
    for (const node of view.querySelectorAll('[data-code]')) {
      try {
        const c = await backend.code(Number(node.dataset.code))
        node.textContent = c.code.length === 6 ? `${c.code.slice(0, 3)} ${c.code.slice(3)}` : c.code
        node.style.opacity = c.remaining <= 5 ? '.6' : '1'
      } catch { node.textContent = '—' }
    }
  }
  await update()
  if (view.querySelector('[data-code]')) timer = setInterval(update, 1000)
}

async function fillPage(a) {
  const secret = await backend.reveal(a.id)
  const [active] = await chrome.tabs.query({ active: true, currentWindow: true })
  await chrome.tabs.sendMessage(active.id, { type: 'fill', secret: { username: secret.username || secret.email, password: secret.password } }, { frameId: 0 }).catch(() => {})
  window.close()
}

const passkeyRow = (c) => el('div', { class: 'item' }, el('div', { class: 'text' }, el('div', { class: 'title' }, c.rpId), el('div', { class: 'sub' }, ['Passkey', c.displayName || c.userName].filter(Boolean).join(' · '))))

async function passkeys(rows) {
  rows.replaceChildren(el('div', { class: 'item' }, el('span', { class: 'mute small' }, 'Reading…')))
  try {
    const list = await backend.passkeys()
    keys = list
    rows.replaceChildren(...(list.length ? list.map(passkeyRow) : [el('div', { class: 'item' }, el('span', { class: 'mute small' }, 'No passkeys yet. Create one on a website and choose security key.'))]))
  } catch (error) { rows.replaceChildren(el('div', { class: 'item' }, el('span', { class: 'err' }, error.message))) }
}

async function edit(a) {
  const full = a ? await backend.reveal(a.id) : { id: 0, title: '', username: '', email: '', password: '', notes: '', urls: [], totp: null, fields: [], folder: '' }
  const f = {
    title: el('input', { value: full.title }), url: el('input', { value: full.urls[0] ?? (a ? '' : (() => { try { return new URL(tabUrl).hostname } catch { return '' } })()) }),
    username: el('input', { value: full.username }), email: el('input', { value: full.email }),
    password: el('input', { type: 'password', value: full.password, autocomplete: 'off' }), secret: el('input', { value: full.totp?.secret ?? '', placeholder: 'Optional' }), notes: el('textarea', {}, full.notes),
  }
  const status = el('p', { class: 'err' })
  const generate = el('button', { type: 'button', title: 'Strong password from the random generator of the espvault chip', onclick: async () => {
    generate.disabled = true
    const { password, source } = await generatePassword(backend)
    f.password.value = password
    f.password.type = 'text'
    generate.textContent = source === 'chip' ? 'Generated by the chip' : 'Generated by the browser'
    generate.disabled = false
  } }, 'Generate')
  const save = el('button', { class: 'primary', type: 'submit' }, a ? 'Save' : 'Add')
  const form = el('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault()
    if (!f.title.value.trim()) { status.textContent = 'Give the account a name'; return }
    save.disabled = true
    try {
      await backend.save({ ...full, title: f.title.value.trim(), urls: [f.url.value.trim(), ...full.urls.slice(1)].filter(Boolean), username: f.username.value.trim(), email: f.email.value.trim(), password: f.password.value, notes: f.notes.value,
        totp: f.secret.value.trim() ? { ...(full.totp ?? {}), secret: f.secret.value.trim() } : null })
      await refresh()
    } catch (error) { status.textContent = error.message; save.disabled = false }
  } },
  label('Name', f.title), label('Website', f.url), el('div', { class: 'row2' }, label('Username', f.username), label('Email', f.email)),
  label('Password', f.password), generate, label('One-time code secret', f.secret), label('Notes', f.notes), status,
  el('div', { class: 'row2' }, el('button', { type: 'button', onclick: () => drawList() }, 'Cancel'), save),
  a ? el('button', { type: 'button', class: 'quiet', onclick: async () => { if (confirm(`Delete ${a.title}?`)) { await backend.remove(a.id); await refresh() } } }, 'Delete account') : null)
  render(form)
  f.title.focus()
}

async function settingsView() {
  const s = await getSettings()
  const mode = el('select', {}, ...[['auto', 'Use the ESP Crypt app when it runs, else connect directly'], ['direct', 'Always connect directly'], ['manager', 'Only through the ESP Crypt app']].map(([v, t]) => el('option', { value: v, selected: s.mode === v }, t)))
  const link = el('select', {}, ...[['wifi', 'Wi-Fi'], ['usb', 'USB']].map(([v, t]) => el('option', { value: v, selected: s.link === v }, t)))
  const minutes = el('input', { type: 'number', min: 1, max: 120, value: s.autoLock })
  const forget = el('button', { class: 'quiet', onclick: async () => { await saveSettings({ pairing: null, host: '' }); await dropCache(); location.reload() } }, 'Forget the Wi-Fi pairing of this browser')
  const saveBtn = el('button', { class: 'primary', onclick: async () => { await saveSettings({ mode: mode.value, link: link.value, autoLock: Math.max(1, Math.min(120, +minutes.value || 5)) }); location.reload() } }, 'Save')
  render(el('div', { class: 'stack' }, label('Connection', mode), label('Direct connection over', link), label('Forget passwords in the browser after (minutes)', minutes), el('p', { class: 'hint' }, 'Through the ESP Crypt app nothing is kept in the browser. Directly, unlocked data stays in memory only and is erased after this time or when the browser closes.'), saveBtn, forget))
}

document.getElementById('gear').addEventListener('click', settingsView)
lockButton.addEventListener('click', async () => { await backend.lock(); await show() })
window.addEventListener('pagehide', () => backend?.close?.())
start().catch((error) => render(note('Something went wrong', error.message)))
