import { pick, getSettings, saveSettings, Direct, dropCache } from './lib/backend.js'
import { code as totpCode } from './lib/totp.js'
import { matches, passkeyMatches } from './lib/domain.js'
import { generatePassword } from './lib/generate.js'
import { icon, brandIcon, withEye } from './lib/icons.js'
import { brandFor } from './lib/brands.js'

const view = document.getElementById('view')
const chip = document.getElementById('chip')
const lockButton = document.getElementById('lock')
let backend = null
let settings = null
let tabUrl = ''
let accounts = []
let keys = []
let used = { accounts: {}, emails: {} }
let tab = 'site'
let query = ''
let timer = null
const embedded = location.search.includes('embed')
const closeUi = () => (embedded ? parent.postMessage({ espcrypt: 'close' }, '*') : window.close())
const openFull = () => { chrome.tabs.create({ url: chrome.runtime.getURL('app.html') }); closeUi() }
if (embedded) {
  document.documentElement.classList.add('embed')
  new ResizeObserver(() => parent.postMessage({ espcrypt: 'height', value: document.body.scrollHeight }, '*')).observe(document.body)
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeUi() })
}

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

const note = (title, text, ...actions) => el('div', { class: 'center' }, el('h2', {}, title), el('p', { class: 'mute small' }, text), el('div', { class: 'stack' }, actions))

async function copy(text) {
  await navigator.clipboard.writeText(text)
  chipOverride = 'Copied'
  refreshChip()
  setTimeout(() => { chipOverride = ''; refreshChip() }, 1200)
}

let lastState = null
let chipOverride = ''
function refreshChip() {
  const s = lastState
  chip.className = 'pill' + (s?.state === 'unlocked' ? ' ok' : '')
  const text = chipOverride || (!s ? 'Connecting…' : s.state === 'unlocked' ? `Unlocked · ${s.mode === 'manager' ? 'app' : s.via ?? ''}`.replace(/ · $/, '') : (s.state === 'locked' || s.state === 'approval') ? `Locked${s.mode === 'manager' ? ' · app' : ''}` : s.state === 'offline' ? 'Not connected' : s.state === 'setup' ? 'Not set up' : 'Waiting')
  document.getElementById('chiptext').textContent = text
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
  if (s.state === 'setup') return render(note('Set up your espvault', 'This espvault has no passphrase yet. Open the espcrypt app to set it up.'))
  if (s.state === 'locked' || s.state === 'approval') return locked(s)
  return unlocked()
}

function offline(s) {
  const direct = backend instanceof Direct
  const nodes = [note(direct ? 'Connect your espvault' : 'espcrypt app', s.error || 'No espvault found.')]
  if (!direct) nodes.push(el('button', { class: 'primary', onclick: () => location.reload() }, 'Try again'))
  else nodes.push(connectPanel())
  render(...nodes)
}

function connectPanel() {
  return el('div', { class: 'stack' }, el('button', { class: 'primary', onclick: openFull }, 'Set up the connection'),
    el('p', { class: 'hint' }, 'Chrome closes this small window when it shows its device list, so connecting by USB or pairing for Wi-Fi happens in a full tab.'))
}

const label = (text, input) => el('label', {}, text, input)

function locked(s) {
  if (backend.approve) {
    const status = el('p', { class: 'err' })
    const button = el('button', { class: 'primary', onclick: async () => {
      button.disabled = true
      button.textContent = 'Waiting for the espcrypt app…'
      try { await backend.approve(); await show() } catch (error) { status.textContent = error.message; button.disabled = false; button.textContent = 'Allow in the espcrypt app' }
    } }, 'Allow in the espcrypt app')
    return render(note('Locked', 'The espcrypt app asks for your fingerprint or passphrase. Nothing is kept in the browser.'), el('div', { class: 'stack' }, button, status))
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
  } }, withEye(input), button, status)
  render(note('Locked', 'Enter the passphrase of your espvault.'), form)
  input.focus()
}

async function unlocked() {
  try {
    accounts = await backend.list()
    keys = await backend.passkeys().catch(() => [])
    used = (await chrome.storage.local.get('used')).used ?? used
  } catch (error) {
    return render(note('Cannot read passwords', error.message, el('button', { onclick: () => show() }, 'Try again')))
  }
  drawList()
}

function visible() {
  const q = query.trim().toLowerCase()
  let list = accounts
  if (tab === 'site') list = matches(accounts, tabUrl).sort((x, y) => (used.accounts[y.id] ?? 0) - (used.accounts[x.id] ?? 0))
  else if (tab === 'codes') list = accounts.filter((a) => a.hasTotp)
  if (q) list = accounts.filter((a) => `${a.title} ${a.username} ${a.email} ${a.urls.join(' ')}`.toLowerCase().includes(q))
  return list
}

function drawList() {
  const search = el('input', { placeholder: tab === 'site' ? 'Search all accounts' : 'Search', value: query, oninput: (e) => { query = e.target.value; fillRows() } })
  const box = el('div', { class: 'searchbox' }, icon('search', 14), search)
  const tabs = el('div', { class: 'seg' }, ...[['site', 'This site'], ['all', 'All'], ['codes', '2FA'], ['passkeys', 'Passkeys']].map(([id, text]) =>
    el('button', { class: tab === id ? 'on' : '', onclick: () => { tab = id; drawList() } }, text)))
  const rows = el('div', { class: 'group' })
  const footer = el('div', { style: 'display:flex;gap:8px;margin-top:10px' }, el('button', { class: 'primary', onclick: () => edit(null) }, icon('plus', 14), 'New account'), el('button', { class: 'quiet', onclick: () => refresh() }, icon('refresh', 14), 'Refresh'))
  render(box, tabs, rows, footer)
  fillRows()
  if (tab !== 'passkeys') search.focus()

  async function fillRows() {
    if (tab === 'passkeys') return passkeys(rows)
    const list = visible()
    const q = query.trim().toLowerCase()
    const found = tab === 'site' && !q ? passkeyMatches(keys, tabUrl) : tab === 'all' || q ? keys.filter((c) => !q || `${c.rpId} ${c.userName} ${c.displayName}`.toLowerCase().includes(q)) : []
    const nodes = [...list.map(row), ...found.map(passkeyRow)]
    rows.replaceChildren(...(nodes.length ? nodes : [el('div', { class: 'empty' }, q ? 'Nothing matches.' : tab === 'site' ? 'No account or passkey for this site.' : 'Nothing here yet.')]))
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

function closeMenus() { for (const m of document.querySelectorAll('.menu')) m.remove() }
document.addEventListener('click', (e) => { if (!e.target.closest('.menu') && !e.target.closest('[data-more]')) closeMenus() })

function row(a) {
  const who = a.username || a.email
  const onSite = matches([a], tabUrl).length > 0
  const primary = async () => {
    if (onSite && a.hasPassword) return fillPage(a)
    if (a.hasPassword) return copy((await backend.reveal(a.id)).password)
    if (a.hasTotp) return copy((await backend.code(a.id)).code)
    if (who) return copy(who)
  }
  const item = el('div', { class: 'item' })
  const entries = [
    onSite && a.hasPassword ? ['unlock', 'Fill this page', () => fillPage(a)] : null,
    a.hasPassword ? ['copy', 'Copy password', async () => copy((await backend.reveal(a.id)).password)] : null,
    a.username ? ['copy', 'Copy username', () => copy(a.username)] : null,
    a.email ? ['copy', 'Copy email', () => copy(a.email)] : null,
    a.hasTotp ? ['copy', 'Copy code', async () => copy((await backend.code(a.id)).code)] : null,
    ['edit', 'Edit', () => edit(a)],
  ].filter(Boolean)
  const more = el('button', { class: 'icon', title: 'More', 'data-more': true, onclick: () => {
    const open = item.querySelector('.menu')
    closeMenus()
    if (open) return
    item.append(el('div', { class: 'menu' }, ...entries.map(([ico, text, run]) => el('button', { onclick: () => { closeMenus(); run() } }, icon(ico, 14), text))))
  } }, icon('more'))
  item.append(...[
    el('span', { class: 'mark' + (onSite && !brandFor(a.urls, a.title) ? ' fill' : '') }, brandIcon(brandFor(a.urls, a.title), 15) ?? icon(a.hasPassword ? 'key' : 'clock', 15)),
    el('button', { class: 'main', onclick: primary, title: onSite && a.hasPassword ? 'Fill this page' : 'Copy' }, el('div', { class: 'title' }, a.title), el('div', { class: 'sub' }, who || (a.hasTotp ? 'One-time code' : ''))),
    a.hasTotp ? el('span', { class: 'code', 'data-code': a.id }, '······') : null,
    more].filter(Boolean))
  return item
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
  chrome.runtime.sendMessage({ type: 'used-account', id: a.id }).catch(() => {})
  const secret = await backend.reveal(a.id)
  const [active] = await chrome.tabs.query({ active: true, currentWindow: true })
  await chrome.tabs.sendMessage(active.id, { type: 'fill', secret: { username: secret.username || secret.email, password: secret.password } }, { frameId: 0 }).catch(() => {})
  closeUi()
}

const passkeyRow = (c) => el('div', { class: 'item static' }, el('span', { class: 'mark' }, brandIcon(brandFor([c.rpId], c.rpId), 15) ?? icon('shield', 15)), el('div', { class: 'main', style: 'flex:1;min-width:0' }, el('div', { class: 'title' }, c.rpId), el('div', { class: 'sub' }, ['Passkey', c.displayName || c.userName].filter(Boolean).join(' · '))))

async function passkeys(rows) {
  rows.replaceChildren(el('div', { class: 'empty' }, 'Reading…'))
  try {
    const list = await backend.passkeys()
    keys = list
    rows.replaceChildren(...(list.length ? list.map(passkeyRow) : [el('div', { class: 'empty' }, 'No passkeys yet. Create one on a website and choose security key.')]))
  } catch (error) { rows.replaceChildren(el('div', { class: 'empty' }, error.message)) }
}

async function edit(a) {
  const full = a ? await backend.reveal(a.id) : { id: 0, title: '', username: '', email: '', password: '', notes: '', urls: [], totp: null, fields: [], folder: '' }
  const f = {
    title: el('input', { value: full.title }), url: el('input', { value: full.urls[0] ?? (a ? '' : (() => { try { return new URL(tabUrl).hostname } catch { return '' } })()) }),
    username: el('input', { value: full.username }), email: el('input', { value: full.email }),
    password: el('input', { type: 'password', value: full.password, autocomplete: 'off' }), secret: el('input', { type: 'password', autocomplete: 'off', value: full.totp?.secret ?? '', placeholder: 'Optional' }), notes: el('textarea', {}, full.notes),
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
  label('Password', withEye(f.password)), generate, label('One-time code secret', withEye(f.secret)), label('Notes', f.notes), status,
  el('div', { class: 'row2' }, el('button', { type: 'button', onclick: () => drawList() }, 'Cancel'), save),
  a ? el('button', { type: 'button', class: 'quiet', onclick: async () => { if (confirm(`Delete ${a.title}?`)) { await backend.remove(a.id); await refresh() } } }, 'Delete account') : null)
  render(form)
  f.title.focus()
}

async function settingsView() {
  const s = await getSettings()
  const mode = el('select', {}, ...[['auto', 'Through the espcrypt app; directly only without it'], ['direct', 'Always connect directly'], ['manager', 'Only through the espcrypt app']].map(([v, t]) => el('option', { value: v, selected: s.mode === v }, t)))
  const link = el('select', {}, ...[['wifi', 'Wi-Fi'], ['usb', 'USB']].map(([v, t]) => el('option', { value: v, selected: s.link === v }, t)))
  const minutes = el('input', { type: 'number', min: 1, max: 120, value: s.autoLock })
  const forget = el('button', { class: 'quiet', onclick: async () => { await saveSettings({ pairing: null, host: '' }); await dropCache(); location.reload() } }, 'Forget the Wi-Fi pairing of this browser')
  const saveBtn = el('button', { class: 'primary', onclick: async () => { await saveSettings({ mode: mode.value, link: link.value, autoLock: Math.max(1, Math.min(120, +minutes.value || 5)) }); location.reload() } }, 'Save')
  render(el('div', { class: 'stack' }, label('Connection', mode), label('Direct connection over', link), label('Forget passwords in the browser after (minutes)', minutes), el('p', { class: 'hint' }, 'Through the espcrypt app nothing is kept in the browser. Directly, unlocked data stays in memory only and is erased after this time or when the browser closes.'), saveBtn, forget))
}

for (const [id, name] of [['lock', 'lock'], ['full', 'expand'], ['gear', 'cog']]) document.getElementById(id).append(icon(name))
document.getElementById('gear').addEventListener('click', settingsView)
document.getElementById('full').addEventListener('click', openFull)
lockButton.addEventListener('click', async () => { await backend.lock(); await show() })
window.addEventListener('pagehide', () => backend?.close?.())
start().catch((error) => render(note('Something went wrong', error.message)))
