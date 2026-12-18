import { pick, getSettings, saveSettings, Direct, dropCache } from './lib/backend.js'
import { chooseSerialPort, grantedPorts } from './lib/transport.js'
import { code as totpCode } from './lib/totp.js'
import { generatePassword } from './lib/generate.js'
import { hostOf } from './lib/domain.js'

const ICONS = {
  key: 'M14 10a4 4 0 1 1-4-4 4 4 0 0 1 4 4zm-1 3l7 7m-3-3l2-2m-5-1l2-2',
  clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-13v4l3 2',
  shield: 'M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z',
  list: 'M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01',
  refresh: 'M4 12a8 8 0 0 1 14-5.3L20 9M20 4v5h-5M20 12a8 8 0 0 1-14 5.3L4 15M4 20v-5h5',
  cog: 'M4 7h10m4 0h2M4 17h2m4 0h10M14 4v6M6 14v6',
  lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z',
  plus: 'M12 5v14M5 12h14',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  edit: 'M4 20h4L19 9l-4-4L4 16zM13 7l4 4',
  trash: 'M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  usb: 'M12 3v15m0 0a2 2 0 1 0 0 .01M9 6l3-3 3 3M7 10v3l5 3m5-8v5l-5 3',
  wifi: 'M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0M12 19h.01',
  chip: 'M7 7h10v10H7zM9 3v4m6-4v4M9 17v4m6-4v4M3 9h4m-4 6h4m10-6h4m-4 6h4',
  link: 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1',
}

const icon = (name) => {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '1.8')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path')
  path.setAttribute('d', ICONS[name] ?? '')
  svg.append(path)
  return svg
}

const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v)
    else if (v !== false && v !== undefined && v !== null) e.setAttribute(k, v === true ? '' : v)
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) e.append(kid.nodeType ? kid : document.createTextNode(kid))
  return e
}
const btn = (label, attrs = {}, ico) => el('button', { type: 'button', ...attrs }, ico ? icon(ico) : null, label)
const root = document.getElementById('root')

let backend = null
let settings = null
let state = null
let accounts = []
let keys = []
let view = 'logins'
let query = ''
let selected = null
let editing = null
let tick = null
const codes = new Map()

function toast(text) {
  const t = el('div', { class: 'toast' }, text)
  document.body.append(t)
  setTimeout(() => t.remove(), 1800)
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text)
  toast(`${what} copied`)
}

async function codeFor(id) {
  const hit = codes.get(id)
  if (hit && Date.now() < hit.until - 500) return { ...hit, remaining: Math.max(0, Math.round((hit.until - Date.now()) / 1000)) }
  const c = await backend.code(id)
  const entry = { code: c.code, period: c.period, until: Date.now() + c.remaining * 1000 }
  codes.set(id, entry)
  return { ...entry, remaining: c.remaining }
}

function shell(title, content, actions = []) {
  const nav = (id, label, ico, count) => el('button', { class: 'nav' + (view === id ? ' on' : ''), onclick: () => { view = id; selected = null; editing = null; query = ''; draw() } }, icon(ico), label, count ? el('span', { class: 'count' }, String(count)) : null)
  const unlocked = state?.state === 'unlocked'
  root.replaceChildren(
    el('aside', { class: 'rail' },
      el('div', { class: 'brand' }, el('img', { src: 'icons/128.png', alt: '' }), 'espcrypt'),
      nav('logins', 'Logins', 'key', accounts.length || ''),
      nav('codes', '2FA codes', 'clock', accounts.filter((a) => a.hasTotp).length || ''),
      nav('passkeys', 'Passkeys', 'shield', keys.length || ''),
      nav('generator', 'Generator', 'refresh'),
      el('div', { class: 'grow' }),
      nav('settings', 'Connection', 'cog'),
      el('div', { class: 'state' }, el('span', { class: 'dot ' + (unlocked ? 'ok' : state?.state === 'locked' ? 'warn' : '') }),
        unlocked ? `Unlocked · ${state.mode === 'manager' ? 'ESP Crypt app' : state.via}` : state?.state === 'locked' || state?.state === 'approval' ? 'Locked' : 'Not connected')),
    el('section', { class: 'main' },
      el('header', { class: 'bar' }, el('h1', {}, title), ...actions),
      el('div', { class: 'body' }, ...content)))
}

function gate(title, text, ...children) {
  root.replaceChildren(el('aside', { class: 'rail' }, el('div', { class: 'brand' }, el('img', { src: 'icons/128.png', alt: '' }), 'espcrypt'), el('div', { class: 'grow' }),
    btn('Connection', { class: 'nav' + (view === 'settings' ? ' on' : ''), onclick: () => { view = view === 'settings' ? 'logins' : 'settings'; draw() } }, 'cog')),
  el('section', { class: 'main' }, el('div', { class: 'body' }, el('div', { class: 'gate' }, el('img', { src: 'icons/128.png', alt: '' }), el('h2', {}, title), el('p', {}, text), ...children))))
}

async function boot() {
  settings = await getSettings()
  gate('Connecting…', 'Looking for your espvault.')
  backend = await pick()
  await refreshState()
  draw()
}

async function refreshState() {
  state = await backend.state()
  if (state.state === 'unlocked') {
    try {
      accounts = await backend.list()
      keys = await backend.passkeys().catch(() => [])
    } catch (error) { state = { ...state, state: 'offline', error: error.message } }
  }
}

function draw() {
  clearInterval(tick)
  if (view === 'settings') return settingsView()
  if (!state || state.state === 'offline') return offlineView()
  if (state.state === 'setup') return gate('Set up your espvault', 'This espvault has no passphrase yet. Open the ESP Crypt app to set it up.')
  if (state.state === 'locked' || state.state === 'approval') return lockedView()
  if (view === 'logins') return loginsView()
  if (view === 'codes') return codesView()
  if (view === 'passkeys') return passkeysView()
  return generatorView()
}

const usbBusy = 'The USB port is in use. Quit the ESP Crypt app (it holds the port) or another tool, then try again.'
const friendly = (error) => (/busy|in use|Failed to open/i.test(error.message) ? usbBusy : /No port selected/.test(error.message) ? 'No device was chosen. Pick the espcrypt device in Chrome\'s list.' : error.message)

function offlineView() {
  const status = el('p', { class: 'err' }, state?.error ? friendly({ message: state.error }) : '')
  const host = el('input', { value: settings.host, placeholder: 'espcrypt-xxxxxxxxxxxx.local or an IP address' })
  const choice = (ico, title, text, onclick) => el('button', { class: 'choice', onclick }, el('span', { class: 'ico' }, icon(ico)), el('span', {}, el('div', { class: 'title' }, title), el('div', { class: 'sub' }, text)))
  gate('Connect your espvault', 'Choose how this browser reaches it. You can change it later.',
    el('div', { class: 'stack' },
      choice('usb', 'Connect by USB', 'Plug it in and pick it in Chrome\'s list. No setup.', async () => {
        status.textContent = ''
        try { await chooseSerialPort(); await saveSettings({ link: 'usb' }); location.reload() } catch (error) { status.textContent = friendly(error) }
      }),
      choice('wifi', 'Pair for Wi-Fi', 'Once over USB with a BOOT press. After that no cable is needed.', async () => {
        status.textContent = ''
        try {
          if (!(await grantedPorts()).length) await chooseSerialPort()
          status.textContent = 'Press BOOT on the espvault…'
          status.className = 'hint'
          const usb = new Direct({ ...settings, link: 'usb' })
          const { pairing } = await usb.pairBrowser('Browser')
          await usb.close()
          await saveSettings({ link: 'wifi', pairing, host: host.value.trim() || `espcrypt-${pairing.id.toLowerCase()}.local` })
          location.reload()
        } catch (error) { status.className = 'err'; status.textContent = friendly(error) }
      }),
      settings.pairing ? el('div', {}, el('label', {}, 'Wi-Fi address', host), el('div', { style: 'margin-top:10px' }, btn('Use Wi-Fi', { class: 'primary', onclick: async () => { await saveSettings({ link: 'wifi', host: host.value.trim() }); location.reload() } }))) : null,
      status))
}

function lockedView() {
  const status = el('p', { class: 'err' })
  if (backend.approve) {
    const b = btn('Allow in the ESP Crypt app', { class: 'primary', onclick: async () => {
      b.disabled = true
      try { await backend.approve(); await refreshState(); draw() } catch (error) { status.textContent = error.message; b.disabled = false }
    } }, 'lock')
    return gate('Locked', 'The ESP Crypt app asks for your fingerprint or passphrase. Nothing is kept in the browser.', b, status)
  }
  const input = el('input', { type: 'password', placeholder: 'Passphrase', autocomplete: 'off', style: 'text-align:center' })
  const go = btn('Unlock', { class: 'primary', type: 'submit' }, 'lock')
  const form = el('form', { class: 'form', style: 'margin:0 auto;max-width:340px', onsubmit: async (e) => {
    e.preventDefault()
    if (!input.value) return
    go.disabled = true
    try { await backend.unlock(input.value); input.value = ''; await refreshState(); draw() } catch (error) { status.textContent = error.message.replace(/^VAULT_LOCKED:?\s*/, ''); go.disabled = false }
  } }, input, go, status)
  gate('Locked', 'Enter the passphrase of your espvault.', form)
  input.focus()
}

const matchesQuery = (a) => !query.trim() || `${a.title} ${a.username} ${a.email} ${a.urls.join(' ')}`.toLowerCase().includes(query.trim().toLowerCase())
const searchBox = () => el('input', { class: 'search', placeholder: 'Search', value: query, oninput: (e) => { query = e.target.value; draw(); const i = document.querySelector('.search'); i.focus(); i.setSelectionRange(query.length, query.length) } })
const lockButton = () => btn('Lock', { onclick: async () => { await backend.lock(); codes.clear(); await refreshState(); draw() } }, 'lock')
const newButton = () => btn('New account', { class: 'primary', onclick: () => { selected = null; editing = { id: 0 }; view = 'logins'; draw() } }, 'plus')

function loginsView() {
  const list = accounts.filter(matchesQuery)
  const found = keys.filter((c) => !query.trim() || `${c.rpId} ${c.userName}`.toLowerCase().includes(query.trim().toLowerCase()))
  const rows = list.map((a) => el('button', { class: 'row' + (selected === a.id ? ' on' : ''), onclick: () => { selected = a.id; editing = null; draw() } },
    el('span', { class: 'avatar' }, (a.title[0] ?? '?')), el('span', { class: 'txt' }, el('div', { class: 'title' }, a.title), el('div', { class: 'sub' }, a.username || a.email || hostOf(a.urls[0]) || '')), a.hasTotp ? el('span', { class: 'badge' }, '2FA') : null))
  const keyRows = found.map((c) => el('div', { class: 'row' }, el('span', { class: 'avatar' }, icon('shield')), el('span', { class: 'txt' }, el('div', { class: 'title' }, c.rpId), el('div', { class: 'sub' }, `Passkey · ${c.displayName || c.userName || 'account'}`))))
  shell('Logins', [
    el('div', { class: 'listcol' }, rows.length || keyRows.length ? el('div', { class: 'group' }, ...rows, ...keyRows) : el('div', { class: 'empty' }, query ? 'Nothing matches.' : 'No accounts yet. Add one, or import an export in the ESP Crypt app.')),
    el('div', { class: 'detail' }, editing ? editForm(editing) : selected ? detail(accounts.find((a) => a.id === selected)) : el('div', { class: 'empty' }, 'Choose an account.')),
  ], [searchBox(), newButton(), lockButton()])
  if (selected && !editing) liveCode()
}

function detail(a) {
  if (!a) return el('div', { class: 'empty' }, 'Choose an account.')
  const box = el('div', {})
  const field = (k, v, copyText, extra) => el('div', { class: 'field' }, el('span', { class: 'k' }, k), el('span', { class: 'v' + (extra === 'secret' ? ' secret' : '') }, v), copyText ? btn('Copy', { class: 'quiet', onclick: () => copy(copyText, k) }, 'copy') : null)
  const pwSpan = el('span', {}, a.hasPassword ? '••••••••••••' : '')
  const pw = a.hasPassword ? el('div', { class: 'field' }, el('span', { class: 'k' }, 'Password'), el('span', { class: 'v secret' }, pwSpan),
    btn('', { class: 'quiet', title: 'Show', onclick: async () => { const full = await backend.reveal(a.id); pwSpan.textContent = pwSpan.textContent.includes('•') ? full.password : '••••••••••••' } }, 'eye'),
    btn('Copy', { class: 'quiet', onclick: async () => copy((await backend.reveal(a.id)).password, 'Password') }, 'copy')) : null
  const code = a.hasTotp ? el('div', { class: 'field' }, el('span', { class: 'k' }, 'One-time code'), el('span', { class: 'v' }, el('div', { class: 'code', 'data-code': a.id }, '······'), el('div', { class: 'bartrack' }, el('div', { 'data-bar': a.id }))), btn('Copy', { class: 'quiet', onclick: async () => copy((await codeFor(a.id)).code, 'Code') }, 'copy')) : null
  box.append(
    el('div', { class: 'dhead' }, el('span', { class: 'avatar big' }, a.title[0] ?? '?'), el('div', {}, el('h2', {}, a.title), el('div', { class: 'sub' }, a.urls[0] ?? '')),
      el('div', { class: 'actions' }, a.urls[0] ? btn('Open site', { onclick: () => chrome.tabs.create({ url: a.urls[0].includes('://') ? a.urls[0] : 'https://' + a.urls[0] }) }, 'link') : null, btn('Edit', { onclick: () => { editing = a; draw() } }, 'edit'), btn('Delete', { class: 'danger', onclick: async () => { if (confirm(`Delete ${a.title}?`)) { await backend.remove(a.id); selected = null; await refreshState(); draw() } } }, 'trash'))),
    el('div', { class: 'group' }, a.username ? field('Username', a.username, a.username) : null, a.email ? field('Email', a.email, a.email) : null, pw, code))
  return box
}

async function liveCode() {
  const update = async () => {
    for (const node of document.querySelectorAll('[data-code]')) {
      try {
        const id = Number(node.dataset.code)
        const c = await codeFor(id)
        node.textContent = c.code.length === 6 ? `${c.code.slice(0, 3)} ${c.code.slice(3)}` : c.code
        const bar = document.querySelector(`[data-bar="${id}"]`)
        if (bar) bar.style.width = `${(c.remaining / c.period) * 100}%`
      } catch { node.textContent = '—' }
    }
  }
  await update()
  tick = setInterval(update, 1000)
}

function editForm(base) {
  const make = async () => base.id ? await backend.reveal(base.id) : { id: 0, title: '', username: '', email: '', password: '', notes: '', urls: [], totp: null, fields: [], folder: '' }
  const holder = el('div', {}, el('div', { class: 'empty' }, 'Reading…'))
  make().then((full) => {
    const f = { title: el('input', { value: full.title }), url: el('input', { value: full.urls[0] ?? '' }), username: el('input', { value: full.username }), email: el('input', { value: full.email }), password: el('input', { type: 'password', value: full.password, autocomplete: 'off' }), secret: el('input', { value: full.totp?.secret ?? '', placeholder: 'Optional' }), notes: el('textarea', {}, full.notes) }
    const status = el('p', { class: 'err' })
    const gen = btn('Generate', { onclick: async () => { gen.disabled = true; const { password, source } = await generatePassword(backend); f.password.value = password; f.password.type = 'text'; gen.lastChild.textContent = source === 'chip' ? 'Generated by the chip' : 'Generated by the browser'; gen.disabled = false } }, 'refresh')
    const save = btn('Save', { class: 'primary', type: 'submit' })
    holder.replaceChildren(el('div', { class: 'dhead' }, el('h2', {}, base.id ? `Edit ${full.title}` : 'New account')), el('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault()
      if (!f.title.value.trim()) { status.textContent = 'Give the account a name'; return }
      save.disabled = true
      try {
        const id = await backend.save({ ...full, title: f.title.value.trim(), urls: [f.url.value.trim(), ...full.urls.slice(1)].filter(Boolean), username: f.username.value.trim(), email: f.email.value.trim(), password: f.password.value, notes: f.notes.value, totp: f.secret.value.trim() ? { ...(full.totp ?? {}), secret: f.secret.value.trim() } : null })
        editing = null
        await refreshState()
        selected = typeof id === 'number' ? id : base.id
        draw()
      } catch (error) { status.textContent = error.message; save.disabled = false }
    } },
    el('label', {}, 'Name', f.title), el('label', {}, 'Website', f.url), el('div', { class: 'two' }, el('label', {}, 'Username', f.username), el('label', {}, 'Email', f.email)),
    el('label', {}, 'Password', f.password), el('div', {}, gen), el('label', {}, 'One-time code secret', f.secret), el('label', {}, 'Notes', f.notes), status,
    el('div', { style: 'display:flex;gap:10px' }, save, btn('Cancel', { onclick: () => { editing = null; draw() } }))))
    f.title.focus()
  })
  return holder
}

function codesView() {
  const list = accounts.filter((a) => a.hasTotp && matchesQuery(a))
  const cards = list.map((a) => el('button', { class: 'card', onclick: async () => copy((await codeFor(a.id)).code, 'Code') },
    el('div', { class: 'title' }, a.title), el('div', { class: 'sub' }, a.username || a.email || ''), el('span', { class: 'code', 'data-code': a.id }, '······'), el('div', { class: 'bartrack' }, el('div', { 'data-bar': a.id }))))
  shell('2FA codes', [el('div', { class: 'page' }, list.length ? el('div', { class: 'cards' }, ...cards) : el('div', { class: 'empty' }, 'No one-time codes yet. Add a secret to an account.'))], [searchBox(), lockButton()])
  liveCode()
}

function passkeysView() {
  const list = keys.filter((c) => !query.trim() || `${c.rpId} ${c.userName}`.toLowerCase().includes(query.trim().toLowerCase()))
  shell('Passkeys', [el('div', { class: 'page' }, list.length ? el('div', { class: 'group' }, ...list.map((c) => el('div', { class: 'row' }, el('span', { class: 'avatar' }, icon('shield')), el('span', { class: 'txt' }, el('div', { class: 'title' }, c.rpId), el('div', { class: 'sub' }, c.displayName || c.userName || 'account'))))) : el('div', { class: 'empty' }, 'No passkeys yet. Create one on a website and choose security key.'))], [searchBox(), lockButton()])
}

function generatorView() {
  let length = 24
  let symbols = true
  const out = el('div', { class: 'pw' }, '')
  const note = el('p', { class: 'hint' })
  const slider = el('input', { type: 'range', min: 8, max: 64, value: length, oninput: (e) => { length = +e.target.value; lab.textContent = `Length: ${length}`; make() } })
  const lab = el('label', {}, `Length: ${length}`)
  const sym = el('input', { type: 'checkbox', checked: true, style: 'width:auto;height:auto', onchange: (e) => { symbols = e.target.checked; make() } })
  let last = ''
  async function make() {
    const { password, source } = await generatePassword(backend, length, { symbols })
    last = password
    out.textContent = password
    note.textContent = source === 'chip' ? 'Made with the random generator of your espvault chip.' : 'The espvault could not be reached, so the browser made this one.'
  }
  shell('Generator', [el('div', { class: 'page' }, el('div', { class: 'form' }, out, el('div', { style: 'display:flex;gap:10px' }, btn('Generate again', { class: 'primary', onclick: make }, 'refresh'), btn('Copy', { onclick: () => copy(last, 'Password') }, 'copy')), el('div', {}, lab, slider), el('label', { style: 'display:flex;align-items:center;gap:8px' }, sym, 'Include symbols'), note))], [lockButton()])
  make()
}

function settingsView() {
  const s = settings
  const mode = el('select', {}, ...[['auto', 'Use the ESP Crypt app when it runs, else connect directly'], ['direct', 'Always connect directly'], ['manager', 'Only through the ESP Crypt app']].map(([v, t]) => el('option', { value: v, selected: s.mode === v }, t)))
  const link = el('select', {}, ...[['wifi', 'Wi-Fi'], ['usb', 'USB']].map(([v, t]) => el('option', { value: v, selected: s.link === v }, t)))
  const host = el('input', { value: s.host, placeholder: 'espcrypt-xxxxxxxxxxxx.local' })
  const minutes = el('input', { type: 'number', min: 1, max: 120, value: s.autoLock })
  const content = el('div', { class: 'page' }, el('div', { class: 'form' },
    el('label', {}, 'Connection', mode), el('label', {}, 'Direct connection over', link), el('label', {}, 'Wi-Fi address', host),
    el('label', {}, 'Forget passwords in the browser after (minutes)', minutes),
    el('p', { class: 'hint' }, 'Through the ESP Crypt app nothing is kept in the browser. Directly, unlocked data stays in memory only and is erased after this time or when the browser closes.'),
    el('div', { style: 'display:flex;gap:10px;flex-wrap:wrap' },
      btn('Save', { class: 'primary', onclick: async () => { await saveSettings({ mode: mode.value, link: link.value, host: host.value.trim(), autoLock: Math.max(1, Math.min(120, +minutes.value || 5)) }); location.reload() } }),
      btn('Forget the Wi-Fi pairing', { class: 'danger', onclick: async () => { await saveSettings({ pairing: null, host: '' }); await dropCache(); location.reload() } }),
      btn('Back', { onclick: () => { view = 'logins'; draw() } }))))
  if (state?.state === 'unlocked' || state?.state === 'locked') shell('Connection', [content])
  else {
    gate('Connection', 'Choose how this browser reaches your espvault.')
    document.querySelector('.gate').append(content)
  }
}

boot().catch((error) => gate('Something went wrong', error.message))
