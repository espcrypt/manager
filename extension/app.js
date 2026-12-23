import { shared as backend, getSettings, saveSettings, Direct } from './lib/backend.js'
import { chooseSerialPort, grantedPorts } from './lib/transport.js'
import { readTotp } from './lib/totp.js'
import { liveCodes } from './lib/codes.js'
import { hostOf } from './lib/domain.js'
import { icon, brandIcon, withEye } from './lib/icons.js'
import { brandFor } from './lib/brands.js'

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

let settings = null
let state = null
let accounts = []
let keys = []
let view = 'logins'
let query = ''
let selected = null
let editing = null
let stopCodes = null
const codes = liveCodes((id) => backend.code(id))

function toast(text) {
  const t = el('div', { class: 'toast' }, text)
  document.body.append(t)
  setTimeout(() => t.remove(), 1800)
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text)
  toast(`${what} copied`)
}

// act does what a button asks. When it fails the espvault was often locked, or
// the 15 minutes of the app are over; then that is on the screen.
async function act(run) {
  try { await run() } catch (error) {
    const now = await backend.state().catch(() => state)
    if (now.state !== 'unlocked') { state = now; return draw() }
    toast(error.message)
  }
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
        unlocked ? `Unlocked · ${state.mode === 'manager' ? 'espcrypt app' : state.via}` : state?.state === 'locked' || state?.state === 'approval' ? 'Locked' : 'Not connected')),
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
  await refreshState()
  draw()
}

async function refreshState() {
  state = await backend.state()
  if (state.state === 'unlocked') {
    try {
      accounts = await backend.list()
      // The passkeys take longer to read; the rest does not wait for them.
      backend.passkeys().then((list) => { keys = list; if (!editing && state?.state === 'unlocked' && ['logins', 'passkeys'].includes(view)) redraw() }, () => {})
    } catch (error) { state = { ...state, state: 'offline', error: error.message } }
  }
}

function draw() {
  stopCodes?.()
  if (view === 'settings') return settingsView()
  if (!state || state.state === 'offline') return offlineView()
  if (state.state === 'setup') return gate('Set up your espvault', 'This espvault has no passphrase yet. Open the espcrypt app to set it up.')
  if (state.state === 'locked' || state.state === 'approval') return lockedView()
  if (view === 'logins') return loginsView()
  if (view === 'codes') return codesView()
  if (view === 'passkeys') return passkeysView()
  return generatorView()
}

const usbBusy = 'The USB port is in use. Quit the espcrypt app (it holds the port) or another tool, then try again.'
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
      choice('wifi', 'Pair for Wi-Fi', 'Once over USB. After that no cable is needed.', async () => {
        status.textContent = ''
        try {
          if (!(await grantedPorts()).length) await chooseSerialPort()
          status.textContent = 'Pairing… If the light blinks white, press BOOT on the espvault.'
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
  if (state.mode === 'manager') {
    const b = btn('Allow in the espcrypt app', { class: 'primary', onclick: async () => {
      b.disabled = true
      try { await backend.approve(); await refreshState(); draw() } catch (error) { status.textContent = error.message; b.disabled = false }
    } }, 'lock')
    return gate('Locked', 'The espcrypt app asks for your fingerprint or passphrase. Nothing is kept in the browser.', b, status)
  }
  const input = el('input', { type: 'password', placeholder: 'Passphrase', autocomplete: 'off', style: 'text-align:center' })
  const go = btn('Unlock', { class: 'primary', type: 'submit' }, 'lock')
  const form = el('form', { class: 'form', style: 'margin:0 auto;max-width:340px', onsubmit: async (e) => {
    e.preventDefault()
    if (!input.value) return
    go.disabled = true
    try { await backend.unlock(input.value); input.value = ''; await refreshState(); draw() } catch (error) { status.textContent = error.message.replace(/^VAULT_LOCKED:?\s*/, ''); go.disabled = false }
  } }, withEye(input), go, status)
  gate('Locked', 'Enter the passphrase of your espvault.', form)
  input.focus()
}

const matchesQuery = (a) => !query.trim() || `${a.title} ${a.username} ${a.email} ${a.urls.join(' ')}`.toLowerCase().includes(query.trim().toLowerCase())
const searchBox = () => el('input', { class: 'search', placeholder: 'Search', value: query, oninput: (e) => { query = e.target.value; redraw() } })
// The same page again, with the search field and what is typed in it as it was.
function redraw() {
  const was = document.querySelector('.search')
  const typing = was && document.activeElement === was
  const at = was?.selectionStart ?? 0
  draw()
  const now = document.querySelector('.search')
  if (typing && now) { now.focus(); now.setSelectionRange(at, at) }
}
const lockButton = () => btn('Lock', { onclick: () => act(async () => { await backend.lock(); codes.clear(); accounts = []; keys = []; selected = null; editing = null; await refreshState(); draw() }) }, 'lock')
const newButton = () => btn('New account', { class: 'primary', onclick: () => { selected = null; editing = { id: 0 }; view = 'logins'; draw() } }, 'plus')

function loginsView() {
  const list = accounts.filter(matchesQuery)
  const found = keys.filter((c) => !query.trim() || `${c.rpId} ${c.userName}`.toLowerCase().includes(query.trim().toLowerCase()))
  const rows = list.map((a) => el('button', { class: 'row' + (selected === a.id ? ' on' : ''), onclick: () => { selected = a.id; editing = null; draw() } },
    el('span', { class: 'avatar' }, brandIcon(brandFor(a.urls, a.title), 18) ?? (a.title[0] ?? '?')), el('span', { class: 'txt' }, el('div', { class: 'title' }, a.title), el('div', { class: 'sub' }, a.username || a.email || hostOf(a.urls[0]) || '')), a.hasTotp ? el('span', { class: 'badge' }, '2FA') : null))
  const keyRows = found.map((c) => el('div', { class: 'row' }, el('span', { class: 'avatar' }, brandIcon(brandFor([c.rpId], c.rpId), 18) ?? icon('shield')), el('span', { class: 'txt' }, el('div', { class: 'title' }, c.rpId), el('div', { class: 'sub' }, `Passkey · ${c.displayName || c.userName || 'account'}`))))
  shell('Logins', [
    el('div', { class: 'listcol' }, rows.length || keyRows.length ? el('div', { class: 'group' }, ...rows, ...keyRows) : el('div', { class: 'empty' }, query ? 'Nothing matches.' : 'No accounts yet. Add one, or import an export in the espcrypt app.')),
    el('div', { class: 'detail' }, editing ? editForm(editing) : selected ? detail(accounts.find((a) => a.id === selected)) : el('div', { class: 'empty' }, 'Choose an account.')),
  ], [searchBox(), newButton(), lockButton()])
  if (selected && !editing) liveCode()
}

function detail(a) {
  if (!a) return el('div', { class: 'empty' }, 'Choose an account.')
  const box = el('div', {})
  const field = (k, v, copyText, extra) => el('div', { class: 'field' }, el('span', { class: 'k' }, k), el('span', { class: 'v' + (extra === 'secret' ? ' secret' : '') }, v), copyText ? btn('Copy', { class: 'quiet', onclick: () => act(() => copy(copyText, k)) }, 'copy') : null)
  const DOTS = '••••••••••••'
  const pwSpan = el('span', {}, DOTS)
  let shown = false
  const pw = a.hasPassword ? el('div', { class: 'field' }, el('span', { class: 'k' }, 'Password'), el('span', { class: 'v secret' }, pwSpan),
    btn('', { class: 'quiet', title: 'Show', onclick: () => act(async () => { const text = shown ? DOTS : (await backend.reveal(a.id)).password; shown = !shown; pwSpan.textContent = text }) }, 'eye'),
    btn('Copy', { class: 'quiet', onclick: () => act(async () => copy((await backend.reveal(a.id)).password, 'Password')) }, 'copy')) : null
  const more = a.hasNotes || a.fields ? el('div', { class: 'field' }, el('span', { class: 'k' }, a.hasNotes ? 'Notes' : 'More'), el('span', { class: 'v', style: 'white-space:pre-wrap' }, DOTS),
    btn('Show', { class: 'quiet', onclick: () => act(async () => {
      const full = await backend.reveal(a.id)
      more.querySelector('.v').textContent = [full.notes, ...(full.fields ?? []).map((f) => `${f.name}: ${f.value}`)].filter(Boolean).join('\n')
      more.lastChild.remove()
    }) }, 'eye')) : null
  const code = a.hasTotp ? el('div', { class: 'field' }, el('span', { class: 'k' }, 'One-time code'), el('span', { class: 'v' }, el('div', { class: 'code', 'data-code': a.id }, '······'), el('div', { class: 'bartrack' }, el('div', { 'data-bar': a.id }))), btn('Copy', { class: 'quiet', onclick: () => act(async () => copy((await codes.get(a.id)).code, 'Code')) }, 'copy')) : null
  box.append(
    el('div', { class: 'dhead' }, el('span', { class: 'avatar big' }, brandIcon(brandFor(a.urls, a.title), 26) ?? (a.title[0] ?? '?')), el('div', {}, el('h2', {}, a.title), el('div', { class: 'sub' }, a.urls[0] ?? '')),
      el('div', { class: 'actions' }, a.urls[0] ? btn('Open site', { onclick: () => act(() => chrome.tabs.create({ url: /^https?:\/\//i.test(a.urls[0]) ? a.urls[0] : 'https://' + a.urls[0].replace(/^[a-z]+:\/\//i, '') })) }, 'link') : null, btn('Edit', { onclick: () => { editing = a; draw() } }, 'edit'), btn('Delete', { class: 'danger', onclick: () => { if (confirm(`Delete ${a.title}?`)) act(async () => { await backend.remove(a.id); selected = null; await refreshState(); draw() }) } }, 'trash'))),
    el('div', { class: 'group' }, a.username ? field('Username', a.username, a.username) : null, a.email ? field('Email', a.email, a.email) : null, pw, code, ...a.urls.slice(1).map((u) => field('Website', u, u)), more))
  return box
}

function liveCode() {
  stopCodes?.()
  stopCodes = codes.show(root, (node, text, c, id) => {
    node.textContent = text
    const bar = root.querySelector(`[data-bar="${id}"]`)
    if (bar) bar.style.width = `${(c.remaining / c.period) * 100}%`
  })
}

function editForm(base) {
  const make = async () => base.id ? await backend.reveal(base.id) : { id: 0, title: '', username: '', email: '', password: '', notes: '', urls: [], totp: null, fields: [], folder: '' }
  const holder = el('div', {}, el('div', { class: 'empty' }, 'Reading…'))
  make().then((full) => {
    const f = { title: el('input', { value: full.title }), url: el('input', { value: full.urls[0] ?? '' }), username: el('input', { value: full.username }), email: el('input', { value: full.email }), password: el('input', { type: 'password', value: full.password, autocomplete: 'off' }), secret: el('input', { type: 'password', autocomplete: 'off', value: full.totp?.secret ?? '', placeholder: 'Optional' }), notes: el('textarea', {}, full.notes) }
    const status = el('p', { class: 'err' })
    const gen = btn('Generate', { onclick: () => act(async () => { const { password, source } = await backend.generate(); f.password.value = password; f.password.type = 'text'; gen.lastChild.textContent = source === 'chip' ? 'Generated by the chip' : 'Generated by the browser' }) }, 'refresh')
    const save = btn('Save', { class: 'primary', type: 'submit' })
    holder.replaceChildren(el('div', { class: 'dhead' }, el('h2', {}, base.id ? `Edit ${full.title}` : 'New account')), el('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault()
      if (!f.title.value.trim()) { status.textContent = 'Give the account a name'; return }
      save.disabled = true
      try {
        const id = await backend.save({ ...full, title: f.title.value.trim(), urls: [f.url.value.trim(), ...full.urls.slice(1)].filter(Boolean), username: f.username.value.trim(), email: f.email.value.trim(), password: f.password.value, notes: f.notes.value, totp: readTotp(f.secret.value, full.totp) })
        codes.clear()
        editing = null
        await refreshState()
        selected = typeof id === 'number' ? id : base.id
        draw()
      } catch (error) { status.textContent = error.message; save.disabled = false }
    } },
    el('label', {}, 'Name', f.title), el('label', {}, 'Website', f.url), el('div', { class: 'two' }, el('label', {}, 'Username', f.username), el('label', {}, 'Email', f.email)),
    el('label', {}, 'Password', withEye(f.password)), el('div', {}, gen), el('label', {}, 'One-time code secret', withEye(f.secret)), el('label', {}, 'Notes', f.notes), status,
    el('div', { style: 'display:flex;gap:10px' }, save, btn('Cancel', { onclick: () => { editing = null; draw() } }))))
    f.title.focus()
  }).catch((error) => holder.replaceChildren(el('div', { class: 'empty' }, error.message)))
  return holder
}

function codesView() {
  const list = accounts.filter((a) => a.hasTotp && matchesQuery(a))
  const cards = list.map((a) => el('button', { class: 'card', onclick: () => act(async () => copy((await codes.get(a.id)).code, 'Code')) },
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
  let round = 0
  const make = () => act(async () => {
    const mine = ++round
    const { password, source } = await backend.generate(length, { symbols })
    if (mine !== round) return
    last = password
    out.textContent = password
    note.textContent = source === 'chip' ? 'Made with the random generator of your espvault chip.' : 'The espvault could not be reached, so the browser made this one.'
  })
  shell('Generator', [el('div', { class: 'page' }, el('div', { class: 'form' }, out, el('div', { style: 'display:flex;gap:10px' }, btn('Generate again', { class: 'primary', onclick: make }, 'refresh'), btn('Copy', { onclick: () => act(() => copy(last, 'Password')) }, 'copy')), el('div', {}, lab, slider), el('label', { style: 'display:flex;align-items:center;gap:8px' }, sym, 'Include symbols'), note))], [lockButton()])
  make()
}

function settingsView() {
  const s = settings
  const mode = el('select', {}, ...[['auto', 'Through the espcrypt app; directly only without it'], ['direct', 'Always connect directly'], ['manager', 'Only through the espcrypt app']].map(([v, t]) => el('option', { value: v, selected: s.mode === v }, t)))
  const link = el('select', {}, ...[['wifi', 'Wi-Fi'], ['usb', 'USB']].map(([v, t]) => el('option', { value: v, selected: s.link === v }, t)))
  const host = el('input', { value: s.host, placeholder: 'espcrypt-xxxxxxxxxxxx.local' })
  const minutes = el('input', { type: 'number', min: 1, max: 120, value: s.autoLock })
  const content = el('div', { class: 'page' }, el('div', { class: 'form' },
    el('label', {}, 'Connection', mode), el('label', {}, 'Direct connection over', link), el('label', {}, 'Wi-Fi address', host),
    el('label', {}, 'Forget passwords in the browser after (minutes)', minutes),
    el('p', { class: 'hint' }, 'Through the espcrypt app nothing is kept in the browser. Directly, unlocked data stays in memory only and is erased after this time or when the browser closes.'),
    el('div', { style: 'display:flex;gap:10px;flex-wrap:wrap' },
      btn('Save', { class: 'primary', onclick: async () => { await saveSettings({ mode: mode.value, link: link.value, host: host.value.trim(), autoLock: Math.max(1, Math.min(120, +minutes.value || 5)) }); await backend.reset(); location.reload() } }),
      btn('Forget the Wi-Fi pairing', { class: 'danger', onclick: async () => { await saveSettings({ pairing: null, host: '' }); await backend.reset(); location.reload() } }),
      btn('Back', { onclick: () => { view = 'logins'; draw() } }))))
  if (state?.state === 'unlocked' || state?.state === 'locked') shell('Connection', [content])
  else {
    gate('Connection', 'Choose how this browser reaches your espvault.')
    document.querySelector('.gate').append(content)
  }
}

boot().catch((error) => gate('Something went wrong', error.message))
