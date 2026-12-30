import { shared as backend, getSettings, saveSettings, Direct } from './lib/backend.js'
import { chooseSerialPort, grantedPorts } from './lib/transport.js'
import { SAFARI, changeKeys, everySite, askEverySite } from './lib/browser.js'
import { liveCodes } from './lib/codes.js'
import { hostOf } from './lib/domain.js'
import { el, button, iconButton, spinner, empty, avatar, toast, copy, confirmed } from './lib/ui.js'
import { icon } from './lib/icons.js'
import { NEW, who, found, foundKey, codeBox, paintCode, accountDetail, accountForm, tagsOf, generatorPanel, toggle, gate, connection, closed, newVersion } from './lib/views.js'

const codes = liveCodes(() => backend.codes())
let state = null
let accounts = []
let keys = null
let view = location.hash === '#settings' ? 'settings' : 'logins'
let selected = 0
let editing = false // a form is open: nothing takes it away but its own buttons
let stopCodes = () => {}

// act does what a button asks. When it fails the espvault was often locked;
// then that is on the screen.
async function act(run) {
  try { await run() } catch (error) {
    const now = await backend.state().catch(() => null)
    if (now && now.state !== 'unlocked' && !editing) return show(now)
    toast(error.message, true)
  }
}

// ---- the frame of the page: it stays, only what is in it changes

const PAGES = [['logins', 'Logins', 'key'], ['codes', 'Codes', 'clock'], ['passkeys', 'Passkeys', 'shield'], ['generator', 'Generator', 'dice'], ['settings', 'Settings', 'cog']]
const count = Object.fromEntries(PAGES.map(([id]) => [id, el('span', { class: 'count' })]))
const nav = Object.fromEntries(PAGES.map(([id, text, ico]) => [id, el('button', { type: 'button', class: 'nav', title: text, onclick: () => go(id) }, icon(ico), text, count[id])]))
const dot = el('span', { class: 'dot' })
const says = el('span', { class: 'title' })
const how = el('span', { class: 'sub' })
const lock = iconButton('lock', 'Lock', () => act(async () => { await backend.lock(); await look() }))
const title = el('h1')
const search = el('input', { class: 'input', placeholder: 'Search', 'aria-label': 'Search', autocomplete: 'off', spellcheck: 'false', oninput: () => drawPage(true) })
const searchBox = el('div', { class: 'search' }, icon('search'), search)
const add = iconButton('plus', 'New account', () => leave(() => { view = 'logins'; draw(); edit(null) }), { class: 'boxed main' })
const list = el('div', { class: 'col' })
const pane = el('div', { class: 'pane' })
const body = el('div', { class: 'body' }, list, pane)
const fresh = newVersion(() => leave(() => act(() => backend.restart())))
document.getElementById('root').append(
  el('nav', { class: 'rail' }, el('div', { class: 'brand' }, el('img', { src: 'icons/128.png', alt: '' }), 'espcrypt'), PAGES.slice(0, 4).map(([id]) => nav[id]), el('div', { class: 'grow' }), nav.settings,
    el('div', { class: 'status' }, dot, el('div', { class: 'grow' }, says, how), lock)),
  el('div', { class: 'main' }, el('header', { class: 'bar' }, title, searchBox, add), fresh, body))

// Something that was typed is not thrown away by a click next to it.
async function leave(run) {
  if (editing && !await confirmed('Leave without saving?', 'What you changed in this account is lost.', 'Leave')) return
  editing = false
  run()
}
function go(id) {
  leave(() => { view = id; search.value = ''; history.replaceState(null, '', id === 'settings' ? '#settings' : location.pathname); draw() })
}
window.addEventListener('beforeunload', (event) => { if (editing) event.preventDefault() })

// ---- the state

let timer = 0
let looking = false
async function look() { await show(await backend.state()) }

const same = (a, b) => a && b && ['state', 'mode', 'error', 'asking', 'board', 'via', 'quick', 'app', 'others', 'update'].every((k) => JSON.stringify(a[k]) === JSON.stringify(b[k]))
function watch() {
  clearTimeout(timer)
  timer = setTimeout(async () => {
    if (document.hidden) return
    const now = await backend.state().catch(() => null)
    if (now && !same(now, state)) await show(now)
    else watch()
  }, state?.state === 'unlocked' ? 5000 : 1500)
}
document.addEventListener('visibilitychange', async () => {
  if (document.hidden || looking) return
  looking = true
  try { await look() } catch {} finally { looking = false }
})

async function show(now) {
  const before = state
  if (before && before.board !== now.board) { accounts = []; keys = null; selected = 0 }
  state = now
  fresh.hidden = !now.update
  const open = now.state === 'unlocked'
  dot.className = `dot ${now.state}`
  says.textContent = open ? 'Unlocked' : now.state === 'locked' ? 'Locked' : now.state === 'approval' ? 'Not allowed yet' : now.state === 'setup' ? 'Not set up' : 'Not connected'
  how.textContent = [now.mode === 'manager' ? 'espcrypt app' : 'Without the app', now.via].filter(Boolean).join(' · ')
  if (view === 'settings' && !pane.contains(document.activeElement)) settingsPage()
  lock.hidden = !open
  watch()
  if (open) {
    const had = JSON.stringify(accounts)
    try { await read() } catch (error) { return toast(error.message, true) }
    if (view !== 'settings' && (before?.state !== 'unlocked' || before.board !== now.board || had !== JSON.stringify(accounts))) draw()
    backend.passkeys().then((found) => { keys = found }, () => { keys ??= [] }).then(() => { counts(); if (['logins', 'passkeys'].includes(view)) drawPage(true) })
    return
  }
  if (editing) return // saving asks for it again
  accounts = []
  keys = null
  selected = 0
  search.value = ''
  codes.clear()
  counts()
  if (view !== 'settings') draw()
}

async function read() { accounts = await backend.list(); counts() }

function counts() {
  for (const [id, n] of [['logins', accounts.length], ['codes', accounts.filter((a) => a.hasTotp).length], ['passkeys', keys?.length ?? 0]]) count[id].textContent = n || ''
}

// ---- the pages

function draw() {
  if (editing) return
  for (const [id, b] of Object.entries(nav)) id === view ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')
  title.textContent = PAGES.find(([id]) => id === view)[1]
  const open = state?.state === 'unlocked'
  searchBox.hidden = !open || !['logins', 'codes', 'passkeys'].includes(view)
  add.hidden = !open || view === 'settings' || view === 'generator'
  drawPage()
}

function put(...nodes) {
  stopCodes()
  pane.replaceChildren(...nodes)
  stopCodes = codes.show(pane, paintCode)
}

const nothing = () => empty('search', 'Nothing found', `There is nothing with “${search.value.trim()}”.`)

// drawPage draws what is in the page again. keep: it is still the same page,
// so the list stays where it was and the account next to it too.
function drawPage(keep = false) {
  const query = search.value.trim().toLowerCase()
  const open = state?.state === 'unlocked'
  list.hidden = !open || view !== 'logins'
  if (view === 'settings') { if (!keep) settingsPage(); return }
  if (!open) return put(state ? closed(state, { done: look, connect: () => go('settings') }) : gate('usb', 'Connecting…', 'The espcrypt app is started when it does not run yet.', el('p', { class: 'hint wait' }, spinner())))
  if (view === 'generator') { if (!keep) put(generatorPanel({ act })); return }
  if (view === 'codes') {
    const own = accounts.filter((a) => a.hasTotp && found(a, query))
    return put(own.length ? el('div', { class: 'cards wide' }, own.map(codeCard)) : query ? nothing() : empty('clock', 'No codes yet', 'Add the one-time code secret of a site to its account.'))
  }
  const own = (keys ?? []).filter((c) => foundKey(c, query))
  if (view === 'passkeys') {
    return put(!keys ? el('p', { class: 'hint wait' }, spinner(), 'Reading the passkeys') : own.length ? el('div', { class: 'group' }, own.map(keyRow)) : query ? nothing() : empty('shield', 'No passkeys yet', 'Make one on a website: espcrypt asks whether to keep it.'))
  }
  const some = accounts.filter((a) => found(a, query))
  const at = list.scrollTop
  list.replaceChildren(...(some.length || own.length ? [
    some.length ? el('div', { class: 'group' }, some.map(row)) : null,
    own.length ? el('div', { class: 'head' }, 'Passkeys', el('span', {}, String(own.length))) : null,
    own.length ? el('div', { class: 'group' }, own.map(keyRow)) : null,
  ].filter(Boolean) : [query ? nothing() : empty('key', 'No accounts yet', 'Add one here, or import your passwords in the espcrypt app.')]))
  list.scrollTop = keep ? at : 0
  if (!keep) detail()
}

function row(a) {
  return el('div', { class: `item${a.id === selected ? ' on' : ''}`, 'data-id': a.id },
    el('button', { type: 'button', class: 'open', onclick: () => leave(() => choose(a.id)) }, avatar(a.urls, a.title), el('span', { class: 'grow' }, el('span', { class: 'title' }, a.title), el('span', { class: 'sub' }, who(a) || hostOf(a.urls[0]))), a.hasTotp ? el('span', { class: 'pill' }, '2FA') : null))
}
const keyRow = (c) => el('div', { class: 'item' }, el('div', { class: 'open' }, avatar([c.rpId], c.rpId, { fallback: 'shield' }), el('span', { class: 'grow' }, el('span', { class: 'title' }, c.rpId), el('span', { class: 'sub' }, c.displayName || c.userName || 'Account'))))
const codeCard = (a) => el('button', { type: 'button', class: 'card', title: 'Copy code', onclick: () => act(() => copy('Code', async () => (await codes.get(a.id)).code, a.id, 'code')) },
  el('span', {}, avatar(a.urls, a.title), el('span', { class: 'grow' }, el('span', { class: 'title' }, a.title), el('span', { class: 'sub' }, who(a)))), codeBox(a.id))

function choose(id) {
  selected = id
  for (const item of list.querySelectorAll('[data-id]')) item.classList.toggle('on', Number(item.dataset.id) === id)
  detail()
}

const backbar = (text, onclick) => el('div', { class: 'backbar' }, iconButton('back', 'Back', onclick), text)

function detail() {
  const a = accounts.find((x) => x.id === selected)
  body.classList.toggle('open', !!a)
  pane.scrollTop = 0
  if (!a) return put(accounts.length ? empty('key', 'Choose an account', 'Its password, codes and notes are shown here.') : '')
  put(backbar('Account', () => choose(0)), accountDetail(a, { act, codes, onedit: () => edit(a), onchange: async () => { selected = 0; await read(); drawPage() } }))
}

async function edit(a) {
  const account = a ? await backend.reveal(a.id) : NEW
  if (!a) choose(0)
  const back = () => { editing = false; detail() }
  const form = accountForm(account, { tags: tagsOf(accounts), oncancel: back, onsave: async (id) => {
    editing = false
    codes.clear()
    await read()
    selected = id
    search.value = ''
    drawPage(true)
    detail()
    list.querySelector('.on')?.scrollIntoView({ block: 'nearest' })
  } })
  editing = true
  body.classList.add('open')
  put(backbar(a ? 'Edit account' : 'New account', back), el('div', {}, el('div', { class: 'dhead', style: 'margin-bottom:18px' }, avatar(account.urls, account.title || '+', { big: true, fallback: a ? '' : 'plus' }), el('h2', {}, a ? `Edit ${account.title}` : 'New account')), form))
  form.focusFirst()
}

// ---- settings

const friendly = (error) => (/busy|in use|failed to open/i.test(error.message) ? 'The USB port is in use. Close the espcrypt app or the other program that has it, and try again.'
  : /no port selected/i.test(error.message) ? 'No device was chosen. Pick the espvault in the list of the browser.' : error.message)

async function settingsPage() {
  const s = await getSettings()
  const shortcuts = await chrome.commands.getAll()
  const everywhere = await everySite()
  if (view !== 'settings') return
  const status = el('p', { class: 'err', role: 'alert' })
  const set = (patch, connection = false) => act(async () => {
    await saveSettings(patch)
    if (!connection) return
    await backend.reset()
    await look()
    settingsPage()
  })
  const line = (name, text, ...tools) => el('div', { class: 'field' }, el('div', { class: 'grow' }, el('span', { class: 'title' }, name), text ? el('span', { class: 'hint' }, text) : null), tools)
  const choose = (options, value, onchange, label) => { const e = el('select', { class: 'input', 'aria-label': label, onchange: () => onchange(e.value) }, options.map(([v, t]) => el('option', { value: v }, t))); e.value = value; return e }
  const group = (...rows) => el('div', { class: 'group' }, rows)
  const head = (text) => el('div', { class: 'head' }, text)

  // The list of USB devices only opens from a click in a full page.
  const usb = async (run) => {
    status.textContent = ''
    try { await run() } catch (error) { status.textContent = friendly(error) }
  }
  const pair = button(s.pairing ? 'Pair again' : 'Pair', { onclick: () => usb(async () => {
    if (!(await grantedPorts()).length) await chooseSerialPort()
    pair.disabled = true
    pair.replaceChildren(spinner(), 'Pairing…')
    status.textContent = ''
    const own = new Direct({ ...s, link: 'usb' })
    try {
      const { pairing } = await own.pairBrowser('Browser')
      await saveSettings({ link: 'wifi', pairing, host: `espcrypt-${pairing.id.toLowerCase()}.local` })
      toast('This browser is paired')
    } finally { await own.close(); pair.disabled = false; pair.replaceChildren('Pair') }
    await backend.reset()
    await look()
    settingsPage()
  }) }, 'wifi')

  const direct = s.mode !== 'manager' && !SAFARI
  const hasUsb = !!navigator.serial
  const host = el('input', { class: 'input', value: s.host, placeholder: 'espcrypt-….local', 'aria-label': 'Wi-Fi address', spellcheck: 'false', onchange: () => set({ host: host.value.trim() }, true) })
  const minutes = el('input', { class: 'input', type: 'number', min: 1, max: 120, value: s.autoLock, 'aria-label': 'Minutes', onchange: () => { minutes.value = Math.max(1, Math.min(120, Math.round(Number(minutes.value)) || 5)); set({ autoLock: Number(minutes.value) }, true) } })

  put(el('div', { class: 'settings' },
    head('On websites'),
    group(
      everywhere ? null : line('Not on every website yet', 'The browser only lets espcrypt work where you allowed it', button('Allow everywhere', { class: 'primary', onclick: () => act(async () => { await askEverySite(); await settingsPage() }) })),
      toggle('Show logins in the page', 'A menu under a login field, for the accounts of that site', s.menu, (v) => set({ menu: v })),
      toggle('Keep passkeys on your espvault', 'When a website makes or asks for a passkey, espcrypt comes before the browser', s.passkeys, (v) => set({ passkeys: v })),
      toggle('Ask to save a login', 'After you typed one that espcrypt does not know yet', s.ask, (v) => set({ ask: v })),
      s.never.map((site) => line(site, 'Never asked here', iconButton('close', `Ask again on ${site}`, async () => { await set({ never: s.never.filter((n) => n !== site) }); settingsPage() })))),
    head('Keyboard'),
    group(...[['_execute_action', 'Open the panel'], ['fill-login', 'Fill the login of this page']].map(([name, text]) => line(text, '', el('kbd', {}, shortcuts.find((c) => c.name === name)?.shortcut || 'Not set'))),
      changeKeys ? line('Other keys', 'The browser has its own page for this', button('Change', { onclick: changeKeys })) : null),
    head('Connection'),
    state ? [connection(state, { act, done: async () => { await look(); settingsPage() } }), el('div', { style: 'height:12px' })] : null,
    SAFARI ? group(line('With the espcrypt app', 'The app has the espvault. Nothing is kept in the browser')) : group(line('Reach the espvault', s.mode === 'auto' ? 'Without the app this browser connects by itself' : s.mode === 'manager' ? 'Nothing is kept in the browser' : 'The app cannot use the same USB port meanwhile',
      choose([['auto', 'With the app when it is there'], ['manager', 'Only with the app'], ['direct', 'Never with the app']], s.mode, (v) => set({ mode: v }, true), 'Reach the espvault'))),
    direct ? [head('Without the app'),
      group(
        line('Over', '', choose([['wifi', 'Wi-Fi'], hasUsb || s.link === 'usb' ? ['usb', 'USB'] : null].filter(Boolean), s.link, (v) => set({ link: v }, true), 'Connect over')),
        !hasUsb ? line('USB', 'This version of the browser cannot use it, and pairing for Wi-Fi goes over USB. With the espcrypt app you need neither') : line('USB', 'Choose the espvault once in the list of the browser', button('Choose', { onclick: () => usb(async () => { await chooseSerialPort(); await set({ link: 'usb' }, true) }) }, 'usb')),
        line('Wi-Fi', s.pairing ? 'This browser is paired with your espvault' : 'Paired once over USB; say yes on the espvault when it asks', s.pairing ? button('Forget', { class: 'quiet danger', onclick: async () => { if (await confirmed('Forget the pairing?', 'To use Wi-Fi again you pair this browser over USB.', 'Forget')) set({ pairing: null, host: '' }, true) } }) : null, hasUsb ? pair : null),
        s.pairing ? line('Wi-Fi address', 'A name or an IP address', host) : null,
        line('Forget passwords after', 'Minutes. They are only in memory, and also gone when the browser closes', minutes)),
      status] : null,
    el('p', { class: 'hint', style: 'margin:14px 4px' }, `espcrypt extension ${chrome.runtime.getManifest().version_name ?? chrome.runtime.getManifest().version}`)))
}

document.addEventListener('keydown', (event) => {
  if (document.querySelector('dialog[open]') || editing) return
  const typing = event.target.matches?.('input, textarea, select')
  if (event.key === '/' && !typing && !searchBox.hidden) { event.preventDefault(); search.focus() }
  else if (event.key === 'Escape' && event.target === search) { search.value = ''; drawPage(true) }
  else if (view === 'logins' && (event.key === 'ArrowDown' || event.key === 'ArrowUp') && (event.target === search || list.contains(event.target))) {
    const all = [...list.querySelectorAll('button.open')]
    const at = all.indexOf(event.target)
    const next = all[at < 0 ? 0 : at + (event.key === 'ArrowDown' ? 1 : -1)]
    event.preventDefault()
    if (next) { next.focus(); choose(Number(next.parentNode.dataset.id)) } else if (at === 0) search.focus()
  }
})

draw()
look().catch((error) => put(gate('alert', 'Something went wrong', error.message, button('Try again', { class: 'primary', onclick: () => location.reload() }))))
