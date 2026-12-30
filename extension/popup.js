import { shared as backend } from './lib/backend.js'
import { everySite, askEverySite } from './lib/browser.js'
import { liveCodes } from './lib/codes.js'
import { matches, passkeyMatches, registrable, hostOf } from './lib/domain.js'
import { el, button, iconButton, spinner, empty, avatar, toast, copy } from './lib/ui.js'
import { icon } from './lib/icons.js'
import { NEW, who, found, foundKey, codeBox, paintCode, accountDetail, accountForm, tagsOf, generatorPanel, gate, connection, closed, newVersion } from './lib/views.js'

const view = document.getElementById('view')
const top = document.getElementById('top')
const chip = document.getElementById('state')
const codes = liveCodes(() => backend.codes())
const asked = new URLSearchParams(location.search).get('tab') // a window of its own knows its page only from this

let page = null // the tab this is for
let state = null
let accounts = []
let keys = null
let used = { accounts: {} }
let tab = 'logins'
let sub = '' // what is over the list: an account, a form
let stopCodes = () => {}

const lock = iconButton('lock', 'Lock', () => act(async () => { await backend.lock(); await look() }))
const full = iconButton('expand', 'Open the full page', () => openFull())
const gear = iconButton('cog', 'Settings', () => openFull('#settings'))
document.querySelector('header').append(lock, full, gear)
const fresh = newVersion(() => act(() => backend.restart()))
document.querySelector('header').after(fresh)
const connected = () => sheet('Connection', connection(state, { act, done: async () => { sub = ''; await look() } }))
chip.addEventListener('click', () => {
  if (state?.state !== 'unlocked') return
  if (sub === 'Connection') home()
  else connected()
})

function openFull(hash = '') {
  chrome.tabs.create({ url: chrome.runtime.getURL('app.html') + hash })
  window.close()
}

// act does what a button asks. When it fails the espvault was often locked;
// then that is on the screen.
async function act(run) {
  try { await run() } catch (error) {
    const now = await backend.state().catch(() => null)
    if (now && now.state !== 'unlocked') return show(now)
    toast(error.message, true)
  }
}

function render(...nodes) {
  stopCodes()
  view.replaceChildren(...nodes)
  view.scrollTop = 0
  stopCodes = codes.show(view, paintCode)
}

// ---- the state

let timer = 0
async function look() { await show(await backend.state()) }

const same = (a, b) => a && b && ['state', 'mode', 'error', 'asking', 'board', 'via', 'quick', 'others', 'update'].every((k) => JSON.stringify(a[k]) === JSON.stringify(b[k]))
function watch() {
  clearTimeout(timer)
  // What is waited for can happen in the app or by plugging it in.
  timer = setTimeout(async () => {
    const now = await backend.state().catch(() => null)
    if (now && !same(now, state)) await show(now)
    else watch()
  }, state?.state === 'unlocked' ? 5000 : 1500)
}

async function show(now) {
  if (state?.board !== now.board) { accounts = []; keys = null; sub = '' }
  state = now
  fresh.hidden = !now.update
  const open = now.state === 'unlocked'
  chip.textContent = open ? ['Unlocked', now.via].filter(Boolean).join(' · ') : now.state === 'locked' ? 'Locked' : now.state === 'approval' ? 'Not allowed yet' : now.state === 'setup' ? 'Not set up' : 'Not connected'
  chip.className = open ? 'unlocked' : now.state === 'locked' || now.state === 'approval' ? 'locked' : ''
  lock.hidden = !open
  watch()
  if (open) {
    if (sub === 'Connection') connected()
    return unlocked()
  }
  top.hidden = true
  sub = ''
  search.value = ''
  codes.clear()
  accounts = []
  // Opened for a website: that is where somebody goes on.
  render(closed(now, { done: (did) => (did?.close ? window.close() : look()), connect: () => openFull('#settings'), windowId: page?.windowId }))
}

async function unlocked() {
  if (!accounts.length && !sub) render(gate('key', 'Reading…', 'Your passwords are read from the espvault.'))
  await read()
  if (!top.childElementCount) drawTop()
  if (!sub) { drawList(); search.focus() }
  // The passkeys take longer; the list does not wait for them.
  backend.passkeys().then((list) => { keys = list }, () => { keys ??= [] }).then(() => { if (!sub && tab !== 'generator' && tab !== 'codes') drawList(true) })
}

async function read() {
  const [list, last] = await Promise.all([backend.list(), backend.used()])
  accounts = list
  used = last
}

// ---- the list

const search = el('input', { class: 'input', placeholder: 'Search', 'aria-label': 'Search', autocomplete: 'off', spellcheck: 'false', oninput: () => {
  if (tab === 'generator') pick('logins')
  else drawList()
} })
const tabs = Object.fromEntries([['logins', 'Logins'], ['codes', 'Codes'], ['passkeys', 'Passkeys'], ['generator', 'Generator']].map(([id, text]) => [id, el('button', { type: 'button', onclick: () => { search.value = ''; pick(id) } }, text)]))

function drawTop() {
  top.append(el('div', { class: 'line' }, el('div', { class: 'search' }, icon('search'), search), iconButton('plus', 'New account', () => edit(null), { class: 'boxed main' })), el('div', { class: 'seg' }, Object.values(tabs)))
}

function pick(id) { tab = id; drawList() }

const lately = (list) => [...list].sort((x, y) => (used.accounts[y.id] ?? 0) - (used.accounts[x.id] ?? 0))
const group = (rows) => el('div', { class: 'group' }, rows)
const head = (text, count) => el('div', { class: 'head' }, text, count ? el('span', {}, String(count)) : null)

function drawList(keep = false) {
  sub = ''
  top.hidden = false
  const at = view.scrollTop
  for (const [id, b] of Object.entries(tabs)) b.setAttribute('aria-pressed', id === tab)
  render(...rowsOf(search.value.trim().toLowerCase()))
  if (keep) view.scrollTop = at
}

function rowsOf(query) {
  if (tab === 'generator') return [generatorPanel({ act })]
  const nothing = () => [empty('search', 'Nothing found', `There is nothing with “${search.value.trim()}”.`)]
  if (tab === 'codes') {
    const list = accounts.filter((a) => a.hasTotp && found(a, query))
    if (list.length) return [group(list.map(codeRow))]
    return query ? nothing() : [empty('clock', 'No codes yet', 'Add the one-time code secret of a site to its account.')]
  }
  if (tab === 'passkeys') {
    if (!keys) return [el('p', { class: 'hint wait' }, spinner(), 'Reading the passkeys')]
    const list = keys.filter((c) => foundKey(c, query))
    if (list.length) return [group(list.map(keyRow))]
    return query ? nothing() : [empty('shield', 'No passkeys yet', 'Make one on a website: espcrypt asks whether to keep it.')]
  }
  if (query) {
    const list = accounts.filter((a) => found(a, query))
    const own = (keys ?? []).filter((c) => foundKey(c, query))
    if (!list.length && !own.length) return nothing()
    // What is of this page goes first, then a name that starts with it.
    const here = new Set(matches(accounts, page?.url).map((a) => a.id))
    const rank = (a) => (here.has(a.id) ? 0 : a.title.toLowerCase().startsWith(query) ? 1 : 2)
    return [group([...list.sort((x, y) => rank(x) - rank(y)).map((a) => row(a, here.has(a.id))), ...own.map(keyRow)])]
  }
  const here = lately(matches(accounts, page?.url))
  const mine = passkeyMatches(keys ?? [], page?.url)
  const site = /^https?:/.test(page?.url ?? '') ? registrable(hostOf(page.url)) : ''
  const out = []
  if (here.length || mine.length) out.push(head(site), group([...here.map((a) => row(a, true)), ...mine.map(keyRow)]))
  const rest = accounts.filter((a) => !here.includes(a))
  if (rest.length) out.push(head(here.length || mine.length ? 'Other accounts' : 'All accounts', rest.length), group(rest.map((a) => row(a, false))))
  else if (!here.length) out.push(empty('key', 'No accounts yet', 'Add one here, or import your passwords in the espcrypt app.', button('New account', { class: 'primary', onclick: () => edit(null) }, 'plus')))
  return out
}

function row(a, here) {
  const canFill = here && (a.hasPassword || who(a))
  const password = async () => (await backend.reveal(a.id)).password
  return el('div', { class: 'item' },
    el('button', { type: 'button', class: 'open', title: canFill ? 'Fill this page' : '', onclick: () => (canFill ? act(() => fill(a)) : detail(a)) }, avatar(a.urls, a.title), el('span', { class: 'grow' }, el('span', { class: 'title' }, a.title), el('span', { class: 'sub' }, who(a) || (a.hasTotp ? 'One-time code' : hostOf(a.urls[0]))))),
    here && a.hasTotp ? el('button', { type: 'button', class: 'code', title: 'Copy code', onclick: () => act(() => copy('Code', async () => (await codes.get(a.id)).code, a.id, 'code')) }, el('span', { 'data-code': a.id }, '••• •••')) : null,
    !here && who(a) ? iconButton('user', 'Copy username', () => act(() => copy(a.username ? 'Username' : 'Email', who(a), a.id, 'username')), { class: 'on-hover' }) : null,
    a.hasPassword && !here ? iconButton('copy', 'Copy password', () => act(() => copy('Password', password, a.id, 'password')), { class: 'on-hover' }) : null,
    canFill ? button('Fill', { class: 'primary', tabindex: -1, onclick: () => act(() => fill(a)) }) : null,
    iconButton('chevron', `Open ${a.title}`, () => detail(a), { class: 'chev' }))
}

const codeRow = (a) => el('div', { class: 'item' }, el('button', { type: 'button', class: 'open', title: 'Copy code', onclick: () => act(() => copy('Code', async () => (await codes.get(a.id)).code, a.id, 'code')) }, avatar(a.urls, a.title), el('span', { class: 'grow' }, el('span', { class: 'title' }, a.title), el('span', { class: 'sub' }, who(a))), codeBox(a.id)))
const keyRow = (c) => el('div', { class: 'item' }, el('div', { class: 'open' }, avatar([c.rpId], c.rpId, { fallback: 'shield' }), el('span', { class: 'grow' }, el('span', { class: 'title' }, c.rpId), el('span', { class: 'sub' }, ['Passkey', c.displayName || c.userName].filter(Boolean).join(' · ')))))

async function fill(a) {
  if (!page?.id) throw new Error('There is no page to fill')
  await backend.fill(page.id, a.id)
  window.close()
}

// ---- over the list

function sheet(title, ...content) {
  sub = title
  top.hidden = true
  render(el('div', { class: 'sheet' }, iconButton('back', 'Back', () => home()), title), ...content)
}

function home() {
  drawList()
  search.focus()
}

function detail(a) {
  const here = matches([a], page?.url).length > 0
  sheet('Account', accountDetail(a, { act, codes, onfill: here && (a.hasPassword || who(a)) ? () => fill(a) : null, onedit: () => edit(a), onchange: async () => { await read(); home() } }))
}

async function edit(a) {
  const url = /^https?:/.test(page?.url ?? '') ? hostOf(page.url) : ''
  const site = url && !matches(accounts, page.url).length
  const account = a ? await backend.reveal(a.id) : { ...NEW, urls: site ? [url] : [], title: site ? registrable(url) : '' }
  const form = accountForm(account, { tags: tagsOf(accounts), oncancel: () => (a ? detail(a) : home()), onsave: async (id) => {
    codes.clear()
    await read()
    const now = accounts.find((x) => x.id === id)
    if (now) detail(now)
    else home()
  } })
  sheet(a ? 'Edit account' : 'New account', form)
  form.focusFirst()
}

// ---- the keyboard

document.addEventListener('keydown', (event) => {
  if (document.querySelector('dialog[open]')) return
  if (event.key === 'Escape' && sub) { event.preventDefault(); home() }
  else if (event.key === 'Escape' && search.value) { event.preventDefault(); search.value = ''; drawList() }
  else if (event.key === 'Enter' && event.target === search) view.querySelector('.open')?.click()
  else if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && !sub && (event.target === search || event.target.closest?.('.item'))) {
    const all = [...view.querySelectorAll('button.open')]
    const next = event.target === search ? (event.key === 'ArrowDown' ? 0 : -1) : all.indexOf(event.target.closest('.item').querySelector('.open')) + (event.key === 'ArrowDown' ? 1 : -1)
    event.preventDefault()
    ;(all[next] ?? search).focus()
  }
})

async function start() {
  if (asked) document.body.classList.add('window')
  // On a small screen the browser gives less room than 560 pixels, and a
  // scrollbar for the rest. The list scrolls by itself.
  else setTimeout(() => { if (innerHeight > 200 && innerHeight < 560) document.documentElement.style.height = `${innerHeight}px` }, 300)
  page = asked ? await chrome.tabs.get(Number(asked)).catch(() => null) : (await chrome.tabs.query({ active: true, currentWindow: true }))[0] ?? null
  chip.textContent = 'Connecting…'
  lock.hidden = true
  const wait = setTimeout(() => render(gate('usb', 'Connecting…', 'The espcrypt app is started when it does not run yet.', el('p', { class: 'hint wait' }, spinner()))), 250)
  if (!(await everySite())) sites()
  try { await look() } finally { clearTimeout(wait) }
}

// In Firefox and Safari an extension can be there and still not be allowed on
// websites, and then nothing is filled in.
function sites() {
  const bar = el('div', { class: 'strip' }, el('span', {}, 'Not allowed on every website yet'), button('Allow', { onclick: () => act(async () => { if (await askEverySite()) bar.remove() }) }))
  document.querySelector('header').after(bar)
}
start().catch((error) => { render(gate('alert', 'Something went wrong', error.message, button('Try again', { class: 'primary', onclick: () => location.reload() }))) })
