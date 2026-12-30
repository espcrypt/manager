// What the panel and the full page both show.
import { shared as backend, byApp } from './backend.js'
import { el, button, iconButton, spinner, avatar, copy, toast, confirmed, pretty, secretInput } from './ui.js'
import { icon } from './icons.js'
import { readTotp } from './totp.js'
import { hostOf } from './domain.js'
import { hasSite } from './change.js'

const DOTS = '••••••••••••'
const link = (url) => (/^https?:\/\//i.test(url) ? url : 'https://' + url.replace(/^[a-z][a-z\d+.-]*:\/\//i, ''))
export const who = (a) => a.username || a.email || ''
export const found = (a, query) => `${a.title} ${a.username} ${a.email} ${a.folder ?? ''} ${a.urls.join(' ')}`.toLowerCase().includes(query)
export const foundKey = (c, query) => `${c.rpId} ${c.userName ?? ''} ${c.displayName ?? ''}`.toLowerCase().includes(query)

// ---- a new version

// Waits until nobody has a page open. The line of the page tells that.
export function newVersion(restart) {
  chrome.runtime.connect({ name: 'page' })
  return el('div', { class: 'strip', hidden: true }, el('span', {}, 'A new version is ready'), button('Restart', { onclick: restart }))
}

// ---- a code, with a ring that runs empty

export const codeBox = (id) => el('span', { class: 'code' }, el('span', { class: 'ring', 'data-ring': id }), el('span', { 'data-code': id }, '••• •••'))
export function paintCode(node, text, c) {
  node.textContent = text
  const ring = node.parentNode.querySelector('.ring')
  if (!ring) return
  ring.style.setProperty('--left', c ? c.remaining / c.period : 0)
  node.parentNode.classList.toggle('soon', !!c && c.remaining <= 5)
}

// ---- one account

export function accountDetail(a, { act, codes, onedit, onfill, onchange }) {
  const field = (label, value, ...tools) => el('div', { class: 'field' }, el('div', { class: 'grow' }, el('span', { class: 'k' }, label), value), tools)
  const text = (value) => el('span', { class: 'v' }, value)
  const copier = (label, value, name) => iconButton('copy', `Copy ${label.toLowerCase()}`, () => act(() => copy(label, value, a.id, name)))
  const rows = []
  if (a.username) rows.push(field('Username', text(a.username), copier('Username', a.username, 'username')))
  if (a.email) rows.push(field('Email', text(a.email), copier('Email', a.email, 'email')))
  if (a.hasPassword) {
    const value = el('span', { class: 'v mono' }, DOTS)
    let open = false
    const eye = iconButton('eye', 'Show', () => act(async () => {
      const full = open ? null : await backend.reveal(a.id)
      open = !open
      value.replaceChildren(...(open ? pretty(full.password) : [DOTS]))
      eye.title = open ? 'Hide' : 'Show'
      eye.replaceChildren(icon(open ? 'eyeoff' : 'eye'))
    }))
    rows.push(field('Password', value, eye, copier('Password', async () => (await backend.reveal(a.id)).password, 'password')))
  }
  if (a.hasTotp) rows.push(field('One-time code', codeBox(a.id), copier('Code', async () => (await codes.get(a.id)).code, 'code')))
  for (const url of a.urls) {
    rows.push(field('Website', el('span', { class: 'v' }, hostOf(url) || url), iconButton('expand', `Open ${hostOf(url)}`, () => act(() => chrome.tabs.create({ url: link(url) })))))
  }
  if (a.folder) rows.push(field('Tag', el('span', { class: 'v' }, el('span', { class: 'pill' }, a.folder))))
  if (a.hasNotes || a.fields) {
    const names = [a.hasNotes ? 'Notes' : '', a.fields ? (a.fields === 1 ? '1 more field' : `${a.fields} more fields`) : ''].filter(Boolean).join(' and ').replace(/^./, (c) => c.toUpperCase())
    const more = field(names, text(DOTS), iconButton('eye', 'Show', () => act(async () => {
      const full = await backend.reveal(a.id)
      more.replaceWith(...(full.notes ? [field('Notes', el('span', { class: 'v pre' }, full.notes), iconButton('copy', 'Copy notes', () => act(() => copy('Notes', full.notes))))] : []),
        ...(full.fields ?? []).map((f) => field(f.name || 'Field', el('span', { class: 'v pre' }, f.value), iconButton('copy', `Copy ${f.name || 'field'}`, () => act(() => copy(f.name || 'Field', f.value))))))
    })))
    rows.push(more)
  }
  return el('div', { class: 'detail' },
    el('div', { class: 'dhead' }, avatar(a.urls, a.title, { big: true }), el('div', { class: 'grow' }, el('h2', { title: a.title }, a.title), el('p', { class: 'sub' }, a.updated ? `Changed ${new Date(a.updated * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}` : ''))),
    el('div', { class: 'actions' },
      onfill ? button('Fill this page', { class: 'primary grow', onclick: () => act(onfill) }, 'key') : null,
      button('Edit', { class: onfill ? '' : 'grow', onclick: () => act(onedit) }, 'edit'),
      button('', { class: 'quiet danger', title: 'Delete', 'aria-label': 'Delete', onclick: () => act(async () => {
        if (!await confirmed(`Delete ${a.title}?`, 'It is removed from your espvault. This cannot be undone.', 'Delete')) return
        await backend.remove(a.id)
        toast(`${a.title} deleted`)
        await onchange(null)
      }) }, 'trash')),
    el('div', { class: 'group' }, rows.length ? rows : el('div', { class: 'field' }, el('span', { class: 'hint' }, 'Nothing is filled in yet.'))),
    a.hasPassword && hasSite(a) ? changer(a, { act, onchange }) : null)
}

// ---- a new password, made on the site and saved in one go

function changer(a, { act, onchange }) {
  const start = button('Change password', { class: 'grow', onclick: () => act(async () => {
    start.disabled = true
    start.lastChild.textContent = 'Looking for the page…'
    try { await backend.change(a.id) } finally { start.disabled = false; start.lastChild.textContent = 'Change password' }
  }) }, 'refresh')
  const box = el('div', { class: 'changer' }, el('div', { class: 'actions' }, start), el('p', { class: 'hint' }, 'Opens the right page of the site, makes a strong password there and saves it here.'))
  backend.unfinished().then((all) => {
    if (!all[a.id]) return
    const settle = (fresh, text) => () => act(async () => { await backend.settle(a.id, fresh); toast(text); await onchange(a.id) })
    box.replaceChildren(el('p', { class: 'title' }, 'A password change was not finished'), el('p', { class: 'hint' }, 'Which password does the site take now? The new one is with the account, under “New password, not confirmed yet”.'),
      el('div', { class: 'actions' }, button('The new one', { class: 'primary grow', onclick: settle(true, 'The new password is saved') }), button('The old one', { class: 'grow', onclick: settle(false, 'The old password stays') })))
  }).catch(() => {})
  return box
}

// ---- change one, or make one

export const NEW = { id: 0, title: '', username: '', email: '', password: '', notes: '', urls: [], totp: null, fields: [], folder: '' }

// The espvault can be locked meanwhile: what was typed is not lost for it.
async function withPermission(run) {
  try { return await run() } catch (error) {
    const now = await backend.state()
    if (!['locked', 'approval'].includes(now.state)) throw error
    if (!byApp(now)) throw new Error('Your espvault is locked. Unlock it in the espcrypt app and save again')
    await backend.approve()
    return run()
  }
}

export function accountForm(full, { tags = [], onsave, oncancel }) {
  const label = (text, ...inputs) => el('label', { class: 'lab' }, el('span', {}, text), inputs)
  const input = (value, attrs = {}) => el('input', { class: 'input', value, autocomplete: 'off', spellcheck: 'false', ...attrs })
  const title = input(full.title, { maxlength: 128, placeholder: 'e.g. GitHub' })
  const username = input(full.username)
  const email = input(full.email)
  const folder = input(full.folder ?? '', { list: 'tags', placeholder: 'Optional, e.g. Work' })
  const password = secretInput({ value: full.password })
  const secret = secretInput({ value: full.totp?.secret ?? '', autocomplete: 'off', placeholder: 'Optional: the key behind the QR code' })
  const notes = el('textarea', { class: 'input', rows: 3 }, full.notes)
  const status = el('p', { class: 'err', role: 'alert' })

  // Lists that grow: websites, and fields with a name of their own.
  const list = (values, make, add, always) => {
    const box = el('div', { class: 'list' })
    const put = (value, focus) => {
      const line = make(value)
      line.append(iconButton('close', 'Remove', () => { line.remove(); if (always && !box.childElementCount) put() }))
      box.append(line)
      if (focus) line.querySelector('input').focus()
    }
    values.forEach((v) => put(v))
    if (always && !values.length) put()
    return { box, more: button(add, { class: 'quiet small', onclick: () => put(undefined, true) }) }
  }
  const sites = list(full.urls ?? [], (v = '') => el('div', { class: 'line' }, input(v, { placeholder: 'github.com', 'aria-label': 'Website' })), 'Another website', true)
  const extra = list(full.fields ?? [], (f = {}) => el('div', { class: 'line two' }, input(f.name ?? '', { placeholder: 'Name', 'aria-label': 'Name of the field' }), input(f.value ?? '', { placeholder: 'Value', 'aria-label': 'Value of the field' })), 'Add a field')
  const values = (l) => [...l.box.children].map((line) => [...line.querySelectorAll('input')].map((i) => i.value.trim()))

  const make = iconButton('dice', 'Make a strong password', async () => {
    make.disabled = true
    try {
      const { password: text, source } = await backend.generate(24)
      password.input.value = text
      password.show(true)
      toast(source === 'chip' ? 'Made by the chip of your espvault' : 'Made by the browser')
    } catch (error) { status.textContent = error.message }
    make.disabled = false
  }, { class: 'boxed' })
  const save = el('button', { class: 'btn primary grow', type: 'submit' }, full.id ? 'Save' : 'Add account')
  const cancel = button('Cancel', { onclick: oncancel })

  const form = el('form', { class: 'form', autocomplete: 'off', onsubmit: async (event) => {
    event.preventDefault()
    status.textContent = ''
    if (!title.value.trim()) { status.textContent = 'Give the account a name'; title.focus(); return }
    let totp
    try { totp = readTotp(secret.input.value, full.totp) } catch (error) { status.textContent = error.message; secret.input.focus(); return }
    const account = { ...full, title: title.value.trim(), username: username.value.trim(), email: email.value.trim(), password: password.input.value, notes: notes.value, folder: folder.value.trim(), totp,
      urls: values(sites).map(([u]) => u).filter(Boolean), fields: values(extra).map(([name, value]) => ({ name, value })).filter((f) => f.name || f.value) }
    save.disabled = cancel.disabled = true
    save.replaceChildren(spinner(), 'Saving…')
    try {
      const id = await withPermission(() => backend.save(account))
      await onsave(typeof id === 'number' ? id : full.id)
      toast(full.id ? 'Saved' : 'Account added')
    } catch (error) {
      status.textContent = error.message
      save.disabled = cancel.disabled = false
      save.replaceChildren(full.id ? 'Save' : 'Add account')
    }
  } },
  label('Name', title),
  el('div', { class: 'lab' }, el('span', {}, 'Website'), sites.box, sites.more),
  el('div', { class: 'pair' }, label('Username', username), label('Email', email)),
  el('div', { class: 'lab' }, el('span', {}, 'Password'), el('div', { class: 'line' }, password.box, make)),
  label('One-time code secret', secret.box),
  label('Tag', folder), el('datalist', { id: 'tags' }, tags.map((t) => el('option', { value: t }))),
  label('Notes', notes),
  el('div', { class: 'lab' }, (full.fields ?? []).length ? el('span', {}, 'More fields') : null, extra.box, extra.more),
  el('div', { class: 'foot' }, status, el('div', { class: 'actions' }, cancel, save)))
  form.focusFirst = () => (full.title ? username : title).focus()
  return form
}

export const tagsOf = (accounts) => [...new Set(accounts.map((a) => a.folder).filter(Boolean))].sort((x, y) => x.localeCompare(y))

// ---- the generator

export function generatorPanel({ act }) {
  let length = 24
  const kinds = { numbers: true, symbols: true }
  let last = ''
  let round = 0
  let timer = 0
  const out = el('div', { class: 'made mono', 'aria-live': 'polite' })
  const note = el('p', { class: 'hint' }, ' ')
  const size = el('b', {}, String(length))
  const make = () => act(async () => {
    const mine = ++round
    const { password, source } = await backend.generate(length, kinds)
    if (mine !== round) return
    last = password
    out.replaceChildren(...pretty(password))
    note.textContent = source === 'chip' ? 'Made with the random generator of your espvault.' : 'The espvault could not be reached: the browser made this one.'
  })
  // The slider moves faster than the board answers.
  const soon = () => { clearTimeout(timer); timer = setTimeout(make, 120) }
  const slider = el('input', { type: 'range', min: 8, max: 64, value: length, 'aria-label': 'Length', oninput: () => { length = Number(slider.value); size.textContent = length; fillTrack(); soon() } })
  const fillTrack = () => slider.style.setProperty('--fill', `${((length - 8) / 56) * 100}%`)
  fillTrack()
  make()
  return el('div', { class: 'generator' }, out,
    el('div', { class: 'actions' }, button('Copy', { class: 'primary grow', onclick: () => act(() => copy('Password', last)) }, 'copy'), button('Another', { class: 'grow', onclick: make }, 'refresh')),
    el('div', { class: 'group' },
      el('label', { class: 'field' }, el('span', { class: 'grow' }, 'Length'), slider, size),
      ...[['numbers', 'Numbers'], ['symbols', 'Symbols']].map(([name, text]) => toggle(text, '', kinds[name], (v) => { kinds[name] = v; make() }))),
    note)
}

export function toggle(title, text, checked, onchange) {
  const box = el('input', { type: 'checkbox', role: 'switch', class: 'switch', checked, onchange: () => onchange(box.checked) })
  return el('label', { class: 'field' }, el('span', { class: 'grow' }, el('span', { class: 'title' }, title), text ? el('span', { class: 'hint' }, text) : null), box)
}

// ---- when it is not open

export function gate(ico, title, text, ...more) {
  return el('div', { class: 'gate' }, el('span', { class: 'mark huge' }, icon(ico, 28)), el('h2', {}, title), el('p', { class: 'hint' }, text), more)
}

// What is connected: the app, the espvault and how, and the other ones.
export function connection(state, { act, done }) {
  const line = (name, text, ...tools) => el('div', { class: 'field' }, el('div', { class: 'grow' }, el('span', { class: 'title' }, name), el('span', { class: 'hint' }, text)), tools)
  const open = state.state === 'unlocked'
  const go = (label, run) => button(label, { class: 'small', onclick: (event) => { event.currentTarget.disabled = true; return act(async () => { await run(); await done() }) } })
  const app = state.mode === 'manager'
  return el('div', { class: 'group' },
    app ? line('espcrypt app', state.app ? `Running, version ${state.app}` : 'Not running', state.app ? go('Open', backend.show) : null) : line('Without the espcrypt app', 'This browser is connected to the espvault itself'),
    state.name ? line(state.name, [open ? 'Unlocked' : state.state === 'setup' ? 'Not set up' : 'Locked', state.via].filter(Boolean).join(' · '), open ? go('Lock', backend.lock) : null) : line('espvault', state.state === 'approval' ? 'Allow this browser first' : 'Not connected'),
    (state.others ?? []).map((o) => line(o.name, [o.open ? 'Unlocked' : 'Locked', o.via].filter(Boolean).join(' · '), go('Use this one', () => backend.choose(o.id)))))
}

// closed is what to show for a state in which nothing can be read. done is
// called when it was opened from here.
export function closed(state, { done, connect, windowId = 0 }) {
  if (state.state === 'setup') return gate('chip', 'Set up your espvault', 'It has no passphrase yet. The espcrypt app sets it up.')
  if (state.state === 'offline') {
    if (state.mode === 'direct') {
      return gate('usb', 'Connect your espvault', state.error || 'It was not found.', el('div', { class: 'stack' }, button('Set up the connection', { class: 'primary', onclick: connect }, 'link')),
        el('p', { class: 'hint' }, 'With the espcrypt app on this computer nothing has to be set up.'))
    }
    const none = state.app || /connected/i.test(state.error ?? '')
    return gate('usb', none ? 'Connect your espvault' : 'No connection', none ? 'The espcrypt app is running, but no espvault is connected. Plug it in, or wait until it is found over Wi-Fi or Bluetooth.' : state.error || 'No espvault was found.', el('p', { class: 'hint wait' }, spinner(), 'This goes on by itself when it is there'))
  }
  const status = el('p', { class: 'err', role: 'alert' })
  if (state.mode === 'manager' && (state.state === 'approval' || state.quick === undefined)) {
    const locked = state.state === 'locked'
    const go = button(locked ? 'Unlock in the espcrypt app' : 'Allow in the espcrypt app', { class: 'primary', onclick: async () => {
      status.textContent = ''
      go.disabled = true
      go.replaceChildren(spinner(), 'Look at the espcrypt app…')
      try { await backend.approve(windowId); await done() } catch (error) {
        status.textContent = error.message
        go.disabled = false
        go.replaceChildren(icon(locked ? 'lock' : 'check'), locked ? 'Unlock in the espcrypt app' : 'Allow in the espcrypt app')
      }
    } }, locked ? 'lock' : 'check')
    if (state.asking) { go.disabled = true; go.replaceChildren(spinner(), 'Look at the espcrypt app…') }
    return gate(locked ? 'lock' : 'shield', locked ? 'Locked' : 'Allow this browser', locked ? 'The app asks for your fingerprint or passphrase. Nothing is kept in the browser.' : 'The app asks this once. After that the browser can always reach your espvault through the app.', el('div', { class: 'stack' }, go, status))
  }
  const pass = secretInput({ placeholder: 'Passphrase', autocomplete: 'off', 'aria-label': 'Passphrase' })
  const go = el('button', { class: `btn ${state.quick ? '' : 'primary'}`, type: 'submit' }, 'Unlock')
  const quick = state.quick ? button(`Unlock with ${state.quick}`, { class: 'primary', onclick: async () => {
    status.textContent = ''
    quick.disabled = go.disabled = true
    try { await backend.approve(windowId); await done() } catch (error) {
      status.textContent = error.message
      quick.disabled = go.disabled = false
    }
  } }, 'lock') : null
  const form = el('form', { class: 'stack', onsubmit: async (event) => {
    event.preventDefault()
    if (!pass.input.value) return
    status.textContent = ''
    go.disabled = true
    go.replaceChildren(spinner(), 'Unlocking…')
    try { const did = await backend.unlock(pass.input.value, state.board); pass.input.value = ''; await done(did) } catch (error) {
      status.textContent = error.message.replace(/^VAULT_LOCKED:?\s*/, '')
      go.disabled = false
      go.replaceChildren('Unlock')
      pass.input.select()
    }
  } }, quick, pass.box, go, status, (state.others ?? []).map((o) => button(`Use ${o.name}`, { class: 'quiet', onclick: async () => {
    try { await backend.choose(o.id); await done() } catch (error) { status.textContent = error.message }
  } })))
  setTimeout(() => pass.input.focus())
  return gate('lock', 'Locked', state.name ? [state.name, state.via].filter(Boolean).join(' · ') : 'Enter the passphrase of your espvault.', form)
}
