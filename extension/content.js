(() => {
  if (window.__espcrypt) return
  window.__espcrypt = true

  const ask = (message) => new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (reply) => resolve(chrome.runtime.lastError ? { ok: false, error: chrome.runtime.lastError.message } : reply))
    } catch (error) {
      resolve({ ok: false, error: error.message })
    }
  })

  const visible = (el) => {
    const r = el.getBoundingClientRect()
    const s = getComputedStyle(el)
    return r.width > 4 && r.height > 4 && s.visibility !== 'hidden' && s.display !== 'none'
  }

  const inputs = () => [...document.querySelectorAll('input')].filter(visible)
  const isPassword = (el) => el.type === 'password'
  const isUser = (el) => ['text', 'email', 'tel', ''].includes(el.type) && !el.readOnly && !el.disabled && !/search|query|captcha|coupon|zip|postal/i.test(`${el.name} ${el.id} ${el.autocomplete}`)
  const isOtp = (el) => ['text', 'tel', 'number', 'password', ''].includes(el.type) && (/one-time-code/.test(el.autocomplete) || /otp|totp|2fa|mfa|verification|authenticator|token|security.?code|one.?time/i.test(`${el.name} ${el.id} ${el.placeholder}`) || (el.maxLength >= 6 && el.maxLength <= 8 && /code/i.test(`${el.name} ${el.id} ${el.placeholder}`)))

  function userFieldFor(password) {
    const all = inputs()
    const at = all.indexOf(password)
    for (let i = at - 1; i >= 0; i--) if (isUser(all[i]) && !isOtp(all[i])) return all[i]
    return null
  }

  function loginFields() {
    const all = inputs()
    const password = all.find(isPassword) ?? null
    const user = password ? userFieldFor(password) : all.find((el) => isUser(el) && /user|email|login|mail|account|name/i.test(`${el.name} ${el.id} ${el.autocomplete} ${el.type}`)) ?? null
    const otp = all.find(isOtp) ?? null
    return { user, password, otp }
  }

  function setValue(el, value) {
    if (!el || value === undefined || value === null) return
    const proto = Object.getPrototypeOf(el)
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set
    el.focus()
    if (setter) setter.call(el, value)
    else el.value = value
    for (const type of ['input', 'change']) el.dispatchEvent(new Event(type, { bubbles: true }))
    el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }))
  }

  function fill(secret) {
    const { user, password } = loginFields()
    if (user && secret.username) setValue(user, secret.username)
    if (password && secret.password) setValue(password, secret.password)
  }

  async function fillAccount(item) {
    const reply = await ask({ type: 'secret', id: item.id })
    if (reply?.ok) fill(reply.result)
    return reply
  }

  async function fillCode(item) {
    const reply = await ask({ type: 'code', id: item.id })
    if (reply?.ok) setValue(loginFields().otp, reply.result.code)
    return reply
  }

  let host = null
  let current = null

  function close() {
    host?.remove()
    host = null
    current = null
  }

  function row(label, sub, onclick) {
    const b = document.createElement('button')
    b.type = 'button'
    b.className = 'row'
    const t = document.createElement('span')
    t.className = 'title'
    t.textContent = label
    b.append(t)
    if (sub) {
      const s = document.createElement('span')
      s.className = 'sub'
      s.textContent = sub
      b.append(s)
    }
    b.addEventListener('mousedown', (e) => e.preventDefault())
    b.addEventListener('click', async () => { close(); await onclick() })
    return b
  }

  function show(field, rows) {
    close()
    if (!rows.length) return
    host = document.createElement('div')
    host.style.cssText = 'all:initial;position:absolute;z-index:2147483647;'
    const root = host.attachShadow({ mode: 'closed' })
    const style = document.createElement('style')
    style.textContent = `.box{font:13px -apple-system,system-ui,sans-serif;background:#1a1a20;color:#eceaf4;border:1px solid #2c2c36;border-radius:12px;box-shadow:0 8px 24px #0008;min-width:260px;max-width:360px;max-height:min(320px,55vh);overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin}
.head{position:sticky;top:0;background:#1a1a20;padding:7px 10px;font-size:11px;color:#9a97ad;border-bottom:1px solid #2c2c36;letter-spacing:.02em}
.row{display:flex;flex-direction:column;gap:1px;width:100%;text-align:left;background:none;border:0;color:inherit;padding:8px 10px;cursor:pointer;font:inherit}
.row:hover{background:#26262f}.title{font-weight:500}.sub{font-size:11.5px;color:#9a97ad}`
    const box = document.createElement('div')
    box.className = 'box'
    const head = document.createElement('div')
    head.className = 'head'
    head.textContent = 'espcrypt'
    box.append(head, ...rows)
    root.append(style, box)
    const r = field.getBoundingClientRect()
    host.style.left = `${r.left + scrollX}px`
    host.style.top = `${r.bottom + scrollY + 4}px`
    document.documentElement.append(host)
    current = field
  }

  async function generate() {
    const reply = await ask({ type: 'generate', length: 24 })
    if (!reply?.ok) return
    for (const el of inputs().filter(isPassword)) setValue(el, reply.result.password)
  }

  async function offer(field) {
    const reply = await ask({ type: 'lookup' })
    const rows = []
    const result = reply?.ok ? reply.result : { state: 'offline', items: [] }
    const { state, items } = result
    if (state === 'locked' || state === 'approval') rows.push(row('Unlock espcrypt', 'Open the extension to unlock', () => ask({ type: 'popup' })))
    else if (state === 'unlocked') {
      if (isOtp(field)) for (const item of items.filter((i) => i.hasTotp)) rows.push(row(`Code for ${item.title}`, item.username || item.email, () => fillCode(item)))
      else for (const item of items.filter((i) => i.hasPassword || i.username || i.email)) rows.push(row(item.title, item.username || item.email, () => fillAccount(item)))
      const passwords = inputs().filter(isPassword)
      const signup = passwords.length >= 2 || passwords.some((p) => /new-password/.test(p.autocomplete)) || /sign.?up|register|create|join|account/i.test(`${location.pathname} ${document.title}`)
      const plainUser = !isOtp(field) && !isPassword(field)
      if (plainUser && (signup || !items.length)) for (const email of (result.emails ?? []).filter((e) => !items.some((i) => (i.email || i.username) === e))) rows.push(row(`Use ${email}`, 'Your most used email', async () => { setValue(field, email); ask({ type: 'used-email', email }) }))
      if (!isOtp(field) && !items.length && !signup) rows.push(row('No saved login for this site', 'Open espcrypt to add one', () => ask({ type: 'popup' })))
      if (passwords.length && (isPassword(field) || signup)) rows.push(row('Generate a strong password', 'Made with the random generator of your espvault', generate))
    } else rows.push(row('Connect espcrypt', 'Your espvault is not connected', () => ask({ type: 'popup' })))
    if (document.activeElement === field) show(field, rows)
  }

  function offerActive() {
    const el = document.activeElement
    if (!(el instanceof HTMLInputElement) || !visible(el)) return
    const { user, password, otp } = loginFields()
    if (el === user || el === password || el === otp) offer(el)
  }

  document.addEventListener('focusin', offerActive, true)
  document.addEventListener('click', (event) => { if (event.target === document.activeElement && !host) offerActive() }, true)
  setTimeout(offerActive, 400)

  document.addEventListener('mousedown', (event) => {
    if (host && !event.composedPath().includes(host) && event.target !== current) close()
  }, true)
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') { close(); closePanel() } }, true)

  const fieldValue = (el) => (el && el.value ? el.value : '')

  function capture(root) {
    const scope = root && root.querySelectorAll ? root : document
    const pw = [...scope.querySelectorAll('input[type=password]')].find((el) => el.value)
    if (!pw) return
    const all = [...scope.querySelectorAll('input')].filter((el) => visible(el) && el.value)
    const at = all.indexOf(pw)
    let user = ''
    for (let i = at - 1; i >= 0; i--) if (isUser(all[i]) && !isOtp(all[i])) { user = all[i].value; break }
    if (!user) user = fieldValue(all.find((el) => el.type === 'email' || /@/.test(el.value)))
    close()
    ask({ type: 'pending-save', username: user, password: pw.value })
    setTimeout(checkPending, 900)
  }

  document.addEventListener('submit', (event) => capture(event.target), true)
  document.addEventListener('click', (event) => {
    const button = event.target.closest?.('button, input[type=submit]')
    if (button && (button.type === 'submit' || (button.tagName === 'BUTTON' && !button.getAttribute('type')))) capture(button.form ?? document)
  }, true)
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && event.target instanceof HTMLInputElement && event.target.type !== 'submit') capture(event.target.form ?? document)
  }, true)

  let saveBox = null
  function closeSave() { saveBox?.remove(); saveBox = null }

  async function checkPending() {
    if (window !== window.top || saveBox) return
    const reply = await ask({ type: 'get-pending' })
    if (!reply?.ok || !['new', 'update', 'locked'].includes(reply.result.action)) return
    const { action, title, username } = reply.result
    saveBox = document.createElement('div')
    saveBox.style.cssText = 'all:initial;position:fixed;top:12px;right:12px;z-index:2147483647;'
    const root = saveBox.attachShadow({ mode: 'closed' })
    const style = document.createElement('style')
    style.textContent = `.card{font:13px -apple-system,system-ui,sans-serif;width:320px;background:#1a1a20;color:#eceaf4;border:1px solid #2c2c36;border-radius:14px;box-shadow:0 16px 48px #000b;padding:14px}
.t{font-weight:600;margin-bottom:2px}.s{color:#9a97ad;font-size:12px;margin-bottom:12px;word-break:break-all}
.r{display:flex;gap:8px}button{font:inherit;font-weight:500;height:30px;padding:0 12px;border:0;border-radius:7px;cursor:pointer;color:#eceaf4;background:#23232b}
button.p{background:#b4a0ff;color:#16121f;flex:1}button:hover{filter:brightness(1.12)}`
    const card = document.createElement('div')
    card.className = 'card'
    const head = document.createElement('div')
    head.className = 't'
    head.textContent = action === 'update' ? 'Update the saved password?' : action === 'locked' ? 'Unlock espcrypt to save this login' : 'Save this login to espcrypt?'
    const sub = document.createElement('div')
    sub.className = 's'
    sub.textContent = [title, username].filter(Boolean).join(' · ')
    const rows = document.createElement('div')
    rows.className = 'r'
    const yes = document.createElement('button')
    yes.className = 'p'
    yes.textContent = action === 'update' ? 'Update' : action === 'locked' ? 'Open espcrypt' : 'Save'
    yes.addEventListener('click', async () => {
      if (action === 'locked') { await ask({ type: 'popup' }); return }
      yes.disabled = true
      const done = await ask({ type: 'save-login' })
      head.textContent = done?.ok ? 'Saved to espcrypt' : 'Could not save'
      sub.textContent = done?.ok ? title : done?.error ?? ''
      rows.remove()
      setTimeout(closeSave, 1600)
    })
    const no = document.createElement('button')
    no.textContent = 'Not now'
    no.addEventListener('click', () => { ask({ type: 'dismiss-pending' }); closeSave() })
    rows.append(yes, no)
    card.append(head, sub, rows)
    root.append(style, card)
    document.documentElement.append(saveBox)
  }

  setTimeout(checkPending, 1200)

  let panel = null
  let frame = null
  const closePanel = () => { panel?.remove(); panel = null; frame = null }

  function togglePanel(forceShow) {
    if (window !== window.top) return false
    if (panel) { if (!forceShow) closePanel(); return true }
    panel = document.createElement('div')
    panel.style.cssText = 'all:initial;position:fixed;top:12px;right:12px;z-index:2147483647;'
    const root = panel.attachShadow({ mode: 'closed' })
    frame = document.createElement('iframe')
    frame.src = chrome.runtime.getURL('popup.html?embed=1')
    frame.allow = 'clipboard-write'
    frame.style.cssText = 'width:440px;height:260px;border:0;border-radius:20px;background:transparent;color-scheme:normal;box-shadow:0 24px 70px #000b,0 0 0 1px #2a2a33;display:block'
    root.append(frame)
    document.documentElement.append(panel)
    return true
  }

  window.addEventListener('message', (event) => {
    if (!frame || event.source !== frame.contentWindow || !event.data?.espcrypt) return
    if (event.data.espcrypt === 'close') closePanel()
    else if (event.data.espcrypt === 'height') frame.style.height = `${Math.min(640, Math.max(160, event.data.value | 0))}px`
  })
  document.addEventListener('mousedown', (event) => { if (panel && !event.composedPath().includes(panel)) closePanel() }, true)

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id) return false
    if (message.type === 'toggle') { respond({ ok: togglePanel(message.show) }); return false }
    if (message.type === 'fill') { fill(message.secret); respond({ ok: true }) }
    else if (message.type === 'fillCode') { setValue(loginFields().otp, message.code); respond({ ok: true }) }
    else if (message.type === 'fillBest') {
      ask({ type: 'lookup' }).then(async (reply) => {
        const item = reply?.ok && reply.result.items.find((i) => i.hasPassword)
        if (item) await fillAccount(item)
        else if (reply?.ok && reply.result.state !== 'unlocked') await ask({ type: 'popup' })
      })
      respond({ ok: true })
    } else if (message.type === 'fields') respond({ ok: true, found: Object.values(loginFields()).some(Boolean) })
    return false
  })
})()
