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
    style.textContent = `.box{font:13px -apple-system,system-ui,sans-serif;background:#1a1a20;color:#eceaf4;border:1px solid #2c2c36;border-radius:8px;box-shadow:0 8px 24px #0008;min-width:240px;max-width:340px;overflow:hidden}
.head{padding:6px 10px;font-size:11px;color:#9a97ad;border-bottom:1px solid #2c2c36;letter-spacing:.02em}
.row{display:flex;flex-direction:column;gap:1px;width:100%;text-align:left;background:none;border:0;color:inherit;padding:8px 10px;cursor:pointer;font:inherit}
.row:hover{background:#26262f}.title{font-weight:500}.sub{font-size:11.5px;color:#9a97ad}`
    const box = document.createElement('div')
    box.className = 'box'
    const head = document.createElement('div')
    head.className = 'head'
    head.textContent = 'ESP Crypt'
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
    if (state === 'locked' || state === 'approval') rows.push(row('Unlock ESP Crypt', 'Open the extension to unlock', () => ask({ type: 'popup' })))
    else if (state === 'unlocked') {
      if (isOtp(field)) for (const item of items.filter((i) => i.hasTotp)) rows.push(row(`Code for ${item.title}`, item.username || item.email, () => fillCode(item)))
      else for (const item of items.filter((i) => i.hasPassword || i.username || i.email)) rows.push(row(item.title, item.username || item.email, () => fillAccount(item)))
      if (!isOtp(field) && !items.length) rows.push(row('No saved login for this site', 'Open ESP Crypt to add one', () => ask({ type: 'popup' })))
      if (isPassword(field)) rows.push(row('Generate a strong password', 'Made with the random generator of your espvault', generate))
    } else rows.push(row('Connect ESP Crypt', 'Your espvault is not connected', () => ask({ type: 'popup' })))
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
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') close() }, true)

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id) return false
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
