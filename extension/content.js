(() => {
  if (window.__espcrypt) return
  window.__espcrypt = true

  // After an update of the extension this copy has no extension any more and a
  // new one takes over: it takes its listeners and boxes along.
  const life = new AbortController()
  const on = (target, type, fn) => target.addEventListener(type, (event) => {
    if (chrome.runtime?.id) fn(event)
    else { life.abort(); close(); closeSave(); closePanel() }
  }, { capture: true, signal: life.signal })

  const ask = (message) => new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (reply) => resolve(chrome.runtime.lastError ? { ok: false, error: chrome.runtime.lastError.message } : reply ?? { ok: false, error: 'No answer' }))
    } catch (error) {
      resolve({ ok: false, error: error.message })
    }
  })

  const visible = (el) => {
    const r = el.getBoundingClientRect()
    const s = getComputedStyle(el)
    return r.width > 4 && r.height > 4 && s.visibility !== 'hidden' && s.display !== 'none'
  }

  // Fields can be inside a component with a tree of its own; those are known
  // once somebody was in one.
  const roots = new Set([document])
  const NOT_TYPED = new Set(['hidden', 'checkbox', 'radio', 'submit', 'button', 'image', 'file', 'range', 'color', 'reset'])
  function inputs(scope) {
    const from = scope ? [scope] : [...roots].filter((root) => root === document || root.host.isConnected)
    return from.flatMap((root) => [...root.querySelectorAll('input')]).filter((el) => !NOT_TYPED.has(el.type) && visible(el))
  }
  function active() {
    let el = document.activeElement
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement
    return el
  }
  const isPassword = (el) => el.type === 'password'
  const isUser = (el) => ['text', 'email', 'tel', ''].includes(el.type) && !el.readOnly && !el.disabled && !/search|query|captcha|coupon|zip|postal/i.test(`${el.name} ${el.id} ${el.autocomplete}`)
  const isOtp = (el) => ['text', 'tel', 'number', 'password', ''].includes(el.type) && (/one-time-code/.test(el.autocomplete) || /otp|totp|2fa|mfa|verification|authenticator|token|security.?code|one.?time/i.test(`${el.name} ${el.id} ${el.placeholder}`) || (el.maxLength >= 6 && el.maxLength <= 8 && /code/i.test(`${el.name} ${el.id} ${el.placeholder}`)))

  function userBefore(all, password) {
    for (let i = all.indexOf(password) - 1; i >= 0; i--) if (isUser(all[i]) && !isOtp(all[i])) return all[i]
    return null
  }

  // near: the field somebody is in. Its form goes before another on the page.
  function loginFields(near) {
    const form = near?.form && near.form.querySelector('input[type=password]') ? near.form : null
    const all = inputs(form)
    const password = all.find((el) => isPassword(el) && !/one-time-code/.test(el.autocomplete)) ?? null
    const user = password ? userBefore(all, password) : all.find((el) => isUser(el) && !isOtp(el) && /user|email|login|mail|account|name/i.test(`${el.name} ${el.id} ${el.autocomplete} ${el.type}`)) ?? null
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

  function fill(secret, near) {
    const { user, password } = loginFields(near)
    const name = user && ((user.type === 'email' || /email/.test(user.autocomplete)) && secret.email ? secret.email : secret.username)
    if (name) setValue(user, name)
    if (password && secret.password) setValue(password, secret.password)
    return !!(name || (password && secret.password))
  }

  async function fillAccount(item, near) {
    const reply = await ask({ type: 'secret', id: item.id })
    return reply.ok ? fill(reply.result, near) : false
  }

  function putCode(code, near) {
    const field = near && isOtp(near) ? near : loginFields().otp
    if (!field) return false
    // One box for each number.
    if (field.maxLength === 1) {
      const all = inputs()
      const boxes = all.slice(all.indexOf(field)).filter((el) => el.maxLength === 1).slice(0, code.length)
      if (boxes.length === code.length) { boxes.forEach((el, i) => setValue(el, code[i])); return true }
    }
    setValue(field, code)
    return true
  }

  async function fillCode(item, near) {
    const reply = await ask({ type: 'code', id: item.id })
    if (reply.ok) putCode(reply.result.code, near)
  }

  let host = null
  let current = null
  let round = 0 // an answer for a field that was left is not shown

  function close() {
    round++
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
    b.addEventListener('click', (e) => { if (e.isTrusted) { close(); onclick() } })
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

  async function generate(near) {
    const reply = await ask({ type: 'generate' })
    if (!reply.ok) return
    const all = inputs(near.form).filter(isPassword)
    const fresh = all.filter((el) => /new-password/.test(el.autocomplete))
    // With the old password in the same form, that one stays.
    const old = fresh.length ? [] : all.filter((el) => /current-password/.test(el.autocomplete) || /old|current/i.test(`${el.name} ${el.id}`))
    for (const el of fresh.length ? fresh : all.filter((el) => !old.includes(el))) setValue(el, reply.result.password)
  }

  async function offer(field) {
    const mine = ++round
    const reply = await ask({ type: 'lookup' })
    if (mine !== round || active() !== field) return
    const rows = []
    const result = reply.ok ? reply.result : { state: 'offline', items: [] }
    const { state, items } = result
    if (state === 'locked' || state === 'approval') rows.push(row('Unlock espcrypt', 'Open the extension to unlock', () => ask({ type: 'popup' })))
    else if (state === 'unlocked') {
      if (isOtp(field)) for (const item of items.filter((i) => i.hasTotp)) rows.push(row(`Code for ${item.title}`, item.username || item.email, () => fillCode(item, field)))
      else for (const item of items.filter((i) => i.hasPassword || i.username || i.email)) rows.push(row(item.title, item.username || item.email, () => fillAccount(item, field)))
      const passwords = inputs(field.form).filter(isPassword)
      const signup = passwords.length >= 2 || passwords.some((p) => /new-password/.test(p.autocomplete)) || /sign.?up|register|create|join|account/i.test(`${location.pathname} ${document.title}`)
      const plainUser = !isOtp(field) && !isPassword(field)
      if (plainUser && (signup || !items.length)) for (const email of (result.emails ?? []).filter((e) => !items.some((i) => (i.email || i.username) === e))) rows.push(row(`Use ${email}`, 'Your most used email', async () => { setValue(field, email); ask({ type: 'used-email', email }) }))
      if (!isOtp(field) && !items.length && !signup) rows.push(row('No saved login for this site', 'Open espcrypt to add one', () => ask({ type: 'popup' })))
      if (passwords.length && (isPassword(field) || signup)) rows.push(row('Generate a strong password', 'Made with the random generator of your espvault', () => generate(field)))
    } else rows.push(row('Connect espcrypt', 'Your espvault is not connected', () => ask({ type: 'popup' })))
    show(field, rows)
  }

  function offerActive() {
    const el = active()
    if (!(el instanceof HTMLInputElement) || !visible(el)) return
    if (el.getRootNode() instanceof ShadowRoot) roots.add(el.getRootNode())
    const { user, password, otp } = loginFields(el)
    if (el === user || isPassword(el) || el === password || el === otp) offer(el)
  }

  on(document, 'focusin', offerActive)
  on(document, 'click', (event) => { if (!host && event.composedPath()[0] === active()) offerActive() })
  setTimeout(offerActive, 400)

  on(document, 'mousedown', (event) => {
    if (host && !event.composedPath().includes(host) && event.composedPath()[0] !== current) close()
  })
  on(document, 'keydown', (event) => { if (event.key === 'Escape') { close(); closePanel() } })

  // The password of a login, or the new one where it is changed.
  function typedPassword(all) {
    const filled = all.filter((el) => isPassword(el) && !isOtp(el))
    const fresh = filled.find((el) => /new-password/.test(el.autocomplete))
    if (fresh) return fresh
    return filled.length > 1 && filled[0].value !== filled[1].value ? filled[1] : filled[0]
  }

  let last = ''
  let later = 0
  function capture(scope) {
    const all = inputs(scope).filter((el) => el.value)
    const pw = typedPassword(all)
    if (!pw) {
      // Only the name on this page; the password can come on the next.
      const { user } = loginFields(scope ? all[0] : null)
      if (user?.value && all.includes(user) && user.value !== last) { last = user.value; ask({ type: 'pending-user', username: user.value }) }
      return
    }
    const first = all.find(isPassword)
    const user = userBefore(all, first)?.value || all.find((el) => el !== pw && (el.type === 'email' || (!isPassword(el) && /@/.test(el.value))))?.value || ''
    close()
    // One login gives a click, an Enter and a submit.
    const now = JSON.stringify([user, pw.value])
    if (now !== last) { last = now; ask({ type: 'pending-save', username: user, password: pw.value }) }
    clearTimeout(later)
    later = setTimeout(checkPending, 900)
  }

  // The eye in a password field is often a button that sends the form as well.
  const isEye = (button) => {
    const text = `${button.getAttribute('aria-label') ?? ''} ${button.title} ${button.textContent}`
    if (/log.?[io]n|sign.?[iu][np]|inloggen|aanmelden/i.test(text)) return false
    return /\b(show|hide|reveal|toggle|toon|verberg)/i.test(text) || /(show|hide|toggle|reveal)\w*[-_]?(pass|pw|eye)|\beye\b/i.test(button.className)
  }

  on(document, 'submit', (event) => {
    if (event.submitter && isEye(event.submitter)) return
    capture(event.target instanceof HTMLFormElement ? event.target : null)
  })
  on(document, 'click', (event) => {
    const button = event.composedPath().find((el) => el instanceof HTMLButtonElement || (el instanceof HTMLInputElement && el.type === 'submit'))
    if (!event.isTrusted || button?.type !== 'submit' || isEye(button)) return
    capture(button.form)
  })
  on(document, 'keydown', (event) => {
    const el = event.composedPath()[0]
    if (event.isTrusted && event.key === 'Enter' && el instanceof HTMLInputElement && !NOT_TYPED.has(el.type)) capture(el.form)
  })

  let saveBox = null
  function closeSave() { saveBox?.remove(); saveBox = null }

  async function checkPending() {
    if (window !== window.top || saveBox) return
    const reply = await ask({ type: 'get-pending' })
    if (saveBox || !reply.ok || !['new', 'update', 'locked'].includes(reply.result.action)) return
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
    yes.addEventListener('click', async (e) => {
      if (!e.isTrusted) return
      if (action === 'locked') { closeSave(); ask({ type: 'popup' }); return }
      yes.disabled = true
      const done = await ask({ type: 'save-login' })
      head.textContent = done.ok ? 'Saved to espcrypt' : 'Could not save'
      sub.textContent = done.ok ? title : done.error
      rows.remove()
      setTimeout(closeSave, done.ok ? 1600 : 5000)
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
  function closePanel() {
    if (!panel) return
    panel.remove()
    panel = null
    frame = null
    // The login can be saved when it was unlocked in the panel.
    setTimeout(checkPending, 300)
  }

  function togglePanel(forceShow) {
    if (window !== window.top) return false
    if (panel) { if (!forceShow) closePanel(); return true }
    panel = document.createElement('div')
    panel.style.cssText = 'all:initial;position:fixed;top:12px;right:12px;z-index:2147483647;'
    const root = panel.attachShadow({ mode: 'closed' })
    frame = document.createElement('iframe')
    frame.src = chrome.runtime.getURL('popup.html?embed=1')
    frame.allow = 'clipboard-write *'
    frame.style.cssText = 'width:440px;height:260px;border:0;border-radius:20px;background:transparent;color-scheme:normal;box-shadow:0 24px 70px #000b,0 0 0 1px #2a2a33;display:block'
    root.append(frame)
    document.documentElement.append(panel)
    return true
  }

  on(window, 'message', (event) => {
    if (!frame || event.source !== frame.contentWindow || !event.data?.espcrypt) return
    if (event.data.espcrypt === 'close') closePanel()
    else if (event.data.espcrypt === 'height') frame.style.height = `${Math.min(640, innerHeight - 24, Math.max(160, event.data.value | 0))}px`
  })
  on(document, 'mousedown', (event) => { if (panel && !event.composedPath().includes(panel)) closePanel() })

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id) return false
    if (message.type === 'toggle') { respond({ ok: togglePanel(message.show) }); return false }
    // The page can have changed since the account was chosen.
    if (message.type === 'fill') respond({ ok: location.host === message.host && fill(message.secret) })
    // In a frame of the page: the background gives it only its own account.
    else if (message.type === 'fillFrame') { if (window !== window.top && Object.values(loginFields()).some(Boolean)) fillAccount({ id: message.id }) }
    else if (message.type === 'fillBest') {
      const near = active()
      const fields = loginFields(near)
      if (!fields.user && !fields.password) return false
      ask({ type: 'lookup', page: true }).then((reply) => {
        if (!reply.ok) return
        const { state, items } = reply.result
        const item = items.find((i) => i.hasPassword)
        if (item) fillAccount(item, near)
        else if (state !== 'unlocked' && state !== 'none') ask({ type: 'popup' })
      })
    }
    return false
  })
})()
