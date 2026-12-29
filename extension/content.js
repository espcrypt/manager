(() => {
  if (globalThis.__espcrypt) return
  const me = globalThis.__espcrypt = {}

  // After an update of the extension this copy has no extension any more and a
  // new one takes over: it takes its listeners and boxes along.
  const life = new AbortController()
  const on = (target, type, fn) => target.addEventListener(type, (event) => {
    if (chrome.runtime?.id) fn(event)
    else { life.abort(); closeMenu(); closeCard() }
  }, { capture: true, passive: type === 'scroll', signal: life.signal })

  const ask = (message) => new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (reply) => resolve(chrome.runtime.lastError ? { ok: false, error: chrome.runtime.lastError.message } : reply ?? { ok: false, error: 'No answer' }))
    } catch (error) {
      resolve({ ok: false, error: error.message })
    }
  })

  // ---- the fields of the page

  const visible = (el) => {
    const r = el.getBoundingClientRect()
    if (r.width <= 4 || r.height <= 4) return false
    return el.checkVisibility ? el.checkVisibility({ visibilityProperty: true }) : getComputedStyle(el).visibility !== 'hidden'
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

  const words = (el) => `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder} ${el.getAttribute('aria-label') ?? ''}`
  const has = (el, token) => el.autocomplete.split(/\s+/).includes(token)
  const isPassword = (el) => el.type === 'password'
  const isOtp = (el) => {
    if (!['text', 'tel', 'number', 'password', ''].includes(el.type)) return false
    if (has(el, 'one-time-code')) return true
    if (el.autocomplete.includes('password') || has(el, 'username')) return false
    const text = words(el)
    if (/otp|totp|2fa|mfa|two.?factor|verification.?code|authenticator|security.?code|one.?time/i.test(text)) return true
    return el.maxLength >= 6 && el.maxLength <= 8 && /code|token/i.test(text)
  }
  // A field that can hold the name of a login, when a password comes after it.
  const isText = (el) => ['text', 'email', 'tel', ''].includes(el.type) && !/search|query|captcha|coupon|voucher|zip|postal/i.test(words(el)) && !isOtp(el)
  // And one that says so itself, on a page without a password.
  const isName = (el) => isText(el) && (el.type === 'email' || has(el, 'username') || has(el, 'email') || /user.?(name|id)?\b|log.?in|e.?mail|identifier|account.?(name|id)|gebruiker|inlog|benutzer|identifiant/i.test(`${el.name} ${el.id} ${el.getAttribute('aria-label') ?? ''}`))
  const canType = (el) => !el.readOnly && !el.disabled

  function nameBefore(all, password) {
    for (let i = all.indexOf(password) - 1; i >= 0; i--) if (isText(all[i])) return all[i]
    return null
  }

  // near: the field somebody is in. Its form goes before another on the page.
  function loginFields(near) {
    const form = near?.form && [...near.form.elements].some((el) => el.type === 'password') ? near.form : null
    const all = inputs(form)
    const passwords = all.filter((el) => isPassword(el) && !isOtp(el))
    // The one that is asked now, not a new one next to it.
    const password = passwords.find((el) => has(el, 'current-password')) ?? passwords[0] ?? null
    const user = password ? nameBefore(all, password) : (near && all.includes(near) && isName(near) ? near : all.find(isName)) ?? null
    const otp = near && all.includes(near) && isOtp(near) ? near : all.find(isOtp) ?? null
    const fresh = passwords.length > 1 || passwords.some((el) => has(el, 'new-password'))
    return { user, password, otp, passwords, fresh }
  }

  me.fields = () => {
    const { user, password, otp } = loginFields(active())
    return { user: !!user, password: !!password, otp: !!otp }
  }

  // ---- filling

  // What is filled here gives the field the focus, which is no reason to show
  // the menu again.
  let quiet = 0
  let filled = '' // the password that came from espcrypt itself

  function setValue(el, value) {
    if (!el || !canType(el) || value === undefined || value === null) return
    quiet = Date.now() + 400
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value')?.set
    el.focus()
    if (setter) setter.call(el, value)
    else el.value = value
    el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertReplacementText', data: value }))
    el.dispatchEvent(new Event('change', { bubbles: true }))
  }

  // ---- the fields of a new password

  const spaced = (text) => text.replace(/([a-z\d])([A-Z])/g, '$1 $2').replace(/_/g, ' ')
  function about(el) {
    const by = (el.getAttribute('aria-labelledby') ?? '').split(/\s+/).map((id) => (id ? el.getRootNode().getElementById?.(id)?.textContent : ''))
    return spaced([words(el), ...[...(el.labels ?? [])].map((l) => l.textContent), ...by].filter(Boolean).join(' '))
  }
  const NEW_OR_OLD = /(\bnew|nieuw|\bneue?s?\b|nouveau)|(\b(?:old|current|existing)|huidig|\boude?\b|aktuell|\baltes|bisherig|actuel|ancien)/i
  const AGAIN = /confirm|repeat|again|re.?(?:type|enter)|verify|herhaal|bevestig|opnieuw|nogmaals|wiederhol|bestätig|erneut|répét|ressaisi/i
  function kindOf(el) {
    if (has(el, 'new-password')) return 'new'
    if (has(el, 'current-password')) return 'old'
    const text = about(el)
    const [, fresh, old] = text.match(NEW_OR_OLD) ?? []
    return fresh ? 'new' : old ? 'old' : AGAIN.test(text) ? 'new' : ''
  }

  // The form where a password is changed: { scope, old, fresh }, or null.
  function changeForm() {
    const groups = new Map()
    for (const el of inputs()) {
      if (!isPassword(el) || isOtp(el) || !canType(el)) continue
      const scope = el.form ?? el.getRootNode()
      groups.set(scope, [...(groups.get(scope) ?? []), el])
    }
    let best = null
    for (const [scope, list] of groups) {
      let kinds = list.map(kindOf)
      const first = kinds.indexOf('new')
      if (first >= 0) kinds = kinds.map((kind, i) => kind || (i < first ? 'old' : 'new'))
      else if (list.length > 2) kinds = list.map((_, i) => (i ? 'new' : 'old'))
      else if (list.length === 2) kinds = ['old', 'new']
      else continue // one that says nothing is a login
      const old = list[kinds.indexOf('old')] ?? null
      const fresh = list.filter((_, i) => kinds[i] === 'new')
      // Where somebody makes an account there is a name to fill in as well.
      if (!old && !/passw|wachtwoord|kennwort|mot.?de.?passe|reset|security/i.test(location.pathname) && inputs(scope).some((el) => isName(el) && canType(el))) continue
      if (!best || (old && !best.old)) best = { scope, old, fresh }
    }
    return best
  }

  // What the site says about the new password, in the field and next to it.
  function limits({ scope, fresh }) {
    const text = (scope instanceof HTMLElement ? scope : document.body).innerText.slice(0, 8000)
    const many = '\\s*(?:characters|chars|tekens|karakters|zeichen|caract)'
    const between = text.match(new RegExp(`(\\d{1,3})\\s*(?:-|–|to|and|tot|en|t/m|bis|und|à|et)\\s*(\\d{1,3})${many}`, 'i'))
    const most = text.match(new RegExp(`(?:max(?:imum|imaal|imal)?|at most|no more than|up to|hoogstens|höchstens|au plus)\\D{0,24}(\\d{1,3})${many}`, 'i'))
    const field = (name, best) => { const all = fresh.map((el) => el[name]).filter((n) => n > 0); return all.length ? best(...all) : 0 }
    const max = [field('maxLength', Math.min), Number(between?.[2]), Number(most?.[1])].filter((n) => n >= 6)
    return {
      rules: fresh.map((el) => el.getAttribute('passwordrules')).find(Boolean) ?? '',
      pattern: fresh.map((el) => el.getAttribute('pattern')).find(Boolean) ?? '',
      min: Math.max(field('minLength', Math.max), Number(between?.[1]) || 0), max: max.length ? Math.min(...max) : 0,
    }
  }

  const GOOD = /\bpassword (?:(?:has|have|been|was|is|successfully|now) )*(?:changed|updated|reset|saved)\b|(?:you|you['’]ve|you have|successfully) (?:changed|updated|reset) your password\b|wachtwoord (?:(?:is|werd|succesvol|met succes|nu) )*(?:gewijzigd|veranderd|bijgewerkt|aangepast|opgeslagen|ingesteld)|(?:passwort|kennwort) (?:(?:wurde|ist|erfolgreich) )*(?:geändert|aktualisiert|gespeichert)|mot de passe (?:(?:a|été|bien|est) )*(?:modifié|changé|mis à jour|enregistré)/i
  // Not a sentence about what comes after it, or about how long ago it was.
  const NOT_NOW = /(?:^|\s)(?:if|when|once|after|until|ago|last|als|wanneer|zodra|nadat|geleden|laatst|wenn|falls|sobald|nachdem|vor|zuletzt|si|quand|lorsque|après|il y a)\s|\bago\b|\bgeleden\b|\?$/i
  const says = () => (document.body?.innerText ?? '').slice(0, 200000).match(/[^\n.!?]+[.!?]?/g)?.some((line) => line.length < 160 && GOOD.test(line) && !NOT_NOW.test(line)) ?? false

  const LINK = /\b(?:change|update) (?:your |my |the )?password|wachtwoord (?:wijzigen|veranderen|aanpassen)|wijzig (?:je |uw |mijn )?wachtwoord|(?:passwort|kennwort) ändern|(?:changer|modifier) (?:de |le |mon |votre )?mot de passe/i
  const SIGNS_IN = /log.?[io]n|sign.?in|inloggen|aanmelden|anmelden|connexion|connecter|\bnext\b|continue|volgende|doorgaan|verder|weiter|suivant/i
  // A page that asks only for the name. A newsletter has an email field too.
  function asksName(user) {
    if (!user) return false
    const buttons = [...(user.form?.querySelectorAll('button, input[type=submit]') ?? [])]
    return has(user, 'username') || SIGNS_IN.test(location.pathname) || buttons.some((b) => SIGNS_IN.test(textOf(b)))
  }
  me.change = () => {
    const form = changeForm()
    const { user, password, otp } = loginFields()
    const link = form ? null : [...document.querySelectorAll('a[href]')].find((a) => /^https?:$/.test(a.protocol) && a.href.split('#')[0] !== location.href.split('#')[0] && a.textContent.length < 80 && LINK.test(a.textContent) && visible(a))
    return { form: form && limits(form), login: !form && (!!password || asksName(user)), otp: !!otp, link: link?.href ?? '', good: says() }
  }

  const textOf = (button) => `${button.getAttribute('aria-label') ?? ''} ${button.title ?? ''} ${button.value ?? ''} ${button.textContent}`.trim().slice(0, 200)
  const CHANGES = /change|save|update|submit|confirm|set|reset|wijzig|opslaan|bijwerken|aanpassen|bevestig|ändern|speichern|bestätig|aktualisier|modifier|enregistrer|valider|confirmer|changer/i
  const LEAVES = /cancel|back|forgot|delete|remove|log.?out|sign.?out|annule|terug|vergeten|verwijder|uitloggen|abbrechen|zurück|vergessen|löschen|abmelden|retour|oubli|supprimer|déconn/i

  // Presses the button of the site. Not when something else has to be filled in
  // or when it is not clear which button it is; then somebody does that.
  async function send({ scope, fresh }) {
    let box = scope
    if (!(box instanceof HTMLFormElement)) {
      box = fresh[0].parentElement
      for (let i = 0; box?.parentElement && i < 7 && !(fresh.every((el) => box.contains(el)) && box.querySelector('button, [role=button], input[type=submit]')); i++) box = box.parentElement
    }
    for (let i = 0; i < 8; i++) {
      await new Promise((resolve) => setTimeout(resolve, 250))
      if (!box?.isConnected || !fresh[0].isConnected) return true
      if (inputs(box).some((el) => !el.value && canType(el) && (el.required || isOtp(el))) || box.querySelector('iframe[src*=captcha], iframe[src*=challenge], .g-recaptcha, .h-captcha')) return false
      const all = [...box.querySelectorAll('button, input[type=submit], [role=button]')].filter((b) => visible(b) && !LEAVES.test(textOf(b)) && (sends(b) || CHANGES.test(textOf(b))) && !isEye(b, textOf(b)))
      const best = all.filter((b) => CHANGES.test(textOf(b)))
      const one = best.length === 1 ? best[0] : all.length === 1 ? all[0] : null
      if (!one) return false
      if (one.disabled || one.getAttribute('aria-disabled') === 'true') continue // the page still looks at it
      if (box instanceof HTMLFormElement && !box.noValidate && !box.checkValidity()) return false
      quiet = Date.now() + 1500
      one.click()
      return true
    }
    return false
  }

  async function fillChange({ current, fresh }) {
    const form = changeForm()
    if (!form) return { ok: false }
    closeMenu()
    filled = fresh
    if (form.old && current) setValue(form.old, current)
    for (const el of form.fresh) setValue(el, fresh)
    if (form.fresh.some((el) => el.value !== fresh)) return { ok: false, cut: true }
    return { ok: true, sent: await send(form) }
  }

  function fill(secret, near) {
    const { user, password } = loginFields(near)
    const mail = user && (user.type === 'email' || has(user, 'email') || /e.?mail/i.test(`${user.name} ${user.id}`)) && !/user/i.test(user.name)
    const name = user && ((mail && secret.email) || secret.username)
    if (name) setValue(user, name)
    if (password && secret.password) {
      filled = secret.password
      setValue(password, secret.password)
    }
    return !!(name || (password && secret.password))
  }

  function putCode(code, near) {
    const field = near && isOtp(near) ? near : loginFields().otp
    if (!field) return false
    // One box for each number.
    const all = inputs()
    const boxes = all.slice(all.indexOf(field)).filter((el) => el.maxLength === 1).slice(0, code.length)
    if (field.maxLength === 1 && boxes.length === code.length) boxes.forEach((el, i) => setValue(el, code[i]))
    else setValue(field, code)
    return true
  }

  // It can have been locked just now.
  async function get(message) {
    let reply = await ask(message)
    if (!reply.ok && /locked|approve/i.test(reply.error)) {
      const open = await ask({ type: 'unlock' })
      if (open.ok && open.result.waiting) return null
      reply = open.ok ? await ask(message) : open
    }
    if (!reply.ok) notice(reply.error)
    return reply.ok ? reply.result : null
  }

  async function fillAccount(item, near) {
    const secret = await get({ type: 'secret', id: item.id })
    if (secret && !fill(secret, near)) notice('There is no login on this page any more')
  }

  async function fillCode(item, near) {
    const result = await get({ type: 'code', id: item.id })
    if (result) putCode(result.code, near)
  }

  async function generate(near) {
    const result = await get({ type: 'generate' })
    if (!result) return
    const all = inputs(near.form).filter((el) => isPassword(el) && !isOtp(el))
    const fresh = all.filter((el) => has(el, 'new-password'))
    // With the old password in the same form, that one stays.
    const old = (el) => has(el, 'current-password') || /old|current/i.test(`${el.name} ${el.id}`)
    for (const el of fresh.length ? fresh : all.filter((el) => !old(el))) setValue(el, result.password)
  }

  // ---- the boxes over the page: a menu under a field, a card in the corner

  const STYLE = `*{box-sizing:border-box}
:host{color-scheme:dark}
.box{font:13px/1.35 -apple-system,BlinkMacSystemFont,"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;color:#f4f4f7;background:#1b1b22;border:1px solid #ffffff24;border-radius:12px;box-shadow:0 12px 32px #0000008c,0 2px 6px #00000059;-webkit-font-smoothing:antialiased;user-select:none;text-align:left}
button{font:inherit;color:inherit;border:0;margin:0;cursor:pointer}
svg{display:block;flex:none;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.t{display:block;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.s{display:block;font-size:12px;color:#9696a3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.mark{display:grid;place-items:center;width:30px;height:30px;flex:none;border-radius:8px;background:#b4a0ff1f;color:#b4a0ff}
.menu{display:flex;flex-direction:column;max-height:inherit;overflow:hidden}
.rows{overflow-y:auto;overscroll-behavior:contain;padding:4px;scrollbar-width:thin;scrollbar-color:#ffffff30 transparent}
.row{display:flex;align-items:center;gap:10px;width:100%;padding:7px 8px;border-radius:8px;background:none;text-align:left}
.row>span:last-child{min-width:0;flex:1}
.row:hover,.row.on{background:#ffffff12}
.foot{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:5px 6px 5px 12px;border-top:1px solid #ffffff12;font-size:11.5px;color:#6b6b78}
.foot button{padding:4px 7px;border-radius:6px;background:none;color:#9696a3;font-size:11.5px}
.foot button:hover{background:#ffffff12;color:#f4f4f7}
.card{width:340px;max-width:calc(100vw - 24px);padding:14px}
.top{display:flex;align-items:center;gap:11px}
.top>span:nth-child(2){min-width:0;flex:1}
.top .t{font-weight:600;white-space:normal}
.card .s{white-space:normal;margin-top:2px}
.x{display:grid;place-items:center;width:26px;height:26px;border-radius:7px;background:none;color:#9696a3;align-self:flex-start;flex:none}
.x:hover{background:#ffffff12;color:#f4f4f7}
.card .rows{max-height:216px;margin:11px -6px 0;padding:0}
.acts{display:flex;gap:8px;margin-top:13px}
.b{height:32px;padding:0 12px;border-radius:8px;background:#26262f;font-weight:500}
.b:hover{background:#31313b}
.b.p{flex:1;background:#b4a0ff;color:#1c1336;font-weight:600}
.b.p:hover{background:#c6b7ff}
.b:disabled{opacity:.5;cursor:default}
.b.q{background:none;color:#9696a3}
.b.q:hover{background:#ffffff12;color:#f4f4f7}
:focus-visible{outline:2px solid #b4a0ff;outline-offset:1px}`

  const PATHS = {
    key: 'M14 10a4 4 0 1 1-4-4 4 4 0 0 1 4 4zm-1 3l7 7m-3-3l2-2m-5-1l2-2',
    clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-13v4l3 2',
    lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z',
    shield: 'M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z',
    mail: 'M4 6h16v12H4zM4 7l8 6 8-6',
    dice: 'M4 12a8 8 0 0 1 14-5.3L20 9M20 4v5h-5M20 12a8 8 0 0 1-14 5.3L4 15M4 20v-5h5',
    check: 'M5 12l5 5L20 7',
    alert: 'M12 8v5m0 3h.01M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z',
    close: 'M6 6l12 12M18 6L6 18',
  }
  function icon(name, size = 16) {
    const ns = 'http://www.w3.org/2000/svg'
    const svg = document.createElementNS(ns, 'svg')
    for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: size, height: size })) svg.setAttribute(k, v)
    const path = document.createElementNS(ns, 'path')
    path.setAttribute('d', PATHS[name])
    svg.append(path)
    return svg
  }
  function make(tag, cls, ...kids) {
    const e = document.createElement(tag)
    if (tag === 'button') e.type = 'button'
    if (cls) e.className = cls
    e.append(...kids.filter((k) => k !== null && k !== undefined))
    return e
  }

  // A window of the page that is open on top (<dialog>) blocks everything
  // outside it, so a box has to be in there as well.
  function placeFor(el) {
    for (let n = el; n; n = n.parentNode ?? n.host) if (n.nodeName === 'DIALOG' && n.open) return n
    return document.documentElement
  }

  // A box is in the top layer of the page, over all that the page has. The
  // rules of the page do not reach it: its own go before them.
  function putBox(parent, style, ...kids) {
    const host = document.createElement('div')
    const own = { all: 'initial', display: 'block', position: 'fixed', inset: 'auto', margin: '0', padding: '0', border: '0', background: 'transparent', overflow: 'visible', opacity: '1', 'z-index': '2147483647', ...style }
    for (const [k, v] of Object.entries(own)) host.style.setProperty(k, v, 'important')
    const root = host.attachShadow({ mode: 'closed' })
    // As the text of it: in Firefox the rules of a strict website hold for a
    // style that is put together in another way.
    const rules = make('style')
    rules.textContent = STYLE
    root.append(rules, ...kids)
    host.popover = 'manual'
    parent.append(host)
    try { host.showPopover() } catch {}
    // Somebody who clicks in it stays in the field.
    host.addEventListener('mousedown', (event) => event.preventDefault())
    return host
  }

  // A click counts when somebody could see what was clicked: a page can make
  // everything transparent, or show a box right under a click.
  function honest(event, host, since) {
    if (!event.isTrusted || Date.now() - since < 150) return false
    for (let n = host; n; n = n.parentNode ?? n.host) if (n.nodeType === 1 && Number(getComputedStyle(n).opacity) < 0.9) return false
    return true
  }

  // ---- the menu under a field

  let menu = null // { host, field, rows, at }
  let round = 0 // an answer for a field that was left is not shown

  function closeMenu() {
    round++
    if (!menu) return
    clearInterval(menu.watch)
    menu.host.remove()
    menu = null
  }

  const row = (ico, title, sub, run) => ({ ico, title, sub, run })

  function showMenu(field, list) {
    closeMenu()
    if (!list.length) return
    const since = Date.now()
    const choose = (item) => { closeMenu(); item.run() }
    const rows = list.map((item) => {
      const b = make('button', 'row', make('span', 'mark', icon(item.ico)), make('span', '', make('span', 't', item.title), item.sub ? make('span', 's', item.sub) : null))
      b.tabIndex = -1
      b.addEventListener('click', (event) => { if (honest(event, menu?.host, since)) choose(item) })
      return b
    })
    const more = make('button', '', 'Open')
    more.tabIndex = -1
    more.addEventListener('click', (event) => { if (event.isTrusted) { closeMenu(); ask({ type: 'popup' }) } })
    const box = make('div', 'box menu', make('div', 'rows', ...rows), make('div', 'foot', 'espcrypt', more))
    menu = { field, rows, list, choose, at: -1, box, host: putBox(placeFor(field), {}, box) }
    place()
    // The page can move or remove the field at any time.
    menu.watch = setInterval(place, 300)
  }

  function place() {
    if (!menu) return
    const { field, host, box } = menu
    if (!field.isConnected || !visible(field)) return closeMenu()
    const r = field.getBoundingClientRect()
    if (r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth) return closeMenu()
    const width = Math.min(Math.max(r.width, 270), 380, innerWidth - 16)
    const below = innerHeight - r.bottom - 12
    const above = r.top - 12
    box.style.width = `${width}px`
    box.style.maxHeight = '320px'
    const height = Math.min(box.scrollHeight, 320)
    const up = below < Math.min(height, 180) && above > below
    const room = Math.max(90, Math.min(320, up ? above : below))
    box.style.maxHeight = `${room}px`
    const real = Math.min(height, room)
    host.style.setProperty('left', `${Math.max(8, Math.min(r.left, innerWidth - width - 8))}px`, 'important')
    host.style.setProperty('top', `${up ? r.top - real - 4 : r.bottom + 4}px`, 'important')
  }

  function mark(at) {
    menu.at = (at + menu.rows.length) % menu.rows.length
    menu.rows.forEach((b, i) => b.classList.toggle('on', i === menu.at))
    menu.rows[menu.at].scrollIntoView({ block: 'nearest' })
  }

  // What to show under this field. asked: somebody clicked it or came there
  // with the keyboard; a page that puts the cursor in a field itself gets only
  // the logins there are.
  async function offer(field) {
    const { user, password, otp, passwords, fresh } = loginFields(field)
    const code = field === otp
    const secret = passwords.includes(field)
    if (!code && !secret && field !== user && !has(field, 'webauthn')) return closeMenu()
    const mine = ++round
    const reply = await ask({ type: 'lookup' })
    // The site waits for a passkey: that goes first.
    const keys = reply.ok && reply.result.state === 'unlocked' && !code && !fresh ? await globalThis.__espcryptPasskeys?.rows() ?? [] : []
    if (mine !== round || active() !== field) return
    const { state, quick, app, items, emails } = reply.ok ? reply.result : { state: 'offline', items: [] }
    const list = []
    if (state === 'locked' || state === 'approval') {
      // Only where it is surely a login: a newsletter has an email field too.
      if (password || has(field, 'username') || has(field, 'one-time-code')) {
        list.push(row('lock', state === 'locked' ? 'Unlock espcrypt' : 'Allow espcrypt for this browser', state === 'approval' ? 'The app asks you, once' : app ? `With ${quick || 'the espcrypt app'}` : 'With the passphrase of your espvault', async () => {
          const done = await ask({ type: 'unlock' })
          if (!done.ok) notice(done.error)
          else if (!done.result.waiting && active() === field) offer(field)
        }))
      }
    } else if (state === 'unlocked') {
      for (const k of keys) list.push(row('shield', k.name, 'Passkey', k.run))
      const making = fresh && !has(field, 'current-password')
      if (code) for (const i of items.filter((i) => i.hasTotp)) list.push(row('clock', `Code for ${i.title}`, i.username || i.email, () => fillCode(i, field)))
      else {
        const suggest = secret && !has(field, 'current-password') && (making || !items.length) ? row('dice', 'Use a strong password', 'Made by the chip of your espvault', () => generate(field)) : null
        if (suggest && has(field, 'new-password')) list.push(suggest)
        for (const i of items.filter((i) => i.hasPassword || i.username || i.email)) list.push(row('key', i.title, i.username || i.email, () => fillAccount(i, field)))
        if (field === user && fresh && !items.length) for (const email of emails ?? []) list.push(row('mail', email, 'Use this email', () => { setValue(field, email); ask({ type: 'used-email', email }) }))
        if (suggest && !list.includes(suggest)) list.push(suggest)
      }
    }
    showMenu(field, list)
  }

  function offerActive() {
    if (Date.now() < quiet) return
    const el = active()
    if (!(el instanceof HTMLInputElement) || NOT_TYPED.has(el.type) || !canType(el) || !visible(el)) return closeMenu()
    if (el.getRootNode() instanceof ShadowRoot) roots.add(el.getRootNode())
    if (menu?.field !== el) offer(el)
  }

  me.offerAgain = () => { const el = active(); if (el instanceof HTMLInputElement && !NOT_TYPED.has(el.type) && canType(el) && visible(el)) offer(el) }

  on(document, 'focusin', offerActive)
  on(document, 'focusout', (event) => { if (!event.relatedTarget && menu && document.hasFocus()) setTimeout(() => { if (menu && active() !== menu.field) closeMenu() }) })
  on(document, 'click', (event) => { if (!menu && event.isTrusted && event.composedPath()[0] === active()) { quiet = 0; offerActive() } })
  on(window, 'scroll', () => { if (menu) requestAnimationFrame(place) })
  on(window, 'resize', () => { if (menu) requestAnimationFrame(place) })
  on(window, 'pagehide', () => closeMenu())
  setTimeout(offerActive, 300)

  on(document, 'mousedown', (event) => {
    if (menu && !event.composedPath().includes(menu.host) && event.composedPath()[0] !== menu.field) closeMenu()
  })
  // Typing something else is an answer too.
  on(document, 'input', (event) => { if (menu && event.isTrusted && event.composedPath()[0] === menu.field) closeMenu() })
  on(window, 'keydown', (event) => {
    if (!menu || !event.isTrusted) return
    const taken = { ArrowDown: () => mark(menu.at + 1), ArrowUp: () => mark(menu.at < 0 ? -1 : menu.at - 1), Escape: closeMenu, Enter: menu.at >= 0 ? () => menu.choose(menu.list[menu.at]) : null }[event.key]
    if (event.key === 'Tab') closeMenu()
    if (!taken) return
    event.preventDefault()
    event.stopImmediatePropagation()
    taken()
  })

  // ---- a login that was typed

  // The password of a login, or the new one where it is changed.
  function typedPassword(all) {
    const typed = all.filter((el) => isPassword(el) && !isOtp(el))
    const fresh = typed.find((el) => has(el, 'new-password'))
    if (fresh) return fresh
    return typed.length > 1 && typed[0].value !== typed[1].value ? typed[1] : typed[0]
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
    closeMenu()
    if (pw.value === filled) return // it came from espcrypt
    const first = all.find(isPassword)
    const user = nameBefore(all, first)?.value || all.find((el) => el !== pw && (el.type === 'email' || (!isPassword(el) && /@/.test(el.value))))?.value || ''
    // One login gives a click, an Enter and a submit.
    const now = JSON.stringify([user, pw.value])
    if (now !== last) { last = now; ask({ type: 'pending-save', username: user, password: pw.value }) }
    // A password that was wrong stays in its field, or the page is busy with it.
    const value = pw.value
    let left = 6
    clearInterval(later)
    later = setInterval(() => {
      if (left-- > 0 && pw.isConnected && pw.value === value && visible(pw)) return
      clearInterval(later)
      checkPending()
    }, 800)
  }

  // The eye in a password field is often a button that sends the form as well.
  const LOGIN = /log.?[io]n|sign.?[iu][np]|inloggen|aanmelden|anmelden|connexion|connecter|registrer|register/i
  const isEye = (button, text) => !LOGIN.test(text) && (/\b(show|hide|reveal|toggle|toon|verberg)/i.test(text) || /(show|hide|toggle|reveal)\w*[-_]?(pass|pw|eye)|\beye\b/i.test(button.getAttribute('class') ?? ''))
  const sends = (button) => {
    const text = `${button.getAttribute('aria-label') ?? ''} ${button.title ?? ''} ${button.value ?? ''} ${button.textContent}`.slice(0, 200)
    if (isEye(button, text)) return false
    // Not every page has a form with a button that sends it.
    return button.type === 'submit' || LOGIN.test(text) || /^\s*(next|continue|submit|save|change|volgende|verder|doorgaan|opslaan|wijzigen|weiter|suivant)\b/i.test(text)
  }

  on(document, 'submit', (event) => {
    if (event.submitter && !sends(event.submitter)) return
    capture(event.target instanceof HTMLFormElement ? event.target : null)
  })
  on(document, 'click', (event) => {
    if (!event.isTrusted) return
    const button = event.composedPath().find((el) => el instanceof HTMLElement && (el.matches('button, input[type=submit], input[type=button], [role=button]')))
    if (button && sends(button)) capture(button.form ?? null)
  })
  on(document, 'keydown', (event) => {
    const el = event.composedPath()[0]
    if (event.isTrusted && event.key === 'Enter' && el instanceof HTMLInputElement && !NOT_TYPED.has(el.type)) capture(el.form)
  })

  // ---- the card in the corner

  let card = null
  const topDialog = () => [...document.querySelectorAll('dialog[open]')].filter((d) => d.matches(':modal')).pop() ?? document.documentElement
  function closeCard() {
    const old = card
    card = null
    clearTimeout(old?.timer)
    old?.host.remove()
    old?.ongone()
  }

  // hold: it waits for an answer, so nothing else takes its place by itself.
  // ongone: it is no longer there, whatever the reason.
  function showCard({ ico, title, sub, rows = [], buttons = [], onclose = () => {}, ongone = () => {}, stay = 0, step = '', low = false, hold = false }) {
    closeCard()
    const since = Date.now()
    const x = make('button', 'x', icon('close', 14))
    x.setAttribute('aria-label', 'Close')
    x.addEventListener('click', (event) => { if (event.isTrusted) { closeCard(); onclose() } })
    const box = make('div', 'box card', make('div', 'top', make('span', 'mark', icon(ico, 17)), make('span', '', make('span', 't', title), sub ? make('span', 's', sub) : null), x))
    if (rows.length) {
      box.append(make('div', 'rows', ...rows.map(([ico, title, sub, run]) => {
        const b = make('button', 'row', make('span', 'mark', icon(ico)), make('span', '', make('span', 't', title), sub ? make('span', 's', sub) : null))
        b.addEventListener('click', (event) => { if (honest(event, card?.host, since)) run(b) })
        return b
      })))
    }
    if (buttons.length) {
      box.append(make('div', 'acts', ...buttons.map(([label, cls, run]) => {
        const b = make('button', `b ${cls}`, label)
        b.addEventListener('click', (event) => { if (honest(event, card?.host, since)) run(b) })
        return b
      })))
    }
    const mine = card = { step, hold, ongone, host: putBox(topDialog(), { [low ? 'bottom' : 'top']: '12px', right: '12px' }, box) }
    if (stay) {
      const start = () => { mine.timer = setTimeout(() => { if (card === mine) { closeCard(); onclose() } }, stay) }
      box.addEventListener('mouseenter', () => clearTimeout(mine.timer))
      box.addEventListener('mouseleave', start)
      start()
    }
  }

  const notice = (text, ico = 'alert') => {
    if (card?.hold) return
    if (window === window.top) showCard({ ico, title: text, stay: ico === 'check' ? 2200 : 6000 })
    else ask({ type: 'notice', text, ico })
  }

  Object.assign(me, { showCard, closeCard, notice })

  let asking = false
  async function checkPending() {
    if (window !== window.top || asking || change || card?.hold) return
    asking = true
    const reply = await ask({ type: 'get-pending' }).finally(() => { asking = false })
    if (!reply.ok || !['new', 'update', 'locked'].includes(reply.result.action)) return
    if (card?.hold) return
    const { action, title, username, app } = reply.result
    const save = async (button) => {
      button.disabled = true
      button.textContent = action === 'locked' ? 'Unlocking…' : 'Saving…'
      const done = await ask({ type: 'save-login' })
      if (!done.ok) return notice(done.error)
      notice(done.result.action === 'same' ? `Already saved as ${done.result.title}` : done.result.action === 'update' ? `New password saved for ${done.result.title}` : `Saved ${done.result.title}`, 'check')
    }
    const dismiss = (never) => ask({ type: 'dismiss-pending', never })
    showCard({
      ico: action === 'locked' ? 'lock' : 'key',
      title: action === 'update' ? `Update the password of ${title}?` : 'Save this login?',
      sub: action === 'update' ? username : [title, username].filter(Boolean).join(' · '),
      buttons: [
        action === 'locked' && !app ? ['Open espcrypt', 'p', () => { closeCard(); ask({ type: 'popup' }) }] : [action === 'update' ? 'Update' : action === 'locked' ? 'Unlock and save' : 'Save', 'p', save],
        action === 'update' ? ['Not now', '', () => { closeCard(); dismiss(false) }] : ['Never here', 'q', () => { closeCard(); dismiss(true) }],
      ],
      onclose: () => dismiss(false),
      stay: action === 'locked' ? 20000 : 0,
    })
  }

  // ---- a new password in one go: the next step, in the same card

  let change = '' // the step that is on the screen
  let hidden = ''
  let changeTimer = 0
  const STEPS = {
    search: ['key', 'Go to the page where you change it', 'Mostly in the settings of your account. espcrypt does the rest there.'],
    link: ['key', 'Change your password', 'This page has a link to it.', 'Open it'],
    again: ['key', 'You are signed in', 'Go on to the page where the password is changed.', 'Go on'],
    login: ['lock', 'Sign in first', 'espcrypt fills it in; you press the button of the site.', 'Fill in'],
    code: ['clock', 'Your one-time code', 'Fill it in to go on.', 'Fill in code'],
    locked: ['lock', 'Unlock espcrypt', 'Then the password of this site is changed.', 'Unlock'],
    opening: ['clock', 'Looking for the page…', 'The page where the password is changed opens by itself.'],
    form: ['dice', 'Make a new password', 'It is saved on your espvault first, so it cannot get lost.', 'Change password'],
    press: ['key', 'Press the button of the site', 'The new password is filled in and saved on your espvault.', 'Another password'],
    sent: ['clock', 'Waiting for the site…', 'The new password is saved on your espvault already.'],
    refused: ['alert', 'Did the site take it?', 'If it says why not, try another password.', 'Another password'],
    sure: ['key', 'Is your password changed now?', 'Look at what the site says.'],
    done: ['check', 'New password saved', 'The old one stays with the account, under “Previous password”.'],
  }
  async function followChange() {
    clearTimeout(changeTimer)
    if (window !== window.top) return
    // Nobody looks at it now.
    if (document.hidden && change) { changeTimer = setTimeout(followChange, 1500); return }
    const reply = await ask({ type: 'change-look' })
    if (!chrome.runtime?.id) return
    if (!reply.ok && change) { changeTimer = setTimeout(followChange, 3000); return } // it is busy, or locked just now
    const now = reply.ok ? reply.result : {}
    if (!now.step) {
      if (card?.step) closeCard()
      change = hidden = ''
      return
    }
    // One that was put away comes back when there is something new to do.
    // The page can open a window of its own over it.
    if (!card?.hold && now.step !== hidden && (now.step !== card?.step || (card.host.parentNode !== topDialog() && !card.busy))) drawChange(now)
    change = now.step
    if (now.step !== 'done') changeTimer = setTimeout(followChange, 1000)
  }
  function drawChange({ step, title, name }) {
    const [ico, head, text, go] = STEPS[step]
    const run = (what) => async (button) => {
      button.disabled = true
      if (card) card.busy = true
      const done = await get({ type: 'change-step', step: what })
      if (done !== null || !card) followChange()
      else setTimeout(followChange, 4000) // the card says what went wrong
    }
    const asks = ['press', 'refused', 'sure'].includes(step)
    hidden = ''
    showCard({
      ico, step, title: head, sub: `${name ? `${title} · ${name}` : title}. ${text}`,
      buttons: [
        ...(asks ? [['It is changed', step === 'press' ? '' : 'p', run('yes')]] : []),
        ...(go ? [[go, asks ? '' : 'p', run(step)]] : []),
        ...(step === 'sure' ? [['It is not', '', run('no')]] : step === 'done' ? [['It was not changed', 'q', run('undo')]] : asks || ['sent', 'opening'].includes(step) ? [] : [['Stop', 'q', run('stop')]]),
      ],
      low: true,
      onclose: () => { if (step === 'done') { change = ''; ask({ type: 'change-step', step: 'stop' }) } else hidden = step },
      stay: step === 'done' ? 20000 : 0,
    })
  }

  setTimeout(checkPending, 700)
  if (window === window.top) {
    if (/^#espcrypt-change=\d+$/.test(location.hash)) history.replaceState(history.state, '', location.pathname + location.search)
    setTimeout(followChange, 500)
  }

  // ---- from the background

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id) return false
    if (message.type === 'check') checkPending()
    else if (message.type === 'notice') notice(message.text, message.ico)
    else if (message.type === 'change-fill') {
      if (message.origin !== location.origin) return respond({ ok: false })
      fillChange(message).then(respond, () => respond({ ok: false }))
      return true
    } else if (message.type === 'fill') {
      closeMenu()
      // The page can have gone on to another website in the meantime.
      if (message.origin !== location.origin) return respond({ ok: false })
      respond({ ok: message.code ? putCode(message.code) : fill(message.secret, active()) })
    }
    return false
  })
})()
