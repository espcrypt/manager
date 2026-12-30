// Between a website that asks for a passkey (page.js) and espcrypt. What the
// site gets is made in the background, which knows for sure which site it is.
// Here somebody is asked first, in a card over the page (content.js).
(() => {
  if (globalThis.__espcryptPasskeys) return
  const me = globalThis.__espcryptPasskeys = { rows: async () => [] }
  const NATIVE = { native: true }
  const DENIED = { error: { name: 'NotAllowedError', message: 'The operation either timed out or was not allowed.' } }

  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
  const tell = (id, answer) => document.dispatchEvent(new CustomEvent('espcrypt-answer', { detail: JSON.stringify({ ...answer, id }) }))
  const send = (message) => new Promise((resolve) => {
    const lost = () => resolve({ ok: false, error: chrome.runtime?.id ? 'espcrypt gave no answer.' : 'espcrypt was just updated. Load this page again.' })
    try {
      chrome.runtime.sendMessage(message, (reply) => (chrome.runtime.lastError || !reply ? lost() : resolve(reply)))
    } catch { lost() }
  })
  // What to show for a question, or what went wrong. asks: somebody waits for it.
  const about = ({ type, rpId, allow = [], exclude = [] }, { fresh = false, asks = false } = {}) => send({ type: 'passkey-look', what: type, rpId, ids: type === 'create' ? exclude : allow, fresh, asks }).then((r) => (r.ok ? r.result : { wrong: r.error }))

  // Whether an espvault with passkeys was ever seen in this browser. Nobody else
  // gets to see that something takes long or does not work.
  const known = () => new Promise((resolve) => {
    try { chrome.storage.local.get('passkeysKnown', (all) => resolve(!chrome.runtime.lastError && !!all?.passkeysKnown)) } catch { resolve(false) }
  })

  // content.js comes when the page is there; a site can ask before that.
  async function screen() {
    for (let i = 0; i < 100; i++) {
      if (globalThis.__espcrypt?.showCard) return globalThis.__espcrypt
      if (i === 2) send({ type: 'card' })
      await pause(100)
    }
    return null
  }

  // A frame of another site inside this page is for the browser: only that
  // knows whether the page lets it use passkeys.
  function together() {
    try {
      for (let w = window; w !== w.parent; w = w.parent) if (w.parent.location.origin !== location.origin) return false
      return true
    } catch { return false }
  }

  let open = null // the question that is on the screen
  let waits = null // a site that waits until a passkey is chosen under its field

  // One question of a site, from the first card to the answer for it.
  function begin(q, ui, key = null) {
    open?.finish(DENIED)
    return new Promise((resolve) => {
      let over = false
      let mine = false // this puts another card there itself
      const it = open = {
        id: q.id,
        known: null,
        get over() { return over },
        say: (text) => ui.notice(text, 'shield'),
        finish(answer) {
          if (over) return
          over = true
          if (open === it) open = null
          ui.closeCard()
          resolve(answer)
        },
        card(card) {
          if (over) return
          mine = true
          ui.showCard({ ico: 'shield', ...card, hold: true, ongone: () => { if (!mine) it.finish(DENIED) } })
          mine = false
        },
      }
      go(q, it, key).catch(() => it.finish(NATIVE))
    })
  }

  const another = (it) => ['Another way', 'q', () => it.finish(NATIVE)]

  const looking = (it) => it.card({ title: 'Looking at your espvault…', sub: location.hostname, buttons: [another(it)] })

  async function go(q, it, key, fresh = false) {
    it.known ??= await known()
    if (it.over) return
    if (fresh) looking(it)
    // Over Wi-Fi, or while the espvault is busy, this takes a while.
    const slow = setTimeout(() => { if (it.known && !fresh) looking(it) }, 400)
    const look = await Promise.race([about(q, { fresh, asks: true }), pause(it.known ? 35000 : 12000).then(() => ({ wrong: 'Your espvault did not answer.' }))])
    clearTimeout(slow)
    if (it.over) return
    // The browser has these pages of a new version, and still runs the old one.
    if (look.wrong === 'Unknown request') return it.card({ ico: 'alert', title: 'espcrypt was just updated', sub: 'Close your browser and open it again to use your passkeys.', buttons: [another(it)] })
    if (look.native || (look.wrong && !it.known)) {
      it.finish(NATIVE)
      if (look.none) it.say(`No passkey for ${look.site} on your espvault yet`)
      return
    }
    const site = look.site ?? location.hostname
    const title = q.type === 'create' ? `Save a passkey for ${site}?` : `Sign in to ${site} with a passkey?`
    if (look.state === 'approval') return approval(q, it, title)
    if (look.wrong || look.state === 'offline') return it.card({ ico: 'alert', title, sub: look.wrong ?? look.why, buttons: [['Try again', 'p', () => go(q, it, key, true)], another(it)] })
    if (look.state === 'locked') return locked(q, it, look, title)
    if (q.type === 'create') {
      if (look.have) {
        return it.card({ title: `You already have a passkey for ${look.site}`, sub: 'It is on your espvault.', buttons: [
          ['OK', 'p', () => it.finish({ error: { name: 'InvalidStateError', message: 'There is already a passkey for this account on this espvault' } })], another(it)] })
      }
      const name = q.user.name || q.user.displayName
      return it.card({ title, sub: `${name ? `${name} · ` : ''}It is kept on your espvault.`, buttons: [['Save passkey', 'p', () => work(q, it, look, { type: 'passkey-create', q }, name)], another(it)] })
    }
    const use = (k) => work(q, it, look, { type: 'passkey-get', q: { rpId: q.rpId, challenge: q.challenge, uv: q.uv, id: k.id } }, k.name)
    if (key) return use(key)
    if (look.keys.length === 1) return it.card({ title, sub: look.keys[0].name, buttons: [['Sign in', 'p', () => use(look.keys[0])], another(it)] })
    it.card({ title, sub: 'Choose an account', rows: look.keys.map((k) => ['shield', k.name, k.more, () => use(k)]), buttons: [another(it)] })
  }

  // The app asks once whether this browser may use it.
  function approval(q, it, title, wrong = '') {
    it.card({ ico: 'lock', title, sub: wrong || 'The espcrypt app asks once whether this browser may use your espvault.', buttons: [['Ask the app', 'p', async (button) => {
      button.disabled = true
      button.textContent = 'Answer in the app…'
      const done = await send({ type: 'unlock' })
      if (it.over) return
      return done.ok ? go(q, it, null) : approval(q, it, title, done.error)
    }], another(it)] })
  }

  function locked(q, it, look, title, wrong = '') {
    it.card({ ico: 'lock', title, sub: wrong || 'Your espvault is locked.', buttons: [[look.quick ? `Unlock with ${look.quick}` : 'Unlock', 'p', async (button) => {
      button.disabled = true
      button.textContent = 'Unlocking…'
      const done = await send({ type: 'unlock' })
      if (it.over) return
      if (!done.ok) return locked(q, it, look, title, done.error)
      // The panel of the extension asks for the passphrase.
      for (let i = 0; done.result.waiting && i < 180 && !it.over; i++) {
        await pause(1000)
        const now = await about(q)
        if (now.state !== 'locked' && !now.wrong) break
      }
      if (!it.over) return go(q, it, null)
    }], another(it)] })
  }

  async function work(q, it, look, message, name) {
    it.card({ title: look.press ? look.screen ? 'Answer on the screen of your espvault' : 'Press BOOT on your espvault' : 'One moment…', sub: [look.site, name].filter(Boolean).join(' · ') })
    const reply = await send(message)
    if (it.over) return
    // It was locked in the meantime.
    if (!reply.ok && /lock|approve/i.test(reply.error)) return go(q, it, null)
    const { result, native, error, again } = reply.ok ? reply.result : { again: reply.error }
    if (!again) return it.finish(result ? { result } : native ? NATIVE : { error })
    it.card({ ico: 'alert', title: 'That did not work', sub: again, buttons: [['Try again', 'p', () => work(q, it, look, message, name)], another(it)] })
  }

  // For the menu under a login field, when the site waits for it.
  me.rows = async () => {
    const q = waits
    if (!q) return []
    const { keys = [] } = await about(q)
    return keys.map((key) => ({ name: key.name, run: async () => {
      const ui = await screen()
      const answer = ui && await begin(q, ui, key)
      if (!answer?.result || waits !== q) return
      waits = null
      tell(q.id, answer)
    } }))
  }

  async function answer(q) {
    const ui = together() ? await screen() : null
    if (!ui) return NATIVE
    const done = await begin(q, ui)
    if (done.result && q.type === 'create') ui.notice('Passkey saved on your espvault', 'check')
    return done
  }

  document.addEventListener('espcrypt-ask', (event) => {
    if (!chrome.runtime?.id || typeof event.detail !== 'string') return
    let q
    try { q = JSON.parse(event.detail) } catch { return }
    event.preventDefault()
    if (q.type === 'cancel') {
      if (open?.id === q.which) open.finish(DENIED)
      if (waits?.id === q.which) waits = null
    } else if (q.type === 'ready') {
      Promise.race([send({ type: 'passkey-ready' }), pause(4000)]).then((r) => tell(q.id, { ready: !!r?.ok && r.result.ready }))
    } else if (q.waits) {
      if (!together()) return
      waits = q
      globalThis.__espcrypt?.offerAgain?.()
    } else if (q.type === 'create' || q.type === 'get') answer(q).then((done) => tell(q.id, done), () => tell(q.id, NATIVE))
  })
})()
