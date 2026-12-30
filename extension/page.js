// Runs as a part of the website itself. What the site asks the browser about
// passkeys goes to espcrypt first (passkeys.js); the browser does it when
// espcrypt does not. There is nothing secret in here: the site can read it all.
(() => {
  const all = navigator.credentials
  if (!isSecureContext || !all?.create || !window.PublicKeyCredential) return
  // A new version of the extension comes in the pages that are open too. What is
  // there of the one before finds the new passkeys.js; two would ask twice.
  if (/\bthrough\('create'/.test(Function.prototype.toString.call(all.create))) return
  const theirs = { create: all.create.bind(all), get: all.get.bind(all) }

  const text = (data) => {
    if (!ArrayBuffer.isView(data) && !/ArrayBuffer/.test(Object.prototype.toString.call(data))) throw new TypeError()
    const bytes = ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data)
    return btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join('')).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
  }
  const bytes = (from) => Uint8Array.from(atob(from.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0)).buffer

  // ---- the way to passkeys.js and back

  const open = new Map()
  let last = 0
  document.addEventListener('espcrypt-answer', (event) => {
    let answer
    try { answer = JSON.parse(event.detail) } catch { return }
    open.get(answer.id)?.(answer)
    open.delete(answer.id)
  })
  const tell = (question) => !document.dispatchEvent(new CustomEvent('espcrypt-ask', { cancelable: true, detail: JSON.stringify(question) }))
  function ask(question, signal) {
    const id = ++last
    return new Promise((resolve, reject) => {
      signal?.addEventListener('abort', () => {
        if (open.delete(id)) { tell({ id: ++last, type: 'cancel', which: id }); reject(signal.reason) }
      }, { once: true })
      open.set(id, resolve)
      // Nobody listens when the extension is off or was just updated.
      if (!tell({ ...question, id })) { open.delete(id); resolve({ native: true }) }
    })
  }

  // ---- what the site gets

  const shape = (type, values, hidden = {}) => Object.create(type.prototype, Object.fromEntries([
    ...Object.entries(values).map(([name, value]) => [name, { value, enumerable: true }]),
    ...Object.entries(hidden).map(([name, value]) => [name, { value }]),
  ]))
  const result = (r, response, json, extensions) => shape(PublicKeyCredential, { id: r.id, rawId: bytes(r.id), type: 'public-key', authenticatorAttachment: r.attachment, response }, {
    getClientExtensionResults: () => extensions,
    toJSON: () => ({ id: r.id, rawId: r.id, type: 'public-key', authenticatorAttachment: r.attachment, response: json, clientExtensionResults: extensions }),
  })
  function made(r, options) {
    const response = shape(AuthenticatorAttestationResponse, { clientDataJSON: bytes(r.client), attestationObject: bytes(r.attestation) },
      { getTransports: () => [...r.transports], getAuthenticatorData: () => bytes(r.auth), getPublicKey: () => bytes(r.key), getPublicKeyAlgorithm: () => -7 })
    const wanted = options.extensions ?? {}
    return result(r, response, { clientDataJSON: r.client, attestationObject: r.attestation, authenticatorData: r.auth, transports: [...r.transports], publicKey: r.key, publicKeyAlgorithm: -7 },
      { ...(wanted.credProps ? { credProps: { rk: true } } : {}), ...(wanted.prf ? { prf: { enabled: false } } : {}) })
  }
  function used(r) {
    const response = shape(AuthenticatorAssertionResponse, { clientDataJSON: bytes(r.client), authenticatorData: bytes(r.auth), signature: bytes(r.signature), userHandle: r.user ? bytes(r.user) : null })
    return result(r, response, { clientDataJSON: r.client, authenticatorData: r.auth, signature: r.signature, ...(r.user ? { userHandle: r.user } : {}) }, {})
  }

  // ---- what the site asks

  // Gives the question for espcrypt, or nothing when it is for the browser. The
  // browser also tells the site what is wrong with a question.
  function creating({ publicKey: o, mediation }) {
    if (!o || mediation === 'conditional') return null
    if ([o.rp.name, o.user.name, o.user.displayName].includes(undefined) || !o.user.id.byteLength || o.user.id.byteLength > 64) return null
    const kinds = [...o.pubKeyCredParams]
    if (kinds.length && !kinds.some((k) => k.type === 'public-key' && k.alg === -7)) return null
    const choice = o.authenticatorSelection ?? {}
    return { type: 'create', rpId: o.rp.id ?? location.hostname, rpName: String(o.rp.name), challenge: text(o.challenge),
      user: { id: text(o.user.id), name: String(o.user.name), displayName: String(o.user.displayName) },
      exclude: [...(o.excludeCredentials ?? [])].map((c) => text(c.id)), uv: choice.userVerification, attachment: choice.authenticatorAttachment, attestation: o.attestation }
  }
  function getting({ publicKey: o, mediation, password, federated, otp, identity }) {
    if (!o || password || federated || otp || identity || mediation === 'silent') return null
    // Keys made from a passkey go together with the browser.
    const { prf, largeBlob } = o.extensions ?? {}
    if (prf || largeBlob) return null
    return { type: 'get', rpId: o.rpId ?? location.hostname, challenge: text(o.challenge), allow: [...(o.allowCredentials ?? [])].map((c) => text(c.id)), uv: o.userVerification, waits: mediation === 'conditional' }
  }

  async function through(which, options, read, done) {
    let question = null
    try { question = read(options ?? {}) } catch {}
    if (!question) return theirs[which](options)
    const signal = options.signal
    signal?.throwIfAborted()
    if (question.waits) return waiting(question, options, done)
    const answer = await ask(question, signal)
    if (answer.result) return done(answer.result, options.publicKey)
    if (answer.error) throw new DOMException(answer.error.message, answer.error.name)
    return theirs[which](options)
  }

  // The site shows its login and waits for a passkey chosen under the field:
  // one of espcrypt or one of the browser, whichever comes first.
  function waiting(question, options, done) {
    const stop = new AbortController()
    const end = () => stop.abort(options.signal?.reason)
    options.signal?.addEventListener('abort', end, { once: true })
    return new Promise((resolve, reject) => {
      const mine = new AbortController()
      let over = false
      const settle = (run, value) => { if (!over) { over = true; mine.abort(); run(value) } }
      theirs.get({ ...options, signal: stop.signal }).then((found) => settle(resolve, found), (error) => settle(reject, error))
      ask(question, mine.signal).then((answer) => {
        if (!answer.result || over) return
        settle(resolve, done(answer.result, options.publicKey))
        stop.abort()
      }, () => {})
    })
  }

  const put = (where, name, value) => { try { Object.defineProperty(where, name, { value, configurable: true, writable: true, enumerable: true }) } catch {} }
  put(all, 'create', function create(options) { return through('create', options, creating, made) })
  put(all, 'get', function get(options) { return through('get', options, getting, used) })

  // Many sites only offer a passkey when the computer itself can keep one.
  const can = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.bind(PublicKeyCredential)
  if (can) put(PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', async function isUserVerifyingPlatformAuthenticatorAvailable() { return (await can()) || !!(await ask({ type: 'ready' })).ready })
})()
