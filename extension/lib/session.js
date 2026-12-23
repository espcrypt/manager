import { enc, dec, b64, unb64, unhex, concat, equal, withTimeout } from './util.js'

const subtle = crypto.subtle

async function hmac(keyBytes, data) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await subtle.sign('HMAC', key, data))
}

function transcript(parts) {
  const chunks = [enc.encode('VS1')]
  for (const p of parts) chunks.push(Uint8Array.of(p.length >> 8, p.length & 255), p)
  return subtle.digest('SHA-256', concat(...chunks)).then((d) => new Uint8Array(d))
}

function nonce(direction, seq) {
  const out = new Uint8Array(12)
  out.set(enc.encode(direction), 0)
  new DataView(out.buffer).setBigUint64(4, BigInt(seq))
  return out
}

async function aesKey(bytes) {
  return subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

export class Session {
  constructor(conn, send, recv, deviceId) {
    this.conn = conn
    this.send = send
    this.recv = recv
    this.sendSeq = 0
    this.recvSeq = 0
    this.deviceId = deviceId
  }

  async writeLine(text) {
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce('C2D\0', this.sendSeq++) }, this.send, enc.encode(text)))
    this.conn.writeLine(JSON.stringify({ e: b64(ct) }))
  }

  async readLine(timeout) {
    const line = await this.conn.readLine(timeout)
    const frame = JSON.parse(line)
    if (!frame.e) {
      if (frame.hs === 'err') throw new Error(`The board closed the session: ${frame.error}`)
      throw new Error('Unexpected unencrypted message from the board')
    }
    try {
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv: nonce('D2C\0', this.recvSeq) }, this.recv, unb64(frame.e))
      this.recvSeq++
      return dec.decode(pt)
    } catch {
      throw new Error('A message from the board failed authentication')
    }
  }

  close() { this.conn.close() }
}

export async function handshake(conn, pairing, timeout = 8000) {
  const kid = unhex(pairing.kid)
  const pairKey = unb64(pairing.key)
  if (kid.length !== 8 || pairKey.length !== 32) throw new Error('This pairing is not valid')
  const pair = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])
  const epkC = new Uint8Array(await subtle.exportKey('raw', pair.publicKey))
  const nC = crypto.getRandomValues(new Uint8Array(16))
  conn.writeLine(JSON.stringify({ hs: 'hello', v: 1, kid: pairing.kid, epk: b64(epkC), n: b64(nC) }))
  const m = JSON.parse(await conn.readLine(timeout))
  if (m.hs === 'err') {
    if (m.error === 'unknown client') throw new Error('The board does not know this browser any more. Pair it again over USB.')
    throw new Error(`The board refused the connection: ${m.error}`)
  }
  if (m.hs !== 'ok') throw new Error('The board failed authentication; it is not the paired board')
  const epkD = unb64(m.epk)
  const nD = unb64(m.n)
  const macD = unb64(m.mac)
  const peer = await subtle.importKey('raw', epkD, { name: 'X25519' }, true, [])
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, pair.privateKey, 256))
  const th = await transcript([kid, epkC, nC, epkD, nD, enc.encode(m.id)])
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits'])
  const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: pairKey, info: concat(enc.encode('VS1 keys'), th) }, ikm, 96 * 8))
  const [c2d, d2c, conf] = [okm.slice(0, 32), okm.slice(32, 64), okm.slice(64)]
  if (!equal(macD, await hmac(conf, concat(enc.encode('D'), th)))) throw new Error('The board failed authentication; it is not the paired board')
  if (pairing.id && m.id !== pairing.id) throw new Error('The board failed authentication; it is not the paired board')
  conn.writeLine(JSON.stringify({ hs: 'fin', mac: b64(await hmac(conf, concat(enc.encode('C'), th))) }))
  const ready = JSON.parse(await conn.readLine(timeout))
  if (ready.hs !== 'ready') throw new Error('The board failed authentication; it is not the paired board')
  return new Session(conn, await aesKey(c2d), await aesKey(d2c), ready.id)
}

export class SocketLines {
  constructor(url) {
    this.url = url
    this.queue = []
    this.waiting = null
    this.error = null
  }

  open(timeout = 6000) {
    return withTimeout(new Promise((resolve, reject) => {
      const ws = new WebSocket(this.url)
      this.ws = ws
      ws.onopen = () => resolve()
      ws.onerror = () => { this.error = new Error('Cannot reach the espvault over Wi-Fi'); reject(this.error); this.wake() }
      ws.onclose = () => { this.error ??= new Error('The connection to the espvault closed'); this.wake() }
      ws.onmessage = (event) => { this.queue.push(String(event.data)); this.wake() }
    }), timeout, 'The espvault did not answer over Wi-Fi').catch((error) => { this.close(); throw error })
  }

  wake() {
    if (this.waiting) { const w = this.waiting; this.waiting = null; w() }
  }

  writeLine(text) {
    if (this.error) throw this.error
    this.ws.send(text)
  }

  async readLine(timeout) {
    const deadline = Date.now() + timeout
    while (!this.queue.length) {
      if (this.error) throw this.error
      const left = deadline - Date.now()
      if (left <= 0) throw new Error('The espvault did not answer in time')
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, left)
        this.waiting = () => { clearTimeout(timer); resolve() }
      })
    }
    return this.queue.shift()
  }

  close() { try { this.ws.close() } catch {} }
}
