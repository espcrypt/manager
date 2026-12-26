import { enc, dec } from './util.js'

const MAGIC = [0x45, 0x50, 0x57, 1]
const EPOCH = 1735689600
const MAX_STRING = 4096 // bytes
const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512']
const HAS = { title: 1, username: 2, email: 4, password: 8, notes: 16, folder: 32, urls: 64, totp: 128, fields: 256 }

export function emptyDb() {
  return { nextId: 0, accounts: [] }
}

function varint(out, value) {
  let v = value
  while (v >= 0x80) {
    out.push((v % 0x80) | 0x80)
    v = Math.floor(v / 0x80)
  }
  out.push(v)
}

class Reader {
  constructor(data, pos) { this.data = data; this.pos = pos }
  fail() { throw new Error('The password store is damaged') }
  varint() {
    let value = 0
    let scale = 1
    for (let i = 0; ; i++) {
      if (this.pos >= this.data.length || i > 5) this.fail()
      const b = this.data[this.pos++]
      value += (b & 0x7f) * scale
      if (b < 0x80) return value
      scale *= 0x80
    }
  }
  byte() { if (this.pos >= this.data.length) this.fail(); return this.data[this.pos++] }
  take(n) { if (n < 0 || this.pos + n > this.data.length) this.fail(); const part = this.data.subarray(this.pos, this.pos + n); this.pos += n; return part }
}

function canonicalOrder(lengths) {
  const symbols = []
  for (let s = 0; s < 256; s++) if (lengths[s] > 0) symbols.push(s)
  return symbols.sort((a, b) => lengths[a] - lengths[b] || a - b)
}

function huffmanLengths(freq) {
  const lengths = new Array(256).fill(0)
  let nodes = []
  let order = 0
  for (let s = 0; s < 256; s++) if (freq[s] > 0) nodes.push({ weight: freq[s], order: order++, symbol: s })
  if (nodes.length === 1) { lengths[nodes[0].symbol] = 1; return lengths }
  while (nodes.length > 1) {
    nodes.sort((a, b) => a.weight - b.weight || a.order - b.order)
    const [a, b] = nodes.splice(0, 2)
    nodes.push({ weight: a.weight + b.weight, order: order++, symbol: -1, left: a, right: b })
  }
  const walk = (node, depth) => {
    if (!node.left) { lengths[node.symbol] = depth; return }
    walk(node.left, depth + 1)
    walk(node.right, depth + 1)
  }
  walk(nodes[0], 0)
  return lengths
}

function canonicalCodes(lengths) {
  const codes = new Array(256).fill('')
  let code = 0n
  let prev = 0
  canonicalOrder(lengths).forEach((s, i) => {
    if (i > 0) code = (code + 1n) << BigInt(lengths[s] - prev)
    prev = lengths[s]
    codes[s] = code.toString(2).padStart(lengths[s], '0')
  })
  return codes
}

function clean(s) {
  s = String(s ?? '').replaceAll('\0', ' ')
  if (s.length * 3 <= MAX_STRING) return s
  const bytes = enc.encode(s)
  if (bytes.length <= MAX_STRING) return s
  let end = MAX_STRING
  while ((bytes[end] & 0xc0) === 0x80) end--
  return dec.decode(bytes.subarray(0, end))
}

export function normalize(a) {
  const out = {
    id: a.id | 0, title: clean(a.title), username: clean(a.username), email: clean(a.email), password: clean(a.password),
    notes: clean(a.notes), folder: clean(a.folder), updated: a.updated || 0,
    urls: (a.urls ?? []).map((u) => clean(String(u).trim())).filter(Boolean),
    fields: (a.fields ?? []).map((f) => ({ name: clean(f.name), value: clean(f.value) })).filter((f) => f.name || f.value),
    totp: null,
  }
  if (a.totp?.secret) {
    const secret = clean(a.totp.secret.toUpperCase().replace(/\s+/g, ''))
    if (secret) {
      const algorithm = ALGORITHMS.includes((a.totp.algorithm ?? '').toUpperCase()) ? a.totp.algorithm.toUpperCase() : 'SHA1'
      const digits = a.totp.digits >= 6 && a.totp.digits <= 8 ? a.totp.digits : 6
      const period = a.totp.period > 0 && a.totp.period <= 3600 ? a.totp.period : 30
      out.totp = { secret, algorithm, digits, period }
    }
  }
  return out
}

export function encode(db) {
  const accounts = db.accounts.map(normalize)
  const count = new Map()
  const first = new Map()
  let order = 0
  const see = (s) => {
    if (!first.has(s)) first.set(s, order++)
    count.set(s, (count.get(s) ?? 0) + 1)
  }
  for (const a of accounts) {
    for (const s of [a.title, a.username, a.email, a.password, a.notes, a.folder]) if (s) see(s)
    a.urls.forEach(see)
    if (a.totp) see(a.totp.secret)
    // Also when it is empty: a field has no flag that says so.
    for (const f of a.fields) { see(f.name); see(f.value) }
  }
  const table = [...count.keys()].sort((x, y) => count.get(y) - count.get(x) || first.get(x) - first.get(y))
  const index = new Map(table.map((s, i) => [s, i]))
  const out = [...MAGIC]
  varint(out, db.nextId)
  varint(out, table.length)
  if (table.length) {
    const stream = []
    for (const s of table) { stream.push(...enc.encode(s)); stream.push(0) }
    const freq = new Array(256).fill(0)
    for (const b of stream) freq[b]++
    const lengths = huffmanLengths(freq)
    const codes = canonicalCodes(lengths)
    const used = lengths.filter((l) => l > 0).length
    varint(out, used)
    lengths.forEach((l, sym) => { if (l > 0) out.push(sym, l) })
    const payload = []
    let cur = 0
    let bits = 0
    for (const b of stream) {
      const code = codes[b]
      for (let i = 0; i < code.length; i++) {
        cur = (cur << 1) | (code.charCodeAt(i) & 1)
        if (++bits === 8) { payload.push(cur); cur = 0; bits = 0 }
      }
    }
    if (bits > 0) payload.push((cur << (8 - bits)) & 0xff)
    varint(out, payload.length)
    for (let i = 0; i < payload.length; i += 8192) out.push(...payload.slice(i, i + 8192))
  }
  varint(out, accounts.length)
  for (const a of accounts) {
    varint(out, a.id)
    varint(out, Math.max(0, a.updated - EPOCH))
    let flags = 0
    if (a.title) flags |= HAS.title
    if (a.username) flags |= HAS.username
    if (a.email) flags |= HAS.email
    if (a.password) flags |= HAS.password
    if (a.notes) flags |= HAS.notes
    if (a.folder) flags |= HAS.folder
    if (a.urls.length) flags |= HAS.urls
    if (a.totp) flags |= HAS.totp
    if (a.fields.length) flags |= HAS.fields
    varint(out, flags)
    for (const [flag, value] of [[HAS.title, a.title], [HAS.username, a.username], [HAS.email, a.email], [HAS.password, a.password], [HAS.notes, a.notes], [HAS.folder, a.folder]]) {
      if (flags & flag) varint(out, index.get(value))
    }
    if (flags & HAS.urls) { varint(out, a.urls.length); a.urls.forEach((u) => varint(out, index.get(u))) }
    if (flags & HAS.totp) {
      varint(out, index.get(a.totp.secret))
      out.push(ALGORITHMS.indexOf(a.totp.algorithm) | ((a.totp.digits - 6) << 2))
      varint(out, a.totp.period)
    }
    if (flags & HAS.fields) { varint(out, a.fields.length); for (const f of a.fields) { varint(out, index.get(f.name)); varint(out, index.get(f.value)) } }
  }
  if (out.length > 160 * 1024) throw new Error('The password store is too large for the encrypted storage of the espvault')
  return Uint8Array.from(out)
}

export function decode(data) {
  if (!data.length) return emptyDb()
  if (!MAGIC.every((b, i) => data[i] === b)) throw new Error('This is not an espvault password store, or it was made by a newer version')
  const r = new Reader(data, MAGIC.length)
  const db = { nextId: r.varint(), accounts: [] }
  const strings = r.varint()
  let table = []
  if (strings > 0) {
    const used = r.varint()
    const lengths = new Array(256).fill(0)
    for (let i = 0; i < used; i++) { const sym = r.byte(); lengths[sym] = r.byte() }
    const payload = r.take(r.varint())
    const symbols = canonicalOrder(lengths)
    const maxLen = Math.max(...symbols.map((s) => lengths[s]))
    if (maxLen >= 48) r.fail()
    const first = new Array(maxLen + 2).fill(0)
    const countAt = new Array(maxLen + 2).fill(0)
    const offset = new Array(maxLen + 2).fill(0)
    for (const s of symbols) countAt[lengths[s]]++
    let code = 0
    let idx = 0
    for (let l = 1; l <= maxLen; l++) { code *= 2; first[l] = code; offset[l] = idx; code += countAt[l]; idx += countAt[l] }
    let current = []
    let ends = 0
    let value = 0
    let length = 0
    outer: for (const b of payload) {
      for (let bit = 7; bit >= 0; bit--) {
        value = value * 2 + ((b >> bit) & 1)
        length++
        if (length > maxLen) r.fail()
        if (countAt[length] > 0 && value >= first[length] && value < first[length] + countAt[length]) {
          const sym = symbols[offset[length] + (value - first[length])]
          value = 0
          length = 0
          if (sym === 0) {
            table.push(dec.decode(Uint8Array.from(current)))
            current = []
            if (++ends === strings) break outer
          } else current.push(sym)
        }
      }
    }
    if (ends !== strings) r.fail()
  }
  const str = () => { const i = r.varint(); if (i >= table.length) r.fail(); return table[i] }
  const n = r.varint()
  for (let i = 0; i < n; i++) {
    const a = { id: r.varint(), updated: r.varint() + EPOCH, title: '', username: '', email: '', password: '', notes: '', folder: '', urls: [], totp: null, fields: [] }
    const flags = r.varint()
    if (flags & HAS.title) a.title = str()
    if (flags & HAS.username) a.username = str()
    if (flags & HAS.email) a.email = str()
    if (flags & HAS.password) a.password = str()
    if (flags & HAS.notes) a.notes = str()
    if (flags & HAS.folder) a.folder = str()
    if (flags & HAS.urls) for (let c = r.varint(); c > 0; c--) a.urls.push(str())
    if (flags & HAS.totp) {
      const secret = str()
      const params = r.byte()
      if ((params & 3) >= ALGORITHMS.length) r.fail()
      a.totp = { secret, algorithm: ALGORITHMS[params & 3], digits: ((params >> 2) & 3) + 6, period: r.varint() }
    }
    if (flags & HAS.fields) for (let c = r.varint(); c > 0; c--) { const name = str(); a.fields.push({ name, value: str() }) }
    db.accounts.push(a)
  }
  return db
}

export function addAccount(db, account, now = Math.floor(Date.now() / 1000)) {
  const a = normalize(account)
  if (a.id) {
    const i = db.accounts.findIndex((x) => x.id === a.id)
    if (i < 0) throw new Error('Account not found')
    a.updated = now
    db.accounts[i] = a
    return a.id
  }
  a.id = ++db.nextId
  a.updated = now
  db.accounts.push(a)
  return a.id
}

export function removeAccount(db, id) {
  const i = db.accounts.findIndex((x) => x.id === id)
  if (i < 0) throw new Error('Account not found')
  db.accounts.splice(i, 1)
}
