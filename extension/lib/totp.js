const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }

export function base32(text) {
  const clean = text.toUpperCase().replace(/[\s=-]/g, '')
  let bits = 0
  let value = 0
  const out = []
  for (const ch of clean) {
    const v = ALPHABET.indexOf(ch)
    if (v < 0) throw new Error('This 2FA key is not valid')
    value = (value << 5) | v
    bits += 5
    if (bits >= 8) { out.push((value >> (bits - 8)) & 0xff); bits -= 8 }
  }
  return Uint8Array.from(out)
}

// readTotp takes what a site gives for 2FA: the key, or a whole otpauth link.
export function readTotp(text, old = null) {
  text = text.trim()
  if (!text) return null
  // What was there already stays as it is, also when it is unusual.
  if (old && text === old.secret) return old
  let totp = { ...(old ?? {}), secret: text }
  if (/^otpauth:/i.test(text)) {
    let link
    try { link = new URL(text) } catch { throw new Error('This 2FA link is not valid') }
    if (!/^otpauth:\/\/totp\//i.test(text)) throw new Error('Only codes that change with the time work here')
    const q = link.searchParams
    totp = { secret: q.get('secret') ?? '', algorithm: (q.get('algorithm') ?? 'SHA1').toUpperCase().replace('-', ''), digits: Number(q.get('digits')) || 6, period: Number(q.get('period')) || 30 }
  }
  totp.secret = totp.secret.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '')
  if (base32(totp.secret).length < 5) throw new Error('This 2FA key is too short')
  return totp
}

export async function code(totp, now = Date.now()) {
  const period = totp.period || 30
  const digits = totp.digits || 6
  const counter = Math.floor(now / 1000 / period)
  const message = new Uint8Array(8)
  new DataView(message.buffer).setBigUint64(0, BigInt(counter))
  const key = await crypto.subtle.importKey('raw', base32(totp.secret), { name: 'HMAC', hash: HASHES[totp.algorithm] ?? 'SHA-1' }, false, ['sign'])
  const sum = new Uint8Array(await crypto.subtle.sign('HMAC', key, message))
  const offset = sum[sum.length - 1] & 0x0f
  const n = new DataView(sum.buffer).getUint32(offset) & 0x7fffffff
  return {
    code: String(n % 10 ** digits).padStart(digits, '0'),
    remaining: period - (Math.floor(now / 1000) % period),
    period,
  }
}
