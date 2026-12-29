// The little of CBOR that a passkey needs. A map is a Map: its keys can be numbers.
import { enc, dec } from './util.js'

const head = (kind, n) => (n < 24 ? [kind << 5 | n] : n < 256 ? [kind << 5 | 24, n] : n < 65536 ? [kind << 5 | 25, n >> 8, n & 255] : [kind << 5 | 26, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255])

function bytesOf(value) {
  if (typeof value === 'boolean') return [value ? 0xf5 : 0xf4]
  if (typeof value === 'number') return value < 0 ? head(1, -1 - value) : head(0, value)
  if (typeof value === 'string') { const text = enc.encode(value); return [...head(3, text.length), ...text] }
  if (value instanceof Uint8Array) return [...head(2, value.length), ...value]
  if (Array.isArray(value)) return [...head(4, value.length), ...value.flatMap(bytesOf)]
  if (value instanceof Map) return [...head(5, value.size), ...[...value].flatMap(([key, item]) => [...bytesOf(key), ...bytesOf(item)])]
  throw new Error('This cannot be written')
}
export const encode = (value) => Uint8Array.from(bytesOf(value))

export function decode(data) {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
  let at = 0
  const take = (n) => {
    if (n > data.length - at) throw new Error('The espvault gave an answer that is not complete')
    at += n
    return at - n
  }
  const next = () => {
    const first = data[take(1)]
    const [kind, short] = [first >> 5, first & 31]
    if (kind === 7 && (short === 20 || short === 21)) return short === 21
    const n = short < 24 ? short : short === 24 ? data[take(1)] : short === 25 ? view.getUint16(take(2)) : short === 26 ? view.getUint32(take(4)) : NaN
    if (Number.isNaN(n)) throw new Error('The espvault gave an answer that is not understood')
    if (kind === 0) return n
    if (kind === 1) return -1 - n
    if (kind === 2) { const from = take(n); return data.slice(from, at) }
    if (kind === 3) { const from = take(n); return dec.decode(data.subarray(from, at)) }
    if (kind === 4) return Array.from({ length: n }, next)
    if (kind === 5) { const all = new Map(); for (let i = 0; i < n; i++) { const key = next(); all.set(key, next()) } return all }
    throw new Error('The espvault gave an answer that is not understood')
  }
  return next()
}
