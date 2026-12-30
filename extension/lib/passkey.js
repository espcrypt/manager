// Passkeys for websites, as the browser itself makes and uses them, but on the
// espvault (WebAuthn on one side, CTAP on the other).
import { encode, decode } from './cbor.js'
import { b64, unb64, enc, hex, unhex, concat } from './util.js'
import { registrable } from './domain.js'

// Websites use the kind of base64 without + / and =.
export const url64 = (bytes) => b64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
export const unurl64 = (text) => unb64(String(text).replaceAll('-', '+').replaceAll('_', '/'))
export const idOf = (text) => hex(unurl64(text))
export const idFor = (text) => url64(unhex(text))
const LENGTH = 33 // of the ids that an espvault makes
export const isOurs = (id) => unurl64(id).length === LENGTH

// Whether a website may use the passkeys of this name: its own one, or the one
// of the site that it is a part of. What is not sure is for the browser, which
// knows all names under which anybody can have a site.
export function mayUse(rpId, origin) {
  const { protocol, hostname } = new URL(origin)
  const here = hostname === 'localhost' || hostname.endsWith('.localhost')
  if (typeof rpId !== 'string' || !rpId || (protocol !== 'https:' && !here)) return false
  if (/^[\d.]+$/.test(hostname) || hostname.includes(':')) return false
  if (rpId === hostname) return true
  const own = registrable(hostname)
  return hostname.endsWith(`.${rpId}`) && (rpId === own || rpId.endsWith(`.${own}`))
}

// What the website gets to check: that this was for its question, on its page.
async function client(type, challenge, origin) {
  const data = enc.encode(JSON.stringify({ type, challenge: url64(unurl64(challenge)), origin, crossOrigin: false }))
  return { data, hash: new Uint8Array(await crypto.subtle.digest('SHA-256', data)) }
}

const listed = (ids) => ids.map(unurl64).filter((id) => id.length === LENGTH).map((id) => new Map([['id', id], ['type', 'public-key']]))
const must = (uv) => (uv === 'required' ? [['uv', true]] : [])

// What the espvault says when it does not do it. again: somebody can try again.
// native: the browser may be able to do it.
const REFUSED = {
  0x19: { error: { name: 'InvalidStateError', message: 'There is already a passkey for this account on this espvault' } },
  0x26: { native: true }, 0x2b: { native: true }, 0x2c: { native: true }, 0x2e: { native: true }, 0x35: { native: true }, 0x36: { native: true },
  0x27: { again: 'Your espvault got no yes.' }, 0x2f: { again: 'Your espvault got no yes in time.' },
  0x28: { again: 'There is no room for another passkey on this espvault. Delete one in the espcrypt app.' },
}

// send gives a question to the espvault: { ok: its answer }, or one of the above.
async function put(send, kind, question) {
  const reply = await send(concat(Uint8Array.of(kind), encode(question)))
  if (reply[0]) return REFUSED[reply[0]] ?? { again: `The espvault refused it (${reply[0]}).` }
  return { ok: decode(reply.subarray(1)) }
}

export async function make(send, origin, { rpId, rpName, user, challenge, exclude = [], uv, attestation, attachment }) {
  const { data, hash } = await client('webauthn.create', challenge, origin)
  const known = listed(exclude)
  const { ok, ...refused } = await put(send, 1, new Map([
    [1, hash],
    [2, new Map([['id', rpId], ['name', rpName || rpId]])],
    [3, new Map([['id', unurl64(user.id)], ['name', user.name], ['displayName', user.displayName]])],
    [4, [new Map([['alg', -7], ['type', 'public-key']])]],
    ...(known.length ? [[5, known]] : []),
    [7, new Map([['rk', true], ...must(uv)])],
  ]))
  if (!ok) return refused
  const auth = ok.get(2)
  const size = auth[53] << 8 | auth[54]
  const key = decode(auth.subarray(55 + size))
  // A website that wants to know who made it gets the signature with the key
  // itself: an espvault has no certificate of a maker.
  const signed = ['direct', 'indirect', 'enterprise'].includes(attestation)
  return { result: {
    id: url64(auth.subarray(55, 55 + size)), client: url64(data), auth: url64(auth),
    attestation: url64(encode(new Map([['fmt', signed ? ok.get(1) : 'none'], ['attStmt', signed ? ok.get(3) : new Map()], ['authData', auth]]))),
    // The public key as others read it: that it is one of P-256, and the point.
    key: url64(concat(unhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004'), key.get(-2), key.get(-3))),
    attachment: attachment === 'cross-platform' ? attachment : 'platform',
    // It also works as a security key, in a browser without this extension.
    transports: ['internal', 'usb'],
  } }
}

export async function use(send, origin, { rpId, challenge, id, uv }) {
  const { data, hash } = await client('webauthn.get', challenge, origin)
  const { ok, ...refused } = await put(send, 2, new Map([[1, rpId], [2, hash], [3, listed([id])], ...(must(uv).length ? [[5, new Map(must(uv))]] : [])]))
  if (!ok) return refused
  return { result: { id, client: url64(data), auth: url64(ok.get(2)), signature: url64(ok.get(3)), user: ok.get(4)?.get('id') ? url64(ok.get(4).get('id')) : '', attachment: 'platform' } }
}
