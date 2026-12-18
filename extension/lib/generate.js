const WORDS = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const SYMBOLS = '-_.!?@#$%&*+='

function pick(bytes, length, set, out) {
  const limit = 256 - (256 % set.length)
  for (const b of bytes) {
    if (out.length >= length) break
    if (b < limit) out.push(set[b % set.length])
  }
}

export async function generatePassword(backend, length = 24, options = {}) {
  const set = WORDS + (options.symbols === false ? '' : SYMBOLS)
  const out = []
  let source = 'chip'
  try {
    for (let round = 0; round < 8 && out.length < length; round++) pick(await backend.random(96), length, set, out)
  } catch {
    out.length = 0
  }
  if (out.length < length) {
    source = 'browser'
    out.length = 0
    while (out.length < length) pick(crypto.getRandomValues(new Uint8Array(96)), length, set, out)
  }
  return { password: out.join(''), source }
}
