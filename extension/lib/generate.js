const SET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!?@#$%&*+='

function pick(bytes, length, out) {
  const limit = 256 - (256 % SET.length)
  for (const b of bytes) {
    if (out.length >= length) break
    if (b < limit) out.push(SET[b % SET.length])
  }
}

export async function generatePassword(backend, length = 24) {
  const out = []
  let source = 'chip'
  try {
    for (let round = 0; round < 6 && out.length < length; round++) pick(await backend.random(96), length, out)
  } catch {
    out.length = 0
  }
  if (out.length < length) {
    source = 'browser'
    out.length = 0
    while (out.length < length) pick(crypto.getRandomValues(new Uint8Array(96)), length, out)
  }
  return { password: out.join(''), source }
}
