const LETTERS = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ'
const NUMBERS = '23456789'
const SYMBOLS = '-_.!?@#$%&*+='

// Every character of the set has the same chance. A password that misses a
// kind of character, which many sites refuse, is thrown away as a whole.
export async function generatePassword(backend, length = 24, { numbers = true, symbols = true } = {}) {
  const set = LETTERS + (numbers ? NUMBERS : '') + (symbols ? SYMBOLS : '')
  const kinds = [/[a-z]/, /[A-Z]/, numbers && /\d/, symbols && /[^a-zA-Z\d]/].filter(Boolean)
  const limit = 256 - (256 % set.length)
  async function make(random) {
    let bytes = []
    for (;;) {
      let out = ''
      while (out.length < length) {
        if (!bytes.length) bytes = [...await random(96)]
        const b = bytes.pop()
        if (b < limit) out += set[b % set.length]
      }
      if (kinds.every((kind) => kind.test(out))) return out
    }
  }
  try {
    return { password: await make(async (size) => {
      const bytes = await backend.random(size)
      if (!bytes?.length) throw new Error('No random bytes')
      return bytes
    }), source: 'chip' }
  } catch {
    return { password: await make((size) => crypto.getRandomValues(new Uint8Array(size))), source: 'browser' }
  }
}
