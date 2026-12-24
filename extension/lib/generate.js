const LOWER = 'abcdefghijkmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
const NUMBERS = '23456789'
const SYMBOLS = '-_.!?@#$%&*+='

// Every character of the set has the same chance. A password that good refuses
// is thrown away as a whole. The numbers are of the chip, or of the browser
// when it does not answer.
async function draw(backend, set, length, good) {
  const limit = 256 - (256 % set.length)
  async function make(random) {
    let bytes = []
    for (let i = 0; i < 1000; i++) {
      let out = ''
      while (out.length < length) {
        if (!bytes.length) bytes = [...await random(96)]
        const b = bytes.pop()
        if (b < limit) out += set[b % set.length]
      }
      if (good(out, i)) return out
    }
    return ''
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

const holds = (text, kind) => [...text].some((c) => kind.includes(c))

// Many sites refuse a password that misses a kind of character.
export function generatePassword(backend, length = 24, { numbers = true, symbols = true } = {}) {
  const kinds = [LOWER, UPPER, numbers && NUMBERS, symbols && SYMBOLS].filter(Boolean)
  return draw(backend, kinds.join(''), length, (text) => kinds.every((kind) => holds(text, kind)))
}

// ---- for a site with rules of its own

const COMMON = LOWER + UPPER + NUMBERS + '-_.!@#$%*'
const CLASSES = { lower: LOWER, upper: UPPER, digit: NUMBERS, special: '-~!@#$%^&*_+=`|(){}[:;"\'<>,.?]', 'ascii-printable': COMMON, unicode: COMMON }

// passwordrules="minlength: 8; maxlength: 20; required: lower; required: [-!#]"
export function readRules(text) {
  const out = { min: 0, max: 0, row: 0, required: [], allowed: '' }
  for (const part of String(text ?? '').match(/(?:\[[^\]]*\]?\]|[^;[])+/g) ?? []) {
    const [, name, value] = part.match(/^\s*([a-z-]+)\s*:\s*(.+?)\s*$/is) ?? []
    if (!name) continue
    const number = parseInt(value, 10) || 0
    if (/^minlength$/i.test(name)) out.min = Math.max(out.min, number)
    else if (/^maxlength$/i.test(name)) out.max = out.max && number ? Math.min(out.max, number) : out.max || number
    else if (/^max-consecutive$/i.test(name)) out.row = number
    else if (/^(required|allowed)$/i.test(name)) {
      const set = (value.match(/\[[^\]]*\]?\]|[a-z-]+/gi) ?? []).map((one) => (one.startsWith('[') ? one.slice(1, -1) : CLASSES[one.toLowerCase()] ?? '')).join('')
      if (!set) continue
      if (/^required$/i.test(name)) out.required.push(set)
      else out.allowed += set
    }
  }
  return out
}

// What to try when a site says nothing, and then when it refuses one: the
// signs nearly every site takes, none, and shorter.
const TRIES = [{ usual: 20, symbols: '!@#$%*-_' }, { usual: 20, symbols: '' }, { usual: 16, symbols: '!@#$%' }, { usual: 12, symbols: '!@#$' }, { usual: 12, symbols: '' }]

export async function passwordFor(backend, { rules = '', min = 0, max = 0, pattern = '', tries = 0 } = {}) {
  const own = readRules(rules)
  const most = Math.min(...[max, own.max, 128].filter((n) => n > 0))
  const typable = (set) => [...new Set(set)].filter((c) => c > ' ' && c <= '~').join('')
  const asked = own.required.map(typable).filter(Boolean)
  let fits = null
  try { fits = pattern ? new RegExp(`^(?:${pattern})$`, 'u') : null } catch {}
  const row = own.row ? new RegExp(`(.)\\1{${own.row}}`) : null
  let first = ''
  for (let i = 0; i < TRIES.length; i++) {
    const { usual, symbols } = TRIES[(tries + i) % TRIES.length]
    const length = Math.min(Math.max(usual, min, own.min), most)
    const needed = asked.length || own.allowed ? asked : [LOWER, UPPER, NUMBERS, ...(symbols ? [symbols] : [])]
    const { password } = await draw(backend, typable(needed.join('') + own.allowed), length, (text, n) => needed.every((kind) => holds(text, kind)) && !row?.test(text) && (!fits || n > 40 || fits.test(text)))
    if (password.length < 6) throw new Error('The rules of this site leave no safe password')
    if (!fits || fits.test(password)) return password
    first ||= password
  }
  return first // the pattern asks for something else; the site says what
}
