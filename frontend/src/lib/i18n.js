// The texts of the app in the language of the user. frontend/i18n.js puts t()
// around the texts of the screen while building; tr() is for what comes from
// the app itself in English: errors, progress and notes.

// The name of a language is always in that language.
export const languages = [['en', 'English'], ['nl', 'Nederlands'], ['de', 'Deutsch'], ['fr', 'Français']]

let screen = {}
let words = {}
let patterns = null
let known = new Map()

// load gets the texts before the first page is made. lang: what the app said.
export async function loadLanguage(lang) {
  const load = { nl: () => Promise.all([import('../../i18n/nl.json'), import('../../../internal/i18n/nl.json')]),
    de: () => Promise.all([import('../../i18n/de.json'), import('../../../internal/i18n/de.json')]),
    fr: () => Promise.all([import('../../i18n/fr.json'), import('../../../internal/i18n/fr.json')]) }[lang]
  if (!load) return
  const [a, b] = await load()
  screen = a.default
  words = b.default
  document.documentElement.lang = lang
}

const has = (list, key) => Object.hasOwn(list, key)
const one = (n) => n === 1 || n === '1' || n === '' || n === false || n === null || n === undefined

// {0} is the first argument. {0|vault|vaults} is a word that goes with it: the
// first one for 1, or when there is nothing to add.
function fill(text, args) {
  return text.replace(/\{(\d+)(!)?(?:\|([^|}]*)\|([^}]*))?\}/g, (_, n, again, single, more) => {
    const arg = args[n]
    if (single !== undefined) return one(arg) ? single : more
    return again ? tr(arg) : `${arg ?? ''}`
  })
}

export function t(key, ...args) {
  const text = has(screen, key) ? screen[key] : key
  return args.length ? fill(text, args) : text
}

// {0} in a text of the app stands for any words, {0#} for a number.
const literal = (key) => key.replace(/\{\d+#?\}/g, '')

function prepare() {
  patterns = Object.keys(words).filter((k) => /\{\d+#?\}/.test(k)).sort((a, b) => literal(b).length - literal(a).length).map((key) => {
    const order = []
    const source = key.split(/(\{\d+#?\})/).map((p) => {
      const [, n, number] = p.match(/^\{(\d+)(#)?\}$/) ?? []
      if (n === undefined) return p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      order.push(+n)
      return number ? '([\\d.,]+)' : '(.+?)'
    }).join('')
    return { key, order, rule: new RegExp(`^${source}$`, 's') }
  })
}

// Half a sentence in English is not a name to put in a translated one.
const phrase = /^(the|this|that|a|an|its|your|no) /

function translate(text) {
  if (has(words, text)) return words[text]
  if (has(screen, text)) return screen[text]
  if (!patterns) prepare()
  for (const { key, order, rule } of patterns) {
    const found = text.match(rule)
    if (!found) continue
    const args = []
    order.forEach((n, i) => { args[n] = found[i + 1] })
    if (args.some((a, n) => phrase.test(a) && !words[key].includes(`{${n}!}`))) continue
    return fill(words[key], args)
  }
  // A few texts after each other, or an error with its cause.
  for (const between of [' · ', '. ', ': ', '; ']) {
    const at = text.indexOf(between)
    if (at < 1) continue
    // The dot belongs to the sentence before it.
    const cut = between === '. ' ? at + 1 : at
    const first = text.slice(0, cut), rest = text.slice(at + between.length)
    const a = tr(first), b = tr(rest)
    if (a !== first || b !== rest) return a + between.slice(cut - at) + b
  }
  return text
}

// tr is a text of the app in the language of the user, or that text itself
// when it is not known.
export function tr(text) {
  if (typeof text !== 'string' || !text || !Object.keys(words).length) return text
  let out = known.get(text)
  if (out === undefined) {
    if (known.size > 2000) known = new Map()
    known.set(text, (out = translate(text)))
  }
  return out
}
