// The app in other languages. The source stays in English: while building,
// every text of the screen that is in the folder i18n goes through t(), so
// "Lock {n} vaults" becomes t("Lock {0} vaults", n). A text that is new and
// not in there yet is shown in English, and listed at the end of the build.
// What the app itself says (errors, notes) is in internal/i18n: see tr().
import fs from 'node:fs'
import path from 'node:path'
import { parse as parseJs } from 'acorn'
import { parse as parseSvelte } from 'svelte/compiler'
import MagicString from 'magic-string'

const LETTERS = /\p{L}{2}/u
// Attributes of an element that somebody reads or hears.
const SPOKEN = new Set(['title', 'aria-label', 'aria-roledescription', 'placeholder', 'alt', 'label'])
const NEVER = new Set(['class', 'style', 'id', 'type', 'name', 'href', 'src', 'role', 'autocomplete', 'for', 'icon', 'tone', 'd'])

const kept = (node) => node && typeof node === 'object'
const squeeze = (text) => text.replace(/\s+/g, ' ')

// scan finds the texts of a file and puts t() around those that want(key, how)
// says yes to. how: 'text' is surely on the screen, 'code' is a string in code,
// 'compare' is a string that something is compared with.
export function scan(code, file, want) {
  const s = new MagicString(code)
  let used = false

  // parts: strings and nodes of expressions, one after the other, that make one
  // text. open and close replace what is around it.
  function message(parts, how, open, close) {
    let key = ''
    let n = 0
    for (const p of parts) key += p.text ?? `{${n++}}`
    if (!LETTERS.test(key.replace(/\{\d+\}/g, '')) || !want(key, how, parts)) return false
    used = true
    let at = parts[0].start
    const put = (from, to, text) => (from === to ? s.appendLeft(from, text) : s.overwrite(from, to, text))
    // What is before the first expression, between two of them, and at the end.
    const spots = parts.filter((p) => p.node)
    let glue = `${open}__t(${JSON.stringify(key)}`
    for (const { node } of spots) {
      put(at, node.start, `${glue}, (`)
      glue = ')'
      at = node.end
    }
    put(at, parts.at(-1).end, `${glue})${close}`)
    return true
  }

  // A label is on the screen, so what it is compared with is translated too.
  function compared(node, parent, field) {
    if (field === 'test') return true
    if (parent?.type !== 'BinaryExpression' || parent.operator === '+') return false
    const other = parent.left === node ? parent.right : parent.left
    return (other.expression ?? other).property?.name !== 'label'
  }

  function walkJs(node, parent, field) {
    if (!kept(node)) return
    if (Array.isArray(node)) { for (const n of node) walkJs(n, parent, field); return }
    if (!node.type) return
    switch (node.type) {
      case 'ImportDeclaration': case 'ExportAllDeclaration': case 'ImportExpression': case 'TaggedTemplateExpression': return
      case 'Literal':
        if (typeof node.value !== 'string') return
        if ((field === 'key' && parent.type === 'Property' && !parent.computed) || (field === 'property' && parent.type === 'MemberExpression') || field === 'source') return
        message([{ text: node.value, start: node.start, end: node.end }], compared(node, parent, field) ? 'compare' : 'code', '', '')
        return
      case 'TemplateLiteral': {
        for (const e of node.expressions) walkJs(e, node, 'expressions')
        const parts = []
        node.quasis.forEach((q, i) => {
          if (q.value.cooked) parts.push({ text: q.value.cooked })
          if (node.expressions[i]) parts.push({ node: node.expressions[i] })
        })
        if (!parts.length) return
        parts[0].start = node.start
        parts.at(-1).end = node.end
        message(parts, 'code', '', '')
        return
      }
    }
    for (const [name, value] of Object.entries(node)) {
      if (name === 'type' || name === 'loc' || name === 'leadingComments' || name === 'trailingComments') continue
      if (kept(value)) walkJs(value, node, name)
    }
  }

  // Text and {expressions} next to each other are one sentence.
  function walkNodes(nodes) {
    let run = []
    const flush = () => {
      if (run.some((n) => n.type === 'Text' && LETTERS.test(n.data))) sentence(run, 'text')
      run = []
    }
    for (const node of nodes) {
      if (node.type === 'Text' || node.type === 'ExpressionTag') {
        if (node.type === 'ExpressionTag') walkJs(node.expression, node, 'expression')
        run.push(node)
        continue
      }
      flush()
      walkNode(node)
    }
    flush()
  }

  // from, to: with the quotes of an attribute, which go.
  function sentence(run, how, from, to) {
    const parts = run.map((n) => (n.type === 'Text' ? { text: squeeze(n.data), start: n.start, end: n.end } : { node: n.expression, start: n.start, end: n.end }))
    const first = parts[0], last = parts.at(-1)
    if (from === undefined) {
      if (first.text !== undefined) { first.start += code.slice(first.start, first.end).match(/^\s*/)[0].length; first.text = first.text.trimStart() }
      if (last.text !== undefined) { last.end -= code.slice(last.start, last.end).match(/\s*$/)[0].length; last.text = last.text.trimEnd() }
    } else { first.start = from; last.end = to }
    message(parts.filter((p) => p.text !== '' || p === first || p === last), how, '{', '}')
  }

  function walkAttribute(a, component) {
    if (a.type !== 'Attribute') {
      if (a.type !== 'ClassDirective' && a.type !== 'StyleDirective') walkJs(a.expression, a, 'expression')
      return
    }
    if (a.value === true || (NEVER.has(a.name) && !(component && a.name === 'name'))) return
    const values = Array.isArray(a.value) ? a.value : [a.value]
    for (const v of values) if (v.type === 'ExpressionTag') walkJs(v.expression, v, 'expression')
    if (!values.some((v) => v.type === 'Text') || !(component || SPOKEN.has(a.name))) return
    const quoted = /["']/.test(code[values[0].start - 1])
    sentence(values, component && !SPOKEN.has(a.name) ? 'code' : 'text', values[0].start - (quoted ? 1 : 0), values.at(-1).end + (quoted ? 1 : 0))
  }

  function walkNode(node) {
    if (!kept(node) || node.type === 'Comment') return
    if (node.type === 'StyleSheet' || node.name === 'style' || node.name === 'script') return
    for (const a of node.attributes ?? []) walkAttribute(a, node.type === 'Component' || node.type === 'SvelteComponent')
    for (const [name, value] of Object.entries(node)) {
      if (name === 'attributes' || !kept(value)) continue
      if (value.type === 'Fragment') walkNodes(value.nodes)
      else if (value.type) walkJs(value, node, name)
      else if (Array.isArray(value) && value[0]?.type) walkJs(value, node, name)
    }
  }

  const line = `import { t as __t } from ${JSON.stringify(path.join(import.meta.dirname, 'src/lib/i18n.js').replaceAll('\\', '/'))};`
  if (file.endsWith('.svelte')) {
    const tree = parseSvelte(code, { modern: true })
    for (const script of [tree.module, tree.instance]) if (script) walkJs(script.content.body, script, 'body')
    walkNodes(tree.fragment.nodes)
    if (used) {
      const script = tree.module ?? tree.instance
      if (script) s.appendRight(script.content.start, line)
      else s.prepend(`<script>${line}</script>\n`)
    }
  } else {
    walkJs(parseJs(code, { ecmaVersion: 'latest', sourceType: 'module' }).body, null, 'body')
    if (used) s.prepend(line)
  }
  return used ? s : null
}

// A single small word in code is nearly always a name for the app itself. When
// it is not, the code says so with tr('word').
const aName = (key, how) => how === 'compare' || (how === 'code' && /^[a-z]+$/.test(key))

// Names, commands and pictures: the same in every language.
const SAME = /^(M[\d.]|-----BEGIN|\.c[er][rt]|chrome:|github\.com|nas\.local|example\.com|root$|sudo|ssh-|git |gocryptfs |export |tcp:|-device|footer button|SHA|Ed25519|ECDSA|Mac$|ms$)|^ (\(CA\)|· SSH|MB\/s)$/

// Whether a string in code looks like something to read. Only for the list of
// what is missing: what is in the folder i18n is translated in any case.
export const looksRead = (key, how) => {
  const text = key.replace(/\{\d+\}/g, '').trim()
  return !SAME.test(key) && (how === 'text' || (/^[\p{Lu}“…(·]/u.test(text) && !/^[A-Z\d_+-]+$/.test(text) && !/^[A-Z][A-Za-z]*[a-z][A-Z]/.test(text)) || (/\p{L}+ \p{L}+/u.test(text) && !/^[a-z\d:[\]./_%-]+( [a-z\d:[\]./_%-]*[-:[/][a-z\d:[\]./_%-]*)+$/.test(text)))
}

const FOLDER = path.join(import.meta.dirname, 'i18n')

export function i18n() {
  const languages = ['nl', 'de', 'fr']
  let words
  let missing
  return {
    name: 'espcrypt-i18n',
    enforce: 'pre',
    buildStart() {
      words = Object.fromEntries(languages.map((l) => [l, JSON.parse(fs.readFileSync(path.join(FOLDER, `${l}.json`), 'utf8'))]))
      missing = new Map()
      for (const l of languages) this.addWatchFile(path.join(FOLDER, `${l}.json`))
    },
    transform(code, id) {
      const file = id.split('?')[0].replaceAll('\\', '/')
      if (id.includes('?') || !/\/frontend\/src\/.*\.(svelte|js)$/.test(file) || /\/(i18n|brands|scanCodes|typeText)\.js$/.test(file)) return null
      // The words of a job are compared with those of the app; Jobs.svelte
      // translates them.
      const later = file.endsWith('/jobs.svelte.js')
      const s = scan(code, file, (key, how) => {
        if (aName(key, how)) return false
        const known = languages.filter((l) => key in words[l])
        if (known.length < languages.length && (known.length || looksRead(key, how))) missing.set(key, path.basename(file))
        return !later && (known.length > 0 || how === 'text')
      })
      return s && { code: s.toString(), map: s.generateMap({ hires: true }) }
    },
    buildEnd() {
      if (missing.size) this.warn(`${missing.size} texts without a translation in frontend/i18n:\n${[...missing].map(([key, file]) => `  ${file}: ${key}`).join('\n')}`)
    },
  }
}
