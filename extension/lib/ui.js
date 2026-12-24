import { shared as backend } from './backend.js'
import { icon, brandIcon } from './icons.js'
import { brandFor } from './brands.js'

export function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue
    if (k === 'class') e.className = v
    else if (k === 'value') e.value = v
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v)
    else e.setAttribute(k, v === true ? '' : v)
  }
  e.append(...kids.flat(3).filter((kid) => kid !== null && kid !== undefined && kid !== false))
  return e
}

export const button = (label, attrs = {}, ico) => el('button', { type: 'button', ...attrs, class: `btn ${attrs.class ?? ''}` }, ico ? icon(ico) : null, label ? el('span', {}, label) : null)
export const iconButton = (ico, title, onclick, attrs = {}) => el('button', { type: 'button', title, 'aria-label': title, onclick, ...attrs, class: `icon ${attrs.class ?? ''}` }, icon(ico))
export const spinner = () => el('span', { class: 'spin', role: 'progressbar' })
export const empty = (ico, title, text, ...more) => el('div', { class: 'empty' }, el('span', { class: 'mark big dim' }, icon(ico, 22)), el('p', { class: 'title' }, title), text ? el('p', { class: 'hint' }, text) : null, more)

export function avatar(urls, title, { big = false, fallback = '' } = {}) {
  const brand = brandIcon(brandFor(urls, title), big ? 24 : 17)
  return el('span', { class: `mark${big ? ' big' : ''}${brand ? ' dim' : ''}` }, brand ?? (fallback ? icon(fallback, big ? 22 : 16) : (title.trim()[0] ?? '?').toUpperCase()))
}

let shown = null
export function toast(text, bad = false) {
  shown?.remove()
  const t = shown = el('div', { class: `toast${bad ? ' bad' : ''}`, role: 'status' }, icon(bad ? 'alert' : 'check', 15), el('span', {}, text))
  document.body.append(t)
  setTimeout(() => { t.classList.add('gone'); setTimeout(() => t.remove(), 200) }, bad ? 4500 : 1800)
}

// The app takes what it copied off the clipboard again; the browser cannot.
export async function copy(label, text, id, field) {
  if (id && field && await backend.copy(id, field)) return toast(`${label} copied, for 30 seconds`)
  await navigator.clipboard.writeText(typeof text === 'function' ? await text() : text)
  toast(`${label} copied`)
}

// A question of the browser itself does not fit the panel.
export function confirmed(title, text, yes) {
  return new Promise((resolve) => {
    const d = el('dialog', { class: 'dialog', onclose: () => { resolve(d.returnValue === 'yes'); d.remove() } },
      el('form', { method: 'dialog' }, el('h2', {}, title), el('p', { class: 'hint' }, text),
        el('div', { class: 'actions' }, el('button', { class: 'btn', value: 'no' }, 'Cancel'), el('button', { class: 'btn danger', value: 'yes' }, yes))))
    document.body.append(d)
    d.showModal()
  })
}

// A password with its numbers and other characters easy to tell apart.
export function pretty(text) {
  return (text.match(/\d+|[a-zA-Z]+|[^a-zA-Z\d]+/g) ?? []).map((part) => el('span', { class: /\d/.test(part) ? 'num' : /[a-zA-Z]/.test(part) ? '' : 'sym' }, part))
}

// A password field with an eye to show or hide what is typed.
export function secretInput(attrs = {}) {
  const input = el('input', { class: 'input', type: 'password', autocomplete: 'new-password', spellcheck: 'false', ...attrs })
  const eye = iconButton('eye', 'Show', () => { show(input.type === 'password'); input.focus() }, { tabindex: -1 })
  function show(open) {
    input.type = open ? 'text' : 'password'
    eye.title = open ? 'Hide' : 'Show'
    eye.setAttribute('aria-label', eye.title)
    eye.replaceChildren(icon(open ? 'eyeoff' : 'eye'))
  }
  return { input, show, box: el('span', { class: 'secret' }, input, eye) }
}
