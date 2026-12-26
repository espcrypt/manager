// Shows the pages that espcrypt draws, and tells it what the user does.
'use strict'
const token = localStorage.getItem('espcrypt-web') ?? ''
if (location.hash.startsWith('#key=')) history.replaceState(null, '', location.pathname)
const $ = (id) => document.getElementById(id)
const canvas = $('pages')
const keys = $('keys')
const mac = /Mac|iPhone|iPad/.test(navigator.userAgent)

let words = {}
const say = (text, ...with_) => with_.reduce((s, v, i) => s.replace(`{${i}}`, v), words[text] ?? text)

// ---- requests

const leave = () => { localStorage.removeItem('espcrypt-web'); location.replace('/login') }

async function ask(path, options = {}) {
  let r
  try {
    r = await fetch('/api/' + path, { ...options, headers: { 'X-Espcrypt': token } })
  } catch {
    throw new Error(say('espcrypt does not answer; trying again'))
  }
  if (r.status === 401) { leave(); throw new Error('') }
  if (!r.ok) throw new Error((await r.text()).trim() || r.statusText)
  return r
}

async function upload(file) {
  const r = await ask('upload?name=' + encodeURIComponent(file.name), { method: 'POST', body: file })
  return (await r.json()).path
}

async function download({ id, name }) {
  const blob = await (await ask('download?id=' + encodeURIComponent(id))).blob()
  const url = URL.createObjectURL(blob)
  Object.assign(document.createElement('a'), { href: url, download: name }).click()
  setTimeout(() => URL.revokeObjectURL(url), 60000)
}

const states = { lost: '', sending: '' }
function state(what, text) {
  states[what] = text
  $('state').textContent = states.lost || states.sending
  $('state').hidden = !(states.lost || states.sending)
}

// ---- drawing

const gl = canvas.getContext('webgl2', { alpha: false, antialias: false, depth: false, stencil: false, powerPreference: 'low-power' })
let program, room
let textures = new Map()
let pieces = []

function start() {
  const make = (kind, text) => {
    const s = gl.createShader(kind)
    gl.shaderSource(s, '#version 300 es\nprecision highp float;\n' + text)
    gl.compileShader(s)
    return s
  }
  program = gl.createProgram()
  gl.attachShader(program, make(gl.VERTEX_SHADER, `
    uniform vec2 room;
    layout(location = 0) in vec2 at;
    layout(location = 1) in vec2 from;
    layout(location = 2) in vec4 color;
    out vec2 uv;
    out vec4 tint;
    void main() {
      gl_Position = vec4(2.0 * at.x / room.x - 1.0, 1.0 - 2.0 * at.y / room.y, 0.0, 1.0);
      uv = from;
      tint = color;
    }`))
  gl.attachShader(program, make(gl.FRAGMENT_SHADER, `
    uniform sampler2D image;
    in vec2 uv;
    in vec4 tint;
    out vec4 color;
    void main() { color = tint * texture(image, uv); }`))
  gl.linkProgram(program)
  gl.useProgram(program)
  room = gl.getUniformLocation(program, 'room')
  gl.enable(gl.BLEND)
  gl.enable(gl.SCISSOR_TEST)
  gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA)
  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1)
  textures = new Map()
  pieces = []
}

// Numbers are short when they are near zero; see scene.rs.
class Reader {
  constructor(b) { this.b = b; this.at = 0 }
  byte() { return this.b[this.at++] }
  num() {
    let n = 0, by = 1, c
    do { c = this.b[this.at++]; n += (c & 0x7f) * by; by *= 128 } while (c & 0x80)
    return n
  }
  step() { const n = this.num(); return n % 2 ? -(n + 1) / 2 : n / 2 }
}

function mesh(r) {
  const count = r.num()
  const n = r.num()
  const raw = new ArrayBuffer(count * 20)
  const spots = new Float32Array(raw)
  const colors = new Uint8Array(raw)
  let x = 0, y = 0
  for (let i = 0; i < count; i++) { spots[i * 5] = (x += r.step()) / 32; spots[i * 5 + 1] = (y += r.step()) / 32 }
  x = y = 0
  for (let i = 0; i < count; i++) { spots[i * 5 + 2] = (x += r.step()) / 65536; spots[i * 5 + 3] = (y += r.step()) / 65536 }
  for (let i = 0; i < count;) {
    const end = i + r.num()
    const c = [r.byte(), r.byte(), r.byte(), r.byte()]
    for (; i < end; i++) colors.set(c, i * 20 + 16)
  }
  const list = new Uint32Array(n)
  for (let i = 0, v = 0; i < n; i++) list[i] = v += r.step()

  const m = { n, all: gl.createVertexArray(), a: gl.createBuffer(), b: gl.createBuffer() }
  gl.bindVertexArray(m.all)
  gl.bindBuffer(gl.ARRAY_BUFFER, m.a)
  gl.bufferData(gl.ARRAY_BUFFER, raw, gl.STATIC_DRAW)
  gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, m.b)
  gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, list, gl.STATIC_DRAW)
  for (let i = 0; i < 3; i++) gl.enableVertexAttribArray(i)
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 20, 0)
  gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 20, 8)
  gl.vertexAttribPointer(2, 4, gl.UNSIGNED_BYTE, true, 20, 16)
  gl.bindVertexArray(null)
  return m
}

function points(r) {
  const id = r.num()
  const how = r.byte()
  const [x0, y0, x1, y1] = [r.num(), r.num(), r.num(), r.num()]
  const each = r.byte()
  const [w, h] = [x1 - x0, y1 - y0]
  const from = r.b.subarray(r.at, r.at += w * h * each)
  let data = from
  if (each !== 4) {
    data = new Uint8Array(w * h * 4)
    const to = new Uint32Array(data.buffer)
    if (each === 1) for (let i = 0; i < to.length; i++) to[i] = from[i] * 0x01010101
    else for (let i = 0, f = 0; i < to.length; i++, f += 3) to[i] = from[f] | from[f + 1] << 8 | from[f + 2] << 16 | 0xff000000
  }
  if (how & 1) {
    gl.deleteTexture(textures.get(id))
    textures.set(id, gl.createTexture())
  }
  gl.bindTexture(gl.TEXTURE_2D, textures.get(id))
  if (!(how & 1)) return gl.texSubImage2D(gl.TEXTURE_2D, 0, x0, y0, w, h, gl.RGBA, gl.UNSIGNED_BYTE, data)
  const smooth = how & 2 ? gl.LINEAR : gl.NEAREST
  const wrap = how & 4 ? gl.REPEAT : how & 8 ? gl.MIRRORED_REPEAT : gl.CLAMP_TO_EDGE
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, smooth)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, smooth)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, wrap)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, wrap)
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, data)
}

function take(bytes) {
  const r = new Reader(bytes)
  const [w, h] = [r.num(), r.num()]
  for (let n = r.num(); n > 0; n--) {
    const id = r.num()
    gl.deleteTexture(textures.get(id))
    textures.delete(id)
  }
  for (let n = r.num(); n > 0; n--) points(r)
  const now = []
  const used = new Set()
  for (let n = r.num(); n > 0; n--) {
    const clip = [r.num(), r.num(), r.num(), r.num()]
    const texture = r.num()
    const old = r.num()
    const m = old ? pieces[old - 1].m : mesh(r)
    used.add(m)
    now.push({ clip, texture, m })
  }
  for (const { m } of pieces) {
    if (used.has(m)) continue
    used.add(m)
    gl.deleteVertexArray(m.all)
    gl.deleteBuffer(m.a)
    gl.deleteBuffer(m.b)
  }
  pieces = now
  if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h }
  draw()
}

function draw() {
  const { width: w, height: h } = canvas
  gl.viewport(0, 0, w, h)
  gl.scissor(0, 0, w, h)
  gl.clearColor(0x13 / 255, 0x13 / 255, 0x18 / 255, 1)
  gl.clear(gl.COLOR_BUFFER_BIT)
  gl.uniform2f(room, w, h)
  for (const { clip, texture, m } of pieces) {
    gl.scissor(clip[0], h - clip[3], clip[2] - clip[0], clip[3] - clip[1])
    gl.bindTexture(gl.TEXTURE_2D, textures.get(texture) ?? null)
    gl.bindVertexArray(m.all)
    gl.drawElements(gl.TRIANGLES, m.n, gl.UNSIGNED_INT, 0)
  }
  gl.bindVertexArray(null)
}

canvas.addEventListener('webglcontextlost', (e) => e.preventDefault())
// Everything that was there is gone: get it again.
canvas.addEventListener('webglcontextrestored', () => { start(); socket?.close() })

// ---- the connection

let socket = null
let machine = false
const send = (...m) => { if (socket?.readyState === 1) socket.send(JSON.stringify(m)) }

function size() {
  send('size', innerWidth, innerHeight, devicePixelRatio, navigator.language)
}

function connect() {
  let drawn = 0
  const s = new WebSocket(location.origin.replace(/^http/, 'ws') + '/socket', ['espcrypt', token])
  s.binaryType = 'arraybuffer'
  s.onopen = () => {
    socket = s
    start()
    // What was asked before is asked again when it still counts.
    dialogs.clear()
    show()
    state('lost', '')
    size()
    send('full', !!document.fullscreenElement)
    send('focus', document.hasFocus())
    send('seen', !document.hidden)
  }
  s.onmessage = ({ data }) => {
    if (typeof data === 'string') return note(JSON.parse(data))
    // The next picture comes when this one is on the screen.
    requestAnimationFrame(() => {
      if (socket !== s) return
      take(new Uint8Array(data))
      send('drawn', ++drawn)
    })
  }
  s.onclose = async () => {
    socket = null
    state('lost', say('espcrypt does not answer; trying again'))
    // A browser does not say why; a question that means nothing does.
    try { await ask('folder') } catch {}
    setTimeout(connect, 1500)
  }
}

function note(m) {
  if (m.words) {
    words = m.words
    document.documentElement.lang = m.language
    show()
  }
  if (m.cursor) canvas.style.cursor = m.cursor
  if ('typing' in m) typing(m.typing)
  if ('machine' in m) { machine = m.machine; lock() }
  if ('full' in m) full(m.full)
  if (m.clipboard) navigator.clipboard.readText().catch(() => '').then((t) => send('clipboard', t))
  if (m.open && /^https?:\/\//i.test(m.open)) window.open(m.open, '_blank', 'noopener,noreferrer')
  if (m.copy) { copy = m.copy; flush() }
  if (m.download) download(m.download).catch((e) => trouble(e.message))
  if (m.dialog) { dialogs.set(m.dialog.id, m.dialog); show() }
  if (m.answered) { dialogs.delete(m.answered); show() }
}

let troubles
function trouble(text) {
  state('sending', text)
  clearTimeout(troubles)
  troubles = setTimeout(() => state('sending', ''), 6000)
}

addEventListener('resize', size)
document.addEventListener('visibilitychange', () => send('seen', !document.hidden))
// Another screen can have other pixels.
const dots = () => matchMedia(`(resolution: ${devicePixelRatio}dppx)`).addEventListener('change', () => { size(); dots() }, { once: true })
dots()

// ---- full screen

async function full(on) {
  try {
    if (on) await document.documentElement.requestFullscreen()
    else if (document.fullscreenElement) await document.exitFullscreen()
  } catch {}
}
// Chrome and Edge can give a page in full screen the keys of the system.
function lock() {
  const k = navigator.keyboard
  if (machine && document.fullscreenElement) k?.lock?.().catch(() => {})
  else k?.unlock?.()
}
document.addEventListener('fullscreenchange', () => { send('full', !!document.fullscreenElement); lock() })

// ---- clipboard

// A browser only lets the page in front write to it, so what comes at another
// moment waits for that.
let copy = null
async function flush() {
  if (!copy || !document.hasFocus()) return
  const mine = copy
  const { text, old } = copy
  try {
    if (!text) {
      // Clearing: only what we put there, when the browser lets us look.
      const may = await navigator.permissions?.query({ name: 'clipboard-read' }).catch(() => null)
      if (may?.state === 'granted' && (await navigator.clipboard.readText()) !== old) { if (copy === mine) copy = null; return }
    }
    await navigator.clipboard.writeText(text)
    if (copy === mine) copy = null
  } catch {
    // Not allowed now: at the next click.
  }
}
for (const e of ['focus', 'click', 'keydown']) addEventListener(e, flush, true)

// ---- the mouse and fingers

const mods = (e) => e.altKey | e.ctrlKey << 1 | e.shiftKey << 2 | e.metaKey << 3 | mac << 4
const fingers = []
let moved = null
function move() {
  if (moved) send('move', ...moved)
  moved = null
}
canvas.addEventListener('pointermove', (e) => {
  if (e.pointerType === 'touch') return finger(e, 'move')
  // Once for every picture is enough.
  if (!moved) requestAnimationFrame(move)
  moved = [e.clientX, e.clientY]
})
function finger(e, what) {
  if (what === 'start') fingers.push(e.pointerId)
  const i = fingers.indexOf(e.pointerId)
  if (i < 0) return
  send('touch', e.pointerId, what, e.clientX, e.clientY, i === 0)
  if (what === 'end' || what === 'cancel') fingers.splice(i, 1)
}
function press(e, down) {
  if (e.pointerType === 'touch') return finger(e, down ? 'start' : 'end')
  move()
  send('button', e.clientX, e.clientY, e.button, down, mods(e))
}
canvas.addEventListener('pointerdown', (e) => {
  e.preventDefault()
  // Also when it is let go outside the window.
  canvas.setPointerCapture(e.pointerId)
  press(e, true)
  if (e.pointerType !== 'touch') keys.focus({ preventScroll: true })
})
canvas.addEventListener('pointerup', (e) => {
  press(e, false)
  // A phone shows its keyboard only during a touch.
  if (e.pointerType === 'touch') setTimeout(() => (typed ? keys.focus({ preventScroll: true }) : keys.blur()), 120)
})
// With one button down the others only come as this.
canvas.addEventListener('pointermove', (e) => {
  if (e.pointerType === 'touch' || e.button < 0) return
  press(e, !!(e.buttons & [1, 4, 2, 8, 16][e.button]))
})
canvas.addEventListener('pointercancel', (e) => finger(e, 'cancel'))
canvas.addEventListener('pointerleave', (e) => { if (e.pointerType !== 'touch') { move(); send('gone') } })
canvas.addEventListener('contextmenu', (e) => e.preventDefault())
canvas.addEventListener('mousedown', (e) => e.preventDefault())
canvas.addEventListener('wheel', (e) => {
  // That is the zoom of the browser.
  if (e.ctrlKey && !machine) return
  e.preventDefault()
  const turned = e.shiftKey && !e.deltaX
  send('wheel', e.deltaMode, turned ? e.deltaY : e.deltaX, turned ? 0 : e.deltaY, mods(e))
}, { passive: false })

// ---- the keyboard

let typed = null
let composing = false
// Where the text is, so that the window of an input method comes there.
function typing(at) {
  typed = at
  if (at) Object.assign(keys.style, { left: at[0] + 'px', top: at[1] + 'px', height: Math.max(at[3], 12) + 'px' })
}
const ours = (e) => {
  const command = mac ? e.metaKey : e.ctrlKey
  if (machine) return true
  // These stay with the browser.
  if (/^F(5|11|12)$/.test(e.key)) return false
  if (command && !e.altKey && (/^[rtnwq0+=-]$/i.test(e.key) || (e.shiftKey && /^[ij]$/i.test(e.key)))) return false
  return true
}
keys.addEventListener('keydown', (e) => {
  if (e.isComposing || composing || e.keyCode === 229 || !ours(e)) return
  const command = mac ? e.metaKey : e.ctrlKey
  const written = e.key.length === 1 && (e.getModifierState('AltGraph') || (!e.ctrlKey && !e.metaKey))
  if (!machine && command && !e.altKey) {
    const k = e.key.toLowerCase()
    // Pasting comes as an event of its own.
    if (k === 'v') return
    if (k === 'c' || k === 'x') { e.preventDefault(); return send(k === 'c' ? 'copy' : 'cut') }
  }
  if (!written || machine) e.preventDefault()
  // With AltGr it is a letter, not something to do.
  send('key', e.key, e.code, true, e.getModifierState('AltGraph') ? 0 : mods(e))
})
keys.addEventListener('keyup', (e) => {
  if (e.isComposing || composing || !ours(e)) return
  send('key', e.key, e.code, false, e.getModifierState('AltGraph') ? 0 : mods(e))
})
// The keyboard of a phone does not say which key it was.
keys.addEventListener('beforeinput', (e) => {
  const key = { deleteContentBackward: 'Backspace', insertLineBreak: 'Enter', insertParagraph: 'Enter' }[e.inputType]
  if (!key || composing) return
  e.preventDefault()
  send('key', key, key, true, 0)
  send('key', key, key, false, 0)
})
keys.addEventListener('input', (e) => {
  if (composing || e.isComposing) return
  if (keys.value) send('text', keys.value)
  keys.value = ''
})
keys.addEventListener('compositionstart', () => { composing = true })
keys.addEventListener('compositionupdate', (e) => send('ime', 'now', e.data))
keys.addEventListener('compositionend', (e) => {
  composing = false
  send('ime', 'commit', e.data)
  keys.value = ''
})
keys.addEventListener('paste', (e) => {
  e.preventDefault()
  const text = e.clipboardData.getData('text/plain')
  if (text) send('paste', text)
})
addEventListener('focus', () => { send('focus', true); if (!dialogs.size) keys.focus({ preventScroll: true }) })
addEventListener('blur', () => send('focus', false))
if (matchMedia('(pointer: fine)').matches) keys.focus({ preventScroll: true })

// ---- files dropped on the page

const files = (e) => [...(e.dataTransfer?.types ?? [])].includes('Files')
addEventListener('dragover', (e) => { if (files(e)) { e.preventDefault(); e.dataTransfer.dropEffect = dialogs.size ? 'none' : 'copy' } })
addEventListener('drop', async (e) => {
  if (!files(e)) return
  e.preventDefault()
  if (dialogs.size) return
  send('move', e.clientX, e.clientY)
  const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry?.())
  const all = [...e.dataTransfer.files]
  const list = all.filter((_, i) => !entries[i]?.isDirectory)
  const paths = []
  let wrong = list.length < all.length ? say('A folder cannot be dropped in a browser. Choose Upload folder instead.') : ''
  for (const f of list) {
    state('sending', say('Sending {0}…', f.name))
    try { paths.push(await upload(f)) } catch (err) { wrong = err.message }
  }
  state('sending', '')
  if (wrong) trouble(wrong)
  if (paths.length) send('drop', paths)
})

// ---- choosing a file on the computer where espcrypt runs, or on this one

const dialogs = new Map()
let shown = ''

function el(kind, about = {}, ...inside) {
  const e = Object.assign(document.createElement(kind), about)
  e.append(...inside)
  return e
}

function show() {
  const [d] = dialogs.values()
  const now = d ? d.id + document.documentElement.lang : ''
  if (now === shown) return
  shown = now
  $('dialogs').replaceChildren(...(d ? [dialog(d)] : []))
  if (!d) keys.focus({ preventScroll: true })
  else $('dialogs').querySelector('.first')?.focus()
}

function dialog(d) {
  let at = null
  let picked = []
  let busy = false
  const saving = d.kind === 'save'
  const error = el('div', { className: 'bad', hidden: true })
  error.setAttribute('role', 'alert')
  const wrong = (text) => { error.textContent = text; error.hidden = !text }
  const up = el('button', { type: 'button', textContent: '↑', title: say('Up'), onclick: () => open(at.parent) })
  up.setAttribute('aria-label', say('Up'))
  const where = el('span', { className: 'hint' })
  const list = el('div', { className: 'list' })
  list.setAttribute('role', 'listbox')
  const name = el('input', { value: d.name ?? '', spellcheck: false, className: 'first', oninput: () => ready() })
  const go = el('button', { className: 'main', textContent: say(saving ? 'Save here' : d.kind === 'folder' ? 'Use this folder' : 'Choose') })
  const cancel = el('button', { type: 'button', textContent: say('Cancel'), onclick: () => answer({}) })
  if (!saving) cancel.className = 'first'

  const ready = () => {
    go.disabled = busy || !(d.kind === 'folder' ? at?.path : saving ? name.value.trim() && at?.path : picked.length)
    up.disabled = busy || !at?.path || at.top
  }

  async function answer(a) {
    busy = true
    ready()
    try {
      await ask('answer', { method: 'POST', body: JSON.stringify({ id: d.id, ...a }) })
      dialogs.delete(d.id)
      show()
    } catch (e) {
      wrong(e.message)
    }
    busy = false
    ready()
  }

  async function open(path) {
    wrong('')
    try {
      at = await (await ask(`folder?dialog=${encodeURIComponent(d.id)}&path=${encodeURIComponent(path)}`)).json()
      picked = []
      fill()
    } catch (e) {
      // The folder it starts in may be closed for us.
      if (!at && path) return open('')
      wrong(e.message)
    }
    ready()
  }

  function fill() {
    where.textContent = where.title = at.path || say('This computer')
    list.replaceChildren(...at.entries.map((e) => {
      const b = el('button', { type: 'button' }, el('i', { className: e.folder ? 'folder' : 'file' }), el('b', { textContent: e.name }), el('small', { textContent: e.size }))
      b.setAttribute('role', 'option')
      b.setAttribute('aria-selected', false)
      b.onclick = (ev) => {
        if (e.folder) return open(e.path)
        if (saving) { name.value = e.name; return ready() }
        const more = d.kind === 'files' && (ev.ctrlKey || ev.metaKey)
        if (more) picked = picked.includes(e.path) ? picked.filter((p) => p !== e.path) : [...picked, e.path]
        else picked = [e.path]
        ;[...list.children].forEach((c, i) => c.setAttribute('aria-selected', picked.includes(at.entries[i].path)))
        ready()
      }
      if (!e.folder && !saving) b.ondblclick = () => answer({ paths: [e.path] })
      return b
    }))
    if (!at.entries.length) list.append(el('p', { className: 'hint', textContent: say('Nothing here') }))
    list.scrollTop = 0
  }

  function done(e) {
    e.preventDefault()
    if (go.disabled) return
    if (d.kind === 'folder') return answer({ paths: [at.path] })
    if (!saving) return answer({ paths: picked })
    const file = name.value.trim()
    if (/[\\/]/.test(file)) return wrong(say('Give only the name of the file'))
    if (at.entries.some((x) => x.name.toLowerCase() === file.toLowerCase())) return wrong(say('There already is a {0} here. Choose another name.', file))
    answer({ paths: [at.path + (at.path.endsWith(at.separator) ? '' : at.separator) + file] })
  }

  const parts = [el('h1', { textContent: d.title })]
  if (d.copy && saving) parts.push(el('button', { type: 'button', textContent: say('Download to this device'), onclick: () => answer({ download: true }) }))
  if (d.copy && !saving) {
    const chooser = el('input', { type: 'file', hidden: true, multiple: d.kind === 'files' })
    const b = el('button', { type: 'button', textContent: say('Choose from this device'), onclick: () => chooser.click() })
    chooser.onchange = async () => {
      const paths = []
      b.disabled = busy = true
      wrong('')
      try {
        for (const f of chooser.files) {
          b.textContent = say('Sending {0}…', f.name)
          paths.push(await upload(f))
        }
        if (paths.length) await answer({ paths })
      } catch (e) {
        wrong(e.message)
      }
      b.disabled = busy = false
      b.textContent = say('Choose from this device')
      ready()
    }
    parts.push(chooser, b)
  }
  parts.push(el('div', { className: 'hint', textContent: say(d.copy ? 'Or on the computer where espcrypt runs:' : 'On the computer where espcrypt runs:') }))
  parts.push(el('div', { className: 'path' }, up, where), list)
  if (saving) parts.push(el('label', {}, el('span', { className: 'hint', textContent: say('Name') }), name))
  parts.push(error, el('div', { className: 'foot' }, cancel, go))
  const form = el('form', { className: 'sheet', onsubmit: done }, ...parts)
  form.onkeydown = (e) => { if (e.key === 'Escape') { e.preventDefault(); answer({}) } }
  ready()
  open(d.folder ?? '')
  return el('div', { className: 'over' }, form)
}

if (!gl) state('lost', 'This browser cannot show espcrypt: it has no WebGL 2.')
else connect()
