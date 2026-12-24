// Stands in for the window of the app: the same window.go and window.runtime,
// over HTTP. It runs before the pages do.
(() => {
  const token = localStorage.getItem('espcrypt-web') ?? ''
  const client = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('')
  if (location.hash.startsWith('#key=')) history.replaceState(null, '', location.pathname)

  const leave = () => { localStorage.removeItem('espcrypt-web'); location.replace('/login') }
  async function ask(path, options = {}) {
    let r
    try {
      r = await fetch('/api/' + path, { ...options, headers: { 'X-Espcrypt': token, 'X-Client': client, ...options.headers } })
    } catch {
      throw 'espcrypt does not answer. Is it still running?'
    }
    if (r.status === 401) { leave(); throw 'cancelled' }
    if (!r.ok) throw (await r.text()).trim() || r.statusText
    return r
  }
  const post = (path, body) => ask(path, { method: 'POST', body: JSON.stringify(body) })

  // What the pages ask by themselves all the time does not count as somebody
  // being there.
  const polls = /^(Get(Status|Logs|WirelessSearch|Unlocking|MirrorStatus|LEDSettings|Settings)|List\w+|AgentStatus|Health|LiveTraffic|Server(Contents|Vaults|Machines|OpenFiles|SetupState)|VMOverview|QuickUnlockStatus)$/
  async function call(name, args) {
    const headers = { 'Content-Type': 'application/json' }
    if (!polls.test(name)) headers['X-User'] = '1'
    const reply = await (await ask('call/' + name, { method: 'POST', headers, body: JSON.stringify(args.map((a) => a ?? null)) })).json()
    for (const d of reply.downloads ?? []) await download(d)
    if ('error' in reply) throw reply.error
    return reply.result
  }

  async function download({ id, name }) {
    const blob = await (await ask('download?id=' + encodeURIComponent(id))).blob()
    const url = URL.createObjectURL(blob)
    const a = Object.assign(document.createElement('a'), { href: url, download: name })
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 60000)
  }

  async function upload(file) {
    const r = await ask('upload?name=' + encodeURIComponent(file.name), { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: file })
    return (await r.json()).path
  }

  // The window is the browser's.
  const own = {
    HideWindow: () => {}, CloseWindow: () => {}, QuitApp: () => {}, TakePendingVaultOpen: () => '', ClipboardFiles: () => [],
  }
  const App = new Proxy({}, { get: (_, name) => async (...args) => (name in own ? own[name](...args) : call(name, args)) })

  // ---- events ----
  const listeners = new Map()
  function on(event, callback, times = -1) {
    const one = { callback, times }
    if (!listeners.has(event)) listeners.set(event, new Set())
    listeners.get(event).add(one)
    return () => listeners.get(event)?.delete(one)
  }
  function emit(event, ...data) {
    for (const one of [...(listeners.get(event) ?? [])]) {
      if (one.times > 0 && --one.times === 0) listeners.get(event).delete(one)
      one.callback(...data)
    }
  }

  let lost = false
  async function listen() {
    for (;;) {
      try {
        const reader = (await ask('events')).body.pipeThrough(new TextDecoderStream()).getReader()
        if (lost) { lost = false; emit('web:lost', false); emit('devices:changed'); emit('vaults:changed') }
        let rest = ''
        for (;;) {
          const { value, done } = await reader.read()
          if (done) break
          const lines = (rest + value).split('\n')
          rest = lines.pop()
          for (const line of lines) {
            if (!line) continue
            const { event, data } = JSON.parse(line)
            try { emit(event, data) } catch (e) { console.error(e) }
          }
        }
      } catch (e) {
        if (e === 'cancelled') return
      }
      if (!lost) { lost = true; emit('web:lost', true) }
      await new Promise((r) => setTimeout(r, 1500))
    }
  }

  // ---- clipboard ----
  // A browser only lets the page in front write to it, so what comes at
  // another moment waits for that.
  let copy = null
  async function flush() {
    if (!copy || !document.hasFocus()) return
    const { text, old } = copy
    try {
      if (!text) {
        // Clearing: only what we put there, when the browser lets us look.
        const may = await navigator.permissions?.query({ name: 'clipboard-read' }).catch(() => null)
        if (may?.state === 'granted' && (await navigator.clipboard.readText()) !== old) { copy = null; return }
      }
      await navigator.clipboard.writeText(text)
      copy = null
    } catch {
      // Not allowed now: at the next click.
    }
  }
  on('web:clipboard', (c) => { copy = c; flush() })
  for (const e of ['focus', 'click', 'keydown']) window.addEventListener(e, flush, true)

  // ---- somebody is there ----
  let said = 0
  for (const e of ['mousemove', 'keydown', 'click', 'wheel', 'touchstart']) {
    window.addEventListener(e, () => {
      if (Date.now() - said < 20000) return
      said = Date.now()
      ask('used', { method: 'POST' }).catch(() => {})
    }, { capture: true, passive: true })
  }

  // ---- files dropped on the page ----
  let drop = null
  const hasFiles = (e) => [...(e.dataTransfer?.types ?? [])].includes('Files')
  window.addEventListener('dragover', (e) => { if (hasFiles(e)) { e.preventDefault(); e.dataTransfer.dropEffect = drop ? 'copy' : 'none' } })
  window.addEventListener('drop', async (e) => {
    if (!hasFiles(e)) return
    e.preventDefault()
    const to = drop
    if (!to) return
    const { clientX, clientY } = e
    const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry?.())
    const files = [...e.dataTransfer.files].filter((_, i) => !entries[i]?.isDirectory)
    if (files.length < e.dataTransfer.files.length) emit('web:notify', 'A folder cannot be dropped in a browser. Choose Upload folder instead.')
    const paths = []
    for (const f of files) {
      emit('web:upload', f.name)
      try { paths.push(await upload(f)) } catch (err) { emit('web:notify', String(err)) }
    }
    emit('web:upload', '')
    if (paths.length) to(clientX, clientY, paths)
  })

  const open = (url) => { if (/^https?:\/\//i.test(url)) window.open(url, '_blank', 'noopener,noreferrer') }
  const nothing = () => {}
  window.runtime = {
    EventsOnMultiple: on,
    EventsOff: (...names) => { for (const n of names) listeners.delete(n) },
    EventsOffAll: () => listeners.clear(),
    EventsEmit: emit,
    OnFileDrop: (callback) => { drop = callback },
    OnFileDropOff: () => { drop = null },
    BrowserOpenURL: open,
    WindowMinimise: nothing, WindowToggleMaximise: nothing,
    WindowIsMaximised: async () => false,
    WindowIsFullscreen: async () => !!document.fullscreenElement,
    WindowFullscreen: () => document.documentElement.requestFullscreen?.(),
    WindowUnfullscreen: () => document.exitFullscreen?.(),
  }
  window.espcryptWeb = {
    client,
    answer: (id, answer) => post('answer', { id, ...answer }),
    folder: async (dialog, path) => (await ask('folder?dialog=' + encodeURIComponent(dialog) + '&path=' + encodeURIComponent(path))).json(),
    upload,
  }

  // The screen of a machine: this same page in a frame.
  const about = new URLSearchParams(location.search)
  const screen = about.get('screen')
  if (screen) {
    window.go = { desktop: { Screen: {
      Info: async () => ({ name: about.get('name') ?? '', url: location.origin.replace(/^http/, 'ws') + '/screen/' + encodeURIComponent(screen) }),
      Fullscreen: async () => {
        if (document.fullscreenElement) await document.exitFullscreen()
        else await document.documentElement.requestFullscreen()
        return !!document.fullscreenElement
      },
      Language: async () => about.get('language'),
      FastPicture: async () => false,
      ShowThrough: () => {},
      // Chrome and Edge can give a page in full screen the keys of the system.
      CatchKeys: (on) => { const k = parent.navigator.keyboard; (on ? k?.lock?.() : k?.unlock?.())?.catch?.(() => {}) },
      Clipboard: () => navigator.clipboard.readText(),
      Close: () => parent.postMessage('espcrypt:close-screen', location.origin),
    } } }
  } else {
    window.go = { app: { App } }
    listen()
  }
})()
