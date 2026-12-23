import { SerialLink, grantedPorts, NO_PORT } from './lib/transport.js'

let link = null
let opening = null
let idle = null

async function open() {
  if (link) return link
  opening ??= (async () => {
    const ports = await grantedPorts()
    if (!ports.length) throw new Error(NO_PORT)
    // The one that is plugged in now, when more than one was ever chosen.
    const next = new SerialLink(ports.find((port) => port.connected) ?? ports[0])
    try { await next.open() } catch (error) { await next.close(); throw error }
    next.reading.then(() => { if (link === next) release() })
    link = next
  })().finally(() => { opening = null })
  await opening
  return link
}

async function release() {
  const last = link
  link = null
  await last?.close()
}

// The port is given free soon after the last command, for the espcrypt app.
let busy = 0
async function handle({ op, request, id, timeout }) {
  clearTimeout(idle)
  busy++
  try {
    const usb = await open()
    return op === 'exchange' ? await usb.exchange(request, id, timeout) : null
  } finally {
    if (!--busy) idle = setTimeout(release, 4000)
  }
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  // Only pages of the extension itself, never the script inside a website.
  if (message?.target !== 'usb' || sender.id !== chrome.runtime.id || sender.origin !== location.origin) return false
  handle(message).then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})
