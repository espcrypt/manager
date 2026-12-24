import { enc, oneByOne, withTimeout } from './util.js'
import { handshake, SocketLines } from './session.js'

let counter = Math.floor(Math.random() * 1e6)

export class Link {
  constructor(label) { this.label = label }
  async call(command, params = {}, timeout = 20000) {
    const id = ++counter
    const reply = await this.exchange({ id, command, ...params }, id, timeout)
    if (!reply.ok) throw new Error(reply.error || 'The espvault refused the command')
    return reply.result
  }
}

export class WifiLink extends Link {
  constructor(host, pairing) { super('Wi-Fi'); this.host = host; this.pairing = pairing; this.turn = oneByOne() }

  async open() {
    const lines = new SocketLines(`ws://${this.host.includes(':') ? this.host : this.host + ':7531'}/`)
    await lines.open()
    try {
      this.session = await handshake(lines, this.pairing)
    } catch (error) {
      lines.close()
      throw error
    }
  }

  // One at a time: the messages are numbered, and an answer that another
  // command reads is lost.
  exchange(request, id, timeout) {
    return this.turn(async () => {
      try {
        await this.session.writeLine(JSON.stringify(request))
        const until = Date.now() + timeout
        for (;;) {
          const reply = JSON.parse(await this.session.readLine(Math.max(1, until - Date.now())))
          if (reply.id === id) return reply
        }
      } catch (error) {
        this.close()
        throw error
      }
    })
  }

  close() { this.session?.close() }
}

export class SerialLink extends Link {
  constructor(port) { super('USB'); this.port = port; this.pending = new Map(); this.buffer = '' }

  async open() {
    await this.port.open({ baudRate: 115200 })
    this.writer = this.port.writable.getWriter()
    this.reader = this.port.readable.getReader()
    this.reading = this.pump()
  }

  async pump() {
    const text = new TextDecoder()
    try {
      for (;;) {
        const { value, done } = await this.reader.read()
        if (done) break
        this.buffer += text.decode(value, { stream: true })
        let at
        while ((at = this.buffer.indexOf('\n')) >= 0) {
          const line = this.buffer.slice(0, at).trim()
          this.buffer = this.buffer.slice(at + 1)
          if (!line.startsWith('{')) continue
          try {
            const reply = JSON.parse(line)
            const waiter = this.pending.get(reply.id)
            if (waiter) { this.pending.delete(reply.id); waiter(reply) }
          } catch {}
        }
      }
    } catch {}
    for (const waiter of this.pending.values()) waiter({ ok: false, error: 'The espvault was unplugged' })
    this.pending.clear()
  }

  exchange(request, id, timeout) {
    const reply = new Promise((resolve, reject) => {
      this.pending.set(id, resolve)
      this.writer.write(enc.encode(JSON.stringify(request) + '\n')).catch(() => reject(new Error('The espvault was unplugged')))
    })
    return withTimeout(reply, timeout, 'The espvault did not answer. Is the espcrypt firmware running?').finally(() => this.pending.delete(id))
  }

  async close() {
    try { await this.reader.cancel() } catch {}
    try { this.reader.releaseLock() } catch {}
    try { this.writer.releaseLock() } catch {}
    try { await this.port.close() } catch {}
  }
}

export const NO_PORT = 'Set up the USB connection first: choose the espvault once in the list of the browser'

// Chrome gives no access to USB in the background of an extension. A hidden
// page of the extension has it, so that one owns the port for all of them. In
// Firefox the background is a page itself and owns the port: see ownsPort.
let here = null
export function ownsPort(run) { here = run }

export class UsbLink extends Link {
  constructor() { super('USB') }

  async open() {
    await hiddenPage()
    await this.ask({ op: 'open' })
  }

  async ask(message) {
    if (here) return here(message)
    const reply = await chrome.runtime.sendMessage({ ...message, target: 'usb' })
    if (!reply?.ok) throw new Error(reply?.error || 'The USB connection did not answer')
    return reply.result
  }

  async exchange(request, id, timeout) {
    await hiddenPage()
    return this.ask({ op: 'exchange', request, id, timeout })
  }

  async close() {}
}

let making = null
async function hiddenPage() {
  if (!chrome.offscreen) return
  const url = chrome.runtime.getURL('usb.html')
  if ((await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'], documentUrls: [url] })).length) return
  making ??= chrome.offscreen.createDocument({ url: 'usb.html', reasons: ['WORKERS'], justification: 'Talks to the espvault over USB' }).finally(() => { making = null })
  // Another page of the extension can be first.
  await making.catch((error) => { if (!/single offscreen/i.test(error.message)) throw error })
}

export async function grantedPorts() {
  if (typeof navigator === 'undefined' || !navigator.serial) return []
  return navigator.serial.getPorts()
}

export async function chooseSerialPort() {
  if (!navigator.serial) throw new Error('This browser cannot talk to USB devices')
  return navigator.serial.requestPort({})
}
