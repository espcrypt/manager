// firefox-test.mjs <folder of the extension>: uses the extension in Firefox, with
// a small program in the place of the app. Needs Firefox and geckodriver.
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'

const ID = 'extension@espcrypt.org'
const UUID = '6f1c1a52-6d1d-4c4e-9d0c-0a4d6a1f2b3c' // the address of its pages here
const extension = path.resolve(process.argv[2])
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'espcrypt-firefox-'))
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
let bad = 0
const is = (name, ok, more = '') => { if (!ok) bad++; console.log(ok ? 'ok  ' : 'BAD ', name, ok ? '' : more) }

// ---- the program Firefox starts, as internal/app/bridge_host.go

const heard = path.join(work, 'heard.txt')
const program = path.join(work, 'app.mjs')
fs.writeFileSync(program, `#!${process.execPath}
import fs from 'node:fs'
const say = (line) => fs.appendFileSync(${JSON.stringify(heard)}, JSON.stringify(line) + '\\n')
say({ args: process.argv.slice(2) })
const account = { id: 1, title: 'Shop', username: 'worker', email: '', folder: '', urls: ['http://shop.test'], updated: 1 }
const seen = { ...account, hasPassword: true, hasNotes: false, hasTotp: false, fields: 0 }
const answers = { hello: { app: 'espcrypt' }, state: { state: 'unlocked', name: 'espvault' }, list: [seen], passkeys: [], reveal: { ...account, password: 'shop-Secret-1', notes: '', totp: null, fields: [] }, save: 2 }
let buf = Buffer.alloc(0)
process.stdin.on('data', (data) => {
  buf = Buffer.concat([buf, data])
  while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE()) {
    const size = buf.readUInt32LE()
    const { rid, op, params } = JSON.parse(buf.subarray(4, 4 + size))
    buf = buf.subarray(4 + size)
    say({ op, params })
    const out = Buffer.from(JSON.stringify(op in answers ? { rid, ok: true, result: answers[op] } : { rid, ok: false, error: 'unknown request' }))
    const n = Buffer.alloc(4)
    n.writeUInt32LE(out.length)
    process.stdout.write(Buffer.concat([n, out]))
  }
})
process.stdin.on('end', () => process.exit())
`, { mode: 0o755 })
const hosts = path.join(os.homedir(), '.mozilla', 'native-messaging-hosts')
fs.mkdirSync(hosts, { recursive: true })
fs.writeFileSync(path.join(hosts, 'com.espcrypt.manager.json'), JSON.stringify({ name: 'com.espcrypt.manager', description: 'test', path: program, type: 'stdio', allowed_extensions: [ID] }))
const asked = () => (fs.existsSync(heard) ? fs.readFileSync(heard, 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : [])

// ---- a website

const form = '<form action=/welcome><input id=u name=username autocomplete=username><input id=p type=password autocomplete=current-password><button id=go>Log in</button></form>'
let upgrades = 0
const site = http.createServer((request, response) => {
  const strict = request.url.startsWith('/strict')
  response.writeHead(200, { 'content-type': 'text/html', ...(strict ? { 'content-security-policy': "default-src 'none'" } : {}) })
  response.end(`<!doctype html><title>Shop</title>${request.url.startsWith('/welcome') ? '<h1>Welcome</h1>' : form}`)
})
site.on('upgrade', (request, socket) => { upgrades++; socket.destroy() })
await new Promise((resolve) => site.listen(0, '127.0.0.1', resolve))
const PORT = site.address().port

// ---- Firefox

const driver = spawn(process.env.GECKOWEBDRIVER ? path.join(process.env.GECKOWEBDRIVER, 'geckodriver') : 'geckodriver', ['--port', '4455', '--allow-system-access'], { stdio: 'inherit' })
async function wd(method, url, body) {
  const answer = await fetch(`http://127.0.0.1:4455${url}`, { method, headers: { 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }).then((r) => r.json())
  if (answer.value?.error) throw new Error(`${url}: ${answer.value.message}`)
  return answer.value
}
let session = ''
const to = (what, body = {}) => wd('POST', `${session}/${what}`, body)
const run = (script, ...args) => to('execute/sync', { script, args })
async function until(read, ok, ms = 8000) {
  const end = Date.now() + ms
  let last
  do { last = await read().catch((error) => error.message); if (ok(last)) return last; await sleep(150) } while (Date.now() < end)
  return last
}
const keys = (...list) => to('actions', { actions: [{ type: 'key', id: 'keys', actions: list.flatMap((value) => [{ type: 'keyDown', value }, { type: 'keyUp', value }]) }] })
const click = (x, y) => to('actions', { actions: [{ type: 'pointer', id: 'mouse', actions: [{ type: 'pointerMove', x: Math.round(x), y: Math.round(y), duration: 0 }, { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 }] }] })
async function clickOn(selector) {
  const [x, y] = await run('const r = document.querySelector(arguments[0]).getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]', selector)
  await click(x, y)
}
// A page of the extension opens in a tab of its own: only the browser itself may
// go to that address.
async function openPage(name) {
  await to('moz/context', { context: 'chrome' })
  await run("const w = Services.wm.getMostRecentWindow('navigator:browser'); w.gBrowser.selectedTab = w.gBrowser.addTrustedTab(arguments[0])", `moz-extension://${UUID}/${name}`)
  await to('moz/context', { context: 'content' })
  await sleep(300)
  await to('window', { handle: (await wd('GET', `${session}/window/handles`)).at(-1) })
}
// The box of the extension is closed for the page, but how large it is shows.
const box = () => run("const d = [...document.documentElement.children].find((e) => e.popover === 'manual'); if (!d) return null; const r = d.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]")
const DOWN = '\uE015', ENTER = '\uE007'

try {
  for (let i = 0; ; i++) { try { await wd('GET', '/status'); break } catch (error) { if (i > 40) throw error; await sleep(250) } }
  const { sessionId, capabilities } = await wd('POST', '/session', { capabilities: { alwaysMatch: { 'moz:firefoxOptions': { args: ['-headless'], prefs: {
    'network.dns.localDomains': 'shop.test,new.test',
    'extensions.webextensions.uuids': JSON.stringify({ [ID]: UUID }),
  } } } } })
  session = `/session/${sessionId}`
  console.log('Firefox', capabilities.browserVersion)
  is('installed', (await to('moz/addon/install', { path: extension, temporary: true })) === ID)
  await sleep(1000)

  await to('url', { url: `http://shop.test:${PORT}/login` })
  await sleep(600)
  await clickOn('#u')
  const menu = await until(box, (b) => b?.[2] >= 270)
  is('a menu under the field', menu?.[2] >= 270, JSON.stringify([menu, asked()]))
  await keys(DOWN, ENTER)
  is('filled', (await until(() => run('return u.value + " " + p.value'), (v) => v === 'worker shop-Secret-1')) === 'worker shop-Secret-1', await run('return u.value + " " + p.value'))
  const { args } = asked()[0] ?? {}
  is('Firefox starts the program as the app expects', args?.[0]?.endsWith('.json') && args[1] === ID, JSON.stringify(args))

  await to('url', { url: `http://shop.test:${PORT}/strict` })
  await sleep(600)
  await clickOn('#u')
  const strict = await until(box, (b) => b?.[2] >= 270)
  is('the menu looks the same in a strict website', strict?.[2] === menu?.[2] && strict?.[3] === menu?.[3], JSON.stringify([menu, strict]))

  await to('url', { url: `http://new.test:${PORT}/login` })
  await sleep(600)
  await clickOn('#u'); await keys(...'someone')
  await clickOn('#p'); await keys(...'Typed-pass-1', ENTER)
  const card = await until(box, (b) => b?.[2] > 300 && b[1] < 40, 10000)
  is('asks to save', card?.[2] > 300, JSON.stringify([card, await run('return location.href')]))
  await sleep(400)
  await click(card[0] + 80, card[1] + card[3] - 30)
  const saved = await until(async () => asked().find((q) => q.op === 'save'), Boolean)
  is('saved', saved?.params?.account?.password === 'Typed-pass-1' && saved.params.account.username === 'someone', JSON.stringify(asked().map((q) => q.op)))

  const text = () => run('return document.body.innerText')
  await openPage('app.html')
  is('the full page', /Shop/.test(await until(text, (t) => /worker/.test(t))), await text())
  await openPage('app.html#settings')
  const settings = await until(text, (t) => /Reach the espvault/.test(t))
  is('the settings', /Alt\+Shift\+E/.test(settings), settings)
  is('allowed on every website', !/Not on every website/.test(settings), settings)
  console.log('USB in this Firefox:', await run('return !!navigator.serial'))
  // The espvault has no certificate, so its address has to stay ws://.
  await run(`new window.WebSocket('ws://shop.test:${PORT}/')`)
  is('reaches the espvault over Wi-Fi', (await until(async () => upgrades, (n) => n > 0)) > 0)
  await openPage('popup.html')
  is('the panel', /Unlocked/.test(await until(text, (t) => /Unlocked/.test(t))), await text())
} catch (error) {
  bad++
  console.log('FAILED', error.stack, JSON.stringify(asked().map((q) => q.op ?? q)))
}
if (session) await wd('DELETE', session).catch(() => {})
driver.kill()
console.log(bad ? `${bad} wrong` : 'all good')
process.exit(bad ? 1 : 0)
