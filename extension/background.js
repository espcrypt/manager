// Starts the background, which is in Rust (webext/src/background.rs). A browser
// only wakes it for what it listened to at once, so that is here: it goes on to
// the program as soon as that is there.
import init, { background, heard, asked } from './pkg/espcrypt_webext.js'

const ready = init({ module_or_path: fetch(new URL('./pkg/espcrypt_webext_bg.wasm', import.meta.url)).then((file) => file.arrayBuffer()) }).then(() => background(
  // These run in the page, next to content.js.
  () => ({ url: location.href, ...globalThis.__espcrypt?.fields?.() }),
  () => ({ url: location.href, ...globalThis.__espcrypt?.change?.() }),
))
// After a mistake in the program itself it does nothing any more, so all of it
// starts again; not over and over when that does not help.
const broken = (error) => { if (error instanceof WebAssembly.RuntimeError && performance.now() > 60000) chrome.runtime.reload() }
globalThis.addEventListener('unhandledrejection', (event) => broken(event.reason))
globalThis.addEventListener('error', (event) => broken(event.error))
const tell = (what) => (...about) => { ready.then(() => heard(what, about)) }

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !message) return false
  // In Chrome a hidden page has the USB port.
  if (message.target === 'usb' && chrome.offscreen) return false
  ready.then(() => asked(message, sender)).then((result) => respond({ ok: true, result }), (error) => { broken(error); respond({ ok: false, error: error?.message || String(error) }) })
  return true
})
chrome.tabs.onRemoved.addListener(tell('removed'))
chrome.tabs.onUpdated.addListener((tabId, { url }) => { if (url?.includes('#espcrypt-change=')) tell('updated')(tabId, { url }) })
chrome.windows.onFocusChanged.addListener(tell('focused'))
chrome.commands.onCommand.addListener(tell('command'))
chrome.alarms.onAlarm.addListener(tell('alarm'))
chrome.runtime.onUpdateAvailable?.addListener(tell('ready'))
chrome.runtime.onInstalled.addListener(tell('installed'))
// Each page of the extension keeps a line open.
chrome.runtime.onConnect.addListener((port) => { if (port.name === 'page') port.onDisconnect.addListener(() => tell('closed')()) })
