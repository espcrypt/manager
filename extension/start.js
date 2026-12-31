// Starts the pages of the extension, which are in Rust (webext/src/ui).
import init, { panel, page, port } from './pkg/espcrypt_webext.js'

const ready = init({ module_or_path: new URL('./pkg/espcrypt_webext_bg.wasm', import.meta.url) })
const which = document.documentElement.dataset.page
if (which === 'panel') ready.then(panel)
if (which === 'page') ready.then(page)
// The hidden page that has the USB port, in Chrome.
if (which === 'usb') chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (message?.target !== 'usb') return false
  ready.then(() => port(message, sender)).then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error?.message || String(error) }))
  return true
})
