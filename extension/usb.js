import { usbPort } from './lib/usbport.js'
import { ownPage } from './lib/browser.js'

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (message?.target !== 'usb' || !ownPage(sender)) return false
  usbPort(message).then((result) => respond({ ok: true, result }), (error) => respond({ ok: false, error: error.message }))
  return true
})
