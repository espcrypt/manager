// What is not the same in every browser. Chrome, Edge and Brave are the base.

const ROOT = chrome.runtime.getURL('')
export const SAFARI = ROOT.startsWith('safari-web-extension:')
export const FIREFOX = ROOT.startsWith('moz-extension:')

// Whether a message is of a page of the extension itself, never of the script
// inside a website. The browser fills in who sent it.
export const ownPage = (sender) => sender.id === chrome.runtime.id && !!sender.url?.startsWith(ROOT) &&
  (!sender.origin || sender.origin === 'null' || sender.origin === location.origin)

// How many panels and full pages are open. Safari cannot tell for all at once.
export async function openPages(...kinds) {
  if (chrome.runtime.getContexts) return (await chrome.runtime.getContexts({ contextTypes: kinds })).length
  return kinds.reduce((n, kind) => n + (chrome.extension.getViews?.({ type: kind.toLowerCase() }).length ?? 0), 0)
}

// The browser this is in, as the app names it. The app tells them apart only by
// this: Chrome, Edge and Brave have the same extension.
const BRANDS = { 'Microsoft Edge': 'Edge', Brave: 'Brave', Opera: 'Opera', 'Google Chrome': 'Chrome', Chromium: 'Chromium' }
export function browserName() {
  if (SAFARI || FIREFOX) return ''
  const all = (navigator.userAgentData?.brands ?? []).map((b) => b.brand)
  return BRANDS[Object.keys(BRANDS).find((b) => all.includes(b))] ?? ''
}

// A document stays what it was when the page goes on; an older browser only
// knows the frame, and then the script in it checks where it is.
export const inFrame = ({ documentId, frameId }) => (documentId ? { documentId } : { frameId })

// Firefox and Safari let somebody choose the websites an extension works on.
const EVERYWHERE = { origins: ['http://*/*', 'https://*/*'] }
export const everySite = () => chrome.permissions.contains(EVERYWHERE).catch(() => true)
export const askEverySite = () => chrome.permissions.request(EVERYWHERE)

// The page of the browser where the keys are changed, when there is one.
export const changeKeys = SAFARI ? null
  : FIREFOX ? (chrome.commands?.openShortcutSettings ? () => chrome.commands.openShortcutSettings() : null)
    : () => chrome.tabs.create({ url: 'chrome://extensions/shortcuts' })

// Safari starts no program. It gives each question to the part of the app that
// is inside Safari, so this looks like the connection the others have.
export function nativePort(name) {
  if (!SAFARI) return chrome.runtime.connectNative(name)
  const heard = []
  let open = true
  const tell = (reply) => { if (open) for (const fn of heard) fn(reply) }
  return {
    onMessage: { addListener: (fn) => heard.push(fn) },
    onDisconnect: { addListener() {} },
    postMessage(message) {
      chrome.runtime.sendNativeMessage(name, message).then(
        (reply) => tell(reply?.rid === message.rid ? reply : { rid: message.rid, ok: false, lost: true, error: 'The espcrypt app gave no answer' }),
        (error) => tell({ rid: message.rid, ok: false, lost: true, error: error?.message || 'The espcrypt app did not answer' }))
    },
    disconnect() { open = false },
  }
}
