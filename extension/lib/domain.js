const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'gouv', 'mil', 'sch', 'nom'])

// Under these names everybody can have a site: a login for one is not for its neighbours.
const SHARED = new Set(`github.io gitlab.io codeberg.page sourceforge.io readthedocs.io vercel.app netlify.app pages.dev workers.dev
web.app firebaseapp.com appspot.com run.app herokuapp.com onrender.com fly.dev up.railway.app deno.dev glitch.me repl.co replit.app surge.sh
streamlit.app hf.space lovable.app bubbleapps.io webflow.io framer.app framer.website notion.site blogspot.com wordpress.com
weebly.com wixsite.com tumblr.com myshopify.com neocities.org altervista.org azurewebsites.net azurestaticapps.net cloudapp.net
cloudfront.net amazonaws.com ngrok.io ngrok.app ngrok-free.app ngrok-free.dev trycloudflare.com loca.lt ts.net duckdns.org ddns.net
dyndns.org hopto.org zapto.org sytes.net no-ip.org myfritz.net synology.me myqnapcloud.com quickconnect.to uk.com us.com eu.com
de.com co.com me.uk ltd.uk plc.uk id.au asn.au lg.jp ad.jp ed.jp gr.jp`.split(/\s+/))

const hosts = new Map()

export function hostOf(value) {
  if (!value) return ''
  const raw = String(value)
  const known = hosts.get(raw)
  if (known !== undefined) return known
  let text = raw.trim()
  if (!text.includes('://')) text = 'https://' + text
  let host = ''
  try { host = new URL(text).hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '') } catch {}
  if (hosts.size > 4000) hosts.clear()
  hosts.set(raw, host)
  return host
}

export function registrable(host) {
  if (!host || /^[\d.]+$/.test(host) || host.includes(':')) return host
  const parts = host.split('.')
  if (parts.length <= 2) return host
  for (let n = 2; n <= 3 && n < parts.length; n++) if (SHARED.has(parts.slice(-n).join('.'))) return parts.slice(-n - 1).join('.')
  const take = parts[parts.length - 1].length === 2 && SECOND_LEVEL.has(parts[parts.length - 2]) ? 3 : 2
  return parts.slice(-take).join('.')
}

// How well an account fits a page: 3 the same host, 2 the same site, 0 not. A
// login that was saved for https is not for the page without it: anybody on
// the network can answer for that one.
export function score(account, pageUrl) {
  const host = hostOf(pageUrl)
  if (!host) return 0
  const plain = /^http:/i.test(pageUrl)
  let best = 0
  for (const u of account.urls ?? []) {
    const h = hostOf(u)
    if (!h || (plain && /^\s*https:/i.test(u))) continue
    if (h === host) return 3
    if (registrable(h) === registrable(host)) best = 2
  }
  return best
}

export const sameSite = (account, pageUrl) => score(account, pageUrl) > 0

export function matches(accounts, pageUrl) {
  return accounts
    .map((a) => [score(a, pageUrl), a])
    .filter(([s]) => s > 0)
    .sort((x, y) => y[0] - x[0] || x[1].title.localeCompare(y[1].title))
    .map(([, a]) => a)
}

export function passkeyMatches(keys, pageUrl) {
  const host = hostOf(pageUrl)
  if (!host) return []
  return keys.filter((c) => {
    const rp = (c.rpId ?? '').toLowerCase().replace(/^www\./, '')
    return rp && (host === rp || host.endsWith('.' + rp) || rp.endsWith('.' + host))
  })
}
