export const siteUrl = (url) => (url ? (url.includes('://') ? url : 'https://' + url) : '')

// Where the browser extension starts a new password for an account: it knows
// the page of the site for that, and saves the new one.
export function changeUrl(id, urls) {
  for (const url of urls ?? []) {
    try {
      const at = new URL(siteUrl(url.trim()))
      if (/^https?:$/.test(at.protocol)) return `${at.origin}/#espcrypt-change=${id}`
    } catch {}
  }
  return ''
}
