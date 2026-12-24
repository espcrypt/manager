// A new password for an account, made on the site and saved in one go.
import { hostOf, registrable } from './domain.js'

// The new password is on the espvault before the site gets it, so it cannot be
// lost; the old one stays there afterwards.
export const PENDING = 'New password, not confirmed yet'
const TRIED = 'New password, tried before'
export const PREVIOUS = 'Previous password'

const without = (fields, ...names) => (fields ?? []).filter((f) => !names.includes(f.name))
const valueOf = (full, name) => full.fields?.find((f) => f.name === name)?.value ?? ''

// One that was tried before stays too, until it is known which one it is.
export function begun(full, password) {
  const before = valueOf(full, PENDING)
  return { ...full, fields: [...without(full.fields, PENDING), ...(before ? [{ name: TRIED, value: before }] : []), { name: PENDING, value: password }] }
}
export function finished(full) {
  const fresh = valueOf(full, PENDING)
  if (!fresh) throw new Error('The new password is not on your espvault any more')
  return { ...full, password: fresh, fields: [...without(full.fields, PENDING, TRIED, PREVIOUS), ...(full.password ? [{ name: PREVIOUS, value: full.password }] : [])] }
}
export const dropped = (full) => ({ ...full, fields: without(full.fields, PENDING, TRIED) })
export function undone(full) {
  const old = valueOf(full, PREVIOUS)
  if (!old) throw new Error('The previous password is not on your espvault any more')
  return { ...full, password: old, fields: [...without(full.fields, PENDING, TRIED, PREVIOUS), { name: PENDING, value: full.password }] }
}

// Sites that do not tell where it is, by /.well-known/change-password.
const KNOWN = {
  'google.com': 'https://myaccount.google.com/signinoptions/password',
  'live.com': 'https://account.live.com/password/change',
  'apple.com': 'https://account.apple.com/account/manage/section/security',
  'facebook.com': 'https://accountscenter.facebook.com/password_and_security',
  'instagram.com': 'https://accountscenter.instagram.com/password_and_security',
  'x.com': 'https://x.com/settings/password',
  'linkedin.com': 'https://www.linkedin.com/psettings/change-password',
  'netflix.com': 'https://www.netflix.com/password',
  'spotify.com': 'https://www.spotify.com/account/change-password/',
  'paypal.com': 'https://www.paypal.com/myaccount/security/password/change',
  'dropbox.com': 'https://www.dropbox.com/account/security',
  'github.com': 'https://github.com/settings/security',
  'gitlab.com': 'https://gitlab.com/-/user_settings/password/edit',
  'adobe.com': 'https://account.adobe.com/security',
  'wordpress.com': 'https://wordpress.com/me/security/password',
  'twitch.tv': 'https://www.twitch.tv/settings/security',
  'reddit.com': 'https://www.reddit.com/settings/account',
  'cloudflare.com': 'https://dash.cloudflare.com/profile/authentication',
  'atlassian.com': 'https://id.atlassian.com/manage-profile/security',
}

const answers = async (url) => {
  const stop = new AbortController()
  const timer = setTimeout(() => stop.abort(), 3500)
  try {
    const response = await fetch(url, { credentials: 'omit', redirect: 'follow', signal: stop.signal, cache: 'no-store' })
    response.body?.cancel().catch(() => {})
    return response
  } catch { return null } finally { clearTimeout(timer) }
}

const address = (url) => {
  const text = String(url).trim()
  try { return new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : `https://${text}`) } catch { return null }
}

// Where the password of an account is changed. sure: that is known, and not
// only the first page of the site.
export async function passwordPage(account) {
  const urls = account.urls.map(address).filter((u) => u && /^https?:$/.test(u.protocol))
  if (!urls.length) throw new Error('This account has no website')
  const home = urls.find((u) => u.protocol === 'https:') ?? urls[0]
  const own = registrable(hostOf(home.href))
  if (KNOWN[own]) return { url: KNOWN[own], sure: true }
  if (home.protocol === 'https:') {
    // The login can be at an address of its own, that does not know it.
    const places = [...new Set([home.origin, ...(home.port || !own.includes('.') ? [] : [`https://${own}`, `https://www.${own}`])])]
    const known = await Promise.all(places.map(async (origin) => {
      // A site that says yes to everything says nothing.
      const [page, nonsense] = await Promise.all([answers(`${origin}/.well-known/change-password`), answers(`${origin}/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200`)])
      return !!page?.ok && !!nonsense && !nonsense.ok && registrable(hostOf(page.url)) === own
    }))
    const at = known.indexOf(true)
    if (at >= 0) return { url: `${places[at]}/.well-known/change-password`, sure: true }
  }
  return { url: home.origin, sure: false }
}

export const hasSite = (account) => (account.urls ?? []).some((u) => /^https?:$/.test(address(u)?.protocol ?? ''))
