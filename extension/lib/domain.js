const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go'])

export function hostOf(value) {
  if (!value) return ''
  let text = String(value).trim()
  if (!text.includes('://')) text = 'https://' + text
  try {
    return new URL(text).hostname.toLowerCase().replace(/^www\./, '')
  } catch {
    return ''
  }
}

export function registrable(host) {
  if (!host || /^[\d.]+$/.test(host) || host.includes(':')) return host
  const parts = host.split('.')
  if (parts.length <= 2) return host
  const tld = parts[parts.length - 1]
  const second = parts[parts.length - 2]
  const take = tld.length === 2 && SECOND_LEVEL.has(second) ? 3 : 2
  return parts.slice(-take).join('.')
}

export function score(account, pageUrl) {
  const host = hostOf(pageUrl)
  if (!host) return 0
  let best = 0
  for (const u of account.urls ?? []) {
    const h = hostOf(u)
    if (!h) continue
    if (h === host) best = Math.max(best, 3)
    else if (registrable(h) === registrable(host)) best = Math.max(best, 2)
  }
  if (!best && account.title) {
    const t = account.title.toLowerCase()
    if (registrable(host).split('.')[0] === t.replace(/\s+/g, '')) best = 1
  }
  return best
}

export function matches(accounts, pageUrl) {
  return accounts
    .map((a) => [score(a, pageUrl), a])
    .filter(([s]) => s >= 2)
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
